using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

/// <summary>Ведёт самостоятельную регистрацию, добавление устройства и восстановление без показа ключей.</summary>
public sealed class OnboardingCoordinator(EnrollmentClient enrollment)
{
    private string? purpose;
    private EnrollmentSnapshot? snapshot;

    public EnrollmentSnapshot? Current => snapshot;
    public string? Purpose => purpose;

    public async Task<EnrollmentState> PrepareAsync(CancellationToken cancellation, bool replace = false) =>
        await enrollment.PrepareAsync(cancellation, replace);

    /// <summary>После перезапуска сначала запрашивает status и сохраняет прежний ключ попытки.</summary>
    public async Task<EnrollmentSnapshot> ResumeAsync(CancellationToken cancellation)
    {
        var state = await enrollment.PrepareAsync(cancellation);
        if (state.Phase is "new" or "missing")
            return snapshot = new(state.Alias, state.Phase, purpose, null, null, null, default, state.DeviceId);
        if (state.Phase == "bound")
            return snapshot = new(state.Alias, "bound", purpose, null, null, null, default, state.DeviceId);
        try { return await RecoverAsync("status", cancellation); }
        catch (AccountFault fault) when (fault.Status == 404)
        {
            var current = await enrollment.PeekAsync(true) ?? state;
            return snapshot = new(current.Alias, current.Phase, purpose, null, null, null, default, current.DeviceId);
        }
    }

    public async Task<EnrollmentSnapshot> StartAsync(string nextPurpose, string login, string? channel, string? contact,
        CancellationToken cancellation)
    {
        if (nextPurpose is not ("register" or "add" or "recover"))
            throw new ArgumentException("Unknown enrollment purpose.");
        if (!AccountRules.IsLogin(login))
            throw new ArgumentException("Invalid login.");
        if (nextPurpose is "register" or "recover")
        {
            if (channel is not ("email" or "sms") || !AccountRules.IsContact(channel, contact))
                throw new ArgumentException("Invalid contact.");
        }

        bool replace = nextPurpose is "recover" or "add";
        var state = await enrollment.PrepareAsync(cancellation, replace);
        if (state.Phase is not ("new" or "missing"))
            throw new InvalidOperationException("Check enrollment status first.");

        purpose = nextPurpose;
        var fields = new JsonObject { ["purpose"] = nextPurpose, ["login"] = login.Trim() };
        if (nextPurpose is "register" or "recover")
            fields["contact"] = new JsonObject { ["channel"] = channel, ["value"] = contact };
        return snapshot = await StepAsync("start", fields, cancellation);
    }

    public Task<EnrollmentSnapshot> VerifyContactAsync(string code, CancellationToken cancellation) =>
        VerifyAsync(new JsonObject { ["kind"] = "contact", ["code"] = code }, cancellation);

    public Task<EnrollmentSnapshot> VerifyPasswordAsync(string password, CancellationToken cancellation) =>
        VerifyAsync(new JsonObject { ["kind"] = "password", ["password"] = password }, cancellation);

    public Task<EnrollmentSnapshot> VerifyTotpAsync(string code, CancellationToken cancellation) =>
        VerifyAsync(new JsonObject { ["kind"] = "totp", ["code"] = code }, cancellation);

    public Task<EnrollmentSnapshot> VerifyBackupAsync(string code, CancellationToken cancellation) =>
        VerifyAsync(new JsonObject { ["kind"] = "backup", ["code"] = code }, cancellation);

    public Task<EnrollmentSnapshot> VerifyPasskeyAsync(JsonElement credential, CancellationToken cancellation) =>
        VerifyAsync(new JsonObject
        {
            ["kind"] = "passkey",
            ["credential"] = JsonNode.Parse(PasskeyPayload.RequireCredential(credential, false).GetRawText())
        }, cancellation);

    public Task<EnrollmentSnapshot> SetupFactorAsync(string method, CancellationToken cancellation) =>
        VerifyAsync(new JsonObject { ["kind"] = "setup", ["method"] = method }, cancellation);

    public Task<EnrollmentSnapshot> ActivateTotpAsync(Guid setupId, string code, CancellationToken cancellation) =>
        VerifyAsync(new JsonObject { ["kind"] = "activate", ["setup_id"] = setupId.ToString(), ["code"] = code },
            cancellation);

    public Task<EnrollmentSnapshot> ActivatePasskeyAsync(Guid setupId, JsonElement credential,
        CancellationToken cancellation) =>
        VerifyAsync(new JsonObject
        {
            ["kind"] = "activate",
            ["setup_id"] = setupId.ToString(),
            ["credential"] = JsonNode.Parse(PasskeyPayload.RequireCredential(credential, true).GetRawText())
        }, cancellation);

    public Task<EnrollmentSnapshot> ConfirmBackupAsync(Guid setId, int number, string code,
        CancellationToken cancellation) =>
        VerifyAsync(new JsonObject
        {
            ["kind"] = "confirm",
            ["set_id"] = setId.ToString(),
            ["number"] = number,
            ["code"] = code
        }, cancellation);

    public Task<EnrollmentSnapshot> RestartSetupAsync(CancellationToken cancellation) =>
        VerifyAsync(new JsonObject { ["kind"] = "restart_setup" }, cancellation);

    public async Task<EnrollmentSnapshot> CompleteAsync(string mode, string? password, bool consent,
        string? consentVersion, Guid? replaceDeviceId, CancellationToken cancellation)
    {
        var fields = new JsonObject { ["mode"] = mode };
        if (mode == "first")
        {
            if (!AccountRules.IsPassword(password) || !consent || string.IsNullOrWhiteSpace(consentVersion))
                throw new ArgumentException("Password and consent are required.");
            fields["new_password"] = password;
            fields["consent"] = true;
            fields["consent_version"] = consentVersion;
        }
        else if (mode == "recover")
        {
            if (!AccountRules.IsPassword(password))
                throw new ArgumentException("A new password is required.");
            fields["new_password"] = password;
        }
        else if (mode == "replace")
        {
            if (replaceDeviceId == null)
                throw new ArgumentException("Replacement device is required.");
            fields["replace_device_id"] = replaceDeviceId.Value.ToString();
        }
        else if (mode != "add")
            throw new ArgumentException("Unknown completion mode.");

        var result = await StepAsync("complete", fields, cancellation);
        if (result.Phase == "issuing")
            return await RecoverAsync("status", cancellation);
        return result;
    }

    public Task<EnrollmentSnapshot> ResendAsync(CancellationToken cancellation) => RecoverAsync("resend", cancellation);

    public Task<EnrollmentSnapshot> CancelAsync(CancellationToken cancellation) => RecoverAsync("cancel", cancellation);

    public async Task<EnrollmentSnapshot> RecoverAsync(string action, CancellationToken cancellation)
    {
        if (action is not ("status" or "resend" or "cancel"))
            throw new ArgumentException("Unknown recovery action.");
        return snapshot = await StepAsync("recover", new JsonObject { ["action"] = action }, cancellation);
    }

    private Task<EnrollmentSnapshot> VerifyAsync(JsonObject proof, CancellationToken cancellation) =>
        StepAsync("verify", new JsonObject { ["proof"] = proof }, cancellation);

    private async Task<EnrollmentSnapshot> StepAsync(string step, JsonObject fields, CancellationToken cancellation)
    {
        try
        {
            var json = await enrollment.StepAsync(step, fields, cancellation);
            if (json.TryGetProperty("state", out var state) && state.GetString() == "delivery_unknown")
                throw new AccountFault(202, "delivery_unknown");
            var next = AccountParser.Enrollment(json, purpose);
            if (next.ConsentVersion == null && snapshot?.ConsentVersion != null)
                next = next with { ConsentVersion = snapshot.ConsentVersion };
            return snapshot = next;
        }
        catch (AccountFault)
        {
            throw;
        }
        catch (HttpRequestException ex) when (ex.StatusCode != null)
        {
            throw new AccountFault((int)ex.StatusCode, "unavailable");
        }
    }
}
