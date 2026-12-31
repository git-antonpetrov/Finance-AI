using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

/// <summary>Вызывает настройки аккаунта под mTLS и повторяет запрос после общего обновления сессии.</summary>
public sealed class UserAccountClient(SessionCoordinator session, EnrollmentClient enrollment, IPasskeyBridge passkeys)
{
    public Task<AccountSnapshot> GetAsync(CancellationToken cancellation) =>
        CallAsync("/user/v1/account/get", new JsonObject(), json => AccountParser.Account(json), cancellation);

    public async Task<(SessionChallenge? Challenge, AccessGrant? Grant)> ReauthAsync(string action, string password,
        CancellationToken cancellation)
    {
        var json = await SendAsync("/user/v1/account/reauth",
            new JsonObject { ["action"] = action, ["password"] = password }, cancellation);
        if (json.TryGetProperty("challenge_id", out _))
            return (AccountParser.Challenge(json), null);
        return (null, AccountParser.Grant(json, action));
    }

    public Task<AccessGrant> VerifyReauthAsync(Guid challengeId, JsonObject proof, string action,
        CancellationToken cancellation) =>
        CallAsync("/user/v1/account/verify", new JsonObject
        {
            ["challenge_id"] = challengeId.ToString(),
            ["proof"] = proof
        }, json => AccountParser.Grant(json, action), cancellation);

    public async Task ChangePasswordAsync(Guid grantId, string newPassword, CancellationToken cancellation)
    {
        if (!AccountRules.IsPassword(newPassword))
            throw new ArgumentException("Invalid password.");
        await CallAsync("/user/v1/account/password",
            new JsonObject { ["grant_id"] = grantId.ToString(), ["new_password"] = newPassword },
            json => json.GetProperty("changed").GetBoolean(), cancellation);
        await session.LockAsync(true);
    }

    public Task<SessionChallenge> StartContactAsync(Guid grantId, string channel, string value,
        CancellationToken cancellation)
    {
        if (!AccountRules.IsContact(channel, value))
            throw new ArgumentException("Invalid contact.");
        return CallAsync("/user/v1/account/contact/start", new JsonObject
        {
            ["grant_id"] = grantId.ToString(),
            ["contact"] = new JsonObject { ["channel"] = channel, ["value"] = value }
        }, json => new SessionChallenge(json.GetProperty("challenge_id").GetGuid(), [], null,
            json.GetProperty("expires_at").GetDateTimeOffset()), cancellation);
    }

    public Task<bool> VerifyContactAsync(Guid challengeId, string code, CancellationToken cancellation) =>
        CallAsync("/user/v1/account/contact/verify",
            new JsonObject { ["challenge_id"] = challengeId.ToString(), ["code"] = code },
            json => json.GetProperty("verified").GetBoolean(), cancellation);

    public Task<FactorSetup> StartFactorAsync(Guid grantId, string method, CancellationToken cancellation) =>
        CallAsync("/user/v1/account/factors/start",
            new JsonObject { ["grant_id"] = grantId.ToString(), ["method"] = method },
            json => AccountParser.Setup(json), cancellation);

    public async Task<JsonElement> VerifyFactorAsync(Guid setupId, string? code, JsonElement? credential,
        CancellationToken cancellation)
    {
        var body = new JsonObject { ["setup_id"] = setupId.ToString() };
        if (code != null)
            body["code"] = code;
        if (credential != null)
            body["credential"] = JsonNode.Parse(credential.Value.GetRawText());
        return await SendAsync("/user/v1/account/factors/verify", body, cancellation);
    }

    public async Task RemoveFactorAsync(Guid grantId, Guid factorId, CancellationToken cancellation)
    {
        await CallAsync("/user/v1/account/factors/remove", new JsonObject
        {
            ["grant_id"] = grantId.ToString(),
            ["factor_id"] = factorId.ToString(),
            ["confirm"] = true
        }, json => json.GetProperty("removed").GetBoolean(), cancellation);
    }

    public Task<BackupSet> RotateBackupAsync(Guid grantId, CancellationToken cancellation) =>
        CallAsync("/user/v1/account/backup/rotate",
            new JsonObject { ["grant_id"] = grantId.ToString(), ["confirm"] = true },
            json => AccountParser.Backup(json), cancellation);

    public Task<int> ConfirmBackupAsync(Guid setId, int number, string code, CancellationToken cancellation) =>
        CallAsync("/user/v1/account/backup/confirm", new JsonObject
        {
            ["set_id"] = setId.ToString(),
            ["number"] = number,
            ["code"] = code
        }, json => json.GetProperty("backup_remaining").GetInt32(), cancellation);

    public Task CancelPendingAsync(Guid pendingId, CancellationToken cancellation) =>
        CallAsync("/user/v1/account/cancel", new JsonObject { ["pending_id"] = pendingId.ToString() },
            json => json.GetProperty("cancelled").GetBoolean(), cancellation);

    public Task RevokeDeviceAsync(Guid grantId, Guid deviceId, CancellationToken cancellation) =>
        CallAsync("/user/v1/devices/revoke", new JsonObject
        {
            ["grant_id"] = grantId.ToString(),
            ["device_id"] = deviceId.ToString(),
            ["confirm"] = true
        }, json => json.GetProperty("revoked").GetBoolean(), cancellation);

    public async Task<JsonElement> RenewAsync(CancellationToken cancellation)
    {
        return await session.RunAsync(async (api, tokens, token) =>
            await enrollment.RenewAsync(api, tokens.Access, token), cancellation);
    }

    public async Task<JsonElement> CreatePasskeyAsync(JsonElement options, CancellationToken cancellation) =>
        PasskeyPayload.RequireCredential(await passkeys.CreateAsync(options, cancellation), true);

    public async Task<JsonElement> AssertPasskeyAsync(JsonElement options, CancellationToken cancellation) =>
        PasskeyPayload.RequireCredential(await passkeys.GetAsync(options, cancellation), false);

    private async Task<T> CallAsync<T>(string path, JsonObject body, Func<JsonElement, T> parse,
        CancellationToken cancellation) => parse(await SendAsync(path, body, cancellation));

    private Task<JsonElement> SendAsync(string path, JsonObject body, CancellationToken cancellation) =>
        session.RunAsync(async (api, tokens, token) =>
        {
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(body, AccountJson.Default.JsonObject);
            using var response = await DispatchAsync(api, path, payload, tokens, token);
            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                var next = await session.RefreshAsync(tokens, token);
                using var retry = await DispatchAsync(api, path, payload, next, token);
                return await ReadAsync(retry, token);
            }
            return await ReadAsync(response, token);
        }, cancellation);

    private static async Task<HttpResponseMessage> DispatchAsync(UserApi api, string path, byte[] payload,
        TokenPair tokens, CancellationToken cancellation)
    {
        try
        {
            return await api.SendAsync(HttpMethod.Post, path, Guid.NewGuid(), payload, tokens.Access, cancellation);
        }
        catch (Exception ex) when (ex is HttpRequestException or System.Security.Authentication.AuthenticationException)
        {
            throw new AccountFault(401, "invalid_proof");
        }
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        if (!response.IsSuccessStatusCode)
            throw await AccountFault.FromAsync(response, cancellation);
        return JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellation));
    }
}
