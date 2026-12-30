using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using FinanceAI.Core.Transport;

namespace FinanceAI.Core.Account;

/// <summary>Выполняет вход по mTLS через session/start и session/verify.</summary>
public sealed class SignInCoordinator(EnrollmentClient enrollment, SessionCoordinator session, IPasskeyBridge passkeys)
{
    public bool CertificateRejected { get; private set; }

    public async Task<UserApi> OpenDeviceAsync()
    {
        CertificateRejected = false;
        try { return await enrollment.OpenAsync(true); }
        catch (Exception)
        {
            try { return await enrollment.OpenAsync(false); }
            catch (Exception)
            {
                CertificateRejected = true;
                throw;
            }
        }
    }

    public async Task<SignInResult> StartAsync(string login, string password, CancellationToken cancellation)
    {
        if (!AccountRules.IsLogin(login) || !AccountRules.IsPassword(password))
            throw new ArgumentException("Invalid credentials.");
        using var api = await OpenDeviceAsync();
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new JsonObject { ["login"] = login.Trim(), ["password"] = password },
            AccountJson.Default.JsonObject);
        using var response = await SendAsync(api, "/user/v1/session/start", body, cancellation);
        var json = await ReadAsync(response, cancellation);
        if (response.StatusCode == HttpStatusCode.Accepted)
            return new(false, AccountParser.Challenge(json), null, null);
        var tokens = AccountParser.Tokens(json);
        string subject = await BindAsync(api, tokens, cancellation);
        return new(true, null, tokens, subject);
    }

    public async Task<SignInResult> VerifyTotpAsync(Guid challengeId, string code, CancellationToken cancellation) =>
        await VerifyAsync(challengeId, new JsonObject { ["kind"] = "totp", ["code"] = code }, cancellation);

    public async Task<SignInResult> VerifyPasskeyAsync(Guid challengeId, JsonElement options,
        CancellationToken cancellation)
    {
        var credential = await passkeys.GetAsync(options, cancellation);
        return await VerifyAsync(challengeId, new JsonObject
        {
            ["kind"] = "passkey",
            ["credential"] = JsonNode.Parse(PasskeyPayload.RequireCredential(credential, false).GetRawText())
        }, cancellation);
    }

    public async Task<bool> RestoreAsync(CancellationToken cancellation)
    {
        try
        {
            var api = await OpenDeviceAsync();
            return await session.TryRestoreAsync(api, cancellation);
        }
        catch (Exception)
        {
            CertificateRejected = true;
            await session.LockAsync(true);
            return false;
        }
    }

    private async Task<SignInResult> VerifyAsync(Guid challengeId, JsonObject proof, CancellationToken cancellation)
    {
        using var api = await OpenDeviceAsync();
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new JsonObject
        {
            ["challenge_id"] = challengeId.ToString(),
            ["proof"] = proof
        }, AccountJson.Default.JsonObject);
        using var response = await SendAsync(api, "/user/v1/session/verify", body, cancellation);
        var tokens = AccountParser.Tokens(await ReadAsync(response, cancellation));
        string subject = await BindAsync(api, tokens, cancellation);
        return new(true, null, tokens, subject);
    }

    private async Task<string> BindAsync(UserApi api, TokenResponse tokens, CancellationToken cancellation)
    {
        using var account = await api.SendAsync(HttpMethod.Post, "/user/v1/account/get", Guid.NewGuid(),
            "{}"u8.ToArray(), tokens.AccessToken, cancellation);
        if (!account.IsSuccessStatusCode)
            throw await AccountFault.FromAsync(account, cancellation);
        var snapshot = AccountParser.Account(await ReadJsonAsync(account, cancellation));
        bool pending = false;
        try
        {
            using var candidate = await enrollment.OpenAsync(true);
            pending = true;
        }
        catch (InvalidOperationException) { }

        var live = await enrollment.OpenAsync(pending);
        await session.StartAsync(snapshot.Subject, live, new TokenPair(tokens.AccessToken, tokens.RefreshToken));
        if (pending)
        {
            var state = await enrollment.PrepareAsync(cancellation);
            await enrollment.PromoteAfterLoginAsync(state.Alias, tokens.AccessToken, cancellation);
        }
        return snapshot.Subject;
    }

    private async Task<HttpResponseMessage> SendAsync(UserApi api, string path, byte[] body,
        CancellationToken cancellation)
    {
        try
        {
            return await api.SendAsync(HttpMethod.Post, path, Guid.NewGuid(), body, null, cancellation);
        }
        catch (Exception ex) when (ex is HttpRequestException or System.Security.Authentication.AuthenticationException)
        {
            CertificateRejected = true;
            throw new AccountFault(401, "invalid_proof");
        }
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        if (!response.IsSuccessStatusCode)
            throw await AccountFault.FromAsync(response, cancellation);
        return await ReadJsonAsync(response, cancellation);
    }

    private static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellation) =>
        JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellation));
}
