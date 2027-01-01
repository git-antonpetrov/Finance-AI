using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FinanceAI.Core.Account;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

public class AccountTests
{
    private static readonly Endpoints Hosts = new(new("https://enroll.invalid"), new("https://user.invalid"));

    [Fact]
    public void PasskeyPayloadRejectsMalformedResponsesAndPreservesValidCredential()
    {
        using var document = JsonDocument.Parse("""{"id":"id","rawId":"cmF3","type":"public-key","response":{"clientDataJSON":"Yw","authenticatorData":"YQ","signature":"cw"}}""");
        Assert.Equal("id", PasskeyPayload.RequireCredential(document.RootElement, false).GetProperty("id").GetString());
        using var malformed = JsonDocument.Parse("""{"id":"id","rawId":"cmF3","type":"public-key","response":{}}""");
        Assert.Throws<InvalidDataException>(() => PasskeyPayload.RequireCredential(malformed.RootElement, false));
    }

    /// <summary>Проверяет сохранение полей Android Credential Manager при регистрации и входе.</summary>
    [Theory]
    [InlineData(true, """{"clientDataJSON":"Yw","attestationObject":"YQ","transports":["internal"]}""")]
    [InlineData(false, """{"clientDataJSON":"Yw","authenticatorData":"YQ","signature":"cw","userHandle":"dQ"}""")]
    public void PasskeyPayloadPreservesAndroidCredential(bool registration, string response)
    {
        using var document = JsonDocument.Parse($$"""
            {
                "id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key",
                "authenticatorAttachment":"platform","clientExtensionResults":{},
                "response":{{response}}
            }
            """);
        var result = PasskeyPayload.RequireCredential(document.RootElement, registration);
        Assert.Equal(document.RootElement.GetRawText(), result.GetRawText());
    }

    /// <summary>Проверяет отказ при неизвестном поле или неверном типе дополнительного поля.</summary>
    [Theory]
    [InlineData("unknown", "{}")]
    [InlineData("authenticatorAttachment", "{}")]
    [InlineData("clientExtensionResults", "[]")]
    public void PasskeyPayloadRejectsInvalidTopLevelField(string name, string value)
    {
        using var document = JsonDocument.Parse($$"""
            {
                "id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key",
                "{{name}}":{{value}},
                "response":{"clientDataJSON":"Yw","authenticatorData":"YQ","signature":"cw"}
            }
            """);
        Assert.Throws<InvalidDataException>(() => PasskeyPayload.RequireCredential(document.RootElement, false));
    }

    [Fact]
    public async Task UnavailablePasskeyHonoursCancellation()
    {
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new UnavailablePasskeyBridge().CreateAsync(default, stop.Token));
    }

    [Fact]
    public void WireExamplesKeepAccountAndEnrollmentShapes()
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(WirePath()));
        foreach (var example in document.RootElement.EnumerateArray())
        {
            string channel = example.GetProperty("channel").GetString()!;
            string path = example.GetProperty("path").GetString()!;
            if (channel is not ("bootstrap" or "mtls" or "owner"))
                continue;
            if (path.Contains("/dialogs", StringComparison.Ordinal) || path.Contains("/analytics", StringComparison.Ordinal) ||
                path.Contains("/decisions", StringComparison.Ordinal))
                continue;

            var body = example.GetProperty("body");
            var response = example.GetProperty("response");
            int status = example.GetProperty("status").GetInt32();
            if (path == "/enroll/v1/start")
            {
                AccountParser.RequireKeys(body, "attempt_id", "purpose", "login", "csr");
                Assert.Equal(202, status);
                AccountParser.Enrollment(response, body.GetProperty("purpose").GetString());
            }
            else if (path == "/enroll/v1/verify")
            {
                AccountParser.RequireKeys(body, "attempt_id", "proof");
                var snapshot = AccountParser.Enrollment(response, "recover");
                if (snapshot.Phase == "setup")
                    AccountParser.Setup(snapshot.Data);
                if (snapshot.Phase == "backup_pending")
                    Assert.Equal(10, AccountParser.Backup(snapshot.Data).Codes.Length);
            }
            else if (path is "/enroll/v1/complete" or "/enroll/v1/recover")
            {
                AccountParser.RequireKeys(body, "attempt_id");
                AccountParser.Enrollment(response, "recover");
            }
            else if (path == "/user/v1/session/start")
            {
                AccountParser.RequireKeys(body, "login", "password");
                if (status == 202)
                    AccountParser.Challenge(response);
                else
                    AccountParser.Tokens(response);
            }
            else if (path == "/user/v1/session/verify")
            {
                AccountParser.RequireKeys(body, "challenge_id", "proof");
                AccountParser.Tokens(response);
            }
            else if (path == "/user/v1/account/get")
            {
                var snapshot = AccountParser.Account(response);
                Assert.Equal("demo", snapshot.Login);
                Assert.Equal(9, snapshot.BackupRemaining);
            }
        }
    }

    [Fact]
    public async Task FirstDeviceRegistrationBindsWithoutSecondKey()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var leaf = Issue(keys);
        Guid device = Guid.NewGuid();
        keys.Handler = request => Reply(request, leaf, device);
        using var enrollment = new EnrollmentClient(Hosts, keys, store, new UserApi(new Stub(request => Reply(request, leaf, device)), Hosts.Enrollment, true));
        var onboarding = new OnboardingCoordinator(enrollment);
        await onboarding.PrepareAsync(default);
        var started = await onboarding.StartAsync("register", "demo", "email", "demo@example.org", default);
        Assert.Equal("contact", started.Phase);
        var ready = await onboarding.VerifyContactAsync("123456", default);
        Assert.Equal("ready", ready.Phase);
        var bound = await onboarding.CompleteAsync("first", "correct horse 12", true, "1", null, default);
        Assert.Equal("bound", bound.Phase);
        Assert.Equal(1, keys.Created);
        Assert.DoesNotContain("BEGIN", bound.Phase + bound.Purpose + bound.ConsentVersion, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InterruptedEnrollmentResumesSameAttemptAndCancels()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        int starts = 0;
        async Task<HttpResponseMessage> Send(HttpRequestMessage request)
        {
            var payload = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsByteArrayAsync());
            if (request.RequestUri!.AbsolutePath == "/enroll/v1/start")
            {
                starts++;
                if (starts == 1)
                    throw new HttpRequestException();
            }
            if (request.RequestUri!.AbsolutePath == "/enroll/v1/recover" &&
                payload.GetProperty("action").GetString() == "status" && starts == 1)
                return new(HttpStatusCode.NotFound) { Content = new StringContent("""{"detail":"invalid_proof"}""") };
            if (payload.TryGetProperty("action", out var action) && action.GetString() == "cancel")
                return Json(new { attempt_id = payload.GetProperty("attempt_id"), state = "cancelled" });
            return Json(new
            {
                attempt_id = payload.GetProperty("attempt_id"),
                state = "contact",
                expires_at = "2026-12-30T10:15:00Z",
                resend_at = "2026-12-30T10:01:00Z",
                consent_version = "1"
            }, HttpStatusCode.Accepted);
        }

        using var first = new EnrollmentClient(Hosts, keys, store, new UserApi(new Stub(Send), Hosts.Enrollment, true));
        var onboarding = new OnboardingCoordinator(first);
        var attempt = await onboarding.PrepareAsync(default);
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            onboarding.StartAsync("register", "demo", "email", "demo@example.org", default));
        using var resumed = new EnrollmentClient(Hosts, keys, store, new UserApi(new Stub(Send), Hosts.Enrollment, true));
        var again = new OnboardingCoordinator(resumed);
        var snapshot = await again.ResumeAsync(default);
        Assert.Equal(attempt.Alias, snapshot.AttemptId);
        Assert.Equal(1, keys.Created);
        var started = await again.StartAsync("register", "demo", "email", "demo@example.org", default);
        Assert.Equal("contact", started.Phase);
        var cancelled = await again.CancelAsync(default);
        Assert.Equal("cancelled", cancelled.Phase);
        Assert.Equal(attempt.Alias, keys.Deleted);
    }

    [Fact]
    public async Task LostDeviceRecoveryAcceptsBackupReplacement()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var leaf = Issue(keys);
        Guid device = Guid.NewGuid();
        Guid setup = Guid.Parse("00000000-0000-4000-8000-000000000013");
        Guid set = Guid.Parse("00000000-0000-4000-8000-000000000008");
        async Task<HttpResponseMessage> Send(HttpRequestMessage request)
        {
            var payload = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsByteArrayAsync());
            string path = request.RequestUri!.AbsolutePath;
            Guid attempt = payload.GetProperty("attempt_id").GetGuid();
            if (path == "/enroll/v1/start")
                return Json(new { attempt_id = attempt, state = "contact", expires_at = "2026-12-30T10:15:00Z",
                    resend_at = "2026-12-30T10:01:00Z", consent_version = (string?)null }, HttpStatusCode.Accepted);
            if (path == "/enroll/v1/verify")
            {
                string kind = payload.GetProperty("proof").GetProperty("kind").GetString()!;
                if (kind == "contact")
                    return Json(new { attempt_id = attempt, state = "factor", expires_at = "2026-12-30T10:15:00Z",
                        data = new { methods = new[] { "totp", "backup" } } });
                if (kind == "backup")
                    return Json(new { attempt_id = attempt, state = "replacement", expires_at = "2026-12-30T10:15:00Z", data = new { } });
                if (kind == "setup")
                    return Json(new { attempt_id = attempt, state = "setup", expires_at = "2026-12-30T10:15:00Z",
                        data = new { setup_id = setup, method = "totp", expires_at = "2026-12-30T10:15:00Z", uri = "otpauth://totp/demo" } });
                if (kind == "activate")
                    return Json(new
                    {
                        attempt_id = attempt, state = "backup_pending", expires_at = "2026-12-30T10:15:00Z",
                        data = BackupPayload(set)
                    });
                return Json(new { attempt_id = attempt, state = "ready", expires_at = "2026-12-30T10:15:00Z", data = new { devices = Array.Empty<object>() } });
            }
            if (path == "/enroll/v1/complete")
                return Json(new { attempt_id = attempt, state = "issuing" }, HttpStatusCode.Accepted);
            return Json(new
            {
                attempt_id = attempt, state = "bound", device_id = device, certificate = leaf.Certificate,
                fingerprint = leaf.Fingerprint, not_after = leaf.NotAfter
            });
        }

        using var enrollment = new EnrollmentClient(Hosts, keys, store, new UserApi(new Stub(Send), Hosts.Enrollment, true));
        var onboarding = new OnboardingCoordinator(enrollment);
        await onboarding.StartAsync("recover", "demo", "email", "demo@example.org", default);
        Assert.Equal("factor", (await onboarding.VerifyContactAsync("123456", default)).Phase);
        Assert.Equal("replacement", (await onboarding.VerifyBackupAsync("backup-code", default)).Phase);
        Assert.Equal("setup", (await onboarding.SetupFactorAsync("totp", default)).Phase);
        var pending = await onboarding.ActivateTotpAsync(setup, "654321", default);
        Assert.Equal("backup_pending", pending.Phase);
        Assert.Equal("ready", (await onboarding.ConfirmBackupAsync(set, 3, "code-3", default)).Phase);
        Assert.Equal("bound", (await onboarding.CompleteAsync("recover", "new password 12", false, null, null, default)).Phase);
        Assert.Equal(1, keys.Created);
    }

    [Fact]
    public async Task MfaLoginChallengeVerifyAndPasswordChangeClearsSession()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var leaf = Issue(keys);
        Guid device = Guid.NewGuid();
        await store.WriteAsync("device", JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentState(Guid.NewGuid(), "bound", Guid.NewGuid(), null, leaf, device)));
        Guid challenge = Guid.Parse("00000000-0000-4000-8000-000000000007");
        Guid grant = Guid.NewGuid();
        string subject = "00000000-0000-4000-8000-000000000014";
        keys.Handler = async request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/session/start")
                return Json(new { challenge_id = challenge, methods = new[] { "totp" }, expires_at = "2026-12-30T10:15:00Z" },
                    HttpStatusCode.Accepted);
            if (path == "/user/v1/session/verify")
                return Json(new { access_token = "access", refresh_token = "refresh", token_type = "bearer" });
            if (path == "/user/v1/account/get")
                return Json(AccountPayload(subject, device));
            if (path == "/user/v1/account/reauth")
                return Json(new { grant_id = grant, expires_at = DateTimeOffset.UtcNow.AddMinutes(5) });
            if (path == "/user/v1/account/password")
                return Json(new { changed = true });
            if (path == "/user/v1/profile")
                return Json(new { subject });
            return new(HttpStatusCode.NotFound);
        };

        using var enrollment = new EnrollmentClient(Hosts, keys, store);
        var journal = new RequestJournal(store);
        var session = new SessionCoordinator(store, journal);
        var signIn = new SignInCoordinator(enrollment, session, new UnavailablePasskeyBridge());
        var started = await signIn.StartAsync("demo", "correct horse 12", default);
        Assert.False(started.Completed);
        Assert.Equal(challenge, started.Challenge!.ChallengeId);
        var verified = await signIn.VerifyTotpAsync(challenge, "123456", default);
        Assert.True(verified.Completed);
        Assert.NotNull(await store.ReadAsync("session"));
        var account = new UserAccountClient(session, enrollment, new UnavailablePasskeyBridge());
        var (_, issued) = await account.ReauthAsync("/account/password", "correct horse 12", default);
        await account.ChangePasswordAsync(issued!.GrantId, "another horse 12", default);
        Assert.Null(await store.ReadAsync("session"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => account.GetAsync(default));
    }

    [Fact]
    public async Task ContactTotpBackupAndLastFactorConflict()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var leaf = Issue(keys);
        Guid device = Guid.NewGuid();
        Guid grant = Guid.NewGuid();
        Guid setup = Guid.NewGuid();
        Guid set = Guid.NewGuid();
        Guid factor = Guid.NewGuid();
        await store.WriteAsync("device", JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentState(Guid.NewGuid(), "bound", Guid.NewGuid(), null, leaf, device)));
        keys.Handler = request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/account/reauth")
                return Task.FromResult(Json(new { grant_id = grant, expires_at = DateTimeOffset.UtcNow.AddMinutes(5) }));
            if (path == "/user/v1/account/contact/start")
                return Task.FromResult(Json(new { challenge_id = Guid.NewGuid(), expires_at = DateTimeOffset.UtcNow.AddMinutes(5),
                    resend_at = DateTimeOffset.UtcNow.AddMinutes(1) }, HttpStatusCode.Accepted));
            if (path == "/user/v1/account/contact/verify")
                return Task.FromResult(Json(new { verified = true }));
            if (path == "/user/v1/account/factors/start")
                return Task.FromResult(Json(new { setup_id = setup, method = "totp", expires_at = DateTimeOffset.UtcNow.AddMinutes(5),
                    uri = "otpauth://totp/demo" }));
            if (path == "/user/v1/account/factors/verify")
                return Task.FromResult(Json(BackupPayload(set), HttpStatusCode.Accepted));
            if (path == "/user/v1/account/backup/confirm")
                return Task.FromResult(Json(new { backup_remaining = 9 }));
            if (path == "/user/v1/account/factors/remove")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
                {
                    Content = new StringContent("""{"detail":"state_conflict"}""")
                });
            if (path == "/user/v1/account/get")
                return Task.FromResult(Json(AccountPayload("owner", device)));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        };
        using var enrollment = new EnrollmentClient(Hosts, keys, store);
        using var api = await enrollment.OpenAsync(false);
        var session = new SessionCoordinator(store, new RequestJournal(store));
        await session.StartAsync("owner", api, new TokenPair("access", "refresh"));
        var account = new UserAccountClient(session, enrollment, new FakePasskey());
        var (_, issued) = await account.ReauthAsync("/account/contact/start", "correct horse 12", default);
        var challenge = await account.StartContactAsync(issued!.GrantId, "email", "demo@example.org", default);
        Assert.True(await account.VerifyContactAsync(challenge.ChallengeId, "123456", default));
        var totp = await account.StartFactorAsync(issued.GrantId, "totp", default);
        Assert.StartsWith("otpauth://totp/", totp.Uri);
        var pending = await account.VerifyFactorAsync(totp.SetupId, "123456", null, default);
        Assert.Equal(10, AccountParser.Backup(pending).Codes.Length);
        Assert.Equal(9, await account.ConfirmBackupAsync(set, 3, "code-3", default));
        var conflict = await Assert.ThrowsAsync<AccountFault>(() => account.RemoveFactorAsync(issued.GrantId, factor, default));
        Assert.Equal(409, conflict.Status);
        var created = await account.CreatePasskeyAsync(JsonSerializer.SerializeToElement(new { challenge = "abc" }), default);
        PasskeyPayload.RequireCredential(created, true);
    }

    [Fact]
    public async Task DeviceRevokeAndRevokedCertificateRequiresRecovery()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var leaf = Issue(keys);
        Guid device = Guid.NewGuid();
        Guid grant = Guid.NewGuid();
        await store.WriteAsync("device", JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentState(Guid.NewGuid(), "bound", Guid.NewGuid(), null, leaf, device)));
        keys.Handler = request =>
        {
            if (request.RequestUri!.AbsolutePath == "/user/v1/account/reauth")
                return Task.FromResult(Json(new { grant_id = grant, expires_at = DateTimeOffset.UtcNow.AddMinutes(5) }));
            if (request.RequestUri!.AbsolutePath == "/user/v1/devices/revoke")
                return Task.FromResult(Json(new { revoked = true }));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)
            {
                Content = new StringContent("""{"detail":"invalid_proof"}""")
            });
        };
        using var enrollment = new EnrollmentClient(Hosts, keys, store);
        using var api = await enrollment.OpenAsync(false);
        var session = new SessionCoordinator(store, new RequestJournal(store));
        await session.StartAsync("owner", api, new TokenPair("access", "refresh"));
        var account = new UserAccountClient(session, enrollment, new UnavailablePasskeyBridge());
        var (_, issued) = await account.ReauthAsync("/devices/revoke", "correct horse 12", default);
        await account.RevokeDeviceAsync(issued!.GrantId, device, default);

        keys.Handler = _ => throw new HttpRequestException("revoked");
        var signIn = new SignInCoordinator(enrollment, session, new UnavailablePasskeyBridge());
        var fault = await Assert.ThrowsAsync<AccountFault>(() => signIn.StartAsync("demo", "correct horse 12", default));
        Assert.Equal(401, fault.Status);
        Assert.True(signIn.CertificateRejected);
        Assert.DoesNotContain("exist", fault.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RateLimitAndUnknownDeliveryStayGeneric()
    {
        var limited = await AccountFault.FromAsync(new HttpResponseMessage((HttpStatusCode)429)
        {
            Content = new StringContent("""{"detail":"rate_limited"}"""),
            Headers = { RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(12)) }
        }, default);
        Assert.Equal(12, limited.RetryAfterSeconds);
        Assert.Contains("12", limited.Message);
        Assert.DoesNotContain("demo", limited.Message, StringComparison.OrdinalIgnoreCase);
        var unknown = new AccountFault(202, "delivery_unknown");
        Assert.Contains("доставк", unknown.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("d***@example.org", AccountRules.MaskContact("email", "demo@example.org"));
        Assert.False(AccountRules.IsPassword("short"));
        Assert.True(AccountRules.IsPassword("twelve chars!"));
    }

    [Fact]
    public void LockUnlockAndPasswordFallbackChangeGate()
    {
        Assert.Equal(UnlockDestination.Ready, GateFlow.AfterBiometric(true));
        Assert.Equal(UnlockDestination.Locked, GateFlow.AfterBiometric(false));
        Assert.Equal(UnlockDestination.SignIn, GateFlow.AfterPasswordFallback());
    }

    [Fact]
    public async Task RevokedUnexpiredCertificateStartsReplacementRecovery()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var current = Issue(keys);
        await store.WriteAsync("device", JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentState(Guid.NewGuid(), "bound", Guid.NewGuid(), null, current, Guid.NewGuid())));
        var leaf = Issue(keys);
        Guid device = Guid.NewGuid();
        using var enrollment = new EnrollmentClient(Hosts, keys, store,
            new UserApi(new Stub(request => Reply(request, leaf, device)), Hosts.Enrollment, true));
        Assert.Equal("bound", (await enrollment.PrepareAsync(default)).Phase);
        var onboarding = new OnboardingCoordinator(enrollment);
        var started = await onboarding.StartAsync("recover", "demo", "email", "demo@example.org", default);
        Assert.Equal("contact", started.Phase);
        Assert.Equal(1, keys.Created);
        Assert.Equal("ready", (await onboarding.VerifyContactAsync("123456", default)).Phase);
        Assert.Equal("bound", (await onboarding.CompleteAsync("recover", "new password 12", false, null, null, default)).Phase);
    }

    [Fact]
    public async Task RenewalPromotionOpensPendingLeafBeforeCurrent()
    {
        var inner = new TestKeys();
        var keys = new AliasKeys(inner);
        var store = new MemoryStore();
        var currentLeaf = Issue(inner);
        var pendingLeaf = Issue(inner);
        Guid currentAlias = Guid.NewGuid();
        Guid pendingAlias = Guid.NewGuid();
        Guid device = Guid.NewGuid();
        await store.WriteAsync("device", JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentState(currentAlias, "bound", Guid.NewGuid(), null, currentLeaf, device)));
        await store.WriteAsync("enrollment", JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentState(pendingAlias, "bound", Guid.NewGuid(), null, pendingLeaf, device)));
        inner.Handler = request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/user/v1/session/start")
                return Task.FromResult(Json(new { access_token = "access", refresh_token = "refresh", token_type = "bearer" }));
            if (path == "/user/v1/account/get")
                return Task.FromResult(Json(AccountPayload("owner", device)));
            if (path == "/user/v1/profile")
                return Task.FromResult(Json(new { subject = "owner" }));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        };
        using var enrollment = new EnrollmentClient(Hosts, keys, store);
        var session = new SessionCoordinator(store, new RequestJournal(store));
        var signIn = new SignInCoordinator(enrollment, session, new UnavailablePasskeyBridge());
        var result = await signIn.StartAsync("demo", "correct horse 12", default);
        Assert.True(result.Completed);
        Assert.Equal(pendingAlias, keys.Opened[0]);
        Assert.Equal(pendingAlias, (await enrollment.PrepareAsync(default)).Alias);
        Assert.Equal(currentAlias, inner.Deleted);
    }

    [Fact]
    public void AccessGrantIsSingleUseAndActionBound()
    {
        var book = new GrantBook();
        var grant = new AccessGrant(Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(5), "/account/password");
        book.Issue(grant);
        Assert.True(book.Matches("/account/password"));
        Assert.False(book.Matches("/account/contact/start"));
        Assert.Throws<InvalidOperationException>(() => book.Consume("/devices/revoke"));
        Assert.Equal(grant.GrantId, book.Consume("/account/password").GrantId);
        Assert.Null(book.Current);
        Assert.Throws<InvalidOperationException>(() => book.Consume("/account/password"));
    }

    [Fact]
    public async Task ConsentVersionSurvivesVerifyUntilComplete()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var leaf = Issue(keys);
        Guid device = Guid.NewGuid();
        string? completedVersion = null;
        async Task<HttpResponseMessage> Send(HttpRequestMessage request)
        {
            var payload = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsByteArrayAsync());
            Guid attempt = payload.GetProperty("attempt_id").GetGuid();
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/enroll/v1/start")
                return Json(new { attempt_id = attempt, state = "contact", expires_at = "2026-12-30T10:15:00Z",
                    resend_at = "2026-12-30T10:01:00Z", consent_version = "consent-v2" }, HttpStatusCode.Accepted);
            if (path == "/enroll/v1/verify")
                return Json(new { attempt_id = attempt, state = "ready", expires_at = "2026-12-30T10:15:00Z", data = new { } });
            completedVersion = payload.GetProperty("consent_version").GetString();
            return Json(new
            {
                attempt_id = attempt, state = "bound", device_id = device, certificate = leaf.Certificate,
                fingerprint = leaf.Fingerprint, not_after = leaf.NotAfter
            });
        }
        using var enrollment = new EnrollmentClient(Hosts, keys, store, new UserApi(new Stub(Send), Hosts.Enrollment, true));
        var onboarding = new OnboardingCoordinator(enrollment);
        var started = await onboarding.StartAsync("register", "demo", "email", "demo@example.org", default);
        Assert.Equal("consent-v2", started.ConsentVersion);
        var ready = await onboarding.VerifyContactAsync("123456", default);
        Assert.Equal("consent-v2", ready.ConsentVersion);
        await onboarding.CompleteAsync("first", "correct horse 12", true, ready.ConsentVersion, null, default);
        Assert.Equal("consent-v2", completedVersion);
    }

    [Fact]
    public async Task BiometricLockResumeAndPasswordFallback()
    {
        var store = new MemoryStore();
        var keys = new TestKeys();
        var leaf = Issue(keys);
        await store.WriteAsync("device", JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentState(Guid.NewGuid(), "bound", Guid.NewGuid(), null, leaf, Guid.NewGuid())));
        keys.Handler = _ => Task.FromResult(Json(AccountPayload("owner", Guid.NewGuid())));
        using var enrollment = new EnrollmentClient(Hosts, keys, store);
        using var api = await enrollment.OpenAsync(false);
        var session = new SessionCoordinator(store, new RequestJournal(store));
        await session.StartAsync("owner", api, new TokenPair("access", "refresh"));
        var biometric = new FakeBiometric { Outcome = BiometricOutcome.Cancelled };
        var gate = new LocalLock(store, biometric);
        bool cleared = false;
        gate.RegisterClear(() => cleared = true);
        await gate.SetBiometricAsync(true);
        await gate.LockAsync(session);
        Assert.True(cleared);
        Assert.True(gate.IsLocked);
        Assert.NotNull(await store.ReadAsync("session"));
        Assert.False(await gate.UnlockAsync(session, enrollment, default));
        Assert.True(gate.IsLocked);
        biometric.Outcome = BiometricOutcome.Succeeded;
        Assert.True(await gate.UnlockAsync(session, enrollment, default));
        Assert.False(gate.IsLocked);
        await gate.LockAsync(session);
        await gate.FallbackToPasswordAsync(session);
        Assert.Null(await store.ReadAsync("session"));
        biometric.Available = false;
        await gate.SetBiometricAsync(true);
        await session.StartAsync("owner", await enrollment.OpenAsync(false), new TokenPair("access", "refresh"));
        await gate.LockAsync(session);
        Assert.False(await gate.UnlockAsync(session, enrollment, default));
    }

    private static async Task<HttpResponseMessage> Reply(HttpRequestMessage request, DeviceLeaf leaf, Guid device)
    {
        var payload = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsByteArrayAsync());
        Guid attempt = payload.GetProperty("attempt_id").GetGuid();
        string path = request.RequestUri!.AbsolutePath;
        if (path == "/enroll/v1/start")
            return Json(new { attempt_id = attempt, state = "contact", expires_at = "2026-12-30T10:15:00Z",
                resend_at = "2026-12-30T10:01:00Z", consent_version = "1" }, HttpStatusCode.Accepted);
        if (path == "/enroll/v1/verify")
            return Json(new { attempt_id = attempt, state = "ready", expires_at = "2026-12-30T10:15:00Z", data = new { } });
        if (path == "/enroll/v1/complete")
            return Json(new
            {
                attempt_id = attempt, state = "bound", device_id = device, certificate = leaf.Certificate,
                fingerprint = leaf.Fingerprint, not_after = leaf.NotAfter
            });
        return Json(new
        {
            attempt_id = attempt, state = "bound", device_id = device, certificate = leaf.Certificate,
            fingerprint = leaf.Fingerprint, not_after = leaf.NotAfter
        });
    }

    private static object AccountPayload(string subject, Guid device) => new
    {
        subject,
        login = "demo",
        contacts = new[] { new { channel = "email", value = "demo@example.org", verified = true } },
        factors = new[] { new { factor_id = Guid.NewGuid(), method = "totp", created_at = "2026-12-30T10:00:00Z" } },
        backup_remaining = 9,
        devices = new[] { new { device_id = device, current = true, created_at = "2026-12-30T10:00:00Z",
            not_after = "2027-02-01T10:00:00Z" } }
    };

    private static object BackupPayload(Guid set) => new
    {
        set_id = set,
        codes = Enumerable.Range(1, 10).Select(number => new { number, code = "code-" + number }).ToArray(),
        verify_number = 3,
        expires_at = "2026-12-30T10:12:00Z"
    };

    private static HttpResponseMessage Json(object payload, HttpStatusCode status = HttpStatusCode.OK) => new(status)
    {
        Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
    };

    private static DeviceLeaf Issue(TestKeys keys)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(keys.PublicKeyInfo, out _);
        var request = new CertificateRequest($"CN=user-{Guid.NewGuid()}, OU=user_device, O=Finance AI Platform, C=RU",
            rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
            { new("1.3.6.1.5.5.7.3.2") }, false));
        using var ca = RSA.Create(2048);
        using var cert = request.Create(new X500DistinguishedName("CN=Test"),
            X509SignatureGenerator.CreateForRSA(ca, RSASignaturePadding.Pkcs1),
            DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1), [1]);
        return new DeviceLeaf(Base64Url.EncodeToString(cert.RawData),
            Convert.ToHexStringLower(SHA256.HashData(cert.RawData)), cert.NotAfter);
    }

    private static string WirePath()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null)
        {
            string candidate = Path.Combine(directory.FullName, "tests", "contracts", "user-client", "wire.json");
            if (File.Exists(candidate))
                return candidate;
            directory = directory.Parent;
        }
        throw new FileNotFoundException("wire.json");
    }

    private sealed class AliasKeys(TestKeys inner) : IKeyStore
    {
        public List<Guid> Opened { get; } = [];
        public IDeviceKey Open(Guid alias, bool create)
        {
            Opened.Add(alias);
            return inner.Open(alias, create);
        }
        public void Delete(Guid alias) => inner.Delete(alias);
    }

    private sealed class FakeBiometric : IBiometricAuthenticator
    {
        public bool Available { get; set; } = true;
        public BiometricOutcome Outcome { get; set; } = BiometricOutcome.Succeeded;
        public Task<bool> IsAvailableAsync(CancellationToken cancellation) => Task.FromResult(Available);
        public Task<BiometricOutcome> UnlockAsync(string reason, CancellationToken cancellation) => Task.FromResult(Outcome);
    }

    private sealed class FakePasskey : IPasskeyBridge
    {
        public Task<bool> IsAvailableAsync(CancellationToken cancellation) => Task.FromResult(true);

        public Task<JsonElement> CreateAsync(JsonElement options, CancellationToken cancellation) =>
            Task.FromResult(JsonSerializer.SerializeToElement(new
            {
                id = "cred",
                rawId = "cred",
                type = "public-key",
                response = new { clientDataJSON = "e30", attestationObject = "e30" }
            }));

        public Task<JsonElement> GetAsync(JsonElement options, CancellationToken cancellation) =>
            Task.FromResult(JsonSerializer.SerializeToElement(new
            {
                id = "cred",
                rawId = "cred",
                type = "public-key",
                response = new { clientDataJSON = "e30", authenticatorData = "e30", signature = "e30" }
            }));
    }
}
