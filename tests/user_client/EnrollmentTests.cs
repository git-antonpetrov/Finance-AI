using System.Buffers.Text;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FinanceAI.Core.Transport;
using Xunit;

namespace FinanceAI.Tests;

internal sealed class MemoryStore : IProtectedStore
{
    private readonly Dictionary<string, byte[]?> values = new();
    public Task<byte[]?> ReadAsync(string name) => Task.FromResult(values.GetValueOrDefault(name));
    public Task WriteAsync(string name, byte[]? data)
    {
        values[name] = data;
        return Task.CompletedTask;
    }
}

internal sealed class Stub(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        => send(request);
}

internal sealed class TestKeys : IDeviceKey, IKeyStore
{
    private readonly RSA rsa = RSA.Create(2048);
    public int Created { get; private set; }
    public Guid? Deleted { get; private set; }
    public Func<HttpRequestMessage, Task<HttpResponseMessage>>? Handler { get; set; }
    public byte[] PublicKeyInfo => rsa.ExportSubjectPublicKeyInfo();
    public byte[] Sign(byte[] message) => rsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    public IDeviceKey Open(Guid alias, bool create)
    {
        if (create)
            Created++;
        return this;
    }
    public HttpMessageHandler Bind(byte[] certificate) => new Stub(Handler ?? (_ => throw new InvalidOperationException()));
    public void Delete(Guid alias) => Deleted = alias;
    public void Dispose() { }
}

public class EnrollmentTests
{
#if WINDOWS_CNG
    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void ReopenedWindowsKeySignsAndBindsWithoutExport()
    {
        if (!OperatingSystem.IsWindows())
            return;
        Guid alias = Guid.NewGuid();
        var provider = new DeviceIdentity();
        using var first = provider.Open(alias, true);
        try
        {
            var request = CertificateRequest.LoadSigningRequest(
                Base64Url.DecodeFromChars(DeviceSignature.CreateCsr(first)), HashAlgorithmName.SHA256);
            using var ca = RSA.Create(2048);
            using var cert = request.Create(new X500DistinguishedName("CN=Test"),
                X509SignatureGenerator.CreateForRSA(ca, RSASignaturePadding.Pkcs1),
                DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1), [1]);
            using var key = provider.Open(alias, false);
            Assert.Equal(first.PublicKeyInfo, key.PublicKeyInfo);
            using var handler = Assert.IsAssignableFrom<HttpClientHandler>(key.Bind(cert.RawData));
            Assert.False(handler.AllowAutoRedirect);
            Assert.False(handler.UseCookies);
            var bound = Assert.IsType<X509Certificate2>(Assert.Single(handler.ClientCertificates.Cast<X509Certificate>()));
            using var rsa = bound.GetRSAPrivateKey()!;
            Assert.ThrowsAny<CryptographicException>(() => rsa.ExportParameters(true));
            Assert.Equal(first.Sign([42]), rsa.SignData([42], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        finally { provider.Delete(alias); }
        Assert.ThrowsAny<CryptographicException>(() => provider.Open(alias, false));
    }
#endif

    private static readonly Endpoints Hosts = new(new("https://enroll.invalid"), new("https://user.invalid"));

    [Fact]
    public async Task InterruptedStartRequiresStatusBeforeExactRetry()
    {
        var keys = new TestKeys();
        var store = new MemoryStore();
        var calls = new List<(string Id, byte[] Body)>();
        async Task<HttpResponseMessage> Send(HttpRequestMessage message)
        {
            Assert.Null(message.Headers.Authorization);
            byte[] body = await message.Content!.ReadAsByteArrayAsync();
            string id = message.Headers.GetValues("X-Request-ID").Single();
            var payload = JsonSerializer.Deserialize<JsonElement>(body);
            if (message.RequestUri!.AbsolutePath == "/enroll/v1/recover")
            {
                Assert.Equal("status", payload.GetProperty("action").GetString());
                return new(HttpStatusCode.NotFound);
            }
            calls.Add((id, body));
            var csr = CertificateRequest.LoadSigningRequest(
                Base64Url.DecodeFromChars(payload.GetProperty("csr").GetString()!), HashAlgorithmName.SHA256);
            Assert.Empty(csr.CertificateExtensions);
            using var rsa = csr.PublicKey.GetRSAPublicKey()!;
            string proof = message.Headers.GetValues("X-Device-Proof").Single();
            string hash = Convert.ToHexStringLower(SHA256.HashData(body));
            Assert.True(rsa.VerifyData(Encoding.UTF8.GetBytes($"POST\n/enroll/v1/start\n{id}\n{hash}"),
                Base64Url.DecodeFromChars(proof), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            if (calls.Count == 1)
                throw new OperationCanceledException();
            return new(HttpStatusCode.Accepted)
            {
                Content = new StringContent(JsonSerializer.Serialize(new
                {
                    attempt_id = payload.GetProperty("attempt_id"), state = "password"
                }))
            };
        }

        EnrollmentClient NewClient() => new(Hosts, keys, store, new UserApi(new Stub(Send), Hosts.Enrollment, true));
        using var first = NewClient();
        var attempt = await first.PrepareAsync(default);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.StepAsync("start",
            new() { ["purpose"] = "add", ["login"] = "example" }, default));
        using var resumed = NewClient();
        Assert.Equal(attempt.Alias, (await resumed.PrepareAsync(default)).Alias);
        await Assert.ThrowsAsync<InvalidOperationException>(() => resumed.StepAsync("start", new(), default));
        var missing = await Assert.ThrowsAsync<FinanceAI.Core.Account.AccountFault>(() => resumed.StepAsync("recover",
            new() { ["action"] = "status" }, default));
        Assert.Equal(404, missing.Status);
        await resumed.StepAsync("start", new(), default);
        Assert.Equal(1, keys.Created);
        Assert.Equal(2, calls.Count);
        Assert.Equal(calls[0].Id, calls[1].Id);
        Assert.Equal(calls[0].Body, calls[1].Body);
        await Assert.ThrowsAsync<InvalidOperationException>(() => resumed.OpenAsync(true));
    }

    [Fact]
    public async Task RenewalChecksStatusAndKeepsPreviousDeviceUntilProfileSucceeds()
    {
        var store = new MemoryStore();
        var keys = new TestKeys();
        var prior = new EnrollmentState(Guid.NewGuid(), "bound", Guid.NewGuid(), null,
            Issue(keys), Guid.NewGuid());
        await store.WriteAsync("device", JsonSerializer.SerializeToUtf8Bytes(prior));
        using var client = new EnrollmentClient(Hosts, keys, store);
        Guid? attempted = null;
        keys.Handler = async request =>
        {
            var body = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsByteArrayAsync());
            Guid alias = body.GetProperty("attempt_id").GetGuid();
            if (attempted == null)
            {
                Assert.Equal("/user/v1/devices/renew", request.RequestUri!.AbsolutePath);
                Assert.True(request.Headers.Contains("X-Device-Proof"));
                Assert.True(body.TryGetProperty("csr", out _));
                attempted = alias;
                throw new HttpRequestException();
            }
            Assert.Equal(attempted, alias);
            Assert.Equal("/user/v1/devices/status", request.RequestUri!.AbsolutePath);
            Assert.False(request.Headers.Contains("X-Device-Proof"));
            var leaf = Issue(keys);
            return new(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new
                {
                    state = "bound", attempt_id = alias, device_id = prior.DeviceId,
                    certificate = leaf.Certificate, fingerprint = leaf.Fingerprint, not_after = leaf.NotAfter
                }))
            };
        };
        using var old = await client.OpenAsync(false);
        await Assert.ThrowsAsync<HttpRequestException>(() => client.RenewAsync(old, "access", default));
        await client.RenewAsync(old, "access", default);
        Assert.Equal(1, keys.Created);
        keys.Handler = _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            client.PromoteAfterLoginAsync(attempted!.Value, "rejected", default));
        Assert.Null(keys.Deleted);
        keys.Handler = request =>
        {
            Assert.Equal("/user/v1/profile", request.RequestUri!.AbsolutePath);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"subject":"a"}""")
            });
        };
        await client.PromoteAfterLoginAsync(attempted!.Value, "valid", default);
        Assert.Equal(prior.Alias, keys.Deleted);
        Assert.Equal(attempted, (await client.PrepareAsync(default)).Alias);
    }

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
        var leaf = new DeviceLeaf(Base64Url.EncodeToString(cert.RawData),
            Convert.ToHexStringLower(SHA256.HashData(cert.RawData)), cert.NotAfter);
        Assert.Equal(cert.RawData, leaf.Validate(keys));
        return leaf;
    }

    [Fact]
    public void LeafMustMatchKeyProfileAndFingerprint()
    {
        var keys = new TestKeys();
        var leaf = Issue(keys);
        Assert.Throws<CryptographicException>(() => leaf.Validate(new TestKeys()));
        Assert.Throws<CryptographicException>(() => (leaf with { Fingerprint = "" }).Validate(keys));
        Assert.Throws<CryptographicException>(() => (leaf with { NotAfter = DateTimeOffset.UtcNow }).Validate(keys));
    }

    [Fact]
    public async Task BootstrapRejectsUntrustedLocalTlsServer()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var persistent = X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var api = UserApi.Bootstrap(new Endpoints(new($"https://{listener.LocalEndpoint}"), Hosts.User));
        var sending = api.SendAsync(HttpMethod.Post, "/enroll/v1/start", Guid.NewGuid(), [], null,
            timeout.Token, new TestKeys());
        using var peer = await listener.AcceptTcpClientAsync(timeout.Token);
        using var ssl = new SslStream(peer.GetStream());
        async Task AcceptAsync()
        {
            try
            {
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    { ServerCertificate = persistent }, timeout.Token);
                Assert.Equal(0, await ssl.ReadAsync(new byte[1], timeout.Token));
            }
            catch (Exception ex) when (ex is AuthenticationException or IOException) { ssl.Close(); }
        }
        var server = AcceptAsync();
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => sending);
        Assert.Equal(HttpRequestError.SecureConnectionError, failure.HttpRequestError);
        Assert.IsAssignableFrom<AuthenticationException>(failure.InnerException);
        await server;
    }
}
