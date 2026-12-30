using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace FinanceAI.Core.Transport;

public interface IDeviceKey : IDisposable
{
    byte[] PublicKeyInfo { get; }
    byte[] Sign(byte[] message);
    HttpMessageHandler Bind(byte[] certificate);
}

public sealed class Endpoints
{
    public Uri Enrollment { get; }
    public Uri User { get; }

    public Endpoints(Uri enrollment, Uri user)
    {
        Validate(enrollment);
        Validate(user);
        if (enrollment.IdnHost == user.IdnHost)
            throw new ArgumentException("Separate enrollment and user hosts required.");
        Enrollment = enrollment;
        User = user;
    }

    private static void Validate(Uri origin)
    {
        if (!origin.IsAbsoluteUri || origin.Scheme != "https" || origin.PathAndQuery != "/" ||
            origin.Fragment != "" || origin.UserInfo != "")
            throw new ArgumentException("Expected an HTTPS origin.");
    }
}

public sealed class UserApi : IDisposable
{
    private readonly HttpClient client;
    private readonly bool enrollment;

    internal UserApi(HttpMessageHandler handler, Uri origin, bool enrollment)
    {
        this.enrollment = enrollment;
        client = new(handler)
        {
            BaseAddress = origin,
            MaxResponseContentBufferSize = 4 * 1024 * 1024,
            Timeout = TimeSpan.FromSeconds(45)
        };
    }

    public static UserApi Bootstrap(Endpoints endpoints) =>
        new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }, endpoints.Enrollment, true);

    public static UserApi Connect(Endpoints endpoints, IDeviceKey key, DeviceLeaf leaf)
    {
        byte[] der = leaf.Validate(key);
        return new(key.Bind(der), endpoints.User, false);
    }

    public Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, Guid id,
        byte[]? body, string? bearer, CancellationToken cancellation, IDeviceKey? proof = null)
    {
        if (id.Version != 4 || id.Variant is < 8 or > 11 ||
            !path.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '_' or '-') || path.Contains("//"))
            throw new ArgumentException("Invalid request identity or route.");

        if (enrollment)
        {
            if (method != HttpMethod.Post || bearer != null || proof == null ||
                path is not ("/enroll/v1/start" or "/enroll/v1/verify" or "/enroll/v1/complete" or "/enroll/v1/recover"))
                throw new InvalidOperationException("Invalid enrollment request.");
        }
        else
        {
            bool anonymous = path is "/user/v1/session/start" or "/user/v1/session/verify" or "/user/v1/refresh";
            if (!path.StartsWith("/user/v1/", StringComparison.Ordinal) ||
                anonymous != (bearer == null) || bearer is "" ||
                (path == "/user/v1/devices/renew") != (proof != null))
                throw new InvalidOperationException("Invalid user request.");
        }

        return DispatchAsync(method, path, id, body?.ToArray(), bearer, proof, cancellation);
    }

    private async Task<HttpResponseMessage> DispatchAsync(HttpMethod method, string path, Guid id,
        byte[]? body, string? bearer, IDeviceKey? proof, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Add("X-Request-ID", id.ToString());
        request.Headers.CacheControl = new() { NoStore = true };
        if (bearer != null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (body != null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new("application/json");
        }
        if (proof != null)
        {
            string hash = Convert.ToHexStringLower(SHA256.HashData(body ?? throw new ArgumentNullException(nameof(body))));
            byte[] signature = proof.Sign(Encoding.UTF8.GetBytes($"POST\n{path}\n{id}\n{hash}"));
            request.Headers.Add("X-Device-Proof", System.Buffers.Text.Base64Url.EncodeToString(signature));
        }
        HttpResponseMessage response = await client.SendAsync(request, cancellation).ConfigureAwait(false);
        if ((int)response.StatusCode is >= 300 and < 400)
        {
            response.Dispose();
            throw new HttpRequestException("Unexpected redirect.");
        }
        return response;
    }

    public void Dispose() => client.Dispose();
}
