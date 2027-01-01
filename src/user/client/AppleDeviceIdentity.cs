#if IOS || MACCATALYST
using FinanceAI.Core.Transport;
using Foundation;
using Security;
using System.Net;
using System.Security.Cryptography;

namespace FinanceAI;

internal sealed class DeviceIdentity : IKeyStore
{
    private static SecRecord Query(Guid alias) => new(SecKind.Key)
    {
        KeyClass = SecKeyClass.Private,
        ApplicationTag = NSData.FromString($"FinanceAI-{alias:N}")
    };

    public IDeviceKey Open(Guid alias, bool create)
    {
        using var query = Query(alias);
        if (create)
        {
            using var attributes = new SecRecord
            {
                Accessible = SecAccessible.WhenUnlockedThisDeviceOnly,
                ApplicationTag = query.ApplicationTag,
                IsPermanent = true,
                IsExtractable = false
            };
            var parameters = new SecKeyGenerationParameters
            {
                KeyType = SecKeyType.RSA,
                KeySizeInBits = 2048,
                PrivateKeyAttrs = new SecKeyParameters(attributes.ToDictionary())
            };
            using var generated = SecKey.CreateRandomKey(parameters, out var error);
            if (generated == null || error != null)
                throw new CryptographicException();
        }
        if (SecKeyChain.QueryAsConcreteType(query, out var status) is not SecKey key ||
            status != SecStatusCode.Success)
            throw new CryptographicException();
        return new DeviceKey(key);
    }

    public void Delete(Guid alias)
    {
        using var query = Query(alias);
        if (SecKeyChain.Remove(query) != SecStatusCode.Success)
            throw new CryptographicException();
    }

    private sealed class DeviceKey(SecKey key) : IDeviceKey
    {
        public byte[] PublicKeyInfo
        {
            get
            {
                using var publicKey = key.GetPublicKey();
                using var data = publicKey!.GetExternalRepresentation(out _) ?? throw new CryptographicException();
                using var rsa = RSA.Create();
                rsa.ImportRSAPublicKey(data.ToArray(), out _);
                return rsa.ExportSubjectPublicKeyInfo();
            }
        }

        public byte[] Sign(byte[] message)
        {
            using var data = NSData.FromArray(message);
            using var signature = key.CreateSignature(SecKeyAlgorithm.RsaSignatureMessagePkcs1v15Sha256,
                data, out _) ?? throw new CryptographicException();
            return signature.ToArray();
        }

        public HttpMessageHandler Bind(byte[] certificate)
        {
            using var leaf = new SecCertificate(certificate);
            var identity = SecIdentity.Create(leaf, key) ?? throw new CryptographicException();
            return new DeviceHandler(identity);
        }

        public void Dispose() => key.Dispose();
    }

    private sealed class ChallengeDelegate(SecIdentity identity) : NSUrlSessionTaskDelegate
    {
        public override void DidReceiveChallenge(NSUrlSession session, NSUrlAuthenticationChallenge challenge,
            Action<NSUrlSessionAuthChallengeDisposition, NSUrlCredential> completion)
        {
            if (challenge.ProtectionSpace.AuthenticationMethod == NSUrlProtectionSpace.AuthenticationMethodClientCertificate)
                completion(NSUrlSessionAuthChallengeDisposition.UseCredential,
                    NSUrlCredential.Create(identity, [], NSUrlCredentialPersistence.None));
            else
                completion(NSUrlSessionAuthChallengeDisposition.PerformDefaultHandling, null!);
        }

        public override void WillPerformHttpRedirection(NSUrlSession session, NSUrlSessionTask task,
            NSHttpUrlResponse response, NSUrlRequest request, Action<NSUrlRequest?> completion) => completion(null);
    }

    private sealed class DeviceHandler : HttpMessageHandler
    {
        private readonly NSUrlSession session;

        public DeviceHandler(SecIdentity identity)
        {
            using var config = NSUrlSessionConfiguration.EphemeralSessionConfiguration;
            config.HttpCookieStorage = null;
            config.URLCache = null;
            config.URLCredentialStorage = null;
            session = NSUrlSession.FromConfiguration(config, new ChallengeDelegate(identity), null);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellation)
        {
            using var url = new NSUrl(request.RequestUri!.AbsoluteUri);
            using var native = new NSMutableUrlRequest(url) { HttpMethod = request.Method.Method };
            foreach (var header in request.Headers)
                native[header.Key] = string.Join(", ", header.Value);
            if (request.Content != null)
            {
                native["Content-Type"] = "application/json";
                native.Body = NSData.FromArray(await request.Content.ReadAsByteArrayAsync(cancellation));
            }
            var pending = session.CreateDataTaskAsync(native, out var task);
            using var registration = cancellation.Register(task.Cancel);
            var result = await pending;
            if (result.Response is not NSHttpUrlResponse response || result.Data.Length > 4194304)
                throw new HttpRequestException();
            var reply = new HttpResponseMessage((HttpStatusCode)(int)response.StatusCode)
            {
                Content = new ByteArrayContent(result.Data.ToArray())
            };
            foreach (var header in response.AllHeaderFields)
                reply.Headers.TryAddWithoutValidation(header.Key.ToString()!, header.Value.ToString());
            return reply;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                session.InvalidateAndCancel();
                session.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
#endif
