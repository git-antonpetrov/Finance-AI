using Android.Security.Keystore;
using FinanceAI.Core.Transport;
using Java.Security;
using Java.Security.Cert;
using Javax.Net.Ssl;
using Xamarin.Android.Net;

namespace FinanceAI;

internal sealed class DeviceIdentity : IKeyStore
{
    private const string Provider = "AndroidKeyStore";

    private static KeyStore Load()
    {
        var store = KeyStore.GetInstance(Provider)!;
        store.Load(null);
        return store;
    }

    public IDeviceKey Open(Guid alias, bool create)
    {
        string name = alias.ToString();
        using var store = Load();
        if (create)
        {
            if (store.ContainsAlias(name))
                throw new InvalidOperationException();
            using var generator = KeyPairGenerator.GetInstance("RSA", Provider)!;
            using var spec = new KeyGenParameterSpec.Builder(name, KeyStorePurpose.Sign)
                .SetKeySize(2048)!.SetDigests("SHA-256", "SHA-384", "SHA-512")!
                .SetSignaturePaddings("PKCS1", "PSS")!.Build();
            generator.Initialize(spec);
            generator.GenerateKeyPair()?.Dispose();
        }
        if (store.GetKey(name, null) is not IPrivateKey key || key.GetEncoded() != null)
            throw new InvalidOperationException();
        return new DeviceKey(key, store.GetCertificate(name)!.PublicKey!.GetEncoded()!);
    }

    public void Delete(Guid alias)
    {
        using var store = Load();
        store.DeleteEntry(alias.ToString());
    }

    private sealed class DeviceKey(IPrivateKey key, byte[] spki) : IDeviceKey
    {
        public byte[] PublicKeyInfo => spki;
        public byte[] Sign(byte[] message)
        {
            using var signer = Signature.GetInstance("SHA256withRSA")!;
            signer.InitSign(key);
            signer.Update(message);
            return signer.Sign()!;
        }

        public HttpMessageHandler Bind(byte[] certificate)
        {
            using var factory = CertificateFactory.GetInstance("X.509")!;
            using var input = new MemoryStream(certificate);
            var leaf = (X509Certificate)factory.GenerateCertificate(input)!;
            return new DeviceHandler(new ClientKeyManager(key, leaf)) { AllowAutoRedirect = false, UseCookies = false };
        }

        public void Dispose() { }
    }

    private sealed class DeviceHandler(ClientKeyManager manager) : AndroidMessageHandler
    {
        protected override SSLSocketFactory ConfigureCustomSSLSocketFactory(HttpsURLConnection connection)
        {
            using var context = SSLContext.GetInstance("TLS")!;
            context.Init([manager], null, null);
            return context.SocketFactory!;
        }
    }

    private sealed class ClientKeyManager(IPrivateKey key, X509Certificate leaf) : Java.Lang.Object, IX509KeyManager
    {
        private const string Alias = "device";
        public string? ChooseClientAlias(string[]? types, IPrincipal[]? issuers, Java.Net.Socket? socket) =>
            types?.Contains("RSA") == true ? Alias : null;
        public string[]? GetClientAliases(string? type, IPrincipal[]? issuers) => type == "RSA" ? [Alias] : null;
        public X509Certificate[]? GetCertificateChain(string? alias) => alias == Alias ? [leaf] : null;
        public IPrivateKey? GetPrivateKey(string? alias) => alias == Alias ? key : null;
        public string? ChooseServerAlias(string? type, IPrincipal[]? issuers, Java.Net.Socket? socket) => null;
        public string[]? GetServerAliases(string? type, IPrincipal[]? issuers) => null;
    }
}
