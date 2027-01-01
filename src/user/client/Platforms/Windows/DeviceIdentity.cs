using FinanceAI.Core.Transport;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FinanceAI;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal sealed class DeviceIdentity : IKeyStore
{
    private static string Name(Guid alias) => $"FinanceAI-{alias:N}";

    public IDeviceKey Open(Guid alias, bool create)
    {
        using var key = create
            ? CngKey.Create(CngAlgorithm.Rsa, Name(alias), new CngKeyCreationParameters
            {
                ExportPolicy = CngExportPolicies.None,
                KeyUsage = CngKeyUsages.Signing,
                Parameters = { new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None) }
            })
            : CngKey.Open(Name(alias));
        if (key.ExportPolicy != CngExportPolicies.None)
            throw new CryptographicException();
        return new DeviceKey(new RSACng(key));
    }

    public void Delete(Guid alias)
    {
        using var key = CngKey.Open(Name(alias));
        key.Delete();
    }

    private sealed class DeviceKey(RSACng key) : IDeviceKey
    {
        public byte[] PublicKeyInfo => key.ExportSubjectPublicKeyInfo();
        public byte[] Sign(byte[] message) =>
            key.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        public HttpMessageHandler Bind(byte[] certificate)
        {
            using var leaf = X509CertificateLoader.LoadCertificate(certificate);
            return new DeviceHandler(leaf.CopyWithPrivateKey(key));
        }

        public void Dispose() => key.Dispose();
    }

    private sealed class DeviceHandler : HttpClientHandler
    {
        private readonly X509Certificate2 identity;

        public DeviceHandler(X509Certificate2 identity)
        {
            this.identity = identity;
            AllowAutoRedirect = false;
            UseCookies = false;
            ClientCertificates.Add(identity);
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
                identity.Dispose();
        }
    }
}
