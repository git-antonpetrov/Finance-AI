using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FinanceAI.Core.Transport;

public sealed record DeviceLeaf(string Certificate, string Fingerprint, DateTimeOffset NotAfter)
{
    public byte[] Validate(IDeviceKey key)
    {
        byte[] der = Base64Url.DecodeFromChars(Certificate);
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        using var rsa = certificate.GetRSAPublicKey();
        var now = DateTime.UtcNow;
        var extensions = certificate.Extensions;
        var usage = extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault();
        var subject = certificate.SubjectName.EnumerateRelativeDistinguishedNames()
            .ToDictionary(part => part.GetSingleElementType().Value!, part => part.GetSingleElementValue());
        string? name = subject.GetValueOrDefault("2.5.4.3");
        if (subject.Count != 4 || subject.GetValueOrDefault("2.5.4.6") != "RU" ||
            subject.GetValueOrDefault("2.5.4.10") != "Finance AI Platform" ||
            subject.GetValueOrDefault("2.5.4.11") != "user_device" ||
            name == null || !name.StartsWith("user-", StringComparison.Ordinal) ||
            !Guid.TryParseExact(name[5..], "D", out Guid cn) || cn.Version != 4 || cn.Variant is < 8 or > 11 ||
            name != $"user-{cn}" || rsa == null || rsa.KeySize is < 2048 or > 4096 ||
            !rsa.ExportParameters(false).Exponent!.SequenceEqual(new byte[] { 1, 0, 1 }) ||
            !rsa.ExportSubjectPublicKeyInfo().SequenceEqual(key.PublicKeyInfo) ||
            !certificate.RawData.SequenceEqual(der) || Convert.ToHexStringLower(SHA256.HashData(der)) != Fingerprint ||
            certificate.NotBefore.ToUniversalTime() > now || certificate.NotAfter.ToUniversalTime() <= now ||
            certificate.NotAfter.ToUniversalTime() != NotAfter.UtcDateTime ||
            NotAfter.UtcDateTime - certificate.NotBefore.ToUniversalTime() > TimeSpan.FromDays(90) ||
            certificate.SignatureAlgorithm.Value != "1.2.840.113549.1.1.11" ||
            extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault()?.CertificateAuthority != false ||
            extensions.OfType<X509KeyUsageExtension>().SingleOrDefault()?.KeyUsages != X509KeyUsageFlags.DigitalSignature ||
            usage?.EnhancedKeyUsages.Count != 1 || usage.EnhancedKeyUsages[0].Value != "1.3.6.1.5.5.7.3.2")
            throw new CryptographicException("Invalid device certificate.");
        return der;
    }
}

internal sealed class DeviceSignature(IDeviceKey key, RSA publicKey) : X509SignatureGenerator
{
    protected override PublicKey BuildPublicKey() => new(publicKey);

    public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName algorithm) =>
        CreateForRSA(publicKey, RSASignaturePadding.Pkcs1).GetSignatureAlgorithmIdentifier(algorithm);

    public override byte[] SignData(byte[] data, HashAlgorithmName algorithm)
    {
        byte[] signature = key.Sign(data);
        if (!publicKey.VerifyData(data, signature, algorithm, RSASignaturePadding.Pkcs1))
            throw new CryptographicException("Device signature failed.");
        return signature;
    }

    internal static string CreateCsr(IDeviceKey key)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(key.PublicKeyInfo, out _);
        var request = new CertificateRequest("CN=device", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return Base64Url.EncodeToString(request.CreateSigningRequest(new DeviceSignature(key, rsa)));
    }
}
