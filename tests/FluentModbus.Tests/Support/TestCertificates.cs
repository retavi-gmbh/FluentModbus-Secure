using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus.Tests;

/// <summary>
/// Generates ephemeral in-memory X.509 certificates for the Modbus/TCP Security tests, so that no
/// secrets need to be checked into the repository.
/// </summary>
internal static class TestCertificates
{
    public static X509Certificate2 CreateRootCa(string name = "FluentModbus Test Root CA")
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, critical: true));

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
    }

    public static X509Certificate2 IssueServerCertificate(X509Certificate2 issuer, string commonName = "localhost")
        => Issue(issuer, commonName, isServer: true, role: null);

    public static X509Certificate2 IssueClientCertificate(X509Certificate2 issuer, string commonName, string? role)
        => Issue(issuer, commonName, isServer: false, role: role);

    private static X509Certificate2 Issue(X509Certificate2 issuer, string commonName, bool isServer, string? role)
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: false));

        var eku = isServer
            ? new Oid("1.3.6.1.5.5.7.3.1")  // serverAuth
            : new Oid("1.3.6.1.5.5.7.3.2"); // clientAuth

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { eku }, critical: false));

        if (isServer)
        {
            var sanBuilder = new SubjectAlternativeNameBuilder();
            sanBuilder.AddIpAddress(IPAddress.Loopback);
            sanBuilder.AddDnsName("localhost");
            request.CertificateExtensions.Add(sanBuilder.Build());
        }

        if (role is not null)
            request.CertificateExtensions.Add(ModbusRoleCertificate.CreateRoleExtension(role));

        var serialNumber = new byte[8];
        RandomNumberGenerator.Fill(serialNumber);

        using var issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), serialNumber);
        using var withKey = issued.CopyWithPrivateKey(rsa);

        // Export/re-import as PFX so the private key is reliably usable with SslStream on all platforms.
        return new X509Certificate2(withKey.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
    }
}
