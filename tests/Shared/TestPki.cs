using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus.Tests;

/// <summary>
/// Describes a leaf certificate to issue. The defaults produce a valid certificate without
/// extended key usage, subject alternative names or role.
/// </summary>
internal sealed class CertificateSpec
{
    public const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuth = "1.3.6.1.5.5.7.3.2";

    public string CommonName { get; init; } = "test";

    /// <summary>Extended key usage OIDs; empty means the extension is omitted.</summary>
    public string[] ExtendedKeyUsages { get; init; } = Array.Empty<string>();

    public string[] DnsNames { get; init; } = Array.Empty<string>();

    public IPAddress[] IpAddresses { get; init; } = Array.Empty<IPAddress>();

    /// <summary>The Modbus role; <see langword="null"/> omits the role extension.</summary>
    public string? Role { get; init; }

    /// <summary>Raw content for the role extension, to build malformed ones. Overrides <see cref="Role"/>.</summary>
    public byte[]? RawRoleExtension { get; init; }

    public bool RoleExtensionCritical { get; init; }

    public DateTimeOffset? NotBefore { get; init; }

    public DateTimeOffset? NotAfter { get; init; }

    /// <summary>Further extensions, for example a CRL distribution point.</summary>
    public X509Extension[] ExtraExtensions { get; init; } = Array.Empty<X509Extension>();

    /// <summary>Lets the certificate be valid for longer than its issuer, which a CA normally does not do.</summary>
    public bool MayOutliveIssuer { get; init; }

    public static CertificateSpec Server(string commonName = "localhost") => new()
    {
        CommonName = commonName,
        ExtendedKeyUsages = new[] { ServerAuth },
        DnsNames = new[] { "localhost" },
        IpAddresses = new[] { IPAddress.Loopback }
    };

    public static CertificateSpec Client(string commonName, string? role) => new()
    {
        CommonName = commonName,
        ExtendedKeyUsages = new[] { ClientAuth },
        Role = role
    };
}

/// <summary>
/// Generates ephemeral X.509 certificates for tests, so that no key material is checked into the
/// repository. Shared by the unit tests and the end-to-end tests.
/// </summary>
internal static class TestPki
{
    public const string RoleOid = "1.3.6.1.4.1.50316.802.1";

    public static X509Certificate2 CreateRootCa(
        string name = "FluentModbus Test Root CA",
        X509KeyUsageFlags keyUsage = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature)
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        using var selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(10));

        return Reimport(selfSigned);
    }

    public static X509Certificate2 CreateIntermediateCa(X509Certificate2 issuer, string name = "FluentModbus Test Intermediate CA", DateTimeOffset? notAfter = null)
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        using var issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), notAfter ?? DateTimeOffset.UtcNow.AddYears(5), NewSerial());
        using var withKey = issued.CopyWithPrivateKey(rsa);

        return Reimport(withKey);
    }

    public static X509Certificate2 Issue(X509Certificate2 issuer, CertificateSpec spec)
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest($"CN={spec.CommonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: false));

        // Strict verifiers (for example Python 3.13 with its default context) require the key
        // identifiers on every certificate below the root.
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        if (spec.ExtendedKeyUsages.Length > 0)
        {
            var oids = new OidCollection();

            foreach (var eku in spec.ExtendedKeyUsages)
                oids.Add(new Oid(eku));

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: false));
        }

        if (spec.DnsNames.Length > 0 || spec.IpAddresses.Length > 0)
        {
            var sanBuilder = new SubjectAlternativeNameBuilder();

            foreach (var dnsName in spec.DnsNames)
                sanBuilder.AddDnsName(dnsName);

            foreach (var ipAddress in spec.IpAddresses)
                sanBuilder.AddIpAddress(ipAddress);

            request.CertificateExtensions.Add(sanBuilder.Build());
        }

        if (spec.RawRoleExtension is not null)
            request.CertificateExtensions.Add(new X509Extension(new Oid(RoleOid), spec.RawRoleExtension, spec.RoleExtensionCritical));

        else if (spec.Role is not null)
            request.CertificateExtensions.Add(new X509Extension(new Oid(RoleOid), EncodeUtf8String(spec.Role), spec.RoleExtensionCritical));

        foreach (var extension in spec.ExtraExtensions)
            request.CertificateExtensions.Add(extension);

        // A leaf may not start before its issuer.
        var notBefore = spec.NotBefore ?? DateTimeOffset.UtcNow.AddHours(-12);
        var notAfter = spec.NotAfter ?? DateTimeOffset.UtcNow.AddYears(1);

        X509Certificate2 issued;

        if (spec.MayOutliveIssuer)
        {
            // this overload does not compare the validity with the issuer's
            using var issuerKey = issuer.GetRSAPrivateKey()!;
            issued = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1), notBefore, notAfter, NewSerial());
        }
        else
        {
            issued = request.Create(issuer, notBefore, notAfter, NewSerial());
        }

        using var withKey = issued.CopyWithPrivateKey(rsa);
        issued.Dispose();

        return Reimport(withKey);
    }

    /// <summary>Creates a certificate revocation list signed by <paramref name="issuer"/>, as DER.</summary>
    public static byte[] CreateCrl(X509Certificate2 issuer, params X509Certificate2[] revoked)
    {
        var builder = new CertificateRevocationListBuilder();

        foreach (var certificate in revoked)
            builder.AddEntry(certificate);

        return builder.Build(issuer, crlNumber: 1, nextUpdate: DateTimeOffset.UtcNow.AddDays(7), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    /// <summary>
    /// Encodes and signs a revocation list by hand, for the cases the platform's builder does not
    /// produce: chosen validity times, additional extensions, a key that may not sign lists.
    /// </summary>
    public static byte[] CreateCrl(
        X509Certificate2 issuer,
        X509Certificate2[] revoked,
        DateTimeOffset thisUpdate,
        DateTimeOffset? nextUpdate,
        params (string Oid, bool Critical, byte[] Value)[] extensions)
    {
        const string sha256WithRsa = "1.2.840.113549.1.1.11";

        void WriteAlgorithm(System.Formats.Asn1.AsnWriter target)
        {
            using (target.PushSequence())
            {
                target.WriteObjectIdentifier(sha256WithRsa);
                target.WriteNull();
            }
        }

        var tbs = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);

        using (tbs.PushSequence())
        {
            tbs.WriteInteger(1); // v2
            WriteAlgorithm(tbs);
            tbs.WriteEncodedValue(issuer.SubjectName.RawData);
            tbs.WriteUtcTime(thisUpdate);

            // RFC 5280: UTCTime through the year 2049, GeneralizedTime from 2050 on
            if (nextUpdate is { Year: >= 2050 })
                tbs.WriteGeneralizedTime(nextUpdate.Value, omitFractionalSeconds: true);

            else if (nextUpdate is not null)
                tbs.WriteUtcTime(nextUpdate.Value);

            if (revoked.Length > 0)
            {
                using (tbs.PushSequence())
                {
                    foreach (var certificate in revoked)
                    {
                        using (tbs.PushSequence())
                        {
                            tbs.WriteInteger(certificate.SerialNumberBytes.Span);
                            tbs.WriteUtcTime(thisUpdate);
                        }
                    }
                }
            }

            if (extensions.Length > 0)
            {
                using (tbs.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0)))
                using (tbs.PushSequence())
                {
                    foreach (var (oid, critical, value) in extensions)
                    {
                        using (tbs.PushSequence())
                        {
                            tbs.WriteObjectIdentifier(oid);

                            if (critical)
                                tbs.WriteBoolean(true);

                            tbs.WriteOctetString(value);
                        }
                    }
                }
            }
        }

        var toBeSigned = tbs.Encode();

        using var rsa = issuer.GetRSAPrivateKey() ?? throw new InvalidOperationException("The issuer has no RSA private key.");
        var signature = rsa.SignData(toBeSigned, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var crl = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);

        using (crl.PushSequence())
        {
            crl.WriteEncodedValue(toBeSigned);
            WriteAlgorithm(crl);
            crl.WriteBitString(signature);
        }

        return crl.Encode();
    }

    public static string CrlToPem(byte[] crl) => new string(PemEncoding.Write("X509 CRL", crl));

    public static string ToPem(X509Certificate2 certificate) => certificate.ExportCertificatePem();

    public static string PrivateKeyToPem(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPrivateKey() ?? throw new InvalidOperationException("The certificate has no RSA private key.");
        return rsa.ExportPkcs8PrivateKeyPem();
    }

    public static byte[] ToPfx(X509Certificate2 certificate) => certificate.Export(X509ContentType.Pfx);

    // DER encoding of an ASN.1 UTF8String. Kept independent from the library so that the tests do
    // not validate the library's encoder with itself.
    public static byte[] EncodeUtf8String(string value)
    {
        var content = System.Text.Encoding.UTF8.GetBytes(value);

        if (content.Length >= 0x80)
            throw new NotSupportedException("Test roles are limited to 127 bytes.");

        var result = new byte[2 + content.Length];
        result[0] = 0x0C;
        result[1] = (byte)content.Length;
        content.CopyTo(result, 2);

        return result;
    }

    private static byte[] NewSerial()
    {
        var serialNumber = new byte[8];
        RandomNumberGenerator.Fill(serialNumber);
        serialNumber[0] &= 0x7F; // keep it positive

        return serialNumber;
    }

    // Export/re-import as PFX so the private key is reliably usable with SslStream on all platforms.
    private static X509Certificate2 Reimport(X509Certificate2 certificate)
        => new(certificate.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
}
