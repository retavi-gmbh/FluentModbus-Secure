#if NET8_0_OR_GREATER
using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus;

/// <summary>
/// A certificate revocation list (CRL, RFC 5280) that the application provides for the offline
/// revocation check of Modbus/TCP Security (<see cref="ModbusRevocationMode.Offline"/>). Instances
/// are immutable; to update a list, load the new one and replace the collection in the options.
/// </summary>
public sealed class ModbusCertificateRevocationList
{
    private const string AuthorityKeyIdentifierOid = "2.5.29.35";
    private const string CrlNumberOid = "2.5.29.20";
    private const string IssuerAlternativeNameOid = "2.5.29.18";
    private const string DeltaCrlIndicatorOid = "2.5.29.27";

    private readonly byte[] _issuerRaw;
    private readonly byte[] _toBeSigned;
    private readonly byte[] _signature;
    private readonly string _signatureAlgorithm;
    private readonly HashSet<string> _revokedSerialNumbers;

    // result of the signature check per issuer certificate (thumbprint)
    private readonly ConcurrentDictionary<string, bool> _signatureResults = new();

    private ModbusCertificateRevocationList(
        byte[] issuerRaw,
        byte[] toBeSigned,
        byte[] signature,
        string signatureAlgorithm,
        HashSet<string> revokedSerialNumbers,
        DateTimeOffset thisUpdate,
        DateTimeOffset? nextUpdate,
        string? unsupportedReason)
    {
        _issuerRaw = issuerRaw;
        _toBeSigned = toBeSigned;
        _signature = signature;
        _signatureAlgorithm = signatureAlgorithm;
        _revokedSerialNumbers = revokedSerialNumbers;

        Issuer = new X500DistinguishedName(issuerRaw).Name;
        ThisUpdate = thisUpdate;
        NextUpdate = nextUpdate;
        UnsupportedReason = unsupportedReason;
    }

    /// <summary>The distinguished name of the CA that issued the list.</summary>
    public string Issuer { get; }

    /// <summary>The time the list was issued.</summary>
    public DateTimeOffset ThisUpdate { get; }

    /// <summary>The time by which the CA issues the next list, or <see langword="null"/> if the list does not say.</summary>
    public DateTimeOffset? NextUpdate { get; }

    /// <summary>The number of revoked certificates in the list.</summary>
    public int RevokedCertificateCount => _revokedSerialNumbers.Count;

    /// <summary>
    /// Why this list cannot be used to decide about revocation (a delta CRL, or a critical
    /// extension this implementation does not process), or <see langword="null"/> if it can.
    /// A list that cannot be used counts as missing.
    /// </summary>
    public string? UnsupportedReason { get; }

    /// <summary>
    /// Loads a revocation list from its DER encoding or from PEM text (<c>-----BEGIN X509 CRL-----</c>).
    /// The signature is not checked here but when the list is used, against the certificate of the
    /// CA it claims to come from.
    /// </summary>
    /// <exception cref="CryptographicException">The data is not a well-formed revocation list.</exception>
    public static ModbusCertificateRevocationList Load(ReadOnlySpan<byte> data)
    {
        var der = DecodePemIfNeeded(data);

        try
        {
            return Parse(der);
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The data is not a well-formed certificate revocation list.", ex);
        }
    }

    /// <summary>Loads a revocation list from a DER or PEM file.</summary>
    public static ModbusCertificateRevocationList LoadFromFile(string path) => Load(File.ReadAllBytes(path));

    /// <summary>Whether the serial number of the certificate is on the list. Does not check that the list belongs to the issuer of the certificate.</summary>
    internal bool Contains(X509Certificate2 certificate)
        => _revokedSerialNumbers.Contains(NormalizeSerialNumber(certificate.SerialNumberBytes.Span));

    /// <summary>
    /// Whether the list was issued by the given CA certificate: same name, a key that is allowed to
    /// sign revocation lists, and a valid signature.
    /// </summary>
    internal bool IsIssuedBy(X509Certificate2 issuer)
    {
        if (!issuer.SubjectName.RawData.AsSpan().SequenceEqual(_issuerRaw))
            return false;

        return _signatureResults.GetOrAdd(issuer.Thumbprint, _ => MayIssueRevocationLists(issuer) && VerifySignature(issuer));
    }

    internal bool IssuerNameEquals(ReadOnlySpan<byte> rawName) => rawName.SequenceEqual(_issuerRaw);

    private static bool MayIssueRevocationLists(X509Certificate2 issuer)
    {
        foreach (var extension in issuer.Extensions)
        {
            if (extension is X509KeyUsageExtension keyUsage)
                return (keyUsage.KeyUsages & X509KeyUsageFlags.CrlSign) != 0;
        }

        // without the extension the key is not restricted
        return true;
    }

    private bool VerifySignature(X509Certificate2 issuer)
    {
        try
        {
            switch (_signatureAlgorithm)
            {
                case "1.2.840.113549.1.1.11": return VerifyRsa(issuer, HashAlgorithmName.SHA256);
                case "1.2.840.113549.1.1.12": return VerifyRsa(issuer, HashAlgorithmName.SHA384);
                case "1.2.840.113549.1.1.13": return VerifyRsa(issuer, HashAlgorithmName.SHA512);
                case "1.2.840.10045.4.3.2": return VerifyEcdsa(issuer, HashAlgorithmName.SHA256);
                case "1.2.840.10045.4.3.3": return VerifyEcdsa(issuer, HashAlgorithmName.SHA384);
                case "1.2.840.10045.4.3.4": return VerifyEcdsa(issuer, HashAlgorithmName.SHA512);

                // SHA-1 and unknown algorithms: the list is not trusted
                default: return false;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private bool VerifyRsa(X509Certificate2 issuer, HashAlgorithmName hashAlgorithm)
    {
        using var rsa = issuer.GetRSAPublicKey();
        return rsa is not null && rsa.VerifyData(_toBeSigned, _signature, hashAlgorithm, RSASignaturePadding.Pkcs1);
    }

    private bool VerifyEcdsa(X509Certificate2 issuer, HashAlgorithmName hashAlgorithm)
    {
        using var ecdsa = issuer.GetECDsaPublicKey();
        return ecdsa is not null && ecdsa.VerifyData(_toBeSigned, _signature, hashAlgorithm, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static byte[] DecodePemIfNeeded(ReadOnlySpan<byte> data)
    {
        // DER starts with the SEQUENCE tag
        if (data.Length > 0 && data[0] == 0x30)
            return data.ToArray();

        var text = System.Text.Encoding.ASCII.GetString(data);

        if (PemEncoding.TryFind(text, out var fields) && text.AsSpan()[fields.Label].SequenceEqual("X509 CRL"))
            return Convert.FromBase64String(text[fields.Base64Data]);

        throw new CryptographicException("The data is neither a DER-encoded nor a PEM-encoded certificate revocation list.");
    }

    // CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }
    private static ModbusCertificateRevocationList Parse(byte[] der)
    {
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        var certificateList = reader.ReadSequence();
        reader.ThrowIfNotEmpty();

        var toBeSigned = certificateList.PeekEncodedValue().ToArray();
        var tbs = certificateList.ReadSequence();

        var signatureAlgorithm = certificateList.ReadSequence().ReadObjectIdentifier();
        var signature = certificateList.ReadBitString(out var unusedBits);
        certificateList.ThrowIfNotEmpty();

        if (unusedBits != 0)
            throw new CryptographicException("The signature of the certificate revocation list is malformed.");

        // TBSCertList ::= SEQUENCE { version OPTIONAL, signature, issuer, thisUpdate,
        //     nextUpdate OPTIONAL, revokedCertificates OPTIONAL, crlExtensions [0] EXPLICIT OPTIONAL }
        if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            tbs.ReadInteger();

        // the algorithm inside the signed part must be the one of the signature
        if (tbs.ReadSequence().ReadObjectIdentifier() != signatureAlgorithm)
            throw new CryptographicException("The signature algorithms of the certificate revocation list do not match.");

        var issuerRaw = tbs.ReadEncodedValue().ToArray();
        var thisUpdate = ReadTime(ref tbs);
        DateTimeOffset? nextUpdate = null;

        if (tbs.HasData && IsTime(tbs.PeekTag()))
            nextUpdate = ReadTime(ref tbs);

        var revoked = new HashSet<string>(StringComparer.Ordinal);

        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var revokedCertificates = tbs.ReadSequence();

            while (revokedCertificates.HasData)
            {
                // SEQUENCE { userCertificate INTEGER, revocationDate Time, crlEntryExtensions OPTIONAL }
                // A listed certificate counts as revoked whatever the reason or the entry extensions say.
                var entry = revokedCertificates.ReadSequence();
                revoked.Add(NormalizeSerialNumber(entry.ReadIntegerBytes().Span));
            }
        }

        string? unsupportedReason = null;

        if (tbs.HasData)
        {
            var extensions = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();

            while (extensions.HasData)
            {
                var extension = extensions.ReadSequence();
                var oid = extension.ReadObjectIdentifier();
                var isCritical = extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && extension.ReadBoolean();

                if (oid == DeltaCrlIndicatorOid)
                    unsupportedReason ??= "delta revocation lists are not supported";

                // RFC 5280: a list with a critical extension that is not processed must not be
                // used. This includes the issuing distribution point of partitioned lists.
                else if (isCritical && oid is not (AuthorityKeyIdentifierOid or CrlNumberOid or IssuerAlternativeNameOid))
                    unsupportedReason ??= $"the critical extension {oid} is not supported";
            }
        }

        return new ModbusCertificateRevocationList(issuerRaw, toBeSigned, signature, signatureAlgorithm, revoked, thisUpdate, nextUpdate, unsupportedReason);
    }

    private static bool IsTime(Asn1Tag tag)
        => tag.HasSameClassAndValue(Asn1Tag.UtcTime) || tag.HasSameClassAndValue(Asn1Tag.GeneralizedTime);

    private static DateTimeOffset ReadTime(ref AsnReader reader)
        => reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();

    // big-endian without leading zero bytes, as upper-case hex
    private static string NormalizeSerialNumber(ReadOnlySpan<byte> serialNumber)
    {
        var start = 0;

        while (start < serialNumber.Length - 1 && serialNumber[start] == 0)
            start++;

        return Convert.ToHexString(serialNumber[start..]);
    }

    /// <summary>
    /// Checks one certificate of a chain against the lists. Returns <see langword="null"/> if a
    /// usable, current list of the issuer exists and does not contain the certificate; otherwise
    /// the reason why the certificate is not accepted.
    /// </summary>
    internal static string? Check(
        IReadOnlyCollection<ModbusCertificateRevocationList> lists,
        X509Certificate2 certificate,
        X509Certificate2 issuer,
        bool allowExpiredLists,
        DateTimeOffset now)
    {
        // tolerance for clocks that are not exactly in step with the CA
        var clockSkew = TimeSpan.FromMinutes(5);

        var hasList = false;
        string? unusable = null;

        foreach (var list in lists)
        {
            if (!list.IssuerNameEquals(certificate.IssuerName.RawData))
                continue;

            if (list.UnsupportedReason is not null)
            {
                unusable ??= list.UnsupportedReason;
                continue;
            }

            if (!list.IsIssuedBy(issuer))
            {
                unusable ??= "its signature is not valid for the CA certificate";
                continue;
            }

            if (list.ThisUpdate > now + clockSkew)
            {
                unusable ??= "it is not valid yet";
                continue;
            }

            if (!allowExpiredLists && list.NextUpdate is { } nextUpdate && now > nextUpdate + clockSkew)
            {
                unusable ??= $"it expired at {nextUpdate:u}";
                continue;
            }

            hasList = true;

            if (list.Contains(certificate))
                return $"the certificate '{certificate.Subject}' (serial number {certificate.SerialNumber}) is revoked";
        }

        if (hasList)
            return null;

        return unusable is null
            ? $"there is no revocation list of '{certificate.Issuer}'"
            : $"the revocation list of '{certificate.Issuer}' cannot be used: {unusable}";
    }
}
#endif
