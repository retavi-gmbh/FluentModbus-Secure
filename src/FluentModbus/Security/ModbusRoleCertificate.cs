#if !NETSTANDARD2_0
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace FluentModbus;

/// <summary>
/// Helpers for the Modbus/TCP Security role certificate extension. Client authorization roles are
/// carried in an X.509v3 certificate extension identified by the Modbus.org OID
/// <c>1.3.6.1.4.1.50316.802.1</c> (Private Enterprise Number 50316), encoded as an ASN.1
/// <c>UTF8String</c> with exactly one role per certificate.
/// </summary>
public static class ModbusRoleCertificate
{
    // Rejects invalid byte sequences instead of replacing them, so that two different byte
    // sequences can never decode to the same role.
    private static readonly UTF8Encoding _strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// The object identifier (OID) of the Modbus role certificate extension.
    /// </summary>
    public const string RoleOid = "1.3.6.1.4.1.50316.802.1";

    /// <summary>
    /// Extracts the Modbus role from the given certificate, or returns <see langword="null"/> if the
    /// certificate is <see langword="null"/> or carries no role extension (the "NULL role").
    /// </summary>
    /// <exception cref="CryptographicException">
    /// The certificate carries a role extension that is not a well-formed, non-empty DER
    /// <c>UTF8String</c>. Such a certificate must not be treated like one without a role.
    /// </exception>
    public static string? GetRole(X509Certificate2? certificate)
    {
        if (!TryGetRole(certificate, out var role))
            throw new CryptographicException("The Modbus role extension of the certificate is malformed.");

        return role;
    }

    /// <summary>
    /// Extracts the Modbus role from the given certificate. Returns <see langword="false"/> if the
    /// certificate carries a malformed role extension. A certificate without a role extension is
    /// not an error: the method returns <see langword="true"/> and <paramref name="role"/> is
    /// <see langword="null"/> (the "NULL role").
    /// </summary>
    public static bool TryGetRole(X509Certificate2? certificate, out string? role)
    {
        role = null;

        if (certificate is null)
            return true;

        foreach (var extension in certificate.Extensions)
        {
            if (extension.Oid?.Value == RoleOid)
                return TryDecodeUtf8String(extension.RawData, out role);
        }

        return true;
    }

    /// <summary>
    /// Creates an X.509 extension that carries the given Modbus role, for building client
    /// certificates. The role is encoded as an ASN.1 <c>UTF8String</c>.
    /// </summary>
    public static X509Extension CreateRoleExtension(string role, bool critical = false)
    {
        if (role is null)
            throw new ArgumentNullException(nameof(role));

        if (role.Length == 0)
            throw new ArgumentException("The role must not be empty.", nameof(role));

        return new X509Extension(new Oid(RoleOid), EncodeUtf8String(role), critical);
    }

    // DER encoding of an ASN.1 UTF8String: tag (0x0C), length, UTF-8 content.
    internal static byte[] EncodeUtf8String(string value)
    {
        var content = _strictUtf8.GetBytes(value);
        var length = EncodeLength(content.Length);
        var result = new byte[1 + length.Length + content.Length];

        result[0] = 0x0C;
        Buffer.BlockCopy(length, 0, result, 1, length.Length);
        Buffer.BlockCopy(content, 0, result, 1 + length.Length, content.Length);

        return result;
    }

    private static byte[] EncodeLength(int length)
    {
        if (length < 0x80)
            return new[] { (byte)length };

        var bytes = new List<byte>();
        var remaining = length;

        while (remaining > 0)
        {
            bytes.Insert(0, (byte)(remaining & 0xFF));
            remaining >>= 8;
        }

        bytes.Insert(0, (byte)(0x80 | bytes.Count));

        return bytes.ToArray();
    }

    // Accepts exactly one DER-encoded, non-empty UTF8String that fills the whole extension value.
    internal static bool TryDecodeUtf8String(byte[]? der, [NotNullWhen(true)] out string? value)
    {
        value = null;

        if (der is null || der.Length < 2 || der[0] != 0x0C)
            return false;

        var index = 1;
        int length = der[index++];

        // long-form length
        if ((length & 0x80) != 0)
        {
            var count = length & 0x7F;

            if (count == 0 || count > 4 || index + count > der.Length)
                return false;

            // DER requires the shortest encoding: no leading zero byte ...
            if (der[index] == 0)
                return false;

            long longLength = 0;

            for (var i = 0; i < count; i++)
                longLength = (longLength << 8) | der[index++];

            // ... and the short form for lengths below 128
            if (longLength < 0x80 || longLength > int.MaxValue)
                return false;

            length = (int)longLength;
        }

        // The string must fill the value exactly: no missing and no trailing bytes.
        if (length == 0 || length != der.Length - index)
            return false;

        try
        {
            value = _strictUtf8.GetString(der, index, length);
        }
        catch (ArgumentException)
        {
            // invalid UTF-8 (DecoderFallbackException)
            return false;
        }

        return true;
    }
}
#endif
