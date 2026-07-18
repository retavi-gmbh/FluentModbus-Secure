#if !NETSTANDARD2_0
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
    /// <summary>
    /// The object identifier (OID) of the Modbus role certificate extension.
    /// </summary>
    public const string RoleOid = "1.3.6.1.4.1.50316.802.1";

    /// <summary>
    /// Extracts the Modbus role from the given certificate, or returns <see langword="null"/> if the
    /// certificate is <see langword="null"/> or carries no role extension (the "NULL role").
    /// </summary>
    public static string? GetRole(X509Certificate2? certificate)
    {
        if (certificate is null)
            return null;

        foreach (var extension in certificate.Extensions)
        {
            if (extension.Oid?.Value == RoleOid)
                return DecodeUtf8String(extension.RawData);
        }

        return null;
    }

    /// <summary>
    /// Creates an X.509 extension that carries the given Modbus role, for building client
    /// certificates. The role is encoded as an ASN.1 <c>UTF8String</c>.
    /// </summary>
    public static X509Extension CreateRoleExtension(string role, bool critical = false)
    {
        if (role is null)
            throw new ArgumentNullException(nameof(role));

        return new X509Extension(new Oid(RoleOid), EncodeUtf8String(role), critical);
    }

    // DER encoding of an ASN.1 UTF8String: tag (0x0C), length, UTF-8 content.
    internal static byte[] EncodeUtf8String(string value)
    {
        var content = Encoding.UTF8.GetBytes(value);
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

    private static string? DecodeUtf8String(byte[] der)
    {
        if (der is null || der.Length < 2 || der[0] != 0x0C)
            return null;

        var index = 1;
        int length = der[index++];

        // long-form length
        if ((length & 0x80) != 0)
        {
            var count = length & 0x7F;

            if (count == 0 || count > 4 || index + count > der.Length)
                return null;

            length = 0;

            for (var i = 0; i < count; i++)
                length = (length << 8) | der[index++];
        }

        // Bounds check written to avoid integer overflow: 'index + length' could overflow for a
        // crafted long-form length (e.g. 0x7FFFFFFF) and wrap negative, bypassing the check.
        if (length < 0 || length > der.Length - index)
            return null;

        return Encoding.UTF8.GetString(der, index, length);
    }
}
#endif
