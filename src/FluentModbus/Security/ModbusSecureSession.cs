#if !NETSTANDARD2_0
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus;

/// <summary>
/// Per-connection state for a Modbus/TCP Security server connection: the server security options
/// plus the authenticated client's role and certificate.
/// </summary>
internal sealed class ModbusSecureSession : IDisposable
{
    public ModbusSecureSession(ModbusTcpServerSecurityOptions options, string? role, X509Certificate2? clientCertificate)
    {
        Options = options;
        Role = role;
        ClientCertificate = clientCertificate;

        // The certificate was valid at the handshake. The session ends when the certificate
        // expires, or earlier if the application limits the lifetime of a session.
        DateTime? expiresAt = clientCertificate?.NotAfter.ToUniversalTime();

        if (options.MaxSessionLifetime is { } lifetime)
        {
            var lifetimeEnd = DateTime.UtcNow + lifetime;

            if (expiresAt is null || lifetimeEnd < expiresAt)
                expiresAt = lifetimeEnd;
        }

        ExpiresAtUtc = expiresAt;
    }

    /// <summary>The moment this session ends, or <see langword="null"/> if it has no end.</summary>
    public DateTime? ExpiresAtUtc { get; }

    public ModbusTcpServerSecurityOptions Options { get; }

    public string? Role { get; }

    public X509Certificate2? ClientCertificate { get; }

    public void Dispose()
    {
        // The client certificate is a per-connection copy created from SslStream.RemoteCertificate;
        // dispose it to release the unmanaged certificate handle when the connection ends.
        ClientCertificate?.Dispose();
    }
}
#endif
