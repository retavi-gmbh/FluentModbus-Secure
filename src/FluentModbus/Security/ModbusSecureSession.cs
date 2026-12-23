#if !NETSTANDARD2_0
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus;

/// <summary>
/// Per-connection state for a Modbus/TCP Security server connection: the server security options
/// plus the authenticated client's role and certificate.
/// </summary>
internal sealed class ModbusSecureSession : IDisposable
{
    // Denied requests are logged at most once per interval for each connection: a client that
    // polls without the right to do so must not flood the audit log.
    private static readonly TimeSpan _denialLogInterval = TimeSpan.FromSeconds(10);

    private long _lastDenialLogTicks;
    private int _suppressedDenials;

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

    /// <summary>
    /// Decides whether a denied request is logged now. Returns the number of denials that were
    /// not logged since the last entry, or -1 if this one is not to be logged either.
    /// </summary>
    public int RegisterDenial()
    {
        var now = DateTime.UtcNow.Ticks;
        var last = Interlocked.Read(ref _lastDenialLogTicks);

        if (last != 0 && now - last < _denialLogInterval.Ticks)
        {
            Interlocked.Increment(ref _suppressedDenials);
            return -1;
        }

        Interlocked.Exchange(ref _lastDenialLogTicks, now);
        return Interlocked.Exchange(ref _suppressedDenials, 0);
    }

    public void Dispose()
    {
        // The client certificate is a per-connection copy created from SslStream.RemoteCertificate;
        // dispose it to release the unmanaged certificate handle when the connection ends.
        ClientCertificate?.Dispose();
    }
}
#endif
