#if !NETSTANDARD2_0
using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;

namespace FluentModbus;

internal sealed class ModbusSecureSession : IDisposable
{
    // Denied requests are logged at most once per interval for each connection: a client that
    // polls without the right to do so must not flood the audit log.
    private static readonly TimeSpan _denialLogInterval = TimeSpan.FromSeconds(10);

    private readonly long _startTimestamp = Stopwatch.GetTimestamp();
    private readonly TimeSpan? _maxLifetime;
    private readonly DateTime? _certificatesExpireAtUtc;

    private long _lastDenialLogTimestamp;
    private bool _hasLoggedDenial;
    private int _suppressedDenials;
    private readonly object _denialLock = new();

    /// <param name="options">The options the server was started with.</param>
    /// <param name="role">The role from the client certificate.</param>
    /// <param name="clientCertificate">The client certificate; the session owns and disposes it.</param>
    /// <param name="chainExpiresAtUtc">The earliest end of validity in the validated chain, if the built-in validation determined it.</param>
    public ModbusSecureSession(ModbusTcpServerSecurityOptions options, string? role, X509Certificate2? clientCertificate, DateTime? chainExpiresAtUtc = null)
    {
        Options = options;
        Role = role;
        ClientCertificate = clientCertificate;

        // The certificates were valid at the handshake. The session ends when the first of them
        // expires (the client certificate or a CA certificate above it) ...
        _certificatesExpireAtUtc = chainExpiresAtUtc ?? clientCertificate?.NotAfter.ToUniversalTime();

        // ... or earlier if the application limits the lifetime of a session. The lifetime is
        // measured with a clock that only runs forward: setting the system time back must not
        // extend a session.
        _maxLifetime = options.MaxSessionLifetime;
    }

    /// <summary>Whether the session has ended and no request may be served anymore.</summary>
    public bool IsExpired
    {
        get
        {
            if (_maxLifetime is { } maxLifetime && Elapsed(_startTimestamp) >= maxLifetime)
                return true;

            return _certificatesExpireAtUtc is { } expiresAt && DateTime.UtcNow >= expiresAt;
        }
    }

    public ModbusTcpServerSecurityOptions Options { get; }

    public string? Role { get; }

    public X509Certificate2? ClientCertificate { get; }

    /// <summary>
    /// Registers a denied request. Returns the number of denials that were not logged since the
    /// last entry if this one is to be logged, or -1 if it is not.
    /// </summary>
    public int RegisterDenial()
    {
        lock (_denialLock)
        {
            if (_hasLoggedDenial && Elapsed(_lastDenialLogTimestamp) < _denialLogInterval)
            {
                _suppressedDenials++;
                return -1;
            }

            _hasLoggedDenial = true;
            _lastDenialLogTimestamp = Stopwatch.GetTimestamp();

            var suppressed = _suppressedDenials;
            _suppressedDenials = 0;

            return suppressed;
        }
    }

    private static TimeSpan Elapsed(long startTimestamp)
        => TimeSpan.FromSeconds((Stopwatch.GetTimestamp() - startTimestamp) / (double)Stopwatch.Frequency);

    public void Dispose()
    {
        // The client certificate is a per-connection copy created from SslStream.RemoteCertificate;
        // dispose it to release the unmanaged certificate handle when the connection ends.
        ClientCertificate?.Dispose();
    }
}
#endif
