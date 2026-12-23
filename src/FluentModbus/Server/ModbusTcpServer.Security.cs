#if !NETSTANDARD2_0
using System.Net;
using System.Net.Sockets;

namespace FluentModbus;

public partial class ModbusTcpServer
{
    /// <summary>
    /// The default IANA-registered TCP port for Modbus/TCP Security (mbaps).
    /// </summary>
    public const int DefaultSecurePort = 802;

    /// <summary>
    /// Starts the secure server (Modbus/TCP Security). It will listen on any IP address on port 802.
    /// </summary>
    /// <param name="securityOptions">The TLS options (server certificate, trusted client roots, authorization callback, ...).</param>
    public void StartSecure(ModbusTcpServerSecurityOptions securityOptions)
    {
        StartSecure(new IPEndPoint(IPAddress.Any, DefaultSecurePort), securityOptions);
    }

    /// <summary>
    /// Starts the secure server (Modbus/TCP Security). It will listen on the provided <paramref name="ipAddress"/> on port 802.
    /// </summary>
    /// <param name="ipAddress">The IP address to listen on.</param>
    /// <param name="securityOptions">The TLS options (server certificate, trusted client roots, authorization callback, ...).</param>
    public void StartSecure(IPAddress ipAddress, ModbusTcpServerSecurityOptions securityOptions)
    {
        StartSecure(new IPEndPoint(ipAddress, DefaultSecurePort), securityOptions);
    }

    /// <summary>
    /// Starts the secure server (Modbus/TCP Security). It will listen on the provided <paramref name="localEndpoint"/>.
    /// </summary>
    /// <param name="localEndpoint">The local endpoint to listen on.</param>
    /// <param name="securityOptions">The TLS options (server certificate, trusted client roots, authorization callback, ...).</param>
    public void StartSecure(IPEndPoint localEndpoint, ModbusTcpServerSecurityOptions securityOptions)
    {
        if (securityOptions is null)
            throw new ArgumentNullException(nameof(securityOptions));

        // before the listener is opened: with invalid options it would stay behind and hold the port
        ModbusTls.ValidateServerOptions(securityOptions);

        // A server that is started again gives up its listener first: the new one may use the
        // same endpoint.
        Stop();

        var tcpClientProvider = new DefaultTcpClientProvider(localEndpoint);

        try
        {
            StartSecure(tcpClientProvider, securityOptions);
        }
        catch
        {
            tcpClientProvider.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Starts the secure server (Modbus/TCP Security). It will accept all TCP clients provided by the
    /// provided <see cref="ITcpClientProvider"/> and upgrade each connection to TLS.
    /// </summary>
    /// <param name="tcpClientProvider">The TCP client provider.</param>
    /// <param name="securityOptions">The TLS options (server certificate, trusted client roots, authorization callback, ...).</param>
    /// <param name="leaveOpen"><see langword="true"/> to leave the TCP client provider open after the server is stopped or disposed; otherwise, <see langword="false"/>.</param>
    public void StartSecure(ITcpClientProvider tcpClientProvider, ModbusTcpServerSecurityOptions securityOptions, bool leaveOpen = false)
    {
        if (securityOptions is null)
            throw new ArgumentNullException(nameof(securityOptions));

        // The server works with a copy that is validated here. What the application does with its
        // options object afterwards has no effect on the running server.
        var options = securityOptions.Snapshot();

        ModbusTls.ValidateServerOptions(options);

        var serverContext = ModbusTls.CreateServerContext(options);

        Start(
            tcpClientProvider,
            leaveOpen,
            (tcpClient, cancellationToken) => ModbusTls.UpgradeServerAsync(tcpClient, options, serverContext, Logger, cancellationToken),
            options.MaxPendingHandshakes,
            options.MaxPendingHandshakesPerAddress);

        lock (Lock)
            _activeSecurityOptions = options;
    }

#if NET8_0_OR_GREATER
    /// <summary>
    /// Replaces the revocation lists of the running secure server (see
    /// <see cref="ModbusRevocationMode.Offline"/>). The new lists are used from the next handshake
    /// on; established connections are not checked again (see
    /// <see cref="ModbusTcpServerSecurityOptions.MaxSessionLifetime"/>).
    /// </summary>
    /// <param name="revocationLists">The lists of all certificate authorities, not only the ones that changed.</param>
    /// <param name="allowOlderLists">
    /// By default a CA's lists cannot be replaced by older ones (judged by the CRL number, or by
    /// the time of issue where a list has no number): whoever can replay an old, validly signed
    /// list could otherwise make a revoked certificate usable again. Pass <see langword="true"/>
    /// to replace the lists nevertheless.
    /// </param>
    /// <exception cref="InvalidOperationException">The server was not started with <c>StartSecure</c>.</exception>
    /// <exception cref="ArgumentException">A list is older than the one in use.</exception>
    public void UpdateRevocationLists(IReadOnlyCollection<ModbusCertificateRevocationList> revocationLists, bool allowOlderLists = false)
    {
        if (revocationLists is null)
            throw new ArgumentNullException(nameof(revocationLists));

        var newLists = revocationLists.ToArray();

        lock (Lock)
        {
            var options = _activeSecurityOptions
                ?? throw new InvalidOperationException("The server is not running with Modbus/TCP Security.");

            if (!allowOlderLists)
                ModbusCertificateRevocationList.EnsureNotOlder(options.RevocationLists ?? Array.Empty<ModbusCertificateRevocationList>(), newLists);

            options.RevocationLists = newLists;
        }
    }
#endif

    // The options of the running secure server; null for plain Modbus TCP. Guarded by 'Lock'.
    private ModbusTcpServerSecurityOptions? _activeSecurityOptions;

    partial void OnStopped()
    {
        _activeSecurityOptions = null;
    }
}
#endif
