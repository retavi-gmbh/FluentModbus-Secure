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

        ModbusTls.ValidateServerOptions(securityOptions);

        var serverContext = ModbusTls.CreateServerContext(securityOptions);

        Start(
            tcpClientProvider,
            leaveOpen,
            (tcpClient, cancellationToken) => ModbusTls.UpgradeServerAsync(tcpClient, securityOptions, serverContext, Logger, cancellationToken),
            securityOptions.MaxPendingHandshakes,
            securityOptions.MaxPendingHandshakesPerAddress);
    }
}
#endif
