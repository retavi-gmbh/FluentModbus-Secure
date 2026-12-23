#if !NETSTANDARD2_0
using System.Net;
using System.Net.Sockets;

namespace FluentModbus;

public partial class ModbusTcpClient
{
    /// <summary>
    /// The default IANA-registered TCP port for Modbus/TCP Security (mbaps).
    /// </summary>
    public const int DefaultSecurePort = 802;

    /// <summary>
    /// Connect to localhost at the Modbus Security port 802 using TLS with
    /// <see cref="ModbusEndianness.LittleEndian"/> as default byte layout.
    /// </summary>
    /// <param name="securityOptions">The TLS options (certificate, trusted roots, ...).</param>
    public void Connect(ModbusTcpClientSecurityOptions securityOptions)
    {
        Connect(new IPEndPoint(IPAddress.Loopback, DefaultSecurePort), securityOptions, ModbusEndianness.LittleEndian);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteEndpoint"/> using TLS (Modbus/TCP Security).
    /// </summary>
    /// <param name="remoteEndpoint">The IP address and optional port of the end unit. The default port is 802. Examples: "192.168.0.1", "192.168.0.1:802".</param>
    /// <param name="securityOptions">The TLS options (certificate, trusted roots, ...).</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(string remoteEndpoint, ModbusTcpClientSecurityOptions securityOptions, ModbusEndianness endianness = ModbusEndianness.LittleEndian)
    {
        if (!ModbusUtils.TryParseEndpoint(remoteEndpoint.AsSpan(), out var parsedRemoteEndpoint, DefaultSecurePort))
            throw new FormatException("An invalid IPEndPoint was specified.");

        Connect(parsedRemoteEndpoint, securityOptions, endianness);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteIpAddress"/> at port 802 using TLS (Modbus/TCP Security).
    /// </summary>
    /// <param name="remoteIpAddress">The IP address of the end unit.</param>
    /// <param name="securityOptions">The TLS options (certificate, trusted roots, ...).</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(IPAddress remoteIpAddress, ModbusTcpClientSecurityOptions securityOptions, ModbusEndianness endianness = ModbusEndianness.LittleEndian)
    {
        Connect(new IPEndPoint(remoteIpAddress, DefaultSecurePort), securityOptions, endianness);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteEndpoint"/> using TLS (Modbus/TCP Security).
    /// </summary>
    /// <param name="remoteEndpoint">The IP address and port of the end unit.</param>
    /// <param name="securityOptions">The TLS options (certificate, trusted roots, ...).</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(IPEndPoint remoteEndpoint, ModbusTcpClientSecurityOptions securityOptions, ModbusEndianness endianness = ModbusEndianness.LittleEndian)
    {
        if (securityOptions is null)
            throw new ArgumentNullException(nameof(securityOptions));

        ModbusTls.ValidateClientOptions(securityOptions);

        var targetHost = securityOptions.TargetHost ?? remoteEndpoint.Address.ToString();

        Initialize(
            new TcpClient(),
            remoteEndpoint,
            endianness,
            networkStream => ModbusTls.UpgradeClient(networkStream, securityOptions, targetHost));
    }
}
#endif
