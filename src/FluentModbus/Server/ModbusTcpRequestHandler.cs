using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;

namespace FluentModbus;

internal class ModbusTcpRequestHandler : ModbusRequestHandler, IDisposable
{
    #region Fields

    private readonly TcpClient _tcpClient;
    private readonly Stream _networkStream;

    // Non-null only for Modbus/TCP Security connections. Typed as 'object' so the field can live
    // in this non-gated file; the actual type (ModbusSecureSession) is only referenced from the
    // authorization override which is compiled for netstandard2.1 and net8.0.
    private readonly object? _session;

    // The moment the secure session ends, if it has an end.
    private readonly DateTime? _sessionExpiresAtUtc;

    // 7 byte MBAP header + 253 byte PDU
    private const int MaxFrameLength = 260;
    private const int MbapHeaderLength = 7;

    // A request with a one-byte byte count can announce slightly more than a valid frame holds
    // (FC 23: 9 bytes + 255 data bytes). Such a frame is still received completely, so that it
    // can be answered with an exception instead of closing the connection.
    private const int ReceiveCapacity = MbapHeaderLength + 1 + 9 + 255;

    // Beginning of the next request, if it arrived together with the current one.
    private byte[]? _pending;
    private int _pendingLength;

    private ushort _transactionIdentifier;
    private ushort _protocolIdentifier;
    private ushort _bytesFollowing;

    private readonly ILogger _logger;

    // address and port, for log entries
    private readonly string _remoteEndPoint;

    #endregion

    #region Constructors

    public ModbusTcpRequestHandler(TcpClient tcpClient, ModbusTcpServer tcpServer, ILogger logger)
        : this(tcpClient, tcpClient.GetStream(), tcpServer, logger, session: null)
    {
    }

    public ModbusTcpRequestHandler(TcpClient tcpClient, Stream networkStream, ModbusTcpServer tcpServer, ILogger logger, object? session)
        : base(tcpServer, ReceiveCapacity)
    {
        _logger = logger;
        _tcpClient = tcpClient;
        _networkStream = networkStream;
        _session = session;

#if !NETSTANDARD2_0
        _sessionExpiresAtUtc = (session as ModbusSecureSession)?.ExpiresAtUtc;
#endif

        var remoteEndPoint = (IPEndPoint)_tcpClient.Client.RemoteEndPoint!;

        _remoteEndPoint = remoteEndPoint.ToString();
        DisplayName = remoteEndPoint.Address.ToString();
        CancellationToken.Register(() => _networkStream.Close());

        base.Start();
    }

    #endregion

    #region Properties

    public override string DisplayName { get; }

    protected override bool IsResponseRequired => true;

    /// <summary>
    /// Whether the secure session of this connection has ended (client certificate expired or
    /// maximum lifetime reached). Always <see langword="false"/> for plain Modbus TCP.
    /// </summary>
    public bool IsSessionExpired => _sessionExpiresAtUtc is { } expiresAt && DateTime.UtcNow >= expiresAt;

    protected override int RequestEnd => Length;

    protected override bool IsRequestOversized => Length > MaxFrameLength;

    #endregion

    #region Methods

    internal override async Task ReceiveRequestAsync()
    {
        if (CancellationToken.IsCancellationRequested)
            return;

        IsReady = false;

        try
        {
            if (await TryReceiveRequestAsync())
            {
                IsReady = true; // WriteResponse() can be called only when IsReady = true

                if (ModbusServer.IsAsynchronous)
                    WriteResponse();
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "The connection will be closed");

            CancelToken();
        }
    }

    protected override int WriteFrame(Action extendFrame)
    {
        int length;

        FrameBuffer.Writer.Seek(7, SeekOrigin.Begin);

        // add PDU
        extendFrame.Invoke();

        // add MBAP
        length = (int)FrameBuffer.Writer.BaseStream.Position;
        FrameBuffer.Writer.Seek(0, SeekOrigin.Begin);

        if (BitConverter.IsLittleEndian)
        {
            FrameBuffer.Writer.WriteReverse(_transactionIdentifier);
            FrameBuffer.Writer.WriteReverse(_protocolIdentifier);
            FrameBuffer.Writer.WriteReverse((byte)(length - 6));
        }
        else
        {
            FrameBuffer.Writer.Write(_transactionIdentifier);
            FrameBuffer.Writer.Write(_protocolIdentifier);
            FrameBuffer.Writer.Write((byte)(length - 6));
        }

        FrameBuffer.Writer.Write(UnitIdentifier);

        return length;
    }

    protected override void OnResponseReady(int frameLength)
    {
        _networkStream.Write(FrameBuffer.Buffer, 0, frameLength);
    }

#if !NETSTANDARD2_0
    protected override string? ClientRole => (_session as ModbusSecureSession)?.Role;

    protected override System.Security.Cryptography.X509Certificates.X509Certificate2? ClientCertificate => (_session as ModbusSecureSession)?.ClientCertificate;

    protected override bool IsSecureConnection => _session is ModbusSecureSession;

    protected override bool IsRequestAuthorized(byte rawFunctionCode)
    {
        // Only secure connections carry a session.
        if (_session is not ModbusSecureSession session)
            return true;

        var isAuthorized = IsRequestAuthorized(session, rawFunctionCode);

        if (!isAuthorized)
        {
            var suppressed = session.RegisterDenial();

            if (suppressed >= 0)
            {
                _logger.LogWarning(
                    ModbusSecurityEventIds.RequestDenied,
                    "Request denied: function code {FunctionCode}, unit {UnitIdentifier}, client {RemoteEndPoint}, subject {Subject}, role {Role} ({SuppressedCount} further denials of this connection were not logged)",
                    rawFunctionCode,
                    UnitIdentifier,
                    _remoteEndPoint,
                    session.ClientCertificate?.Subject ?? "(no certificate)",
                    session.Role ?? "(none)",
                    suppressed);
            }
        }

        return isAuthorized;
    }

    private bool IsRequestAuthorized(ModbusSecureSession session, byte rawFunctionCode)
    {
        var options = session.Options;

        // The connection is closed shortly after the session has ended; until then no request
        // is served anymore.
        if (IsSessionExpired)
            return false;

        // In deny-by-default mode a client without a role (NULL role) is always rejected.
        if (options.DenyByDefault && session.Role is null)
            return false;

        if (options.Authorize is not null)
        {
            var context = new ModbusAuthorizationContext
            {
                Role = session.Role,
                FunctionCode = (ModbusFunctionCode)rawFunctionCode,
                UnitIdentifier = UnitIdentifier,
                ConnectionName = DisplayName,
                ClientCertificate = session.ClientCertificate
            };

            return options.Authorize(context);
        }

        // No authorization callback: deny-by-default rejects everything, otherwise allow.
        return !options.DenyByDefault;
    }
#endif

    private async Task<bool> TryReceiveRequestAsync()
    {
        // Whenever the network stream has a read timeout set, a TimeoutException
        // might occur which is catched later in ReceiveRequestAsync() where the token is
        // cancelled. Up to 1 second later, the connection clean up method detects that the 
        // token has been cancelled and removes the client from the list of connectected
        // clients.

        while (true)
        {
            Length = 0;
            _bytesFollowing = 0;

            var received = 0;
            var frameLength = 0;
            var isParsed = false;

            // bytes of the next request that arrived together with the previous one
            if (_pendingLength > 0)
            {
                Buffer.BlockCopy(_pending!, 0, FrameBuffer.Buffer, 0, _pendingLength);
                received = _pendingLength;
                _pendingLength = 0;
            }

            while (true)
            {
                if (!isParsed && received >= MbapHeaderLength)
                {
                    FrameBuffer.Reader.BaseStream.Seek(0, SeekOrigin.Begin);

                    // read MBAP header
                    _transactionIdentifier = FrameBuffer.Reader.ReadUInt16Reverse();   // 00-01  Transaction Identifier
                    _protocolIdentifier = FrameBuffer.Reader.ReadUInt16Reverse();      // 02-03  Protocol Identifier
                    _bytesFollowing = FrameBuffer.Reader.ReadUInt16Reverse();          // 04-05  Length
                    UnitIdentifier = FrameBuffer.Reader.ReadByte();                    // 06     Unit Identifier

                    // A stream that does not carry Modbus frames cannot be resynchronized, so
                    // the connection is closed (the exception is handled in ReceiveRequestAsync).
                    if (_protocolIdentifier != 0)
                        throw new InvalidDataException("The protocol identifier of the received frame is not zero.");

                    // the length counts the unit identifier, the function code and the data
                    if (_bytesFollowing < 2 || _bytesFollowing > ReceiveCapacity - 6)
                        throw new InvalidDataException("The length field of the received frame is out of range.");

                    frameLength = 6 + _bytesFollowing;
                    isParsed = true;
                }

                // full frame received
                if (isParsed && received >= frameLength)
                    break;

                // Read behind the bytes that are already there: a frame may arrive in several
                // parts. Actually, CancellationToken is ignored - therefore:
                // CancellationToken.Register(() => ...);
                var partialLength = await _networkStream.ReadAsync(FrameBuffer.Buffer, received, ReceiveCapacity - received, CancellationToken);

                if (partialLength == 0)
                    throw new EndOfStreamException("The connection was closed by the remote party.");

                received += partialLength;
            }

            // The response is written into the same buffer, so the beginning of a following
            // request is set aside until this one has been answered.
            if (received > frameLength)
            {
                _pending ??= new byte[ReceiveCapacity];
                _pendingLength = received - frameLength;
                Buffer.BlockCopy(FrameBuffer.Buffer, frameLength, _pending, 0, _pendingLength);
            }

            Length = frameLength;
            FrameBuffer.Reader.BaseStream.Seek(MbapHeaderLength, SeekOrigin.Begin);
            LastRequest.Restart();

            // Make sure that the incoming frame is actually addressed to this server.
            // If we have only one UnitIdentifier, and it is zero, then we accept all 
            // incoming messages
            if (ModbusServer.IsSingleZeroUnitMode || ModbusServer.UnitIdentifiers.Contains(UnitIdentifier))
                return true;

            // a frame for another unit is ignored; wait for the next one
        }
    }

    #endregion

    #region IDisposable Support

    private bool _disposedValue = false;

    protected override void Dispose(bool disposing)
    {
        if (!_disposedValue)
        {
            if (disposing)
            {
                // Dispose the (possibly SslStream) transport first, then the TcpClient. Disposing
                // the SslStream best-effort; the socket close below guarantees resource release.
                try { _networkStream.Dispose(); }
                catch { /* ignore */ }

                _tcpClient.Close();

                // For secure connections, release the per-connection client certificate handle.
                (_session as IDisposable)?.Dispose();
            }

            _disposedValue = true;
        }

        base.Dispose(disposing);
    }

    #endregion
}