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

    private ushort _transactionIdentifier;
    private ushort _protocolIdentifier;
    private ushort _bytesFollowing;

    private readonly ILogger _logger;

    #endregion

    #region Constructors

    public ModbusTcpRequestHandler(TcpClient tcpClient, ModbusTcpServer tcpServer, ILogger logger)
        : this(tcpClient, tcpClient.GetStream(), tcpServer, logger, session: null)
    {
    }

    public ModbusTcpRequestHandler(TcpClient tcpClient, Stream networkStream, ModbusTcpServer tcpServer, ILogger logger, object? session)
        : base(tcpServer, 260)
    {
        _logger = logger;
        _tcpClient = tcpClient;
        _networkStream = networkStream;
        _session = session;

        DisplayName = ((IPEndPoint)_tcpClient.Client.RemoteEndPoint).Address.ToString();
        CancellationToken.Register(() => _networkStream.Close());

        base.Start();
    }

    #endregion

    #region Properties

    public override string DisplayName { get; }

    protected override bool IsResponseRequired => true;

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
    protected override bool IsRequestAuthorized(byte rawFunctionCode)
    {
        // Only secure connections carry a session.
        if (_session is not ModbusSecureSession session)
            return true;

        var options = session.Options;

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

        int partialLength;
        bool isParsed;

        isParsed = false;

        Length = 0;
        _bytesFollowing = 0;

        while (true)
        {
            // Note: NetworkStream.DataAvailable cannot be used here because the stream may be an
            // SslStream (Modbus/TCP Security), which does not expose that property. Always reading
            // asynchronously works transparently for both the secure and the non-secure case.
            // Actually, CancellationToken is ignored - therefore: CancellationToken.Register(() => ...);
            partialLength = await _networkStream.ReadAsync(FrameBuffer.Buffer, 0, FrameBuffer.Buffer.Length, CancellationToken);

            if (partialLength > 0)
            {
                Length += partialLength;

                if (Length >= 7)
                {
                    if (!isParsed) // read MBAP header only once
                    {
                        FrameBuffer.Reader.BaseStream.Seek(0, SeekOrigin.Begin);

                        // read MBAP header
                        _transactionIdentifier = FrameBuffer.Reader.ReadUInt16Reverse();   // 00-01  Transaction Identifier
                        _protocolIdentifier = FrameBuffer.Reader.ReadUInt16Reverse();      // 02-03  Protocol Identifier               
                        _bytesFollowing = FrameBuffer.Reader.ReadUInt16Reverse();          // 04-05  Length
                        UnitIdentifier = FrameBuffer.Reader.ReadByte();                    // 06     Unit Identifier

                        if (_protocolIdentifier != 0)
                        {
                            Length = 0;
                            break;
                        }

                        isParsed = true;
                    }

                    // full frame received
                    if (Length - 6 >= _bytesFollowing)
                    {
                        LastRequest.Restart();
                        break;
                    }
                }
            }
            else
            {
                Length = 0;
                break;
            }
        }

        // Make sure that the incoming frame is actually addressed to this server.
        // If we have only one UnitIdentifier, and it is zero, then we accept all 
        // incoming messages
        if (ModbusServer.IsSingleZeroUnitMode || ModbusServer.UnitIdentifiers.Contains(UnitIdentifier))
        {
            LastRequest.Restart();
            return true;
        }
        
        else
        {
            return false;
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