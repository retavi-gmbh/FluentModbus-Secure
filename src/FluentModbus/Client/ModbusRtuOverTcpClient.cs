using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace FluentModbus;

/// <summary>
/// A Modbus TCP client.
/// </summary>
public partial class ModbusRtuOverTcpClient : ModbusClient, IDisposable
{
    #region Fields

    private (TcpClient Value, bool IsInternal)? _tcpClient;

    // null while the client is not connected
    private NetworkStream _networkStream = default!;
    private ModbusFrameBuffer _frameBuffer = default!;

    #endregion

    #region Constructors

    /// <summary>
    /// Creates a new Modbus TCP client for communication with Modbus TCP servers or bridges, routers and gateways for communication with serial line end units.
    /// </summary>
    public ModbusRtuOverTcpClient()
    {
        //
    }

    #endregion

    #region Properties

    /// <summary>
    /// Gets the connection status of the underlying TCP client. It is <see langword="false"/> before the client is connected, after <see cref="Disconnect"/> and after a request has failed in a way that made the client close the connection.
    /// </summary>
    public override bool IsConnected => _networkStream is not null && (_tcpClient?.Value.Connected ?? false);
    
    /// <summary>
    /// Gets or sets the connect timeout in milliseconds. Default is 1000 ms.
    /// </summary>
    public int ConnectTimeout { get; set; } = ModbusTcpClient.DefaultConnectTimeout;

    /// <summary>
    /// Gets or sets the read timeout in milliseconds. Default is 5000 ms. It limits the wait for the next part of a response and, checked whenever a part arrives, the time for the whole response. Use <see cref="Timeout.Infinite"/> to wait for a response without a limit. The value is applied when the client connects; it is not applied to an externally managed <see cref="TcpClient"/>, whose own timeouts are used. A request that runs into the timeout closes the connection.
    /// </summary>
    public int ReadTimeout { get; set; } = ModbusTcpClient.DefaultReadWriteTimeout;

    /// <summary>
    /// Gets or sets the write timeout in milliseconds. Default is 5000 ms. Use <see cref="Timeout.Infinite"/> to wait without a limit. The value is applied when the client connects; it is not applied to an externally managed <see cref="TcpClient"/>, whose own timeouts are used. A request that runs into the timeout closes the connection.
    /// </summary>
    public int WriteTimeout { get; set; } = ModbusTcpClient.DefaultReadWriteTimeout;

    internal static int DefaultConnectTimeout { get; set; } = (int)TimeSpan.FromSeconds(1).TotalMilliseconds;

    // unit identifier, PDU of up to 253 bytes and CRC
    private const int MaxFrameLength = 256;

    #endregion

    #region Methods

    /// <summary>
    /// Connect to localhost at port 502 with <see cref="ModbusEndianness.LittleEndian"/> as default byte layout.
    /// </summary>
    public void Connect()
    {
        Connect(ModbusEndianness.LittleEndian);
    }

    /// <summary>
    /// Connect to localhost at port 502. 
    /// </summary>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(ModbusEndianness endianness)
    {
        Connect(new IPEndPoint(IPAddress.Loopback, 502), endianness);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteEndpoint"/>.
    /// </summary>
    /// <param name="remoteEndpoint">The IP address and optional port of the end unit with <see cref="ModbusEndianness.LittleEndian"/> as default byte layout. Examples: "192.168.0.1", "192.168.0.1:502", "::1", "[::1]:502". The default port is 502.</param>
    public void Connect(string remoteEndpoint)
    {
        Connect(remoteEndpoint, ModbusEndianness.LittleEndian);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteEndpoint"/>.
    /// </summary>
    /// <param name="remoteEndpoint">The IP address and optional port of the end unit. Examples: "192.168.0.1", "192.168.0.1:502", "::1", "[::1]:502". The default port is 502.</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(string remoteEndpoint, ModbusEndianness endianness)
    {
        if (!ModbusUtils.TryParseEndpoint(remoteEndpoint.AsSpan(), out var parsedRemoteEndpoint))
            throw new FormatException("An invalid IPEndPoint was specified.");

    #if NETSTANDARD2_0
        Connect(parsedRemoteEndpoint!, endianness);
    #endif
    
    #if !NETSTANDARD2_0
        Connect(parsedRemoteEndpoint, endianness);
    #endif
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteIpAddress"/> at port 502.
    /// </summary>
    /// <param name="remoteIpAddress">The IP address of the end unit with <see cref="ModbusEndianness.LittleEndian"/> as default byte layout. Example: IPAddress.Parse("192.168.0.1").</param>
    public void Connect(IPAddress remoteIpAddress)
    {
        Connect(remoteIpAddress, ModbusEndianness.LittleEndian);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteIpAddress"/> at port 502.
    /// </summary>
    /// <param name="remoteIpAddress">The IP address of the end unit. Example: IPAddress.Parse("192.168.0.1").</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(IPAddress remoteIpAddress, ModbusEndianness endianness)
    {
        Connect(new IPEndPoint(remoteIpAddress, 502), endianness);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteEndpoint"/> with <see cref="ModbusEndianness.LittleEndian"/> as default byte layout.
    /// </summary>
    /// <param name="remoteEndpoint">The IP address and port of the end unit.</param>
    public void Connect(IPEndPoint remoteEndpoint)
    {
        Connect(remoteEndpoint, ModbusEndianness.LittleEndian);
    }

    /// <summary>
    /// Connect to the specified <paramref name="remoteEndpoint"/>.
    /// </summary>
    /// <param name="remoteEndpoint">The IP address and port of the end unit.</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(IPEndPoint remoteEndpoint, ModbusEndianness endianness)
    {
        Initialize(new TcpClient(), remoteEndpoint, endianness);
    }

    /// <summary>
    /// Initialize the Modbus TCP client with an externally managed <see cref="TcpClient"/>. If a request fails in a way that leaves the state of the connection unknown (timeout, I/O error, malformed or unexpected response), its connection is closed, too.
    /// </summary>
    /// <param name="tcpClient">The externally managed <see cref="TcpClient"/>.</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Initialize(TcpClient tcpClient, ModbusEndianness endianness)
    {
        Initialize(tcpClient, default, endianness);
    }

    private void Initialize(TcpClient tcpClient, IPEndPoint? remoteEndpoint, ModbusEndianness endianness)
    {
        // end the previous connection
        Disconnect();

        base.SwapBytes = BitConverter.IsLittleEndian && endianness == ModbusEndianness.BigEndian || 
                        !BitConverter.IsLittleEndian && endianness == ModbusEndianness.LittleEndian;

        var isInternal = remoteEndpoint is not null;
        _tcpClient = (tcpClient, isInternal);

        try
        {
            if (remoteEndpoint is not null && !tcpClient.ConnectAsync(remoteEndpoint.Address, remoteEndpoint.Port).Wait(ConnectTimeout))
                throw new Exception(ErrorMessage.ModbusClient_TcpConnectTimeout);

            // Why no method signature with NetworkStream only and then set the timeouts 
            // in the Connect method like for the RTU client?
            //
            // "If a NetworkStream was associated with a TcpClient, the Close method will
            //  close the TCP connection, but not dispose of the associated TcpClient."
            // -> https://docs.microsoft.com/en-us/dotnet/api/system.net.sockets.networkstream.close?view=net-6.0

            var networkStream = tcpClient.GetStream();

            if (isInternal)
            {
                networkStream.ReadTimeout = ReadTimeout;
                networkStream.WriteTimeout = WriteTimeout;
            }

            _frameBuffer = new ModbusFrameBuffer(size: 260);
            _networkStream = networkStream;
        }
        catch
        {
            // A connection that could not be established completely (connect timeout, invalid
            // timeout value) must not be used: the client stays disconnected.
            Disconnect();

            throw;
        }
    }

    /// <summary>
    /// Disconnect from the end unit.
    /// </summary>
    public void Disconnect()
    {
        _networkStream = default!;

        if (_tcpClient.HasValue && _tcpClient.Value.IsInternal)
            _tcpClient.Value.Value.Close();
            
        _frameBuffer?.Dispose();

        // workaround for https://github.com/Apollo3zehn/FluentModbus/issues/44#issuecomment-747321152
        if (RuntimeInformation.FrameworkDescription.StartsWith(".NET Framework", StringComparison.OrdinalIgnoreCase))
            _tcpClient = null;
    }

    // After a failure in the middle of a transaction nobody knows what the next bytes on the
    // stream belong to. An RTU frame has no transaction identifier, so a response that arrives
    // late cannot be told from the answer to the next request. The connection is therefore
    // closed, also that of an externally managed TcpClient.
    private void CloseAfterFailure()
    {
        try { _networkStream?.Dispose(); }
        catch { /* the connection is already broken */ }

        // The frame buffer is not handed back to the pool here. The application did not ask for
        // the connection to end and may still hold the result of an earlier request, which
        // lies in this buffer; the pool would give the same memory to someone else.
        _frameBuffer = default!;

        Disconnect();
    }

    private protected override void OnResponseRejected()
    {
        CloseAfterFailure();
    }

    ///<inheritdoc/>
    protected override Span<byte> TransceiveFrame(byte unitIdentifier, ModbusFunctionCode functionCode, Action<ExtendedBinaryWriter> extendFrame)
    {
        // WARNING: IF YOU EDIT THIS METHOD, REFLECT ALL CHANGES ALSO IN TransceiveFrameAsync!

        if (!IsConnected)
            throw new InvalidOperationException(ModbusClientErrorMessage.NotConnected);

        // ASYNC-ONLY: cancellationToken.ThrowIfCancellationRequested();
        // ASYNC-ONLY: 
        var frameBuffer = _frameBuffer;
        var writer = _frameBuffer.Writer;

        // build request
        if (!(0 <= unitIdentifier && unitIdentifier <= 247))
            throw new ModbusException(ErrorMessage.ModbusClient_InvalidUnitIdentifier);

        // special case: broadcast (only for write commands)
        if (unitIdentifier == 0)
        {
            switch (functionCode)
            {
                case ModbusFunctionCode.WriteMultipleRegisters:
                case ModbusFunctionCode.WriteSingleCoil:
                case ModbusFunctionCode.WriteSingleRegister:
                case ModbusFunctionCode.WriteMultipleCoils:
                case ModbusFunctionCode.WriteFileRecord:
                case ModbusFunctionCode.MaskWriteRegister:
                    break;
                default:
                    throw new ModbusException(ErrorMessage.Modbus_InvalidUseOfBroadcast);
            }
        }

        writer.Seek(0, SeekOrigin.Begin);
        writer.Write(unitIdentifier);                                      // 00     Unit Identifier
        extendFrame(writer);

        var frameLength = (int)writer.BaseStream.Position;

        // add CRC
        var crc = ModbusUtils.CalculateCRC(frameBuffer.Buffer.AsMemory()[..frameLength]);
        writer.Write(crc);
        frameLength = (int)writer.BaseStream.Position;

        var isExceptionResponse = false;

        // ASYNC-ONLY: // The asynchronous operations of the stream do not observe its timeouts. This is why
        // ASYNC-ONLY: // the stream is closed when the time is up or when the caller cancels the request.
        // ASYNC-ONLY: // https://stackoverflow.com/a/62162138
        // ASYNC-ONLY: // https://github.com/Apollo3zehn/FluentModbus/blob/181586d88cbbef3b2b3e6ace7b29099e04b30627/src/FluentModbus/ModbusRtuSerialPort.cs#L54
        // ASYNC-ONLY: var timeoutMessage = ModbusClientErrorMessage.WriteTimeout;
        // ASYNC-ONLY: 
        // ASYNC-ONLY: using var timeoutCts = new CancellationTokenSource();
        // ASYNC-ONLY: using var timeoutRegistration = timeoutCts.Token.Register(_networkStream.Close);
        // ASYNC-ONLY: using var cancellationRegistration = cancellationToken.Register(timeoutCts.Cancel);
        // ASYNC-ONLY: 
        // From the first byte sent until a complete and matching response has been received, a
        // failure leaves the stream in an unknown state: a response that arrives late or was read
        // in part would be taken as the answer to the next request. This is why every failure in
        // here closes the connection. A Modbus exception response is not such a failure.
        try
        {
            // send request
            // ASYNC-ONLY: timeoutCts.CancelAfter(_networkStream.WriteTimeout);
            _networkStream.Write(frameBuffer.Buffer, 0, frameLength);

            // special case: broadcast (only for write commands)
            if (unitIdentifier == 0)
                return _frameBuffer.Buffer.AsSpan(0, 0);

            // wait for and process response
            frameLength = 0;

            // The read timeout of the stream only limits the wait for the next piece of the
            // response. A peer that sends a byte now and then must not keep the request alive
            // much longer than that, so the same time also limits the whole response.
            var responseTimeout = _networkStream.ReadTimeout;
            var responseWatch = System.Diagnostics.Stopwatch.StartNew();

            // ASYNC-ONLY: timeoutMessage = ModbusClientErrorMessage.ReadTimeout;
            // ASYNC-ONLY: timeoutCts.CancelAfter(responseTimeout);
            // ASYNC-ONLY: 
            while (true)
            {
                var partialLength = _networkStream.Read(frameBuffer.Buffer, frameLength, MaxFrameLength - frameLength);

                /* From MSDN (https://docs.microsoft.com/en-us/dotnet/api/system.io.stream.read):
                    * Implementations of this method read a maximum of count bytes from the current stream and store 
                    * them in buffer beginning at offset. The current position within the stream is advanced by the 
                    * number of bytes read; however, if an exception occurs, the current position within the stream 
                    * remains unchanged. Implementations return the number of bytes read. The implementation will block 
                    * until at least one byte of data can be read, in the event that no data is available. Read returns
                    * 0 only when there is no more data in the stream and no more is expected (such as a closed socket or end of file).
                    * An implementation is free to return fewer bytes than requested even if the end of the stream has not been reached.
                    */
                if (partialLength == 0)
                    throw new InvalidOperationException(ErrorMessage.ModbusClient_TcpConnectionClosedUnexpectedly);

                frameLength += partialLength;

                if (ModbusUtils.DetectResponseFrame(unitIdentifier, frameBuffer.Buffer.AsMemory()[..frameLength]))
                    break;

                // No frame is longer than this. What has been received is not a response, and
                // more data would not turn it into one.
                if (frameLength == MaxFrameLength)
                    throw new ModbusException(ModbusClientErrorMessage.NoValidResponseFrame);

                if (responseTimeout != Timeout.Infinite && responseWatch.ElapsedMilliseconds > responseTimeout)
                    throw new IOException(ModbusClientErrorMessage.ResponseTimeout, new TimeoutException(ModbusClientErrorMessage.ResponseTimeout));
            }

            // ASYNC-ONLY: // the time was up or the request was cancelled just when the response became complete: the stream is closed already
            // ASYNC-ONLY: timeoutCts.CancelAfter(Timeout.Infinite);
            // ASYNC-ONLY: cancellationToken.ThrowIfCancellationRequested();
            // ASYNC-ONLY: 
            // ASYNC-ONLY: if (timeoutCts.IsCancellationRequested)
            // ASYNC-ONLY:     throw new TimeoutException(timeoutMessage);
            // ASYNC-ONLY: 
            var rawFunctionCode = frameBuffer.Buffer[1];                   // 01     Function Code

            if (rawFunctionCode == (byte)ModbusFunctionCode.Error + (byte)functionCode)
            {
                // unit identifier, function code, exception code and CRC, nothing else
                if (frameLength != 5)
                    throw new ModbusException(ModbusClientErrorMessage.InvalidExceptionResponseLength);

                isExceptionResponse = true;
            }

            else if (rawFunctionCode != (byte)functionCode)
            {
                throw new ModbusException(ErrorMessage.ModbusClient_InvalidResponseFunctionCode);
            }
        }
        // ASYNC-ONLY: catch (Exception ex) when (ex is not ModbusException and not TimeoutException)
        // ASYNC-ONLY: {
        // ASYNC-ONLY:     CloseAfterFailure();
        // ASYNC-ONLY: 
        // ASYNC-ONLY:     // A pending operation ends because the stream is closed under it. The exception
        // ASYNC-ONLY:     // then tells less than the reason for which the stream was closed.
        // ASYNC-ONLY:     if (cancellationToken.IsCancellationRequested && ex is not OperationCanceledException)
        // ASYNC-ONLY:         throw new OperationCanceledException(ModbusClientErrorMessage.Cancelled, ex, cancellationToken);
        // ASYNC-ONLY: 
        // ASYNC-ONLY:     if (!cancellationToken.IsCancellationRequested && (timeoutCts.IsCancellationRequested || ex.InnerException is TimeoutException))
        // ASYNC-ONLY:         throw new TimeoutException(timeoutMessage, ex);
        // ASYNC-ONLY: 
        // ASYNC-ONLY:     throw;
        // ASYNC-ONLY: }
        catch
        {
            CloseAfterFailure();

            throw;
        }

        if (isExceptionResponse)
            ProcessError(functionCode, (ModbusExceptionCode)frameBuffer.Buffer[2]);

        return frameBuffer.Buffer.AsSpan(1, frameLength - 3);
    }

    #endregion

    #region IDisposable

    private bool _disposedValue;

    /// <inheritdoc />
    protected virtual void Dispose(bool disposing)
    {
        if (!_disposedValue)
        {
            if (disposing)
            {
                Disconnect();
            }

            _disposedValue = true;
        }
    }

    /// <summary>
    /// Diposes the current instance.
    /// </summary>
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    #endregion
}