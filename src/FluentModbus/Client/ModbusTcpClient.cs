using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace FluentModbus;

/// <summary>
/// A Modbus TCP client.
/// </summary>
public partial class ModbusTcpClient : ModbusClient, IDisposable
{
    #region Fields

    private ushort _transactionIdentifierBase;
    private readonly object _transactionIdentifierLock;

    private (TcpClient Value, bool IsInternal)? _tcpClient;

    // null while the client is not connected
    private Stream _networkStream = default!;
    private ModbusFrameBuffer _frameBuffer = default!;

    #endregion

    #region Constructors

    /// <summary>
    /// Creates a new Modbus TCP client for communication with Modbus TCP servers or bridges, routers and gateways for communication with serial line end units.
    /// </summary>
    public ModbusTcpClient()
    {
        _transactionIdentifierBase = 0;
        _transactionIdentifierLock = new object();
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

    // A server that does not answer must not block the caller forever.
    internal const int DefaultReadWriteTimeout = 5000;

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

    private void Initialize(TcpClient tcpClient, IPEndPoint? remoteEndpoint, ModbusEndianness endianness, Func<NetworkStream, Stream>? secureUpgrade = null)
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

            // The timeouts must be set on the raw network stream. A wrapping SslStream forwards
            // its ReadTimeout/WriteTimeout to this inner stream, so the async transceive loop
            // keeps working transparently for both the secure and the non-secure case.
            if (isInternal)
            {
                networkStream.ReadTimeout = ReadTimeout;
                networkStream.WriteTimeout = WriteTimeout;
            }

            // 'secureUpgrade' performs the TLS handshake (Modbus/TCP Security) and returns the
            // wrapping SslStream. It is null for plain Modbus TCP, in which case the raw stream is used.
            var stream = secureUpgrade is null
                ? networkStream
                : secureUpgrade(networkStream);

            _frameBuffer = new ModbusFrameBuffer(size: 260);
            _networkStream = stream;
        }
        catch
        {
            // A connection that could not be established completely (connect timeout, invalid
            // timeout value, rejected TLS handshake) must not be used: the client stays disconnected.
            Disconnect();

            throw;
        }
    }

    /// <summary>
    /// Disconnect from the end unit.
    /// </summary>
    public void Disconnect()
    {
        var networkStream = _networkStream;
        _networkStream = default!;

        if (_tcpClient.HasValue && _tcpClient.Value.IsInternal)
        {
            // A TLS stream is closed first: that announces the end of the connection to the
            // server (close_notify) and releases the TLS state right away.
            if (networkStream is System.Net.Security.SslStream sslStream)
            {
                try { sslStream.Dispose(); }
                catch { /* the connection is already broken */ }
            }

            _tcpClient.Value.Value.Close();
        }

        _frameBuffer?.Dispose();

        // workaround for https://github.com/Apollo3zehn/FluentModbus/issues/44#issuecomment-747321152
        if (RuntimeInformation.FrameworkDescription.StartsWith(".NET Framework", StringComparison.OrdinalIgnoreCase))
            _tcpClient = null;
    }

    // After a failure in the middle of a transaction nobody knows what the next bytes on the
    // stream belong to: a response that arrives late would be read as the answer to the next
    // request. The connection is therefore closed, also that of an externally managed TcpClient.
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
        writer.Seek(7, SeekOrigin.Begin);
        extendFrame(writer);
        var frameLength = (int)writer.BaseStream.Position;
        var transactionIdentifier = GetTransactionIdentifier();

        writer.Seek(0, SeekOrigin.Begin);

        if (BitConverter.IsLittleEndian)
        {
            writer.WriteReverse(transactionIdentifier);                     // 00-01  Transaction Identifier
            writer.WriteReverse((ushort)0);                                 // 02-03  Protocol Identifier
            writer.WriteReverse((ushort)(frameLength - 6));                 // 04-05  Length
        }

        else
        {
            writer.Write(transactionIdentifier);                            // 00-01  Transaction Identifier
            writer.Write((ushort)0);                                        // 02-03  Protocol Identifier
            writer.Write((ushort)(frameLength - 6));                        // 04-05  Length
        }
        
        writer.Write(unitIdentifier);                                       // 06     Unit Identifier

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

            // wait for the response: first the MBAP header, then what its length field announces
            // (never more, so that the response cannot exceed the frame buffer)
            var expectedLength = 7;
            frameLength = 0;

            // The read timeout of the stream only limits the wait for the next piece of the
            // response. A peer that sends a byte now and then must not keep the request alive
            // much longer than that, so the same time also limits the whole response.
            var responseTimeout = _networkStream.ReadTimeout;
            var responseWatch = System.Diagnostics.Stopwatch.StartNew();

            // ASYNC-ONLY: timeoutMessage = ModbusClientErrorMessage.ReadTimeout;
            // ASYNC-ONLY: timeoutCts.CancelAfter(responseTimeout);
            // ASYNC-ONLY: 
            while (frameLength < expectedLength)
            {
                var partialLength = _networkStream.Read(frameBuffer.Buffer, frameLength, expectedLength - frameLength);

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

                // the MBAP header is complete (this is true only once, because every read adds at least one byte)
                if (frameLength == 7)
                {
                    var header = frameBuffer.Buffer;

                    var responseTransactionIdentifier = (ushort)((header[0] << 8) | header[1]);     // 00-01  Transaction Identifier
                    var protocolIdentifier = (ushort)((header[2] << 8) | header[3]);                // 02-03  Protocol Identifier
                    var bytesFollowing = (header[4] << 8) | header[5];                              // 04-05  Length
                    var responseUnitIdentifier = header[6];                                         // 06     Unit Identifier

                    if (protocolIdentifier != 0)
                        throw new ModbusException(ErrorMessage.ModbusClient_InvalidProtocolIdentifier);

                    // a response to another request, for example one that arrives late
                    if (responseTransactionIdentifier != transactionIdentifier)
                        throw new ModbusException(ModbusClientErrorMessage.InvalidTransactionIdentifier);

                    if (responseUnitIdentifier != unitIdentifier)
                        throw new ModbusException(ModbusClientErrorMessage.InvalidResponseUnitIdentifier);

                    // the unit identifier and a PDU of 1 to 253 bytes follow
                    if (bytesFollowing < 2 || bytesFollowing > 254)
                        throw new ModbusException(ModbusClientErrorMessage.InvalidLengthField);

                    expectedLength = 6 + bytesFollowing;
                }

                if (frameLength < expectedLength && responseTimeout != Timeout.Infinite && responseWatch.ElapsedMilliseconds > responseTimeout)
                    throw new IOException(ModbusClientErrorMessage.ResponseTimeout, new TimeoutException(ModbusClientErrorMessage.ResponseTimeout));
            }

            // ASYNC-ONLY: // the time was up or the request was cancelled just when the response became complete: the stream is closed already
            // ASYNC-ONLY: timeoutCts.CancelAfter(Timeout.Infinite);
            // ASYNC-ONLY: cancellationToken.ThrowIfCancellationRequested();
            // ASYNC-ONLY: 
            // ASYNC-ONLY: if (timeoutCts.IsCancellationRequested)
            // ASYNC-ONLY:     throw new TimeoutException(timeoutMessage);
            // ASYNC-ONLY: 
            var rawFunctionCode = frameBuffer.Buffer[7];                                            // 07     Function Code

            if (rawFunctionCode == (byte)ModbusFunctionCode.Error + (byte)functionCode)
            {
                // the function code and the exception code, nothing else
                if (frameLength != 9)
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
            ProcessError(functionCode, (ModbusExceptionCode)frameBuffer.Buffer[8]);

        return frameBuffer.Buffer.AsSpan(7, frameLength - 7);
    }

    private ushort GetTransactionIdentifier()
    {
        lock (_transactionIdentifierLock)
        {
            return _transactionIdentifierBase++;
        }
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