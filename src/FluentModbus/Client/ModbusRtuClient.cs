using System.IO.Ports;

namespace FluentModbus;

/// <summary>
/// A Modbus RTU client.
/// </summary>
public partial class ModbusRtuClient : ModbusClient, IDisposable
{
    #region Field

    // unit identifier, PDU of up to 253 bytes and CRC
    private const int MaxFrameLength = 256;

    // null while the client is not connected
    private (IModbusRtuSerialPort Value, bool IsInternal)? _serialPort;
    private ModbusFrameBuffer _frameBuffer = default!;

    // the earliest time (Stopwatch.GetTimestamp) at which the next frame may be sent
    private long _silenceEnd;

    #endregion

    #region Constructors

    /// <summary>
    /// Creates a new Modbus RTU client for communication with Modbus RTU servers or bridges, routers and gateways for communication with TCP end units.
    /// </summary>
    public ModbusRtuClient()
    {
        //
    }

    #endregion

    #region Properties

    /// <summary>
    /// Gets the connection status of the underlying serial port. It is <see langword="false"/> before the client is connected and after <see cref="Close"/>.
    /// </summary>
    public override bool IsConnected => _serialPort?.Value.IsOpen ?? false;

    /// <summary>
    /// Gets or sets the serial baud rate. Default is 9600. The client also derives the silent interval it keeps between two frames from it (3.5 character times, 1.75 ms above 19200 baud); set it to the baud rate of the line when an externally managed serial port is used, too.
    /// </summary>
    public int BaudRate { get; set; } = 9600;

    /// <summary>
    /// Gets or sets the handshaking protocol for serial port transmission of data. Default is Handshake.None.
    /// </summary>
    public Handshake Handshake { get; set; } = Handshake.None;

    /// <summary>
    /// Gets or sets the parity-checking protocol. Default is Parity.Even.
    /// </summary>
    // Must be even according to the spec (https://www.modbus.org/docs/Modbus_over_serial_line_V1_02.pdf,
    // section 2.5.1 RTU Transmission Mode): "The default parity mode must be even parity."
    public Parity Parity { get; set; } = Parity.Even;

    /// <summary>
    /// Gets or sets the standard number of stopbits per byte. Default is StopBits.One.
    /// </summary>
    public StopBits StopBits { get; set; } = StopBits.One;

    /// <summary>
    /// Gets or sets the read timeout in milliseconds. Default is 1000 ms.
    /// </summary>
    public int ReadTimeout { get; set; } = 1000;

    /// <summary>
    /// Gets or sets the write timeout in milliseconds. Default is 1000 ms.
    /// </summary>
    public int WriteTimeout { get; set; } = 1000;

    /// <summary>
    /// Gets or sets the time in milliseconds that passes after a broadcast (unit identifier 0) before the next request is sent. Nobody answers a broadcast, so the devices get this time to process it ("turnaround delay"; the Modbus over serial line specification names 100 to 200 ms as typical). The time is waited for only when the next request follows earlier. Default is 100 ms.
    /// </summary>
    public int BroadcastTurnaroundDelay { get; set; } = 100;

    #endregion

    #region Methods

    /// <summary>
    /// Connect to the specified <paramref name="port"/> with <see cref="ModbusEndianness.LittleEndian"/> as default byte layout.
    /// </summary>
    /// <param name="port">The COM port to be used, e.g. COM1.</param>
    public void Connect(string port)
    {
        Connect(port, ModbusEndianness.LittleEndian);
    }

    /// <summary>
    /// Connect to the specified <paramref name="port"/>.
    /// </summary>
    /// <param name="port">The COM port to be used, e.g. COM1.</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Connect(string port, ModbusEndianness endianness)
    {
        var serialPort = new ModbusRtuSerialPort(new SerialPort(port)
        {
            BaudRate = BaudRate,
            Handshake = Handshake,
            Parity = Parity,
            StopBits = StopBits,
            ReadTimeout = ReadTimeout,
            WriteTimeout = WriteTimeout
        });

        Initialize(serialPort, isInternal: true, endianness);
    }

    /// <summary>
    /// Initialize the Modbus TCP client with an externally managed <see cref="IModbusRtuSerialPort"/>.
    /// </summary>
    /// <param name="serialPort">The externally managed <see cref="IModbusRtuSerialPort"/>.</param>
    /// <param name="endianness">Specifies the endianness of the data exchanged with the Modbus server.</param>
    public void Initialize(IModbusRtuSerialPort serialPort, ModbusEndianness endianness)
    {
        Initialize(serialPort, isInternal: false, endianness);
    }

    private void Initialize(IModbusRtuSerialPort serialPort, bool isInternal, ModbusEndianness endianness)
    {
        /* According to the spec (https://www.modbus.org/docs/Modbus_over_serial_line_V1_02.pdf), 
            * section 2.5.1 RTU Transmission Mode: "... the use of no parity requires 2 stop bits."
            * Remove this check to improve compatibility (#56).
            */

        //if (Parity == Parity.None && StopBits != StopBits.Two)
        //    throw new InvalidOperationException(ErrorMessage.Modbus_NoParityRequiresTwoStopBits);

        SwapBytes = 
            BitConverter.IsLittleEndian && endianness == ModbusEndianness.BigEndian ||
            !BitConverter.IsLittleEndian && endianness == ModbusEndianness.LittleEndian;

        // end the previous connection
        Close();

        _frameBuffer = new ModbusFrameBuffer(MaxFrameLength);
        _serialPort = (serialPort, isInternal);

        try
        {
            if (!serialPort.IsOpen)
                serialPort.Open();
        }
        catch
        {
            // a port that could not be opened must not be used: the client stays disconnected
            Close();

            throw;
        }
    }

    /// <summary>
    /// Closes the opened COM port and frees all resources.
    /// </summary>
    public void Close()
    {
        if (_serialPort.HasValue && _serialPort.Value.IsInternal)
            _serialPort.Value.Value.Close();

        _serialPort = null;

        _frameBuffer?.Dispose();
    }

    ///<inheritdoc/>
    protected override Span<byte> TransceiveFrame(byte unitIdentifier, ModbusFunctionCode functionCode, Action<ExtendedBinaryWriter> extendFrame)
    {
        // WARNING: IF YOU EDIT THIS METHOD, REFLECT ALL CHANGES ALSO IN TransceiveFrameAsync!

        if (!IsConnected)
            throw new InvalidOperationException(ModbusClientErrorMessage.NotConnected);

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

        _frameBuffer.Writer.Seek(0, SeekOrigin.Begin);
        _frameBuffer.Writer.Write(unitIdentifier);                                      // 00     Unit Identifier
        extendFrame(_frameBuffer.Writer);

        var frameLength = (int)_frameBuffer.Writer.BaseStream.Position;

        // add CRC
        var crc = ModbusUtils.CalculateCRC(_frameBuffer.Buffer.AsMemory()[..frameLength]);
        _frameBuffer.Writer.Write(crc);
        frameLength = (int)_frameBuffer.Writer.BaseStream.Position;

        // Two frames are separated by a silent interval. Without it the devices on the line take
        // the end of the previous frame and this request as one frame and drop both.
        WaitForSilence();

        // What is in the input buffer now was received before this request is sent: a response
        // that came too late, the answer of a device to a broadcast, or noise. An RTU frame has
        // no transaction identifier, so it could not be told from the answer to this request.
        // This comes after the wait, which is time in which such data arrives.
        // (IModbusRtuSerialPort has no such operation, so this is possible for a
        // ModbusRtuSerialPort only.)
        if (_serialPort!.Value.Value is IModbusRtuSerialPortInput serialPortInput)
            serialPortInput.DiscardInBuffer();

        // send request
        _serialPort!.Value.Value.Write(_frameBuffer.Buffer, 0, frameLength);

        // special case: broadcast (only for write commands)
        if (unitIdentifier == 0)
        {
            // Nobody answers a broadcast. When the write returns, the frame is not necessarily
            // on the line yet, and the devices need time to process it (turnaround delay).
            StartSilence(GetTransmissionTime(frameLength) + TimeSpan.FromMilliseconds(Math.Max(0, BroadcastTurnaroundDelay)));

            return _frameBuffer.Buffer.AsSpan(0, 0);
        }

        // wait for and process response
        frameLength = 0;

        while (true)
        {
            var partialLength = _serialPort!.Value.Value.Read(_frameBuffer.Buffer, frameLength, MaxFrameLength - frameLength);

            // A serial port waits until data arrives or its read timeout expires. One that
            // returns without data reports the timeout this way; reading again would wait
            // without an end for a device that does not answer.
            if (partialLength <= 0)
                throw new TimeoutException(ModbusClientErrorMessage.NoResponse);

            frameLength += partialLength;

            // a port that reports more than it was asked for
            if (frameLength > MaxFrameLength)
                throw new ModbusException(ModbusClientErrorMessage.NoValidResponseFrame);

            if (ModbusUtils.DetectResponseFrame(unitIdentifier, _frameBuffer.Buffer.AsMemory()[..frameLength]))
                break;

            // No frame is longer than this. What has been received is not a response, and
            // more data would not turn it into one.
            if (frameLength == MaxFrameLength)
                throw new ModbusException(ModbusClientErrorMessage.NoValidResponseFrame);
        }

        // the response has just ended
        StartSilence(TimeSpan.Zero);

        var rawFunctionCode = _frameBuffer.Buffer[1];                                   // 01     Function Code

        if (rawFunctionCode == (byte)ModbusFunctionCode.Error + (byte)functionCode)
        {
            // unit identifier, function code, exception code and CRC, nothing else
            if (frameLength != 5)
                throw new ModbusException(ModbusClientErrorMessage.InvalidExceptionResponseLength);

            ProcessError(functionCode, (ModbusExceptionCode)_frameBuffer.Buffer[2]);
        }

        else if (rawFunctionCode != (byte)functionCode)
        {
            throw new ModbusException(ErrorMessage.ModbusClient_InvalidResponseFunctionCode);
        }

        return _frameBuffer.Buffer.AsSpan(1, frameLength - 3);
    }

    // A character on the line has 11 bits (start bit, 8 data bits, parity or second stop bit, stop bit).
    private TimeSpan GetTransmissionTime(int byteCount)
    {
        var baudRate = BaudRate;

        return baudRate > 0
            ? TimeSpan.FromSeconds(byteCount * 11.0 / baudRate)
            : TimeSpan.Zero;
    }

    // The silent interval between two frames is 3.5 character times; above 19200 baud the
    // specification fixes it at 1.75 ms (Modbus over serial line V1.02, section 2.5.1.1).
    private TimeSpan GetSilentInterval()
    {
        var baudRate = BaudRate;

        return baudRate > 0 && baudRate <= 19200
            ? TimeSpan.FromSeconds(3.5 * 11 / baudRate)
            : TimeSpan.FromMilliseconds(1.75);
    }

    // The line is busy from now on for 'busyTime' and must be silent for the silent interval after that.
    private void StartSilence(TimeSpan busyTime)
    {
        var silence = busyTime + GetSilentInterval();

        _silenceEnd = System.Diagnostics.Stopwatch.GetTimestamp()
            + (long)(silence.TotalSeconds * System.Diagnostics.Stopwatch.Frequency);
    }

    private TimeSpan GetRemainingSilence()
    {
        var remaining = _silenceEnd - System.Diagnostics.Stopwatch.GetTimestamp();

        return remaining > 0
            ? TimeSpan.FromSeconds((double)remaining / System.Diagnostics.Stopwatch.Frequency)
            : TimeSpan.Zero;
    }

    // The timer of the operating system is too coarse for the last milliseconds (up to 16 ms on
    // Windows): they are waited for in a loop that gives the processor away in between.
    private static readonly TimeSpan _coarseWaitLimit = TimeSpan.FromMilliseconds(20);

    private void WaitForSilence()
    {
        var remaining = GetRemainingSilence();

        if (remaining > _coarseWaitLimit)
            Thread.Sleep(remaining - _coarseWaitLimit);

        while (GetRemainingSilence() > TimeSpan.Zero)
            Thread.Yield();
    }

    private async Task WaitForSilenceAsync(CancellationToken cancellationToken)
    {
        var remaining = GetRemainingSilence();

        if (remaining > _coarseWaitLimit)
            await Task.Delay(remaining - _coarseWaitLimit, cancellationToken).ConfigureAwait(false);

        while (GetRemainingSilence() > TimeSpan.Zero)
            Thread.Yield();
    }

    #endregion

    #region IDisposable

    /// <inheritdoc />
    protected virtual void Dispose(bool disposing)
    {
        // Not only once: an instance that was connected again after it was disposed of holds a
        // connection again. Ending a connection that is not there does nothing.
        if (disposing)
            Close();
    }

    /// <summary>
    /// Disposes the current instance.
    /// </summary>
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    #endregion
}