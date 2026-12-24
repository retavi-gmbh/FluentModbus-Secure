using System.Diagnostics;
using System.Runtime.InteropServices;

namespace FluentModbus;

internal abstract class ModbusRequestHandler : IDisposable
{
    #region Fields

    // How long Dispose() waits for the task that sends and receives. The task ends as soon as
    // the transport is closed; the limit only protects against a transport that never returns.
    private static readonly TimeSpan _taskEndTimeout = TimeSpan.FromSeconds(10);

    private CancellationTokenSource _cts;
    private Task? _task;
    private volatile bool _isReady;

    // whether a request is being processed right now (it may be the thread that asks)
    private volatile bool _isProcessing;

    #endregion

    #region Constructors

    public ModbusRequestHandler(ModbusServer modbusServer, int bufferSize)
    {
        ModbusServer = modbusServer;
        FrameBuffer = new ModbusFrameBuffer(bufferSize);

        LastRequest = Stopwatch.StartNew();

        _cts = new CancellationTokenSource();
        CancellationToken = _cts.Token;
    }

    #endregion

    #region Properties

    public ModbusServer ModbusServer { get; }

    public Stopwatch LastRequest { get; protected set; }

    public int Length { get; protected set; }

    /// <summary>
    /// Synchronous operation only: whether a received request waits to be processed. While this
    /// is <see langword="false"/>, the handler sends a response or receives the next request.
    /// </summary>
    public bool IsReady
    {
        get => _isReady;
        private set => _isReady = value;
    }

    public CancellationToken CancellationToken { get; }

    public abstract string DisplayName { get; }

    protected byte UnitIdentifier { get; set; }

    protected ModbusFrameBuffer FrameBuffer { get; }

    protected abstract bool IsResponseRequired { get; }

    /// <summary>
    /// The buffer index behind the last byte of the request PDU. Processing a request must not
    /// read at or beyond this index: the buffer is reused and holds leftovers of earlier frames.
    /// </summary>
    protected abstract int RequestEnd { get; }

    /// <summary>The certificate role of the client; only secure TCP connections have one.</summary>
    protected virtual string? ClientRole => null;

    /// <summary>The certificate of the client; only secure TCP connections have one.</summary>
    protected virtual System.Security.Cryptography.X509Certificates.X509Certificate2? ClientCertificate => null;

    /// <summary>Whether the connection is secured by TLS.</summary>
    protected virtual bool IsSecureConnection => false;

    /// <summary>Whether the request frame is longer than the protocol allows.</summary>
    protected virtual bool IsRequestOversized => false;

    // Without explicitly added units the server is in "single zero unit" mode: it serves requests
    // for every unit identifier from the one set of buffers that is stored under unit 0.
    private byte BufferUnitIdentifier => ModbusServer.IsSingleZeroUnitMode ? (byte)0 : UnitIdentifier;

    #endregion

    #region Methods

    public void CancelToken()
    {
        _cts.Cancel();
    }

    /// <summary>
    /// Synchronous operation only: processes the request that waits in the buffer and then - on
    /// another thread - sends the response and receives the next request. Called by the server
    /// under its lock. Sending and receiving never happen under that lock: a client that does
    /// not read its responses must not be able to stop the server.
    /// </summary>
    public void ProcessRequestAndContinue()
    {
        if (!IsReady || CancellationToken.IsCancellationRequested)
            return;

        // not ready before anything else: the request must never be processed twice
        IsReady = false;

        int frameLength;

        _isProcessing = true;

        try
        {
            frameLength = ProcessRequest();
        }
        catch (Exception ex)
        {
            OnConnectionFailed(ex);
            return;
        }
        finally
        {
            _isProcessing = false;
        }

        // the application has stopped the server while the request was processed
        if (CancellationToken.IsCancellationRequested)
            return;

        Continue(frameLength);
    }

    /// <summary>
    /// Processes the request in the buffer and writes the response frame into the same buffer.
    /// </summary>
    /// <returns>The length of the response frame, or zero if no response is to be sent.</returns>
    protected virtual int ProcessRequest()
    {
        return ProcessRequestForUnit();
    }

    /// <summary>
    /// Processes the request in the buffer for the unit <see cref="UnitIdentifier"/> names.
    /// </summary>
    /// <returns>The length of the response frame, or zero if no response is to be sent.</returns>
    protected int ProcessRequestForUnit()
    {
        int frameLength;
        Action processingMethod;

        if (!IsResponseRequired || Length <= 0)
        {
            Length = 0;
            return 0;
        }

        var rawFunctionCode = FrameBuffer.Reader.ReadByte();                                              // 07     Function Code

        FrameBuffer.Writer.Seek(0, SeekOrigin.Begin);

        bool isAuthorized;
        var authorizationFailed = false;

        try
        {
            isAuthorized = IsRequestAuthorized(rawFunctionCode);
        }
        catch (Exception ex)
        {
            // A failing authorization callback must neither grant access nor stop the server.
            ModbusServer.LogRequestFailure(ex, DisplayName, rawFunctionCode);
            isAuthorized = false;
            authorizationFailed = true;
        }

        if (authorizationFailed)
        {
            processingMethod = () => WriteExceptionResponse(rawFunctionCode, ModbusExceptionCode.ServerDeviceFailure);
        }
        else if (!isAuthorized)
        {
            // Modbus/TCP Security: the client's certificate role is not permitted to invoke this
            // function code. The spec mandates returning exception code 0x01 (Illegal Function).
            processingMethod = () => WriteExceptionResponse(rawFunctionCode, ModbusExceptionCode.IllegalFunction);
        }
        else if (IsRequestOversized || !IsRequestLengthValid(rawFunctionCode))
        {
            // The request is shorter or longer than its function code requires. Processing it
            // would read leftovers of earlier frames from the buffer.
            processingMethod = () => WriteExceptionResponse(rawFunctionCode, ModbusExceptionCode.IllegalDataValue);
        }
        else if (Enum.IsDefined(typeof(ModbusFunctionCode), rawFunctionCode))
        {
            var functionCode = (ModbusFunctionCode)rawFunctionCode;

            try
            {
                processingMethod = functionCode switch
                {
                    ModbusFunctionCode.ReadHoldingRegisters => ProcessReadHoldingRegisters,
                    ModbusFunctionCode.WriteMultipleRegisters => ProcessWriteMultipleRegisters,
                    ModbusFunctionCode.ReadCoils => ProcessReadCoils,
                    ModbusFunctionCode.ReadDiscreteInputs => ProcessReadDiscreteInputs,
                    ModbusFunctionCode.ReadInputRegisters => ProcessReadInputRegisters,
                    ModbusFunctionCode.WriteSingleCoil => ProcessWriteSingleCoil,
                    ModbusFunctionCode.WriteSingleRegister => ProcessWriteSingleRegister,
                    //ModbusFunctionCode.ReadExceptionStatus
                    ModbusFunctionCode.WriteMultipleCoils => ProcessWriteMultipleCoils,
                    //ModbusFunctionCode.ReadFileRecord
                    //ModbusFunctionCode.WriteFileRecord
                    //ModbusFunctionCode.MaskWriteRegister
                    ModbusFunctionCode.ReadWriteMultipleRegisters => ProcessReadWriteMultipleRegisters,
                    //ModbusFunctionCode.ReadFifoQueue
                    //ModbusFunctionCode.Error
                    _ => () => WriteExceptionResponse(rawFunctionCode, ModbusExceptionCode.IllegalFunction)
                };
            }
            catch (Exception)
            {
                processingMethod = () => WriteExceptionResponse(rawFunctionCode, ModbusExceptionCode.ServerDeviceFailure);
            }
        }
        else
        {
            processingMethod = () => WriteExceptionResponse(rawFunctionCode, ModbusExceptionCode.IllegalFunction);
        }

        processingMethod = GuardProcessing(processingMethod, rawFunctionCode);

        // if incoming frames shall be processed asynchronously, access to memory must be orchestrated
        if (ModbusServer.IsAsynchronous)
        {
            lock (ModbusServer.Lock)
            {
                frameLength = WriteFrame(processingMethod);
            }
        }
        else
        {
            frameLength = WriteFrame(processingMethod);
        }

        // the request has been consumed
        Length = 0;

        return frameLength;
    }

    /// <summary>
    /// Receives data until a complete request frame has arrived.
    /// </summary>
    /// <returns><see langword="true"/> if the request is addressed to this server; <see langword="false"/> if there is nothing to process yet (for example a frame for another unit) and receiving should go on.</returns>
    protected abstract Task<bool> TryReceiveRequestAsync();

    /// <summary>
    /// Sends the response frame in the buffer. Must not block a thread while the peer does not
    /// accept the data, and must end with an exception if it does not accept it in time.
    /// </summary>
    protected abstract Task SendResponseAsync(int frameLength);

    /// <summary>
    /// Whether an exception while sending a response ends the connection. A serial line has only
    /// this one connection, so there a failed response is logged and receiving goes on.
    /// </summary>
    protected virtual bool IsSendFailureFatal => true;

    /// <summary>Called when a response could not be sent and the connection stays open.</summary>
    protected virtual void OnSendFailed(Exception exception)
    {
    }

    /// <summary>Called once when the connection cannot be used anymore.</summary>
    protected virtual void OnConnectionFailed(Exception exception)
    {
        CancelToken();
    }

    /// <summary>
    /// Determines whether the current connection is allowed to invoke the given function code.
    /// The default implementation always returns <see langword="true"/>. Secure Modbus TCP
    /// connections override this to enforce certificate-role-based authorization.
    /// </summary>
    protected virtual bool IsRequestAuthorized(byte rawFunctionCode) => true;

    /// <summary>
    /// Checks that the request PDU has exactly the length its function code requires. The
    /// position of the reader is unchanged afterwards.
    /// </summary>
    private bool IsRequestLengthValid(byte rawFunctionCode)
    {
        // number of bytes behind the function code
        var position = (int)FrameBuffer.Reader.BaseStream.Position;
        var available = RequestEnd - position;

        if (available < 0)
            return false;

        int required;

        switch ((ModbusFunctionCode)rawFunctionCode)
        {
            case ModbusFunctionCode.ReadCoils:
            case ModbusFunctionCode.ReadDiscreteInputs:
            case ModbusFunctionCode.ReadHoldingRegisters:
            case ModbusFunctionCode.ReadInputRegisters:
            case ModbusFunctionCode.WriteSingleCoil:
            case ModbusFunctionCode.WriteSingleRegister:
                required = 4;
                break;

            // address (2), quantity (2), byte count (1), data
            case ModbusFunctionCode.WriteMultipleCoils:
            case ModbusFunctionCode.WriteMultipleRegisters:
                if (available < 5)
                    return false;

                required = 5 + FrameBuffer.Buffer[position + 4];
                break;

            // read address (2), read quantity (2), write address (2), write quantity (2), byte count (1), data
            case ModbusFunctionCode.ReadWriteMultipleRegisters:
                if (available < 9)
                    return false;

                required = 9 + FrameBuffer.Buffer[position + 8];
                break;

            // unsupported function codes are answered with "illegal function" later
            default:
                return true;
        }

        return available == required;
    }

    /// <summary>
    /// Wraps the processing of a request so that an exception (for example from the request
    /// validator or from an event handler of the application) is answered with "server device
    /// failure" instead of ending the connection or, in synchronous mode, the whole server.
    /// </summary>
    private Action GuardProcessing(Action processingMethod, byte rawFunctionCode)
    {
        return () =>
        {
            var responseStart = FrameBuffer.Writer.BaseStream.Position;

            try
            {
                processingMethod();
            }
            catch (Exception ex)
            {
                ModbusServer.LogRequestFailure(ex, DisplayName, rawFunctionCode);

                // discard a partially written response
                FrameBuffer.Writer.Seek((int)responseStart, SeekOrigin.Begin);
                WriteExceptionResponse(rawFunctionCode, ModbusExceptionCode.ServerDeviceFailure);
            }
        };
    }

    protected void Start()
    {
        if (ModbusServer.IsAsynchronous)
        {
            // receive, process and respond in a loop
            _task = Task.Run(async () =>
            {
                var frameLength = 0;

                try
                {
                    while (true)
                    {
                        await SendAndReceiveAsync(frameLength).ConfigureAwait(false);

                        _isProcessing = true;

                        try
                        {
                            frameLength = ProcessRequest();
                        }
                        finally
                        {
                            _isProcessing = false;
                        }

                        // the application has stopped the server while the request was processed
                        CancellationToken.ThrowIfCancellationRequested();
                    }
                }
                catch (Exception ex)
                {
                    OnConnectionFailed(ex);
                }
            });
        }
        else
        {
            // receive the first request; it is processed when the application calls Update()
            Continue(frameLength: 0);
        }
    }

    // Synchronous operation: sends the response and receives the next request on another thread.
    private void Continue(int frameLength)
    {
        _task = Task.Run(async () =>
        {
            try
            {
                await SendAndReceiveAsync(frameLength).ConfigureAwait(false);
                IsReady = true;
            }
            catch (Exception ex)
            {
                OnConnectionFailed(ex);
            }
        });
    }

    // Sends the response (if there is one) and receives until a request for this server is there.
    private async Task SendAndReceiveAsync(int frameLength)
    {
        if (frameLength > 0)
        {
            try
            {
                await SendResponseAsync(frameLength).ConfigureAwait(false);
            }
            catch (Exception ex) when (!IsSendFailureFatal && !CancellationToken.IsCancellationRequested)
            {
                OnSendFailed(ex);
            }
        }

        while (true)
        {
            CancellationToken.ThrowIfCancellationRequested();

            if (await TryReceiveRequestAsync().ConfigureAwait(false))
                return;
        }
    }

    protected abstract int WriteFrame(Action extendFrame);

    private void WriteExceptionResponse(ModbusFunctionCode functionCode, ModbusExceptionCode exceptionCode)
    {
        WriteExceptionResponse((byte)functionCode, exceptionCode);
    }

    private void WriteExceptionResponse(byte rawFunctionCode, ModbusExceptionCode exceptionCode)
    {
        // The error flag is the highest bit. For a function code that already has it set (which
        // no request may use) the sum would overflow and name another function code.
        FrameBuffer.Writer.Write((byte)(rawFunctionCode | (byte)ModbusFunctionCode.Error));
        FrameBuffer.Writer.Write((byte)exceptionCode);
    }

    // In the order of the specification (state diagrams of the function codes): the quantity
    // (exception 03), then the range of addresses (exception 02). The validator of the application
    // comes last and sees only a request that is well formed.
    private bool CheckRegisterBounds(ModbusFunctionCode functionCode, ModbusAccessType accessType, ushort address, ushort maxAddress, ushort quantityOfRegisters, ushort maxQuantityOfRegisters)
    {
        if (quantityOfRegisters <= 0 || quantityOfRegisters > maxQuantityOfRegisters)
        {
            WriteExceptionResponse(functionCode, ModbusExceptionCode.IllegalDataValue);
            return false;
        }

        // 'maxAddress' is the last address that exists, so a request may end right behind it
        if (address + quantityOfRegisters > maxAddress + 1)
        {
            WriteExceptionResponse(functionCode, ModbusExceptionCode.IllegalDataAddress);
            return false;
        }

        if (ModbusServer.RequestValidator is not null)
        {
            var result = ModbusServer.RequestValidator(new RequestValidatorArgs
            {
                UnitIdentifier = UnitIdentifier,
                Address = address,
                QuantityOfRegisters = quantityOfRegisters,
                FunctionCode = functionCode,
                ConnectionName = DisplayName,
                AccessType = accessType,
                Role = ClientRole,
                ClientCertificate = ClientCertificate,
                IsSecureConnection = IsSecureConnection
            });

            if (result > ModbusExceptionCode.OK)
            {
                WriteExceptionResponse(functionCode, result);
                return false;
            }
        }

        return true;
    }

    private void DetectChangedRegisters(int startingAddress, Span<short> oldValues, Span<short> newValues)
    {
        Span<int> changedRegisters = stackalloc int[newValues.Length];

        var length = 0;

        if (ModbusServer.AlwaysRaiseChangedEvent) 
        {
            for (int i = 0; i < newValues.Length; i++)
            {
                changedRegisters[length] = startingAddress + i;
                length++;
            }
        }

        else
        {
            for (int i = 0; i < newValues.Length; i++)
            {
                if (newValues[i] != oldValues[i])
                {
                    changedRegisters[length] = startingAddress + i;
                    length++;
                }
            }
        }

        // a write that changed nothing is no change
        if (length > 0)
            ModbusServer.OnRegistersChanged(BufferUnitIdentifier, changedRegisters[..length].ToArray());
    }

    // class 0
    private void ProcessReadHoldingRegisters()
    {
        var startingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityOfRegisters = FrameBuffer.Reader.ReadUInt16Reverse();

        if (CheckRegisterBounds(ModbusFunctionCode.ReadHoldingRegisters, ModbusAccessType.Read, startingAddress, ModbusServer.MaxHoldingRegisterAddress, quantityOfRegisters, 0x7D))
        {
            FrameBuffer.Writer.Write((byte)ModbusFunctionCode.ReadHoldingRegisters);
            FrameBuffer.Writer.Write((byte)(quantityOfRegisters * 2));
            FrameBuffer.Writer.Write(ModbusServer.GetHoldingRegisterBuffer(BufferUnitIdentifier).Slice(startingAddress * 2, quantityOfRegisters * 2).ToArray());
        }
    }

    private void ProcessWriteMultipleRegisters()
    {
        var startingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityOfRegisters = FrameBuffer.Reader.ReadUInt16Reverse();
        var byteCount = FrameBuffer.Reader.ReadByte();

        // The validator and the bounds check below look at the quantity, the data is taken from
        // the byte count. Both come from the client and must agree, otherwise more registers
        // would be written than were checked.
        if (byteCount != quantityOfRegisters * 2)
        {
            WriteExceptionResponse(ModbusFunctionCode.WriteMultipleRegisters, ModbusExceptionCode.IllegalDataValue);
            return;
        }

        if (CheckRegisterBounds(ModbusFunctionCode.WriteMultipleRegisters, ModbusAccessType.Write, startingAddress, ModbusServer.MaxHoldingRegisterAddress, quantityOfRegisters, 0x7B))
        {
            var holdingRegisters = ModbusServer.GetHoldingRegisters(BufferUnitIdentifier);

            // read once: the application may switch the events on or off at any time
            var raiseEvents = ModbusServer.EnableRaisingEvents;

            var oldValues = raiseEvents
                ? holdingRegisters.Slice(startingAddress, quantityOfRegisters).ToArray()
                : Array.Empty<short>();

            var newValues = MemoryMarshal.Cast<byte, short>(FrameBuffer.Reader.ReadBytes(byteCount).AsSpan());

            newValues.CopyTo(holdingRegisters[startingAddress..]);

            if (raiseEvents)
                DetectChangedRegisters(startingAddress, oldValues, newValues);

            FrameBuffer.Writer.Write((byte)ModbusFunctionCode.WriteMultipleRegisters);

            if (BitConverter.IsLittleEndian)
            {
                FrameBuffer.Writer.WriteReverse(startingAddress);
                FrameBuffer.Writer.WriteReverse(quantityOfRegisters);
            }
            else
            {
                FrameBuffer.Writer.Write(startingAddress);
                FrameBuffer.Writer.Write(quantityOfRegisters);
            }
        }
    }

    // class 1
    private void ProcessReadCoils()
    {
        var startingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityOfCoils = FrameBuffer.Reader.ReadUInt16Reverse();

        if (CheckRegisterBounds(ModbusFunctionCode.ReadCoils, ModbusAccessType.Read, startingAddress, ModbusServer.MaxCoilAddress, quantityOfCoils, 0x7D0))
        {
            var byteCount = (byte)Math.Ceiling((double)quantityOfCoils / 8);

            var coilBuffer = ModbusServer.GetCoilBuffer(BufferUnitIdentifier);
            var targetBuffer = new byte[byteCount];

            for (int i = 0; i < quantityOfCoils; i++)
            {
                var sourceByteIndex = (startingAddress + i) / 8;
                var sourceBitIndex = (startingAddress + i) % 8;

                var targetByteIndex = i / 8;
                var targetBitIndex = i % 8;

                var isSet = (coilBuffer[sourceByteIndex] & (1 << sourceBitIndex)) > 0;

                if (isSet)
                    targetBuffer[targetByteIndex] |= (byte)(1 << targetBitIndex);
            }

            FrameBuffer.Writer.Write((byte)ModbusFunctionCode.ReadCoils);
            FrameBuffer.Writer.Write(byteCount);
            FrameBuffer.Writer.Write(targetBuffer);
        }
    }

    private void ProcessReadDiscreteInputs()
    {
        var startingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityOfInputs = FrameBuffer.Reader.ReadUInt16Reverse();

        if (CheckRegisterBounds(ModbusFunctionCode.ReadDiscreteInputs, ModbusAccessType.Read, startingAddress, ModbusServer.MaxDiscreteInputAddress, quantityOfInputs, 0x7D0))
        {
            var byteCount = (byte)Math.Ceiling((double)quantityOfInputs / 8);

            var discreteInputBuffer = ModbusServer.GetDiscreteInputBuffer(BufferUnitIdentifier);
            var targetBuffer = new byte[byteCount];

            for (int i = 0; i < quantityOfInputs; i++)
            {
                var sourceByteIndex = (startingAddress + i) / 8;
                var sourceBitIndex = (startingAddress + i) % 8;

                var targetByteIndex = i / 8;
                var targetBitIndex = i % 8;

                var isSet = (discreteInputBuffer[sourceByteIndex] & (1 << sourceBitIndex)) > 0;

                if (isSet)
                    targetBuffer[targetByteIndex] |= (byte)(1 << targetBitIndex);
            }

            FrameBuffer.Writer.Write((byte)ModbusFunctionCode.ReadDiscreteInputs);
            FrameBuffer.Writer.Write(byteCount);
            FrameBuffer.Writer.Write(targetBuffer);
        }
    }

    private void ProcessReadInputRegisters()
    {
        var startingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityOfRegisters = FrameBuffer.Reader.ReadUInt16Reverse();

        if (CheckRegisterBounds(ModbusFunctionCode.ReadInputRegisters, ModbusAccessType.Read, startingAddress, ModbusServer.MaxInputRegisterAddress, quantityOfRegisters, 0x7D))
        {
            FrameBuffer.Writer.Write((byte)ModbusFunctionCode.ReadInputRegisters);
            FrameBuffer.Writer.Write((byte)(quantityOfRegisters * 2));
            FrameBuffer.Writer.Write(ModbusServer.GetInputRegisterBuffer(BufferUnitIdentifier).Slice(startingAddress * 2, quantityOfRegisters * 2).ToArray());
        }
    }

    private void ProcessWriteMultipleCoils()
    {
        const int maxQuantityOfOutputs = 0x07B0;

        var startingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityOfOutputs = FrameBuffer.Reader.ReadUInt16Reverse();
        var byteCount = FrameBuffer.Reader.ReadByte();
        var byteCountFromQuantity = (quantityOfOutputs + 7) / 8;

        if (byteCountFromQuantity != byteCount)
        {
            WriteExceptionResponse(ModbusFunctionCode.WriteMultipleCoils, ModbusExceptionCode.IllegalDataValue);
            return;
        }

        if (CheckRegisterBounds(ModbusFunctionCode.WriteMultipleCoils, ModbusAccessType.Write, startingAddress, ModbusServer.MaxCoilAddress, quantityOfOutputs, maxQuantityOfOutputs))
        {
            var newValues = FrameBuffer.Reader.ReadBytes(byteCount);

            // read once: the application may switch the events on or off at any time
            var raiseEvents = ModbusServer.EnableRaisingEvents;

            Span<int> changedOutputs = stackalloc int[0];

            if (raiseEvents)
                changedOutputs = stackalloc int[quantityOfOutputs];

            var changedOutputsLength = 0;

            for (var i = 0; i < quantityOfOutputs; i++)
            {
                byte b = newValues[i / 8];
                int bit = i % 8;
                bool value = (b & (1 << bit)) != 0;

                var hasChanged = WriteCoil(value, (ushort)(startingAddress + i));
                
                if (raiseEvents && (hasChanged || ModbusServer.AlwaysRaiseChangedEvent))
                {
                    changedOutputs[changedOutputsLength] = startingAddress + i;
                    changedOutputsLength++;
                }
            }

            // a write that changed nothing is no change
            if (changedOutputsLength > 0)
                ModbusServer.OnCoilsChanged(BufferUnitIdentifier, changedOutputs[..changedOutputsLength].ToArray());
        }
        else
        {
            // the exception response has already been written
            return;
        }

        FrameBuffer.Writer.Write((byte)ModbusFunctionCode.WriteMultipleCoils);

        if (BitConverter.IsLittleEndian)
        {
            FrameBuffer.Writer.WriteReverse(startingAddress);
            FrameBuffer.Writer.WriteReverse(quantityOfOutputs);
        }
        else
        {
            FrameBuffer.Writer.Write(startingAddress);
            FrameBuffer.Writer.Write(quantityOfOutputs);
        }
    }

    private bool WriteCoil(bool value, ushort outputAddress)
    {
        var bufferByteIndex = outputAddress / 8;
        var bufferBitIndex = outputAddress % 8;

        var coils = ModbusServer.GetCoils(BufferUnitIdentifier);
        var oldValue = coils[bufferByteIndex];
        var newValue = oldValue;

        if (value)
            newValue |= (byte)(1 << bufferBitIndex);

        else
            newValue &= (byte)~(1 << bufferBitIndex);

        coils[bufferByteIndex] = newValue;

        return newValue != oldValue;
    }

    private void ProcessWriteSingleCoil()
    {
        var outputAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var outputValue = FrameBuffer.Reader.ReadUInt16();

        if (CheckRegisterBounds(ModbusFunctionCode.WriteSingleCoil, ModbusAccessType.Write, outputAddress, ModbusServer.MaxCoilAddress, 1, 1))
        {
            if (outputValue != 0x0000 && outputValue != 0x00FF)
            {
                WriteExceptionResponse(ModbusFunctionCode.WriteSingleCoil, ModbusExceptionCode.IllegalDataValue);
            }
            else
            {
                var hasChanged = WriteCoil(outputValue == 0x00FF, outputAddress);

                if (ModbusServer.EnableRaisingEvents && (hasChanged || ModbusServer.AlwaysRaiseChangedEvent))
                    ModbusServer.OnCoilsChanged(BufferUnitIdentifier, [outputAddress]);

                FrameBuffer.Writer.Write((byte)ModbusFunctionCode.WriteSingleCoil);

                if (BitConverter.IsLittleEndian)
                    FrameBuffer.Writer.WriteReverse(outputAddress);
                else
                    FrameBuffer.Writer.Write(outputAddress);

                FrameBuffer.Writer.Write(outputValue);
            }
        }
    }

    private void ProcessWriteSingleRegister()
    {
        var registerAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var registerValue = FrameBuffer.Reader.ReadInt16();

        if (CheckRegisterBounds(ModbusFunctionCode.WriteSingleRegister, ModbusAccessType.Write, registerAddress, ModbusServer.MaxHoldingRegisterAddress, 1, 1))
        {
            var holdingRegisters = ModbusServer.GetHoldingRegisters(BufferUnitIdentifier);
            var oldValue = holdingRegisters[registerAddress];
            var newValue = registerValue;
            holdingRegisters[registerAddress] = newValue;

            if (ModbusServer.EnableRaisingEvents && (newValue != oldValue || ModbusServer.AlwaysRaiseChangedEvent))
                ModbusServer.OnRegistersChanged(BufferUnitIdentifier, [registerAddress]);

            FrameBuffer.Writer.Write((byte)ModbusFunctionCode.WriteSingleRegister);

            if (BitConverter.IsLittleEndian)
                FrameBuffer.Writer.WriteReverse(registerAddress);
            else
                FrameBuffer.Writer.Write(registerAddress);

            FrameBuffer.Writer.Write(registerValue);
        }
    }

    // class 2
    private void ProcessReadWriteMultipleRegisters()
    {
        var readStartingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityToRead = FrameBuffer.Reader.ReadUInt16Reverse();
        var writeStartingAddress = FrameBuffer.Reader.ReadUInt16Reverse();
        var quantityToWrite = FrameBuffer.Reader.ReadUInt16Reverse();
        var writeByteCount = FrameBuffer.Reader.ReadByte();

        // see ProcessWriteMultipleRegisters
        if (writeByteCount != quantityToWrite * 2)
        {
            WriteExceptionResponse(ModbusFunctionCode.ReadWriteMultipleRegisters, ModbusExceptionCode.IllegalDataValue);
            return;
        }

        if (CheckRegisterBounds(ModbusFunctionCode.ReadWriteMultipleRegisters, ModbusAccessType.Read, readStartingAddress, ModbusServer.MaxHoldingRegisterAddress, quantityToRead, 0x7D))
        {
            if (CheckRegisterBounds(ModbusFunctionCode.ReadWriteMultipleRegisters, ModbusAccessType.Write, writeStartingAddress, ModbusServer.MaxHoldingRegisterAddress, quantityToWrite, 0x79))
            {
                var holdingRegisters = ModbusServer.GetHoldingRegisters(BufferUnitIdentifier);

                // write data (write is performed before read according to spec)
                var writeData = MemoryMarshal.Cast<byte, short>(FrameBuffer.Reader.ReadBytes(writeByteCount).AsSpan());

                // read once: the application may switch the events on or off at any time
                var raiseEvents = ModbusServer.EnableRaisingEvents;

                var oldValues = raiseEvents
                    ? holdingRegisters.Slice(writeStartingAddress, quantityToWrite).ToArray()
                    : Array.Empty<short>();

                var newValues = writeData;

                newValues.CopyTo(holdingRegisters[writeStartingAddress..]);

                if (raiseEvents)
                    DetectChangedRegisters(writeStartingAddress, oldValues, newValues);

                // read data
                var readData = MemoryMarshal.AsBytes(holdingRegisters
                    .Slice(readStartingAddress, quantityToRead))
                    .ToArray();

                // write response
                FrameBuffer.Writer.Write((byte)ModbusFunctionCode.ReadWriteMultipleRegisters);
                FrameBuffer.Writer.Write((byte)(quantityToRead * 2));
                FrameBuffer.Writer.Write(readData);
            }
        }
    }

    #endregion

    #region IDisposable Support

    private bool _disposedValue = false;

    protected virtual void Dispose(bool disposing)
    {
        if (!_disposedValue)
        {
            if (disposing)
            {
                CancelToken();

                // The task sends from and receives into the frame buffer. The buffer goes back to
                // the pool only after the task has ended; otherwise a late receive could write
                // into a buffer that already belongs to someone else.
                var hasEnded = true;

                // A caller that holds the lock of the server cannot wait for the task: the task
                // needs that lock to process a request, and the caller may even be the task
                // itself (the application stops the server in one of its events, or between
                // two calls under the lock). The buffer is then left to the garbage collector.
                if (Monitor.IsEntered(ModbusServer.Lock))
                {
                    hasEnded = (_task is null || _task.IsCompleted) && !_isProcessing;
                }
                else
                {
                    // A request is processed under the lock. One that is being processed right
                    // now is completed first; after the cancellation no other one is started.
                    lock (ModbusServer.Lock)
                    {
                        //
                    }

                    try
                    {
                        hasEnded = _task is null || _task.Wait(_taskEndTimeout);
                    }
                    catch (Exception)
                    {
                        // the task has ended with an exception
                    }
                }

                if (hasEnded)
                    FrameBuffer.Dispose();
            }

            _disposedValue = true;
        }
    }

    public void Dispose()
    {
        Dispose(true);
    }

    #endregion
}
