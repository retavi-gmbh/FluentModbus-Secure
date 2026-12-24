using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

[assembly: InternalsVisibleTo("FluentModbus.Tests")]
[assembly: InternalsVisibleTo("FluentModbus.NetStandard20.Tests")]
[assembly: InternalsVisibleTo("FluentModbus.NetStandard21.Tests")]

namespace FluentModbus;

/// Provides data for the registers changed event.
public readonly struct RegistersChangedEventArgs
{
    /// <summary>
    /// The unit identifier for the registers that have changed.
    /// </summary>
    public byte UnitIdentifier { get; init; }

    /// <summary>
    /// A list of registers that have changed.
    /// </summary>
    public int[] Registers { get; init; }
}

/// <summary>
/// Provides data for the coils changed event.
/// </summary>
public readonly struct CoilsChangedEventArgs
{
    /// <summary>
    /// The unit identifier for the coils that have changed.
    /// </summary>
    public byte UnitIdentifier { get; init; }

    /// <summary>
    /// A list of coils that have changed.
    /// </summary>
    public int[] Coils { get; init; }
}

/// <summary>
/// Provides data for the request validator.
/// </summary>
public readonly struct RequestValidatorArgs
{
    /// <summary>
    /// The unit identifier for the request.
    /// </summary>
    public byte UnitIdentifier { get; init; }
    
    /// <summary>
    /// Modbus function code.
    /// </summary>
    public ModbusFunctionCode FunctionCode { get; init; }
    
    /// <summary>
    /// Address of the first register or coil to read or write.
    /// </summary>
    public ushort Address { get; init; }
    
    /// <summary>
    /// Quantity of registers or coils to read or write.
    /// </summary>
    public ushort QuantityOfRegisters { get; init; }
    
    /// <summary>
    /// DisplayName of the connection that is requesting the data.
    /// </summary>
    public string ConnectionName { get; init; }

    /// <summary>
    /// Whether the checked range is read or written. A read/write multiple registers request
    /// (function code 23) is validated twice with the same function code: once for the range it
    /// reads and once for the range it writes.
    /// </summary>
    public ModbusAccessType AccessType { get; init; }

    /// <summary>
    /// The role from the client certificate of a Modbus/TCP Security connection, or
    /// <see langword="null"/> if the certificate carries no role or the connection is not secured.
    /// </summary>
    public string? Role { get; init; }

    /// <summary>
    /// The client certificate of a Modbus/TCP Security connection, or <see langword="null"/> if
    /// the client presented none or the connection is not secured. The certificate belongs to the
    /// connection and must not be disposed or kept beyond the call.
    /// </summary>
    public System.Security.Cryptography.X509Certificates.X509Certificate2? ClientCertificate { get; init; }

    /// <summary>
    /// Whether the request arrived over a Modbus/TCP Security (TLS) connection.
    /// </summary>
    public bool IsSecureConnection { get; init; }
}

/// <summary>
/// The kind of access a request needs to a range of registers or coils.
/// </summary>
public enum ModbusAccessType
{
    /// <summary>The range is read.</summary>
    Read = 0,

    /// <summary>The range is written.</summary>
    Write = 1
}

/// <summary>
/// Base class for a Modbus server.
/// </summary>
public abstract class ModbusServer : IDisposable
{
    #region Events

    /// <summary>
    /// Occurs after one or more registers changed.
    /// </summary>
    public event EventHandler<RegistersChangedEventArgs>? RegistersChanged;

    /// <summary>
    /// Occurs after one or more coils changed.
    /// </summary>
    public event EventHandler<CoilsChangedEventArgs>? CoilsChanged;

    #endregion

    #region Fields


    private readonly Dictionary<byte, byte[]> _inputRegisterBufferMap = new();
    private readonly Dictionary<byte, byte[]> _holdingRegisterBufferMap = new();
    private readonly Dictionary<byte, byte[]> _coilBufferMap = new();
    private readonly Dictionary<byte, byte[]> _discreteInputBufferMap = new();

    private readonly int _inputRegisterSize;
    private readonly int _holdingRegisterSize;
    private readonly int _coilSize;
    private readonly int _discreteInputSize;

    private readonly List<byte> _unitIdentifiers = new();

    #endregion

    #region Constructors

    /// <summary>
    /// Initializes a new instance of the <see cref="ModbusServer"/> that does not log.
    /// </summary>
    /// <param name="isAsynchronous">A boolean which indicates if the server responds to client requests asynchronously (immediately) or synchronously (regularly at fixed events).</param>
    protected ModbusServer(bool isAsynchronous) : this(isAsynchronous, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance)
    {
        //
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="ModbusServer"/>.
    /// </summary>
    /// <param name="isAsynchronous">A boolean which indicates if the server responds to client requests asynchronously (immediately) or synchronously (regularly at fixed events).</param>
    /// <param name="logger">The logger to use.</param>
    protected ModbusServer(bool isAsynchronous, ILogger logger)
    {
        Lock = this;
        IsAsynchronous = isAsynchronous;
        Logger = logger is GuardedLogger ? logger : new GuardedLogger(logger);

        MaxInputRegisterAddress = ushort.MaxValue;
        MaxHoldingRegisterAddress = ushort.MaxValue;
        MaxCoilAddress = ushort.MaxValue;
        MaxDiscreteInputAddress = ushort.MaxValue;

        _inputRegisterSize = (MaxInputRegisterAddress + 1) * 2;
        _holdingRegisterSize = (MaxHoldingRegisterAddress + 1) * 2;
        _coilSize = (MaxCoilAddress + 1 + 7) / 8;
        _discreteInputSize = (MaxDiscreteInputAddress + 1 + 7) / 8;

        UnitIdentifiers = _unitIdentifiers.AsReadOnly();
    }

    #endregion

    #region Properties

    /// <summary>
    /// Gets list of identifiers of the currently active units.
    /// </summary>
    public IReadOnlyList<byte> UnitIdentifiers { get; }

    /// <summary>
    /// Gets the lock object. For synchronous operation only.
    /// </summary>
    public object Lock { get; }

    /// <summary>
    /// Gets the operation mode.
    /// </summary>
    public bool IsAsynchronous { get; }

    /// <summary>
    /// Gets the maximum input register address.
    /// </summary>
    public ushort MaxInputRegisterAddress { get; }

    /// <summary>
    /// Gets the maximum holding register address.
    /// </summary>
    public ushort MaxHoldingRegisterAddress { get; }

    /// <summary>
    /// Gets the maximum coil address.
    /// </summary>
    public ushort MaxCoilAddress { get; }

    /// <summary>
    /// Gets the maximum discrete input address.
    /// </summary>
    public ushort MaxDiscreteInputAddress { get; }

    /// <summary>
    /// Gets or sets a method that validates each client request.
    /// </summary>
    public Func<RequestValidatorArgs, ModbusExceptionCode>? RequestValidator { get; set; }

    /// <summary>
    /// Gets or sets whether the events should be raised when register or coil data changes. Default: false.
    /// </summary>
    public bool EnableRaisingEvents { get; set; }

    /// <summary>
    /// Trigger the RegistersChanged or CoilsChanged event even when value has not been updated. Default: false.
    /// </summary>
    public bool AlwaysRaiseChangedEvent { get; set; } = false;

    /// <summary>
    /// Gets the logger. It passes the entries on to the logger the server was created with; an
    /// exception of that logger is swallowed.
    /// </summary>
    protected ILogger Logger { get; }

    internal bool IsSingleZeroUnitMode => UnitIdentifiers.Count == 1 && UnitIdentifiers[0] == 0;

    private protected CancellationTokenSource CTS { get; private set; } = new CancellationTokenSource();

    #endregion

    #region Methods

    /// <summary>
    /// Gets the input register as <see cref="ushort"/> array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the input registers to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<short> GetInputRegisters(byte unitIdentifier = 0)
    {
        return MemoryMarshal.Cast<byte, short>(GetInputRegisterBuffer(unitIdentifier));
    }

    /// <summary>
    /// Gets the input register buffer as type <typeparamref name="T"/>.
    /// </summary>
    /// <typeparam name="T">The type of the returned array.</typeparam>
    /// <param name="unitIdentifier">The unit identifier of the input register buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<T> GetInputRegisterBuffer<T>(byte unitIdentifier = 0) where T : unmanaged
    {
        return MemoryMarshal.Cast<byte, T>(GetInputRegisterBuffer(unitIdentifier));
    }

    /// <summary>
    /// Low level API. Use the generic version for easy access. This method gets the input register buffer as byte array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the input register buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<byte> GetInputRegisterBuffer(byte unitIdentifier = 0)
    {
        return Find(unitIdentifier, _inputRegisterBufferMap);
    }

    /// <summary>
    /// Gets the holding register as <see cref="ushort"/> array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the holding registers to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<short> GetHoldingRegisters(byte unitIdentifier = 0)
    {
        return MemoryMarshal.Cast<byte, short>(GetHoldingRegisterBuffer(unitIdentifier));
    }

    /// <summary>
    /// Gets the holding register buffer as type <typeparamref name="T"/>.
    /// </summary>
    /// <typeparam name="T">The type of the returned array.</typeparam>
    /// <param name="unitIdentifier">The unit identifier of the holding register buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<T> GetHoldingRegisterBuffer<T>(byte unitIdentifier = 0) where T : unmanaged
    {
        return MemoryMarshal.Cast<byte, T>(GetHoldingRegisterBuffer(unitIdentifier));
    }

    /// <summary>
    /// Low level API. Use the generic version for easy access. This method gets the holding register buffer as byte array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the holding register buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<byte> GetHoldingRegisterBuffer(byte unitIdentifier = 0)
    {
        return Find(unitIdentifier, _holdingRegisterBufferMap);
    }

    /// <summary>
    /// Gets the coils as <see cref="byte"/> array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the coils to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<byte> GetCoils(byte unitIdentifier = 0)
    {
        return GetCoilBuffer(unitIdentifier);
    }

    /// <summary>
    /// Gets the coil buffer as type <typeparamref name="T"/>.
    /// </summary>
    /// <typeparam name="T">The type of the returned array.</typeparam>
    /// <param name="unitIdentifier">The unit identifier of the coil buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<T> GetCoilBuffer<T>(byte unitIdentifier = 0) where T : unmanaged
    {
        return MemoryMarshal.Cast<byte, T>(GetCoilBuffer(unitIdentifier));
    }

    /// <summary>
    /// Low level API. Use the generic version for easy access. This method gets the coil buffer as byte array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the coil buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<byte> GetCoilBuffer(byte unitIdentifier = 0)
    {
        return Find(unitIdentifier, _coilBufferMap);
    }

    /// <summary>
    /// Gets the discrete inputs as <see cref="byte"/> array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the discrete inputs to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<byte> GetDiscreteInputs(byte unitIdentifier = 0)
    {
        return GetDiscreteInputBuffer(unitIdentifier);
    }

    /// <summary>
    /// Gets the discrete input buffer as type <typeparamref name="T"/>.
    /// </summary>
    /// <typeparam name="T">The type of the returned array.</typeparam>
    /// <param name="unitIdentifier">The unit identifier of the discrete input buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<T> GetDiscreteInputBuffer<T>(byte unitIdentifier = 0) where T : unmanaged
    {
        return MemoryMarshal.Cast<byte, T>(GetDiscreteInputBuffer(unitIdentifier));
    }

    /// <summary>
    /// Low level API. Use the generic version for easy access. This method gets the discrete input buffer as byte array.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier of the discrete input buffer to return. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public Span<byte> GetDiscreteInputBuffer(byte unitIdentifier = 0)
    {
        return Find(unitIdentifier, _discreteInputBufferMap);
    }

    /// <summary>
    /// Clears all buffer contents.
    /// </summary>
    /// <param name="unitIdentifier">The unit identifier. A value of 0 means that the default unit identifier is used (for single-unit mode only).</param>
    public void ClearBuffers(byte unitIdentifier = 0)
    {
        GetInputRegisterBuffer(unitIdentifier).Clear();
        GetHoldingRegisterBuffer(unitIdentifier).Clear();
        GetCoilBuffer(unitIdentifier).Clear();
        GetDiscreteInputBuffer(unitIdentifier).Clear();
    }

    /// <summary>
    /// Serve all available client requests. For synchronous operation only. The requests are processed before this method returns, on the thread that calls it and under <see cref="Lock"/>; the events of the server are raised on this thread, too. Sending the responses and receiving the next requests happens in the background.
    /// </summary>
    public void Update()
    {
        if (IsAsynchronous || CTS.IsCancellationRequested)
            return;

        // On the thread of the caller and not on another one that is only woken up here: when
        // this method returns, the application sees what the requests have written, and nothing
        // touches the registers behind its back until it calls the method again.
        ProcessRequests();
    }

    /// <summary>
    /// Stops the server operation and cleans up all resources.
    /// </summary>
    public virtual void Stop()
    {
        StopProcessing();
    }

    /// <summary>
    /// Stops the server operation.
    /// </summary>
    protected virtual void StopProcessing()
    {
        // Nothing is waited for here. In synchronous operation the requests are processed by
        // the thread that calls Update(), so there is no task of the server that could still
        // be in the middle of a request - and none that a caller holding 'Lock' could block.
        CTS?.Cancel();
    }

    /// <summary>
    /// Starts the server operation.
    /// </summary>
    protected virtual void StartProcessing()
    {
        // In synchronous operation requests are processed only when the application calls Update().
        CTS = new CancellationTokenSource();
    }

    /// <summary>
    /// Process incoming requests.
    /// </summary>
    protected abstract void ProcessRequests();

    /// <summary>
    /// Dynamically adds a new unit to the server.
    /// </summary>
    /// <param name="unitIdentifer">The identifier of the unit to add.</param>
    public void AddUnit(byte unitIdentifer)
    {
        // there are some or more unit identifiers - check if the operation is allowed
        if (_unitIdentifiers.Any())
        {
            if (unitIdentifer == 0)
            {
                // we are not in single zero unit mode
                if (!_unitIdentifiers.Contains(0))
                    throw new ArgumentException("Zero unit identifier can only be added in single zero unit identifier mode.");
            }

            else
            {
                // we are in single zero unit mode -> remove zero unit identifier to leave that mode
                if (_unitIdentifiers.Contains(0))
                    RemoveUnit(0);
            }
        }

        if (!_unitIdentifiers.Contains(unitIdentifer))
        {
            _unitIdentifiers.Add(unitIdentifer);
            _inputRegisterBufferMap[unitIdentifer] = new byte[_inputRegisterSize];
            _holdingRegisterBufferMap[unitIdentifer] = new byte[_holdingRegisterSize];
            _coilBufferMap[unitIdentifer] = new byte[_coilSize];
            _discreteInputBufferMap[unitIdentifer] = new byte[_discreteInputSize];
        }
    }

    /// <summary>
    /// Dynamically removes an existing unit from the server.
    /// </summary>
    /// <param name="unitIdentifer">The identifier of the unit to remove.</param>
    public void RemoveUnit(byte unitIdentifer)
    {
        if (_unitIdentifiers.Contains(unitIdentifer))
        {
            _inputRegisterBufferMap.Remove(unitIdentifer);
            _holdingRegisterBufferMap.Remove(unitIdentifer);
            _coilBufferMap.Remove(unitIdentifer);
            _discreteInputBufferMap.Remove(unitIdentifer);
            _unitIdentifiers.Remove(unitIdentifer);
        }
    }

    private Span<byte> Find(byte unitIdentifier, Dictionary<byte, byte[]> map)
    {
        if (!map.TryGetValue(unitIdentifier, out var buffer))
            throw new KeyNotFoundException(ErrorMessage.ModbusServer_UnitIdentifierNotFound);

        return buffer;
    }

    internal void LogRequestFailure(Exception exception, string connectionName, byte rawFunctionCode)
    {
        Logger.LogError(exception, "Processing function code {FunctionCode} of connection {ConnectionName} failed", rawFunctionCode, connectionName);
    }

    internal void OnRegistersChanged(byte unitIdentifier, int[] registers)
    {
        RegistersChanged?.Invoke(this, new RegistersChangedEventArgs() 
        { 
            UnitIdentifier = unitIdentifier,
            Registers = registers 
        });
    }

    internal void OnCoilsChanged(byte unitIdentifier, int[] coils)
    {
        CoilsChanged?.Invoke(this, new CoilsChangedEventArgs()
        {
            UnitIdentifier = unitIdentifier,
            Coils = coils
        });
    }

    #endregion

    #region IDisposable Support

    /// <summary>
    /// Disposes the <see cref="ModbusServer"/> and frees all managed and unmanaged resources.
    /// </summary>
    /// <param name="disposing">A value indicating if the finalizer or the dispose method triggered the dispose process.</param>
    protected virtual void Dispose(bool disposing)
    {
        // Stop() and not only StopProcessing(): the listener and the connections of a TCP
        // server (or the serial port of an RTU server) must not outlive the server object.
        // Not only once: a server that was started again after it was disposed of is stopped
        // again. Stopping a server that does not run does nothing.
        if (disposing)
            Stop();
    }

    /// <summary>
    /// Disposes the <see cref="ModbusServer"/> and frees all managed and unmanaged resources.
    /// </summary>
    ~ModbusServer()
    {
        Dispose(false);
    }

    /// <summary>
    /// Disposes the buffers.
    /// </summary>
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    #endregion
}