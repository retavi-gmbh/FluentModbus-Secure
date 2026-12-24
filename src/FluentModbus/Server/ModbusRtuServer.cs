using System.IO.Ports;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace FluentModbus;

/// <summary>
/// A Modbus RTU server.
/// </summary>
public class ModbusRtuServer : ModbusServer
{
    #region Fields

    private IModbusRtuSerialPort? _serialPort;

    #endregion

    #region Constructors

    /// <summary>
    /// Creates a Modbus RTU server with support for holding registers (read and write, 16 bit), input registers (read-only, 16 bit), coils (read and write, 1 bit) and discete inputs (read-only, 1 bit).
    /// </summary>
    /// <param name="isAsynchronous">Enables or disables the asynchronous operation, where each client request is processed immediately using a locking mechanism. Use synchronuous operation to avoid locks in the hosting application. See the <see href="https://github.com/Apollo3zehn/FluentModbus">documentation</see> for more details.</param>
    /// <param name="unitIdentifier">The unique Modbus RTU unit identifier (1..247).</param>
    public ModbusRtuServer(byte unitIdentifier, bool isAsynchronous = true) 
        : this(logger: NullLogger.Instance, unitIdentifier, isAsynchronous)
    {
        //
    }

    /// <summary>
    /// Creates a Modbus RTU server with support for holding registers (read and write, 16 bit), input registers (read-only, 16 bit), coils (read and write, 1 bit) and discete inputs (read-only, 1 bit).
    /// </summary>
    /// <param name="logger">The logger to use.</param>
    /// <param name="isAsynchronous">Enables or disables the asynchronous operation, where each client request is processed immediately using a locking mechanism. Use synchronuous operation to avoid locks in the hosting application. See the <see href="https://github.com/Apollo3zehn/FluentModbus">documentation</see> for more details.</param>
    /// <param name="unitIdentifier">The unique Modbus RTU unit identifier (1..247).</param>
    public ModbusRtuServer(ILogger logger, byte unitIdentifier, bool isAsynchronous = true) : base(isAsynchronous, logger)
    {
        AddUnit(unitIdentifier);
    }

    /// <summary>
    /// Creates a multi-unit Modbus RTU server with support for holding registers (read and write, 16 bit), input registers (read-only, 16 bit), coils (read and write, 1 bit) and discete inputs (read-only, 1 bit).
    /// </summary>
    /// <param name="isAsynchronous">Enables or disables the asynchronous operation, where each client request is processed immediately using a locking mechanism. Use synchronuous operation to avoid locks in the hosting application. See the <see href="https://github.com/Apollo3zehn/FluentModbus">documentation</see> for more details.</param>
    /// <param name="unitIdentifiers">The unique Modbus RTU unit identifiers (1..247).</param>
    public ModbusRtuServer(IEnumerable<byte> unitIdentifiers, bool isAsynchronous = true) 
        : this(logger: NullLogger.Instance, unitIdentifiers, isAsynchronous)
    {
        //
    }

    /// <summary>
    /// Creates a multi-unit Modbus RTU server with support for holding registers (read and write, 16 bit), input registers (read-only, 16 bit), coils (read and write, 1 bit) and discete inputs (read-only, 1 bit).
    /// </summary>
    /// <param name="logger">The logger to use.</param>
    /// <param name="isAsynchronous">Enables or disables the asynchronous operation, where each client request is processed immediately using a locking mechanism. Use synchronuous operation to avoid locks in the hosting application. See the <see href="https://github.com/Apollo3zehn/FluentModbus">documentation</see> for more details.</param>
    /// <param name="unitIdentifiers">The unique Modbus RTU unit identifiers (1..247).</param>
    public ModbusRtuServer(ILogger logger, IEnumerable<byte> unitIdentifiers, bool isAsynchronous = true) : base(isAsynchronous, logger)
    {
        foreach (var unitIdentifier in unitIdentifiers)
        {
            AddUnit(unitIdentifier);
        }
    }

    #endregion

    #region Properties

    /// <summary>
    /// Gets the connection status of the underlying serial port.
    /// </summary>
    public bool IsConnected
    {
        get
        {
            return 
                _serialPort is not null && 
                _serialPort.IsOpen;
        }
    }

    /// <summary>
    /// Gets or sets the serial baud rate. Default is 9600.
    /// </summary>
    public int BaudRate { get; set; } = 9600;

    /// <summary>
    /// Gets or sets the handshaking protocol for serial port transmission of data. Default is Handshake.None.
    /// </summary>
    public Handshake Handshake { get; set; } = Handshake.None;

    /// <summary>
    /// Gets or sets the parity-checking protocol. Default is Parity.Even.
    /// </summary>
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

    internal ModbusRtuRequestHandler? RequestHandler { get; private set; }

    #endregion

    #region Methods

    /// <summary>
    /// Starts the server. It will listen on the provided <paramref name="port"/>.
    /// </summary>
    /// <param name="port">The COM port to be used, e.g. COM1.</param>
    public void Start(string port)
    {
        IModbusRtuSerialPort serialPort = new ModbusRtuSerialPort(new SerialPort(port)
        {
            BaudRate = BaudRate,
            Handshake = Handshake,
            Parity = Parity,
            StopBits = StopBits,
            ReadTimeout = ReadTimeout,
            WriteTimeout = WriteTimeout
        });

        _serialPort = serialPort;

        Start(serialPort);
    }

    /// <summary>
    /// Starts the server. It will communicate using the provided <paramref name="serialPort"/>.
    /// </summary>
    /// <param name="serialPort">The serial port to be used.</param>
    public void Start(IModbusRtuSerialPort serialPort)
    {
        /* According to the spec (https://www.modbus.org/docs/Modbus_over_serial_line_V1_02.pdf), 
            * section 2.5.1 RTU Transmission Mode: "... the use of no parity requires 2 stop bits."
            * Remove this check to improve compatibility (#56).
            */

        //if (Parity == Parity.None && StopBits != StopBits.Two)
        //    throw new InvalidOperationException(ErrorMessage.Modbus_NoParityRequiresTwoStopBits);

        // ends the previous start: its handler must not go on answering on the previous port
        base.StopProcessing();
        DisposeRequestHandler();

        _serialPort = serialPort;

        base.StartProcessing();

        // The token and the handler of this start. 'CTS' and 'RequestHandler' are replaced when
        // the server is started again.
        var token = CTS.Token;
        var requestHandler = new ModbusRtuRequestHandler(serialPort, this, Logger);

        lock (Lock)
            RequestHandler = requestHandler;

        // A handler that has failed (the serial port is gone) ends this start.
        /* https://stackoverflow.com/questions/2782802/can-net-task-instances-go-out-of-scope-during-run */
        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                if (requestHandler.CancellationToken.IsCancellationRequested)
                {
                    lock (Lock)
                    {
                        // only if the server has not been started again in the meantime
                        if (ReferenceEquals(RequestHandler, requestHandler))
                            StopProcessing();
                    }

                    return;
                }

                try { await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        });
    }

    private void DisposeRequestHandler()
    {
        ModbusRtuRequestHandler? requestHandler;

        lock (Lock)
        {
            requestHandler = RequestHandler;
            RequestHandler = null;
        }

        // outside the lock: Dispose() waits for the task of the handler
        requestHandler?.Dispose();
    }

    /// <summary>
    /// Stops the server and closes the underlying serial port.
    /// </summary>
    public override void Stop()
    {
        base.StopProcessing();

        DisposeRequestHandler();
    }
    /// <summary>
    /// Dynamically adds a new unit to the server.
    /// </summary>
    /// <param name="unitIdentifier">The identifier of the unit to add.</param>
    public new void AddUnit(byte unitIdentifier)
    {
        if (0 < unitIdentifier && unitIdentifier <= 247)
                base.AddUnit(unitIdentifier);

        else
            throw new ArgumentException(ErrorMessage.ModbusServer_InvalidUnitIdentifier);
    }

    ///<inheritdoc/>
    protected override void ProcessRequests()
    {
        lock (Lock)
        {
            // The request is processed here, under the lock. The response is sent and the next
            // request is received on another thread.
            RequestHandler?.ProcessRequestAndContinue();
        }
    }

    #endregion
}