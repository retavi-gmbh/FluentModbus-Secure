using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace FluentModbus;

internal class ModbusRtuRequestHandler : ModbusRequestHandler, IDisposable
{
    #region Fields

    // a read that reports silence sooner than this is followed by a pause
    private static readonly TimeSpan _minimumSilence = TimeSpan.FromMilliseconds(20);

    private IModbusRtuSerialPort _serialPort;

    private readonly ILogger _logger;

    // What the line has delivered and what is not processed yet. It is kept apart from the frame
    // buffer, in which a request is replaced by its response: the next frame may have arrived
    // together with the current one.
    private readonly byte[] _received = new byte[2 * ModbusUtils.MaxRtuFrameLength];
    private int _receivedLength;

    private bool _isBroadcast;

    #endregion

    #region Constructors

    public ModbusRtuRequestHandler(IModbusRtuSerialPort serialPort, ModbusRtuServer rtuServer, ILogger logger) : base(rtuServer, 256)
    {
        _logger = logger;
        _serialPort = serialPort;
        _serialPort.Open();

        base.Start();
    }

    #endregion

    #region Properties

    public override string DisplayName => _serialPort.PortName;

    protected override bool IsResponseRequired => ModbusServer.UnitIdentifiers.Contains(UnitIdentifier);

    // the frame ends with a two-byte CRC
    protected override int RequestEnd => Length - 2;

    #endregion

    #region Methods

    // The serial line is the only connection of this server. A response that could not be
    // written (for example a write timeout) must not end it.
    protected override bool IsSendFailureFatal => false;

    protected override void OnSendFailed(Exception exception)
    {
        _logger.LogDebug(exception, "The response could not be sent");
    }

    protected override void OnConnectionFailed(Exception exception)
    {
        var isFailure = !CancellationToken.IsCancellationRequested;

        base.OnConnectionFailed(exception);

        if (!isFailure)
            return;

        // The serial line is the only connection of the server: without it the server serves
        // nobody. That must be visible - in the log and in IsConnected - and the port is
        // released for whoever starts the server again.
        _logger.LogWarning(exception, "The serial port {PortName} failed. The server does not answer any more until it is started again", _serialPort.PortName);

        try { _serialPort.Close(); }
        catch { /* the port is already unusable */ }
    }

    protected override int WriteFrame(Action extendFrame)
    {
        int frameLength;
        ushort crc;

        FrameBuffer.Writer.Seek(0, SeekOrigin.Begin);

        // add unit identifier
        FrameBuffer.Writer.Write(UnitIdentifier);

        // add PDU
        extendFrame();

        // add CRC
        frameLength = unchecked((int)FrameBuffer.Writer.BaseStream.Position);
        crc = ModbusUtils.CalculateCRC(FrameBuffer.Buffer.AsMemory(0, frameLength));
        FrameBuffer.Writer.Write(crc);

        return frameLength + 2;
    }

    protected override Task SendResponseAsync(int frameLength)
    {
        // a serial port has a write timeout of its own
        _serialPort.Write(FrameBuffer.Buffer, 0, frameLength);

        return Task.CompletedTask;
    }

    protected override async Task<bool> TryReceiveRequestAsync()
    {
        Length = 0;
        _isBroadcast = false;

        var isSilent = false;

        while (true)
        {
            // What was received behind the previous frame may already contain the next one.
            var isFound = ModbusUtils.TryFindRequestFrame(_received.AsSpan(0, _receivedLength), out var start, out var length);

            // Silence ends a frame. What has arrived until then and carries a valid CRC is one,
            // also if it is shorter than its function code requires (it is answered with an
            // exception response then).
            if (!isFound && isSilent && ModbusUtils.HasValidCrc(_received.AsSpan(start, _receivedLength - start)))
            {
                isFound = true;
                length = _receivedLength - start;
            }

            if (isFound)
            {
                _received.AsSpan(start, length).CopyTo(FrameBuffer.Buffer);
                RemoveReceived(start + length);

                var unitIdentifier = FrameBuffer.Buffer[0];

                // make sure that the incoming frame is actually addressed to this server
                var isForThisServer = ModbusServer.UnitIdentifiers.Contains(unitIdentifier);

                // A broadcast: every device on the line executes it, and none answers. (A server
                // that has been given a unit 0 of its own treats the frame as one for that unit.)
                _isBroadcast = !isForThisServer && unitIdentifier == 0 && IsBroadcastFunction(FrameBuffer.Buffer[1]);

                // A frame for another device on the bus, or the response of one. This server
                // keeps listening for its own frames.
                if (!isForThisServer && !_isBroadcast)
                    continue;

                FrameBuffer.Reader.BaseStream.Seek(0, SeekOrigin.Begin);

                // read unit identifier
                UnitIdentifier = FrameBuffer.Reader.ReadByte();
                Length = length;
                LastRequest.Restart();

                return true;
            }

            // Silence, and what has arrived until then is no frame: start again.
            if (isSilent)
            {
                _receivedLength = 0;
                return false;
            }

            // these bytes belong to no frame
            RemoveReceived(start);

            // Whenever the serial port has a read timeout set, a TimeoutException might
            // occur which is catched immediately. The reason is that - opposed to the TCP
            // server - the RTU server maintains only a single connection and if that
            // connection is closed, there would be no point in running that server anymore.
            // To avoid that, the connection is kept alive by catching the TimeoutException.
            var watch = Stopwatch.StartNew();
            int count;

            try
            {
                count = await _serialPort.ReadAsync(_received, _receivedLength, _received.Length - _receivedLength, CancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                count = 0;
            }

            // a port that reports more than it was asked for
            if (count > _received.Length - _receivedLength)
                throw new InvalidOperationException("The serial port reported more data than it was asked for.");

            if (count <= 0)
            {
                // Silence on the line (a port may also report it by returning without data). A
                // port that reports it at once, again and again, must not keep a processor busy.
                if (watch.Elapsed < _minimumSilence)
                    await Task.Delay(_minimumSilence, CancellationToken).ConfigureAwait(false);

                // one more look at what has arrived so far
                isSilent = true;
                continue;
            }

            _receivedLength += count;
        }
    }

    private void RemoveReceived(int count)
    {
        if (count <= 0)
            return;

        _received.AsSpan(count, _receivedLength - count).CopyTo(_received);
        _receivedLength -= count;
    }

    // The function codes that write and do not read: only these make sense without a response.
    private static bool IsBroadcastFunction(byte rawFunctionCode)
    {
        switch ((ModbusFunctionCode)rawFunctionCode)
        {
            case ModbusFunctionCode.WriteSingleCoil:
            case ModbusFunctionCode.WriteSingleRegister:
            case ModbusFunctionCode.WriteMultipleCoils:
            case ModbusFunctionCode.WriteMultipleRegisters:
                return true;

            default:
                return false;
        }
    }

    protected override int ProcessRequest()
    {
        if (!_isBroadcast)
            return base.ProcessRequest();

        // The request is executed for every unit of this server. Processing writes the response
        // into the buffer the request is in, so the request is put back before each run.
        var length = Length;
        var request = FrameBuffer.Buffer.AsSpan(0, length).ToArray();

        foreach (var unitIdentifier in ModbusServer.UnitIdentifiers.ToArray())
        {
            request.CopyTo(FrameBuffer.Buffer, 0);

            UnitIdentifier = unitIdentifier;
            Length = length;
            FrameBuffer.Reader.BaseStream.Seek(1, SeekOrigin.Begin);

            ProcessRequestForUnit();
        }

        Length = 0;

        // nobody answers a broadcast
        return 0;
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
                // first: a read that ends because the port is closed is the end of the server, not a failure of the port
                CancelToken();

                _serialPort.Close();
            }

            _disposedValue = true;
        }

        base.Dispose(disposing);
    }

    #endregion
}