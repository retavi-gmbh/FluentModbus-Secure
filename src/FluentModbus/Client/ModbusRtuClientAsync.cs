
/* This is automatically translated code. */

namespace FluentModbus;

public partial class ModbusRtuClient
{
    ///<inheritdoc/>
    protected override async Task<Memory<byte>> TransceiveFrameAsync(byte unitIdentifier, ModbusFunctionCode functionCode, Action<ExtendedBinaryWriter> extendFrame, CancellationToken cancellationToken = default)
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
        await WaitForSilenceAsync(cancellationToken).ConfigureAwait(false);

        // What is in the input buffer now was received before this request is sent: a response
        // that came too late, the answer of a device to a broadcast, or noise. An RTU frame has
        // no transaction identifier, so it could not be told from the answer to this request.
        // This comes after the wait, which is time in which such data arrives.
        // (IModbusRtuSerialPort has no such operation, so this is possible for a
        // ModbusRtuSerialPort only.)
        if (_serialPort!.Value.Value is IModbusRtuSerialPortInput serialPortInput)
            serialPortInput.DiscardInBuffer();

        // send request
        await _serialPort!.Value.Value.WriteAsync(_frameBuffer.Buffer, 0, frameLength, cancellationToken).ConfigureAwait(false);

        // special case: broadcast (only for write commands)
        if (unitIdentifier == 0)
        {
            // Nobody answers a broadcast. When the write returns, the frame is not necessarily
            // on the line yet, and the devices need time to process it (turnaround delay).
            StartSilence(GetTransmissionTime(frameLength) + TimeSpan.FromMilliseconds(Math.Max(0, BroadcastTurnaroundDelay)));

            return _frameBuffer.Buffer.AsMemory(0, 0);
        }

        // wait for and process response
        frameLength = 0;

        while (true)
        {
            var partialLength = await _serialPort!.Value.Value.ReadAsync(_frameBuffer.Buffer, frameLength, MaxFrameLength - frameLength, cancellationToken).ConfigureAwait(false);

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

        return _frameBuffer.Buffer.AsMemory(1, frameLength - 3);
    }
}