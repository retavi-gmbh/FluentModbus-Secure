
/* This is automatically translated code. */
 
namespace FluentModbus;

public partial class ModbusRtuOverTcpClient
{
    ///<inheritdoc/>
    protected override async Task<Memory<byte>> TransceiveFrameAsync(byte unitIdentifier, ModbusFunctionCode functionCode, Action<ExtendedBinaryWriter> extendFrame, CancellationToken cancellationToken = default)
    {
        // WARNING: IF YOU EDIT THIS METHOD, REFLECT ALL CHANGES ALSO IN TransceiveFrameAsync!

        if (!IsConnected)
            throw new InvalidOperationException(ModbusClientErrorMessage.NotConnected);

        cancellationToken.ThrowIfCancellationRequested();
        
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

        // The asynchronous operations of the stream do not observe its timeouts. This is why
        // the stream is closed when the time is up or when the caller cancels the request.
        // https://stackoverflow.com/a/62162138
        // https://github.com/Apollo3zehn/FluentModbus/blob/181586d88cbbef3b2b3e6ace7b29099e04b30627/src/FluentModbus/ModbusRtuSerialPort.cs#L54
        var timeoutMessage = ModbusClientErrorMessage.WriteTimeout;
        
        using var timeoutCts = new CancellationTokenSource();
        using var timeoutRegistration = timeoutCts.Token.Register(_networkStream.Close);
        using var cancellationRegistration = cancellationToken.Register(timeoutCts.Cancel);
        
        // From the first byte sent until a complete and matching response has been received, a
        // failure leaves the stream in an unknown state: a response that arrives late or was read
        // in part would be taken as the answer to the next request. This is why every failure in
        // here closes the connection. A Modbus exception response is not such a failure.
        try
        {
            // send request
            timeoutCts.CancelAfter(_networkStream.WriteTimeout);
            await _networkStream.WriteAsync(frameBuffer.Buffer, 0, frameLength, cancellationToken).ConfigureAwait(false);

            // special case: broadcast (only for write commands)
            if (unitIdentifier == 0)
                return _frameBuffer.Buffer.AsMemory(0, 0);

            // wait for and process response
            frameLength = 0;

            // The read timeout of the stream only limits the wait for the next piece of the
            // response. A peer that sends a byte now and then must not keep the request alive
            // much longer than that, so the same time also limits the whole response.
            var responseTimeout = _networkStream.ReadTimeout;
            var responseWatch = System.Diagnostics.Stopwatch.StartNew();

            timeoutMessage = ModbusClientErrorMessage.ReadTimeout;
            timeoutCts.CancelAfter(responseTimeout);
            
            while (true)
            {
                var partialLength = await _networkStream.ReadAsync(frameBuffer.Buffer, frameLength, MaxFrameLength - frameLength, cancellationToken).ConfigureAwait(false);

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

            // the time was up or the request was cancelled just when the response became complete: the stream is closed already
            timeoutCts.CancelAfter(Timeout.Infinite);
            cancellationToken.ThrowIfCancellationRequested();
            
            if (timeoutCts.IsCancellationRequested)
                throw new TimeoutException(timeoutMessage);
            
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
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            CloseAfterFailure();
        
            // A pending operation ends because the stream is closed under it. The exception
            // then tells less than the reason for which the stream was closed.
            if (cancellationToken.IsCancellationRequested && ex is not OperationCanceledException)
                throw new OperationCanceledException(ModbusClientErrorMessage.Cancelled, ex, cancellationToken);
        
            if (!cancellationToken.IsCancellationRequested && (timeoutCts.IsCancellationRequested || ex.InnerException is TimeoutException))
                throw new TimeoutException(timeoutMessage, ex);
        
            throw;
        }
        catch
        {
            CloseAfterFailure();

            throw;
        }

        if (isExceptionResponse)
            ProcessError(functionCode, (ModbusExceptionCode)frameBuffer.Buffer[2]);

        return frameBuffer.Buffer.AsMemory(1, frameLength - 3);
    }    
}