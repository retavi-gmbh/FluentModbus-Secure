
/* This is automatically translated code. */
 
namespace FluentModbus;

public partial class ModbusTcpClient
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

            // wait for the response: first the MBAP header, then what its length field announces
            // (never more, so that the response cannot exceed the frame buffer)
            var expectedLength = 7;
            frameLength = 0;

            // The read timeout of the stream only limits the wait for the next piece of the
            // response. A peer that sends a byte now and then must not keep the request alive
            // much longer than that, so the same time also limits the whole response.
            var responseTimeout = _networkStream.ReadTimeout;
            var responseWatch = System.Diagnostics.Stopwatch.StartNew();

            timeoutMessage = ModbusClientErrorMessage.ReadTimeout;
            timeoutCts.CancelAfter(responseTimeout);
            
            while (frameLength < expectedLength)
            {
                var partialLength = await _networkStream.ReadAsync(frameBuffer.Buffer, frameLength, expectedLength - frameLength, cancellationToken).ConfigureAwait(false);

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

            // the time was up or the request was cancelled just when the response became complete: the stream is closed already
            timeoutCts.CancelAfter(Timeout.Infinite);
            cancellationToken.ThrowIfCancellationRequested();
            
            if (timeoutCts.IsCancellationRequested)
                throw new TimeoutException(timeoutMessage);
            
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
            ProcessError(functionCode, (ModbusExceptionCode)frameBuffer.Buffer[8]);

        return frameBuffer.Buffer.AsMemory(7, frameLength - 7);
    }    
}