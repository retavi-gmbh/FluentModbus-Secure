using System.Net;
using System.Net.Sockets;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// Sends hand-built frames to the TCP server. A well-behaved client library never produces most
/// of these frames, which is why they are written as bytes here.
/// </summary>
public class ProtocolHardeningTests : IClassFixture<XUnitFixture>
{
    private sealed class RawConnection : IDisposable
    {
        private readonly TcpClient _client = new();
        private readonly NetworkStream _stream;

        public RawConnection(IPEndPoint endpoint)
        {
            _client.Connect(endpoint);
            _client.NoDelay = true;
            _client.ReceiveTimeout = 3000;
            _stream = _client.GetStream();
        }

        public void Send(params byte[] data) => _stream.Write(data, 0, data.Length);

        /// <summary>Reads exactly <paramref name="count"/> bytes.</summary>
        public byte[] Receive(int count)
        {
            var buffer = new byte[count];
            var received = 0;

            while (received < count)
            {
                var length = _stream.Read(buffer, received, count - received);

                if (length == 0)
                    throw new EndOfStreamException($"The server closed the connection after {received} of {count} bytes.");

                received += length;
            }

            return buffer;
        }

        public byte[] Exchange(int responseLength, params byte[] request)
        {
            Send(request);
            return Receive(responseLength);
        }

        /// <summary>Returns whether the server closes the connection without sending anything.</summary>
        public bool IsClosedByServer()
        {
            try
            {
                return _stream.Read(new byte[16], 0, 16) == 0;
            }
            catch (IOException ex) when (ex.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut })
            {
                return false;
            }
            catch (IOException)
            {
                return true;
            }
        }

        /// <summary>Returns whether the server stays silent for the receive timeout.</summary>
        public bool StaysSilent()
        {
            try
            {
                _stream.Read(new byte[16], 0, 16);
                return false;
            }
            catch (IOException ex) when (ex.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut })
            {
                return true;
            }
        }

        public void Dispose() => _client.Dispose();
    }

    // MBAP header: transaction 0x0001, protocol 0, the given length, unit 0
    private static byte[] FrameWithLength(int length, params byte[] pdu)
        => new byte[] { 0x00, 0x01, 0x00, 0x00, (byte)(length >> 8), (byte)length, 0x00 }.Concat(pdu).ToArray();

    private static byte[] Frame(params byte[] pdu) => FrameWithLength(pdu.Length + 1, pdu);

    private static ModbusTcpServer StartServer(out IPEndPoint endpoint, bool isAsynchronous = true)
    {
        endpoint = EndpointSource.GetNext();

        var server = new ModbusTcpServer(isAsynchronous);
        server.Start(endpoint);

        return server;
    }

    // write protection: only register 0 may be written, one register at a time
    private static ModbusExceptionCode OnlyRegisterZero(RequestValidatorArgs args)
    {
        var isWrite = args.FunctionCode is
            ModbusFunctionCode.WriteSingleRegister or
            ModbusFunctionCode.WriteMultipleRegisters or
            ModbusFunctionCode.ReadWriteMultipleRegisters;

        return isWrite && !(args.Address == 0 && args.QuantityOfRegisters == 1)
            ? ModbusExceptionCode.IllegalDataAddress
            : ModbusExceptionCode.OK;
    }

    [Fact]
    public void Fc16_ByteCountLargerThanQuantity_IsRejected()
    {
        using var server = StartServer(out var endpoint);
        server.RequestValidator = OnlyRegisterZero;

        using var connection = new RawConnection(endpoint);

        // address 0, quantity 1, but byte count 20 with 20 data bytes
        var pdu = new byte[] { 0x10, 0x00, 0x00, 0x00, 0x01, 20 }.Concat(Enumerable.Repeat((byte)0xAB, 20)).ToArray();
        var response = connection.Exchange(9, Frame(pdu));

        Assert.Equal(new byte[] { 0x90, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
        Assert.All(server.GetHoldingRegisters(0)[..12].ToArray(), value => Assert.Equal(0, value));
    }

    [Fact]
    public void Fc16_ByteCountSmallerThanQuantity_IsRejected()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        // quantity 3, but only 2 data bytes
        var response = connection.Exchange(9, Frame(0x10, 0x00, 0x00, 0x00, 0x03, 2, 0x11, 0x22));

        Assert.Equal(new byte[] { 0x90, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
        Assert.Equal(0, server.GetHoldingRegisters(0)[0]);
    }

    [Fact]
    public void Fc23_ByteCountLargerThanQuantity_IsRejected()
    {
        using var server = StartServer(out var endpoint);
        server.RequestValidator = OnlyRegisterZero;

        using var connection = new RawConnection(endpoint);

        // read 0/1, write address 0, quantity 1, but byte count 20
        var pdu = new byte[] { 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 20 }.Concat(Enumerable.Repeat((byte)0xCD, 20)).ToArray();
        var response = connection.Exchange(9, Frame(pdu));

        Assert.Equal(new byte[] { 0x97, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
        Assert.All(server.GetHoldingRegisters(0)[..12].ToArray(), value => Assert.Equal(0, value));
    }

    [Fact]
    public void Fc16_ValidRequest_StillWorks()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        var response = connection.Exchange(12, Frame(0x10, 0x00, 0x05, 0x00, 0x02, 4, 0x11, 0x22, 0x33, 0x44));

        Assert.Equal(new byte[] { 0x10, 0x00, 0x05, 0x00, 0x02 }, response[7..]);
        Assert.Equal(new byte[] { 0x11, 0x22, 0x33, 0x44 }, server.GetHoldingRegisterBuffer(0).Slice(10, 4).ToArray());
    }

    [Fact]
    public void HeaderOnlyFrame_DoesNotReplayThePreviousRequest()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        // a valid FC 6 leaves its bytes in the buffer of the connection
        connection.Exchange(12, Frame(0x06, 0x00, 0x05, 0x12, 0x34));

        lock (server.Lock)
            server.GetHoldingRegisters(0)[5] = 0;

        // header that announces one byte (the unit identifier) and no PDU at all
        connection.Send(0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00);

        Assert.True(connection.IsClosedByServer());
        Assert.Equal(0, server.GetHoldingRegisters(0)[5]);
    }

    [Fact]
    public void TruncatedPdu_IsRejectedAndDoesNotUseOldBufferContent()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        connection.Exchange(12, Frame(0x06, 0x00, 0x05, 0x12, 0x34));

        lock (server.Lock)
            server.GetHoldingRegisters(0)[5] = 0;

        // FC 6 with the address only; the value would be taken from the previous frame
        var response = connection.Exchange(9, Frame(0x06, 0x00, 0x05));

        Assert.Equal(new byte[] { 0x86, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
        Assert.Equal(0, server.GetHoldingRegisters(0)[5]);
    }

    [Fact]
    public void PduWithSurplusBytes_IsRejected()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        var response = connection.Exchange(9, Frame(0x06, 0x00, 0x05, 0x12, 0x34, 0xFF, 0xFF));

        Assert.Equal(new byte[] { 0x86, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
        Assert.Equal(0, server.GetHoldingRegisters(0)[5]);
    }

    [Fact]
    public void Fc16_AnnouncedDataMissing_IsRejected()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        // quantity 2, byte count 4, but only one data byte in the frame
        var response = connection.Exchange(9, Frame(0x10, 0x00, 0x00, 0x00, 0x02, 4, 0x11));

        Assert.Equal(new byte[] { 0x90, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
        Assert.Equal(0, server.GetHoldingRegisters(0)[0]);
    }

    [Fact]
    public void FragmentedFrame_IsReassembled()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        var frame = Frame(0x10, 0x00, 0x05, 0x00, 0x02, 4, 0x11, 0x22, 0x33, 0x44);

        // header, start of the PDU and the rest arrive separately
        connection.Send(frame[..3]);
        Thread.Sleep(150);
        connection.Send(frame[3..9]);
        Thread.Sleep(150);
        connection.Send(frame[9..]);

        var response = connection.Receive(12);

        Assert.Equal(new byte[] { 0x10, 0x00, 0x05, 0x00, 0x02 }, response[7..]);
        Assert.Equal(new byte[] { 0x11, 0x22, 0x33, 0x44 }, server.GetHoldingRegisterBuffer(0).Slice(10, 4).ToArray());
    }

    [Fact]
    public void TwoFramesInOneSegment_AreBothAnswered()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        var first = Frame(0x06, 0x00, 0x05, 0x12, 0x34);
        var second = Frame(0x06, 0x00, 0x06, 0x56, 0x78);
        second[1] = 0x02; // transaction identifier

        connection.Send(first.Concat(second).ToArray());

        var responses = connection.Receive(24);

        Assert.Equal(first, responses[..12]);
        Assert.Equal(second, responses[12..]);
        Assert.Equal(new byte[] { 0x12, 0x34, 0x56, 0x78 }, server.GetHoldingRegisterBuffer(0).Slice(10, 4).ToArray());
    }

    [Theory]
    [InlineData(0)]     // not even the unit identifier
    [InlineData(1)]     // no function code
    [InlineData(267)]   // more than any request can announce
    [InlineData(65535)]
    public void LengthFieldOutOfRange_ClosesTheConnection(int length)
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        connection.Send(FrameWithLength(length, 0x03, 0x00, 0x00, 0x00, 0x01));

        Assert.True(connection.IsClosedByServer());
    }

    [Fact]
    public void FrameLongerThanTheProtocolAllows_IsRejected()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        // FC 16 with 124 registers: one register more than fits into a Modbus frame
        var pdu = new byte[] { 0x10, 0x00, 0x00, 0x00, 124, 248 }.Concat(Enumerable.Repeat((byte)0xAB, 248)).ToArray();
        var response = connection.Exchange(9, Frame(pdu));

        Assert.Equal(new byte[] { 0x90, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
        Assert.Equal(0, server.GetHoldingRegisters(0)[0]);

        // the connection is still usable
        Assert.Equal(11, connection.Exchange(11, Frame(0x03, 0x00, 0x00, 0x00, 0x01)).Length);
    }

    [Fact]
    public void NonZeroProtocolIdentifier_ClosesTheConnection()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        var frame = Frame(0x03, 0x00, 0x00, 0x00, 0x01);
        frame[3] = 0x01;
        connection.Send(frame);

        Assert.True(connection.IsClosedByServer());
    }

    [Fact]
    public void Fc15_OutOfBounds_SendsOnlyTheExceptionResponse()
    {
        using var server = StartServer(out var endpoint);
        server.RequestValidator = _ => ModbusExceptionCode.IllegalDataAddress;

        using var connection = new RawConnection(endpoint);

        connection.Send(Frame(0x0F, 0x00, 0x00, 0x00, 0x08, 1, 0xFF));
        var response = connection.Receive(9);

        Assert.Equal(new byte[] { 0x00, 0x03, 0x00, 0x8F, (byte)ModbusExceptionCode.IllegalDataAddress }, response[4..]);
        Assert.True(connection.StaysSilent());
        Assert.Equal(0, server.GetCoils(0)[0]);
    }

    [Fact]
    public void Fc5_InvalidValue_AnswersWithItsOwnFunctionCode()
    {
        using var server = StartServer(out var endpoint);
        using var connection = new RawConnection(endpoint);

        var response = connection.Exchange(9, Frame(0x05, 0x00, 0x00, 0x12, 0x34));

        Assert.Equal(new byte[] { 0x85, (byte)ModbusExceptionCode.IllegalDataValue }, response[7..]);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(255)]
    public void WithoutExplicitUnits_EveryUnitIdentifierIsServed(byte unit)
    {
        using var server = StartServer(out var endpoint);
        server.GetHoldingRegisterBuffer(0)[20] = 0x12;
        server.GetHoldingRegisterBuffer(0)[21] = 0x67;

        using var connection = new RawConnection(endpoint);

        var request = Frame(0x03, 0x00, 0x0A, 0x00, 0x01);
        request[6] = unit;

        var response = connection.Exchange(11, request);

        // the response carries the unit identifier of the request
        Assert.Equal(new byte[] { unit, 0x03, 0x02, 0x12, 0x67 }, response[6..]);
    }

    [Fact]
    public void WithExplicitUnits_FramesForOtherUnitsAreIgnored()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.AddUnit(3);
        server.Start(endpoint);

        using var connection = new RawConnection(endpoint);

        var other = Frame(0x03, 0x00, 0x00, 0x00, 0x01);
        other[6] = 9;

        var own = Frame(0x03, 0x00, 0x00, 0x00, 0x01);
        own[6] = 3;

        connection.Send(other);
        var response = connection.Exchange(11, own);

        Assert.Equal(3, response[6]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ThrowingValidator_AnswersServerDeviceFailureAndKeepsServing(bool isAsynchronous)
    {
        using var server = StartServer(out var endpoint, isAsynchronous);
        using var pump = StartPump(server);

        var shouldThrow = true;

        server.RequestValidator = _ => shouldThrow
            ? throw new InvalidOperationException("The validator failed.")
            : ModbusExceptionCode.OK;

        using var connection = new RawConnection(endpoint);

        var response = connection.Exchange(9, Frame(0x03, 0x00, 0x00, 0x00, 0x01));
        Assert.Equal(new byte[] { 0x83, (byte)ModbusExceptionCode.ServerDeviceFailure }, response[7..]);

        // the same connection and a new one are still served
        shouldThrow = false;

        Assert.Equal(11, connection.Exchange(11, Frame(0x03, 0x00, 0x00, 0x00, 0x01)).Length);

        using var second = new RawConnection(endpoint);
        Assert.Equal(11, second.Exchange(11, Frame(0x03, 0x00, 0x00, 0x00, 0x01)).Length);

        await Task.CompletedTask;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ThrowingEventHandler_AnswersServerDeviceFailureAndKeepsServing(bool isAsynchronous)
    {
        using var server = StartServer(out var endpoint, isAsynchronous);
        using var pump = StartPump(server);

        server.EnableRaisingEvents = true;
        server.RegistersChanged += (_, _) => throw new InvalidOperationException("The event handler failed.");

        using var connection = new RawConnection(endpoint);

        var response = connection.Exchange(9, Frame(0x06, 0x00, 0x05, 0x12, 0x34));
        Assert.Equal(new byte[] { 0x86, (byte)ModbusExceptionCode.ServerDeviceFailure }, response[7..]);

        Assert.Equal(11, connection.Exchange(11, Frame(0x03, 0x00, 0x00, 0x00, 0x01)).Length);
    }

    [Fact]
    public void SynchronousServer_SurvivesClientThatDisappearsBeforeTheResponse()
    {
        using var server = StartServer(out var endpoint, isAsynchronous: false);

        // the first client sends a request and resets the connection before the server answers
        using (var gone = new TcpClient())
        {
            gone.Connect(endpoint);
            gone.LingerState = new LingerOption(true, 0);
            gone.GetStream().Write(Frame(0x03, 0x00, 0x00, 0x00, 0x7D));
            Thread.Sleep(300);
        }

        Thread.Sleep(300);

        // several updates: the reset shows on the first or the second write
        for (var i = 0; i < 5; i++)
        {
            server.Update();
            Thread.Sleep(50);
        }

        using var pump = StartPump(server);
        using var connection = new RawConnection(endpoint);

        Assert.Equal(11, connection.Exchange(11, Frame(0x03, 0x00, 0x00, 0x00, 0x01)).Length);
    }

    [Fact]
    public void RandomRequests_AreAllAnsweredWithWellFormedFrames()
    {
        using var server = StartServer(out var endpoint);

        server.EnableRaisingEvents = true;
        server.RequestValidator = args => args.Address > 60000 ? ModbusExceptionCode.IllegalDataAddress : ModbusExceptionCode.OK;

        using var connection = new RawConnection(endpoint);

        // a fixed seed keeps a failure reproducible
        var random = new Random(20261223);
        var supported = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0F, 0x10, 0x17 };

        for (var i = 0; i < 3000; i++)
        {
            // mostly supported function codes, so that the processing code is reached
            var pdu = new byte[1 + random.Next(0, 40)];
            random.NextBytes(pdu);
            pdu[0] = random.Next(4) == 0 ? (byte)random.Next(1, 0x7F) : supported[random.Next(supported.Length)];

            // often small addresses and quantities, so that requests pass the bounds check
            for (var j = 1; j < pdu.Length && j < 10; j += 2)
            {
                if (random.Next(2) == 0)
                    pdu[j] = 0;
            }

            var request = Frame(pdu);
            request[0] = (byte)(i >> 8);
            request[1] = (byte)i;

            connection.Send(request);

            var header = connection.Receive(7);
            var length = (header[4] << 8) | header[5];

            Assert.Equal(request[..4], header[..4]);
            Assert.InRange(length, 3, 254);

            var body = connection.Receive(length - 1);

            // the function code of the request, with the error bit for an exception
            Assert.Equal(pdu[0], body[0] & 0x7F);

            if ((body[0] & 0x80) != 0)
                Assert.Equal(2, body.Length);
        }
    }

    [Fact]
    public void Rtu_TruncatedPdu_IsRejectedAndDoesNotUseOldBufferContent()
    {
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(serialPort);

        // a valid FC 6 leaves its bytes in the buffer
        serialPort.Send(RtuFrame(0x01, 0x06, 0x00, 0x05, 0x12, 0x34));
        Assert.NotNull(serialPort.Receive(TimeSpan.FromSeconds(3)));

        lock (server.Lock)
            server.GetHoldingRegisters(1)[5] = 0;

        // FC 6 with the address only, but a correct CRC. The frame is shorter than its function
        // code requires, so it is the silence behind it that makes it a frame.
        serialPort.Send(RtuFrame(0x01, 0x06, 0x00, 0x05));
        serialPort.SendReadTimeout();
        var response = serialPort.Receive(TimeSpan.FromSeconds(3));

        Assert.NotNull(response);
        Assert.Equal(new byte[] { 0x01, 0x86, (byte)ModbusExceptionCode.IllegalDataValue }, response![..3]);
        Assert.Equal(0, server.GetHoldingRegisters(1)[5]);
    }

    [Fact]
    public void Rtu_Fc16_ByteCountLargerThanQuantity_IsRejected()
    {
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(serialPort);

        var body = new byte[] { 0x01, 0x10, 0x00, 0x00, 0x00, 0x01, 20 }.Concat(Enumerable.Repeat((byte)0xAB, 20)).ToArray();
        serialPort.Send(RtuFrame(body));

        var response = serialPort.Receive(TimeSpan.FromSeconds(3));

        Assert.NotNull(response);
        Assert.Equal(new byte[] { 0x01, 0x90, (byte)ModbusExceptionCode.IllegalDataValue }, response![..3]);
        Assert.All(server.GetHoldingRegisters(1)[..12].ToArray(), value => Assert.Equal(0, value));
    }

    private static byte[] RtuFrame(params byte[] body)
    {
        var crc = ModbusUtils.CalculateCRC(body);
        return body.Concat(new[] { (byte)crc, (byte)(crc >> 8) }).ToArray();
    }

    // drives a synchronous server; does nothing for an asynchronous one
    private static IDisposable StartPump(ModbusTcpServer server)
    {
        var cts = new CancellationTokenSource();

        if (!server.IsAsynchronous)
        {
            _ = Task.Run(async () =>
            {
                while (!cts.IsCancellationRequested)
                {
                    try { server.Update(); }
                    catch (ObjectDisposedException) { return; }

                    await Task.Delay(10);
                }
            });
        }

        return cts;
    }
}
