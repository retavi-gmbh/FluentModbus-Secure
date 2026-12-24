using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// The server as a device in the field sees it: the whole address range, the order in which a
/// request is checked, what the application is told, when a request is processed in synchronous
/// operation, how the server is stopped from inside - and, on a serial line, how it finds a frame
/// among everything else that travels on the line.
/// </summary>
public class ServerRequestTests : IClassFixture<XUnitFixture>
{
    #region Helpers

    private static byte[] ReadExactly(Stream stream, int count)
    {
        var buffer = new byte[count];
        var received = 0;

        while (received < count)
        {
            var length = stream.Read(buffer, received, count - received);

            if (length == 0)
                throw new EndOfStreamException();

            received += length;
        }

        return buffer;
    }

    /// <summary>Sends the PDU to unit 1 and returns the PDU of the response.</summary>
    private static byte[] TcpExchange(Stream stream, params byte[] pdu)
    {
        var request = new byte[] { 0x00, 0x01, 0x00, 0x00, (byte)((pdu.Length + 1) >> 8), (byte)(pdu.Length + 1), 0x01 }.Concat(pdu).ToArray();
        stream.Write(request, 0, request.Length);

        var header = ReadExactly(stream, 7);

        return ReadExactly(stream, (header[4] << 8 | header[5]) - 1);
    }

    private static TcpClient ConnectRaw(IPEndPoint endpoint)
    {
        var tcpClient = new TcpClient();
        tcpClient.Connect(endpoint);
        tcpClient.GetStream().ReadTimeout = 10000;

        return tcpClient;
    }

    private static byte[] RtuFrame(params byte[] body)
    {
        var crc = ModbusUtils.CalculateCRC(body);

        return body.Concat(new[] { (byte)(crc & 0xFF), (byte)(crc >> 8) }).ToArray();
    }

    private static readonly TimeSpan ResponseTime = TimeSpan.FromSeconds(5);

    private static readonly TimeSpan NoResponseTime = TimeSpan.FromMilliseconds(400);

    private static bool WaitUntil(Func<bool> condition, int timeoutMilliseconds = 5000)
    {
        var watch = Stopwatch.StartNew();

        while (watch.ElapsedMilliseconds < timeoutMilliseconds)
        {
            if (condition())
                return true;

            Thread.Sleep(10);
        }

        return condition();
    }

    #endregion

    #region The address range and the order of the checks

    [Fact]
    public void LastAddress_CanBeReadAndWritten()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);

        lock (server.Lock)
        {
            server.GetInputRegisters()[65535] = 0x1111;
            server.GetDiscreteInputs().Set(65535, true);
        }

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, ModbusEndianness.BigEndian);

        // Act
        client.WriteSingleRegister(0, 65535, (short)0x4242);
        var holding = client.ReadHoldingRegisters<short>(0, 65535, 1)[0];

        client.WriteMultipleRegisters(0, 65534, new short[] { 7, 8 });
        var lastTwo = client.ReadHoldingRegisters<short>(0, 65534, 2).ToArray();
        var lastBlock = client.ReadHoldingRegisters<short>(0, 65536 - 125, 125).ToArray();

        var input = client.ReadInputRegisters<short>(0, 65535, 1)[0];

        client.WriteSingleCoil(0, 65535, true);
        var coil = client.ReadCoils(0, 65535, 1)[0];

        client.WriteMultipleCoils(0, 65534, new[] { true, true });
        var lastCoils = client.ReadCoils(0, 65534, 2)[0];
        var discreteInput = client.ReadDiscreteInputs(0, 65535, 1)[0];

        // Assert
        Assert.Equal(0x4242, holding);
        Assert.Equal(new short[] { 7, 8 }, lastTwo);
        Assert.Equal(8, lastBlock[124]);
        Assert.Equal(0x1111, input);
        Assert.Equal(1, coil & 1);
        Assert.Equal(3, lastCoils & 3);
        Assert.Equal(1, discreteInput & 1);

        // one step further there is nothing
        var exception = Assert.Throws<ModbusException>(() => client.ReadHoldingRegisters<short>(0, 65535, 2));
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, exception.ExceptionCode);

        exception = Assert.Throws<ModbusException>(() => client.WriteMultipleCoils(0, 65535, new[] { true, true }));
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, exception.ExceptionCode);
    }

    [Fact]
    public void Request_IsCheckedInTheOrderOfTheSpecification_AndTheValidatorSeesOnlyWellFormedRequests()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var seen = new List<(ModbusFunctionCode FunctionCode, ushort Address, ushort Quantity)>();

        using var server = new ModbusTcpServer
        {
            RequestValidator = args =>
            {
                lock (seen)
                    seen.Add((args.FunctionCode, args.Address, args.QuantityOfRegisters));

                return ModbusExceptionCode.OK;
            }
        };

        server.Start(endpoint);

        using var tcpClient = ConnectRaw(endpoint);
        var stream = tcpClient.GetStream();

        // Act: FC3 with a quantity that is too large behind the end of the range, with no
        // quantity, with a range that is too long, and a request that is in order
        var tooManyAtTheEnd = TcpExchange(stream, 0x03, 0xFF, 0xF0, 0x00, 0x7E);
        var none = TcpExchange(stream, 0x03, 0x00, 0x00, 0x00, 0x00);
        var beyondTheEnd = TcpExchange(stream, 0x03, 0xFF, 0xF0, 0x00, 0x11);
        var inOrder = TcpExchange(stream, 0x03, 0xFF, 0xF0, 0x00, 0x10);

        // Assert: the quantity comes first (exception 03), then the address (exception 02)
        Assert.Equal(new byte[] { 0x83, 0x03 }, tooManyAtTheEnd);
        Assert.Equal(new byte[] { 0x83, 0x03 }, none);
        Assert.Equal(new byte[] { 0x83, 0x02 }, beyondTheEnd);
        Assert.Equal(34, inOrder.Length);

        lock (seen)
            Assert.Equal(new[] { (ModbusFunctionCode.ReadHoldingRegisters, (ushort)0xFFF0, (ushort)0x10) }, seen);
    }

    #endregion

    #region Events

    [Fact]
    public void ChangedEvents_AreRaisedOnlyWhenSomethingChanged()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var registerEvents = new List<int[]>();
        var coilEvents = new List<int[]>();

        using var server = new ModbusTcpServer { EnableRaisingEvents = true };

        server.RegistersChanged += (sender, e) => { lock (registerEvents) registerEvents.Add(e.Registers); };
        server.CoilsChanged += (sender, e) => { lock (coilEvents) coilEvents.Add(e.Coils); };
        server.Start(endpoint);

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, ModbusEndianness.BigEndian);

        // Act: every write twice; the second one changes nothing
        for (var i = 0; i < 2; i++)
        {
            client.WriteMultipleRegisters(0, 10, new short[] { 1, 0, 3 });
            client.ReadWriteMultipleRegisters<short, short>(0, 0, 1, 20, new short[] { 5 });
            client.WriteSingleRegister(0, 30, (short)9);
            client.WriteMultipleCoils(0, 10, new[] { true, false, true });
            client.WriteSingleCoil(0, 20, true);
        }

        // Assert
        lock (registerEvents)
            Assert.Equal(new[] { new[] { 10, 12 }, new[] { 20 }, new[] { 30 } }, registerEvents);

        lock (coilEvents)
            Assert.Equal(new[] { new[] { 10, 12 }, new[] { 20 } }, coilEvents);
    }

    #endregion

    #region Synchronous operation

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Update_ProcessesTheRequestsBeforeItReturns_OnTheThreadOfTheCaller(bool isRtu)
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var serialPort = new DuplexSerialPort();
        var handlerThreads = new List<int>();
        var lockWasHeld = new List<bool>();

        using ModbusServer server = isRtu
            ? new ModbusRtuServer(unitIdentifier: 1, isAsynchronous: false)
            : new ModbusTcpServer(isAsynchronous: false);

        server.EnableRaisingEvents = true;

        server.RegistersChanged += (sender, e) =>
        {
            handlerThreads.Add(Environment.CurrentManagedThreadId);
            lockWasHeld.Add(Monitor.IsEntered(server.Lock));
        };

        Task request;

        if (isRtu)
        {
            ((ModbusRtuServer)server).Start(serialPort);
            serialPort.Send(RtuFrame(0x01, 0x06, 0x00, 0x05, 0x12, 0x34));
            request = Task.CompletedTask;
        }
        else
        {
            ((ModbusTcpServer)server).Start(endpoint);

            request = Task.Run(() =>
            {
                using var client = new ModbusTcpClient { ReadTimeout = 20000 };
                client.Connect(endpoint, ModbusEndianness.BigEndian);
                client.WriteSingleRegister(1, 5, (short)0x1234);
            });
        }

        // Act: the application looks at the register right after every call
        var valueAfterUpdate = default(short?);
        var failure = default(Exception);

        var thread = new Thread(() =>
        {
            try
            {
                var watch = Stopwatch.StartNew();

                while (handlerThreads.Count == 0 && watch.ElapsedMilliseconds < 15000)
                {
                    server.Update();

                    // the TCP server has the one unit 0, which stands for every unit identifier
                    if (handlerThreads.Count > 0)
                        valueAfterUpdate = server.GetHoldingRegisters(isRtu ? (byte)1 : (byte)0).GetBigEndian<short>(5);

                    else
                        Thread.Sleep(5);
                }

                handlerThreads.Add(Environment.CurrentManagedThreadId);
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });

        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)));
        Assert.Null(failure);

        await request;

        // Assert: what the request has written is there when Update() has returned
        Assert.Equal((short)0x1234, valueAfterUpdate);

        // Assert: the event was raised by the thread that called Update(), under the lock
        Assert.Equal(2, handlerThreads.Count);
        Assert.Equal(handlerThreads[1], handlerThreads[0]);
        Assert.Equal(new[] { true }, lockWasHeld);
    }

    [Fact]
    public void Update_UnderTheLock_FollowedByStop_Returns()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer(isAsynchronous: false);
        server.Start(endpoint);

        using var tcpClient = ConnectRaw(endpoint);
        var stream = tcpClient.GetStream();
        var request = new byte[] { 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x05, 0x12, 0x34 };

        stream.Write(request, 0, request.Length);
        Assert.True(WaitUntil(() => server.ConnectionCount == 1));

        // Act
        var thread = new Thread(() =>
        {
            lock (server.Lock)
            {
                server.Update();
                server.Stop();
            }
        });

        thread.Start();

        // Assert
        Assert.True(thread.Join(TimeSpan.FromSeconds(5)), "Stop() under the lock did not return.");
        Assert.Equal(0, server.ConnectionCount);
    }

    #endregion

    #region Stopping from inside

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void Stop_CalledInAnEventOfTheServer_ReturnsAndStopsTheServer(bool isAsynchronous, bool dispose)
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var stopTime = TimeSpan.MaxValue;
        var stopped = new ManualResetEventSlim();

        var server = new ModbusTcpServer(isAsynchronous) { EnableRaisingEvents = true };

        server.RegistersChanged += (sender, e) =>
        {
            var watch = Stopwatch.StartNew();

            if (dispose)
                server.Dispose();

            else
                server.Stop();

            stopTime = watch.Elapsed;
            stopped.Set();
        };

        server.Start(endpoint);

        // a second connection that is idle while the server is stopped
        using var idleClient = ConnectRaw(endpoint);

        using var tcpClient = ConnectRaw(endpoint);
        var stream = tcpClient.GetStream();
        var request = new byte[] { 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x05, 0x12, 0x34 };

        Assert.True(WaitUntil(() => server.ConnectionCount == 2));

        // Act
        stream.Write(request, 0, request.Length);

        var watch = Stopwatch.StartNew();

        while (!stopped.IsSet && watch.ElapsedMilliseconds < 15000)
        {
            server.Update();
            Thread.Sleep(5);
        }

        // Assert
        Assert.True(stopped.IsSet, "The event handler did not come back from stopping the server.");
        Assert.True(stopTime < TimeSpan.FromSeconds(3), $"Stopping took {stopTime.TotalMilliseconds:F0} ms.");
        Assert.Equal(0, server.ConnectionCount);

        // the lock is free again, and nobody listens any more
        var lockTaken = false;
        var thread = new Thread(() =>
        {
            lockTaken = Monitor.TryEnter(server.Lock, TimeSpan.FromSeconds(3));

            if (lockTaken)
                Monitor.Exit(server.Lock);
        });

        thread.Start();
        thread.Join();

        Assert.True(lockTaken, "The lock of the server is still held.");
        Assert.True(WaitUntil(() =>
        {
            using var probe = new TcpClient();

            try { probe.Connect(endpoint); return false; }
            catch (SocketException) { return true; }
        }));

        server.Dispose();
    }

    [Fact]
    public void Dispose_StopsAServerThatWasStartedAgainAfterAnEarlierDispose()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var server = new ModbusTcpServer();

        // Act
        server.Start(endpoint);
        server.Dispose();
        server.Start(endpoint);
        server.Dispose();

        // Assert
        using var probe = new TcpClient();
        Assert.ThrowsAny<SocketException>(() => probe.Connect(endpoint));
    }

    #endregion

    #region A single connection the application hands over

    [Fact]
    public void StartWithTcpClient_EndsTheConnectionAfterTheConnectionTimeout()
    {
        // Arrange
        var listener = new TcpListener(EndpointSource.GetNext());
        listener.Start();

        try
        {
            using var remote = ConnectRaw((IPEndPoint)listener.LocalEndpoint);
            using var accepted = listener.AcceptTcpClient();

            using var server = new ModbusTcpServer { ConnectionTimeout = TimeSpan.FromMilliseconds(300) };

            // Act
            server.Start(accepted);

            var stream = remote.GetStream();
            var response = TcpExchange(stream, 0x03, 0x00, 0x00, 0x00, 0x01);

            // Assert: served at first, then closed and no longer counted
            Assert.Equal(new byte[] { 0x03, 0x02, 0x00, 0x00 }, response);
            Assert.Equal(1, server.ConnectionCount);
            Assert.True(WaitUntil(() => server.ConnectionCount == 0), "The connection is still counted.");
            Assert.Equal(0, stream.Read(new byte[1], 0, 1));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void ConnectionTimeout_Infinite_KeepsAnIdleConnection()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer { ConnectionTimeout = Timeout.InfiniteTimeSpan };
        server.Start(endpoint);

        using var tcpClient = ConnectRaw(endpoint);
        var stream = tcpClient.GetStream();

        Assert.Equal(4, TcpExchange(stream, 0x03, 0x00, 0x00, 0x00, 0x01).Length);

        // Act: longer than two passes of the loop that removes connections
        Thread.Sleep(2500);

        // Assert
        Assert.Equal(1, server.ConnectionCount);
        Assert.Equal(4, TcpExchange(stream, 0x03, 0x00, 0x00, 0x00, 0x01).Length);
    }

    #endregion

    #region Modbus RTU: finding a frame

    private static readonly byte[] ReadRegister0 = RtuFrame(0x01, 0x03, 0x00, 0x00, 0x00, 0x01);

    public static TheoryData<string, byte[], int, int> Frames()
    {
        var writeRegisters = RtuFrame(new byte[] { 0x01, 0x10, 0x00, 0x00, 0x00, 0x02, 0x04, 0x11, 0x22, 0x33, 0x44 });
        var writeCoils = RtuFrame(new byte[] { 0x01, 0x0F, 0x00, 0x00, 0x00, 0x0A, 0x02, 0xFF, 0x03 });
        var readWrite = RtuFrame(new byte[] { 0x01, 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x05, 0x00, 0x01, 0x02, 0xAB, 0xCD });
        var responseOfUnit2 = RtuFrame(new byte[] { 0x02, 0x03, 0x14 }.Concat(Enumerable.Range(1, 20).Select(i => (byte)i)).ToArray());
        var writeResponseOfUnit2 = RtuFrame(0x02, 0x10, 0x00, 0x0A, 0x00, 0x02);
        var exceptionOfUnit2 = RtuFrame(0x02, 0x83, 0x02);
        var unknownFunction = RtuFrame(0x01, 0x2B, 0x0E, 0x01, 0x00);

        return new TheoryData<string, byte[], int, int>
        {
            // name, data, expected start (-1: no frame yet), expected length
            { "a request alone", ReadRegister0, 0, 8 },
            { "a request and the start of the next one", ReadRegister0.Concat(ReadRegister0.Take(3)).ToArray(), 0, 8 },
            { "an incomplete request", ReadRegister0.Take(5).ToArray(), -1, 0 },
            { "FC16", writeRegisters, 0, 13 },
            { "FC16, incomplete", writeRegisters.Take(10).ToArray(), -1, 0 },
            { "FC15", writeCoils, 0, 11 },
            { "FC23", readWrite, 0, 15 },
            { "a zero byte in front", new byte[] { 0x00 }.Concat(ReadRegister0).ToArray(), 1, 8 },
            { "noise in front", new byte[] { 0xFF, 0x00, 0x01, 0x03, 0xFE }.Concat(ReadRegister0).ToArray(), 5, 8 },
            { "the response of another device in front", responseOfUnit2.Concat(ReadRegister0).ToArray(), responseOfUnit2.Length, 8 },
            { "the response of another device alone", responseOfUnit2, 0, responseOfUnit2.Length },
            // its last bytes are a CRC, not a byte count that fits the quantity: it is no request
            { "the FC16 response of another device in front", writeResponseOfUnit2.Concat(ReadRegister0).ToArray(), writeResponseOfUnit2.Length, 8 },
            { "the exception response of another device in front", exceptionOfUnit2.Concat(ReadRegister0).ToArray(), exceptionOfUnit2.Length, 8 },
            { "a function code without a known length", unknownFunction, 0, unknownFunction.Length },
            { "the first half of a request whose address is the CRC of its start", new byte[] { 0x01, 0x03, 0x40, 0x21 }, -1, 0 }
        };
    }

    [Theory]
    [MemberData(nameof(Frames))]
    public void RequestFrame_IsFoundByItsLengthAndItsCrc(string name, byte[] data, int expectedStart, int expectedLength)
    {
        // Act
        var isFound = ModbusUtils.TryFindRequestFrame(data, out var start, out var length);

        // Assert
        Assert.True(name.Length > 0);
        Assert.Equal(expectedStart >= 0, isFound);

        if (isFound)
        {
            Assert.Equal(expectedStart, start);
            Assert.Equal(expectedLength, length);
        }
    }

    [Fact]
    public void RequestFrame_IsFoundBehindAnything()
    {
        // Arrange: whatever was on the line before, in pieces of any size
        var random = new Random(4711);
        var request = RtuFrame(0x01, 0x10, 0x00, 0x00, 0x00, 0x02, 0x04, 0x11, 0x22, 0x33, 0x44);

        for (var run = 0; run < 2000; run++)
        {
            var noise = new byte[random.Next(0, 60)];
            random.NextBytes(noise);

            // noise that looks like the start of a request
            if (noise.Length > 2 && run % 3 == 0)
            {
                noise[noise.Length - 2] = 0x01;
                noise[noise.Length - 1] = (byte)new[] { 3, 6, 15, 16, 23 }[random.Next(5)];
            }

            var data = noise.Concat(request).Concat(ReadRegister0).ToArray();

            // Act: what the server does with the pieces
            var received = new List<byte>();
            var frames = new List<byte[]>();
            var position = 0;

            while (position < data.Length)
            {
                var pieceLength = Math.Min(random.Next(1, 20), data.Length - position);

                received.AddRange(data.Skip(position).Take(pieceLength));
                position += pieceLength;

                while (ModbusUtils.TryFindRequestFrame(received.ToArray(), out var start, out var length))
                {
                    frames.Add(received.Skip(start).Take(length).ToArray());
                    received.RemoveRange(0, start + length);
                }

                ModbusUtils.TryFindRequestFrame(received.ToArray(), out var drop, out _);
                received.RemoveRange(0, drop);
            }

            // Assert: the two requests are the last two frames, and nothing is left over
            Assert.True(frames.Count >= 2, $"Run {run}: {frames.Count} frames found behind {BitConverter.ToString(noise)}.");
            Assert.Equal(request, frames[^2]);
            Assert.Equal(ReadRegister0, frames[^1]);
            Assert.Empty(received);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Rtu_ServerAnswersAgainAfterNoiseOnTheLine(bool isAsynchronous)
    {
        // Arrange
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1, isAsynchronous);
        server.Start(serialPort);

        lock (server.Lock)
            server.GetHoldingRegisters(1).SetBigEndian<short>(0, 0x0102);

        byte[]? Exchange(byte[] data)
        {
            serialPort.Send(data);

            for (var i = 0; i < 100; i++)
            {
                server.Update();

                if (serialPort.Receive(TimeSpan.FromMilliseconds(50)) is { } response)
                    return response;
            }

            return null;
        }

        var expected = RtuFrame(0x01, 0x03, 0x02, 0x01, 0x02);

        // Act: a stray byte, and then one request after the other without a pause on the line
        serialPort.Send(new byte[] { 0x00 });

        var responses = Enumerable.Range(0, 20).Select(_ => Exchange(ReadRegister0)).ToArray();

        // Assert: every request is answered - not only after a second of silence
        Assert.All(responses, response => Assert.Equal(expected, response));
    }

    [Fact]
    public void Rtu_ServerFindsItsRequestBehindTheTrafficOfOtherDevices()
    {
        // Arrange
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(serialPort);

        lock (server.Lock)
            server.GetHoldingRegisters(1).SetBigEndian<short>(0, 0x0102);

        var expected = RtuFrame(0x01, 0x03, 0x02, 0x01, 0x02);
        var requestForUnit2 = RtuFrame(0x02, 0x03, 0x00, 0x00, 0x00, 0x0A);
        var responseOfUnit2 = RtuFrame(new byte[] { 0x02, 0x03, 0x14 }.Concat(Enumerable.Range(1, 20).Select(i => (byte)i)).ToArray());
        var writeResponseOfUnit2 = RtuFrame(0x02, 0x10, 0x00, 0x0A, 0x00, 0x02);

        // Act and assert: the exchange of the master with unit 2 arrives in one piece with the request
        serialPort.Send(requestForUnit2.Concat(responseOfUnit2).Concat(ReadRegister0).ToArray());
        Assert.Equal(expected, serialPort.Receive(ResponseTime));

        // ... in pieces that do not end where the frames end
        serialPort.Send(requestForUnit2.Concat(responseOfUnit2.Take(10)).ToArray());
        serialPort.Send(responseOfUnit2.Skip(10).Concat(ReadRegister0.Take(3)).ToArray());
        serialPort.Send(ReadRegister0.Skip(3).ToArray());
        Assert.Equal(expected, serialPort.Receive(ResponseTime));

        // ... and as the response to a write, which looks like the start of a long request
        serialPort.Send(writeResponseOfUnit2.Concat(ReadRegister0).ToArray());
        Assert.Equal(expected, serialPort.Receive(ResponseTime));

        // two requests in one piece are both answered
        serialPort.Send(ReadRegister0.Concat(ReadRegister0).ToArray());
        Assert.Equal(expected, serialPort.Receive(ResponseTime));
        Assert.Equal(expected, serialPort.Receive(ResponseTime));

        // and nothing else was sent
        Assert.Null(serialPort.Receive(NoResponseTime));
    }

    [Fact]
    public void Rtu_LongRequestInPieces_IsExecuted()
    {
        // Arrange
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(serialPort);

        var values = Enumerable.Range(1, 100).SelectMany(i => new[] { (byte)(i >> 8), (byte)i }).ToArray();
        var request = RtuFrame(new byte[] { 0x01, 0x10, 0x00, 0x00, 0x00, 100, 200 }.Concat(values).ToArray());

        // Act
        foreach (var piece in request.Chunk(7))
            serialPort.Send(piece);

        var response = serialPort.Receive(ResponseTime);

        // Assert
        Assert.Equal(RtuFrame(0x01, 0x10, 0x00, 0x00, 0x00, 100), response);

        lock (server.Lock)
        {
            Assert.Equal(1, server.GetHoldingRegisters(1).GetBigEndian<short>(0));
            Assert.Equal(100, server.GetHoldingRegisters(1).GetBigEndian<short>(99));
        }
    }

    #endregion

    #region Modbus RTU: broadcast

    [Fact]
    public void Rtu_Broadcast_IsExecutedForEveryUnitAndNotAnswered()
    {
        // Arrange
        var serialPort = new DuplexSerialPort();
        var validated = new List<byte>();

        using var server = new ModbusRtuServer(new byte[] { 1, 2 })
        {
            RequestValidator = args =>
            {
                lock (validated)
                    validated.Add(args.UnitIdentifier);

                return ModbusExceptionCode.OK;
            }
        };

        server.Start(serialPort);

        // Act: FC6, FC16, FC5 and FC15 to unit 0, then a request that is answered
        serialPort.Send(RtuFrame(0x00, 0x06, 0x00, 0x05, 0x12, 0x34));
        serialPort.Send(RtuFrame(0x00, 0x10, 0x00, 0x0A, 0x00, 0x02, 0x04, 0x00, 0x07, 0x00, 0x08));
        serialPort.Send(RtuFrame(0x00, 0x05, 0x00, 0x03, 0xFF, 0x00));
        serialPort.Send(RtuFrame(0x00, 0x0F, 0x00, 0x08, 0x00, 0x02, 0x01, 0x03));
        serialPort.Send(RtuFrame(0x02, 0x03, 0x00, 0x05, 0x00, 0x01));

        var response = serialPort.Receive(ResponseTime);

        // Assert: the only response is the one to the last request, and it shows the broadcast
        Assert.Equal(RtuFrame(0x02, 0x03, 0x02, 0x12, 0x34), response);
        Assert.Null(serialPort.Receive(NoResponseTime));

        lock (server.Lock)
        {
            foreach (var unit in new byte[] { 1, 2 })
            {
                Assert.Equal(0x1234, server.GetHoldingRegisters(unit).GetBigEndian<short>(5));
                Assert.Equal(7, server.GetHoldingRegisters(unit).GetBigEndian<short>(10));
                Assert.Equal(8, server.GetHoldingRegisters(unit).GetBigEndian<short>(11));
                Assert.True(server.GetCoils(unit).Get(3));
                Assert.True(server.GetCoils(unit).Get(8));
                Assert.True(server.GetCoils(unit).Get(9));
            }
        }

        // the validator of the application decides for each unit
        lock (validated)
            Assert.Equal(new byte[] { 1, 2, 1, 2, 1, 2, 1, 2, 2 }, validated);
    }

    [Fact]
    public void Rtu_BroadcastOfAReadRequest_IsIgnored()
    {
        // Arrange
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(serialPort);

        // Act: nobody could answer a read to all devices; FC23 reads, too
        serialPort.Send(RtuFrame(0x00, 0x03, 0x00, 0x00, 0x00, 0x01));
        serialPort.Send(RtuFrame(0x00, 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x05, 0x00, 0x01, 0x02, 0xAB, 0xCD));

        // Assert
        Assert.Null(serialPort.Receive(NoResponseTime));

        lock (server.Lock)
            Assert.Equal(0, server.GetHoldingRegisters(1)[5]);
    }

    #endregion

    #region Modbus RTU: the serial port

    /// <summary>A serial port whose reads end the way the test says.</summary>
    private sealed class UnreliableSerialPort : IModbusRtuSerialPort
    {
        private readonly Func<int, int> _read;

        /// <param name="read">Gets the number of the read and returns its result, or throws.</param>
        public UnreliableSerialPort(Func<int, int> read) => _read = read;

        public int ReadCount;

        public int CloseCount;

        public string PortName => "unreliable test port";

        public bool IsOpen { get; private set; }

        public void Open() => IsOpen = true;

        public void Close()
        {
            IsOpen = false;
            Interlocked.Increment(ref CloseCount);
        }

        public int Read(byte[] buffer, int offset, int count) => _read(Interlocked.Increment(ref ReadCount));

        public Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            try
            {
                token.ThrowIfCancellationRequested();

                return Task.FromResult(Read(buffer, offset, count));
            }
            catch (Exception ex)
            {
                return Task.FromException<int>(ex);
            }
        }

        public void Write(byte[] buffer, int offset, int count)
        {
        }

        public Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token) => Task.CompletedTask;
    }

    [Fact]
    public void Rtu_FailedSerialPort_IsVisible()
    {
        // Arrange: the adapter is pulled out
        var logger = new RecordingLogger();
        var serialPort = new UnreliableSerialPort(_ => throw new IOException("The port is gone."));

        using var server = new ModbusRtuServer(logger, unitIdentifier: 1);

        // Act
        server.Start(serialPort);

        // Assert: the port is closed, the server says that it is not connected, and the log says why
        Assert.True(WaitUntil(() => !server.IsConnected), "The server still reports to be connected.");
        Assert.Equal(1, serialPort.CloseCount);
        Assert.Equal(1, serialPort.ReadCount);

        var entry = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning);

        Assert.Contains("unreliable test port", entry.Message);
        Assert.IsType<IOException>(entry.Exception);
    }

    [Fact]
    public void Rtu_SerialPortThatReturnsNoData_DoesNotKeepAProcessorBusy()
    {
        // Arrange: every read returns at once and without data
        var serialPort = new UnreliableSerialPort(_ => 0);

        using var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(serialPort);

        // Act
        Thread.Sleep(1000);

        var readCount = serialPort.ReadCount;
        var watch = Stopwatch.StartNew();

        server.Stop();

        // Assert: a few dozen reads a second, and the server can still be stopped
        Assert.InRange(readCount, 5, 100);
        Assert.True(watch.ElapsedMilliseconds < 2000, $"Stop() took {watch.ElapsedMilliseconds} ms.");

        Thread.Sleep(300);
        Assert.InRange(serialPort.ReadCount, readCount, readCount + 2);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Rtu_Start_EndsThePreviousStart(bool isAsynchronous)
    {
        // Arrange
        var first = new DuplexSerialPort();
        var second = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1, isAsynchronous);

        // Act
        server.Start(first);
        server.Start(second);

        first.Send(RtuFrame(0x01, 0x06, 0x00, 0x05, 0x12, 0x34));
        second.Send(RtuFrame(0x01, 0x06, 0x00, 0x06, 0x56, 0x78));

        byte[]? response = null;

        for (var i = 0; i < 100 && response is null; i++)
        {
            server.Update();
            response = second.Receive(TimeSpan.FromMilliseconds(50));
        }

        // Assert: the second port is served, the first one is closed and not served any more
        Assert.Equal(RtuFrame(0x01, 0x06, 0x00, 0x06, 0x56, 0x78), response);
        Assert.False(first.IsOpen);
        Assert.Null(first.Receive(NoResponseTime));

        lock (server.Lock)
        {
            Assert.Equal(0, server.GetHoldingRegisters(1)[5]);
            Assert.Equal(0x5678, server.GetHoldingRegisters(1).GetBigEndian<short>(6));
        }

        // and the server still serves the second port a moment later
        Thread.Sleep(1500);
        second.Send(ReadRegister0);

        response = null;

        for (var i = 0; i < 100 && response is null; i++)
        {
            server.Update();
            response = second.Receive(TimeSpan.FromMilliseconds(50));
        }

        Assert.NotNull(response);
    }

    #endregion
}
