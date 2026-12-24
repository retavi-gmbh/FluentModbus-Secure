using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// Clients that do not behave: they do not read their responses, go away in the middle of an
/// exchange, or talk to units this server does not serve. None of them may keep the server from
/// answering the other clients.
/// </summary>
[Collection(LoadTestCollection.Name)]
public class ServerResponsePathTests : IClassFixture<XUnitFixture>
{
    // FC 3, 125 registers: the largest response for the smallest request
    private static readonly byte[] _largeRead = { 0, 1, 0, 0, 0, 6, 0, 3, 0, 0, 0, 0x7D };

    private static bool WaitUntil(Func<bool> condition, int timeoutMilliseconds)
    {
        var stopwatch = Stopwatch.StartNew();

        while (stopwatch.ElapsedMilliseconds < timeoutMilliseconds)
        {
            if (condition())
                return true;

            Thread.Sleep(20);
        }

        return condition();
    }

    private static byte[] ReadExactly(Stream stream, int count)
    {
        var buffer = new byte[count];
        var read = 0;

        while (read < count)
        {
            var length = stream.Read(buffer, read, count - read);

            if (length == 0)
                throw new EndOfStreamException();

            read += length;
        }

        return buffer;
    }

    /// <summary>
    /// A client that sends requests as fast as it can and never reads. It runs on a thread of its
    /// own, so that it does not use the thread pool the server depends on.
    /// </summary>
    private sealed class NonReadingClient : IDisposable
    {
        private readonly TcpClient _client = new() { ReceiveBufferSize = 2048 };
        private long _sent;

        public NonReadingClient(IPEndPoint endpoint, byte[] request)
        {
            _client.Connect(endpoint);
            _client.SendTimeout = 500;

            new Thread(() =>
            {
                try
                {
                    var stream = _client.GetStream();

                    while (true)
                    {
                        stream.Write(request, 0, request.Length);
                        Interlocked.Increment(ref _sent);
                    }
                }
                catch (Exception)
                {
                    // the send buffer is full and stays full, or the server closed the connection
                }
                finally
                {
                    HasStopped = true;
                }
            })
            { IsBackground = true }.Start();
        }

        public long Sent => Interlocked.Read(ref _sent);

        public volatile bool HasStopped;

        public void Dispose() => _client.Dispose();
    }

    private static Task StartUpdating(ModbusTcpServer server, CancellationToken token)
    {
        return Task.Factory.StartNew(() =>
        {
            while (!token.IsCancellationRequested)
            {
                server.Update();
                Thread.Sleep(1);
            }
        }, TaskCreationOptions.LongRunning);
    }

    [Fact]
    public void SynchronousServer_KeepsAnswering_WhenAClientDoesNotRead()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer(isAsynchronous: false) { SendTimeout = TimeSpan.FromSeconds(1) };
        server.Start(endpoint);

        using var cts = new CancellationTokenSource();
        var updating = StartUpdating(server, cts.Token);

        using var good = new ModbusTcpClient { ReadTimeout = 5000 };
        good.Connect(endpoint);
        good.ReadHoldingRegisters<short>(0, 0, 1);

        // Act: wait until the responses pile up and the client cannot send anymore
        using var attacker = new NonReadingClient(endpoint, _largeRead);
        Assert.True(WaitUntil(() => attacker.HasStopped, 30000), "The client that does not read was never held back.");

        // Assert: the other client is still served ...
        for (var i = 0; i < 5; i++)
            good.ReadHoldingRegisters<short>(0, 0, 1);

        // ... the connection of the client that does not read is closed ...
        Assert.True(WaitUntil(() => server.ConnectionCount == 1, 10000), $"{server.ConnectionCount} connections are left.");

        // ... and the server can be stopped while that client is still there
        var stop = Task.Run(server.Stop);
        Assert.True(stop.Wait(10000), "Stop() did not return.");

        cts.Cancel();
        updating.Wait(5000);
    }

    [Fact]
    public void AsynchronousServer_KeepsAnswering_WhenManyClientsDoNotRead()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer { SendTimeout = TimeSpan.FromSeconds(1) };
        server.Start(endpoint);

        // Act: more clients than the thread pool has threads to start with
        var attackers = Enumerable.Range(0, 40).Select(_ => new NonReadingClient(endpoint, _largeRead)).ToList();

        try
        {
            Assert.True(WaitUntil(() => attackers.All(attacker => attacker.HasStopped), 30000), "Not all clients that do not read were held back.");

            // Assert: a well-behaved client is answered without delay ...
            using var good = new ModbusTcpClient { ReadTimeout = 5000 };
            good.Connect(endpoint);

            var stopwatch = Stopwatch.StartNew();
            good.ReadHoldingRegisters<short>(0, 0, 1);
            Assert.True(stopwatch.ElapsedMilliseconds < 3000, $"The answer took {stopwatch.ElapsedMilliseconds} ms.");

            // ... and the others lose their connections, long before the idle timeout
            Assert.True(WaitUntil(() => server.ConnectionCount == 1, 10000), $"{server.ConnectionCount} connections are left.");
        }
        finally
        {
            attackers.ForEach(attacker => attacker.Dispose());
        }
    }

    [Fact]
    public void SynchronousServer_DoesNotProcessTheRestOfARequest_WhenItsResponseCannotBeSent()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer(isAsynchronous: false);
        var validated = new List<ModbusFunctionCode>();

        server.RequestValidator = args =>
        {
            lock (validated)
                validated.Add(args.FunctionCode);

            return ModbusExceptionCode.OK;
        };

        server.Start(endpoint);

        // Act: FC 16 with quantity 0, whose data is itself an FC 6 write of 0x1234 to register 5.
        // The connection is reset before the server gets to answer.
        using (var client = new TcpClient())
        {
            client.Connect(endpoint);
            client.LingerState = new LingerOption(true, 0);

            var frame = new byte[] { 0, 1, 0, 0, 0, 0x0C, 0, 0x10, 0, 0, 0, 0, 5, 6, 0, 5, 0x12, 0x34 };
            client.GetStream().Write(frame, 0, frame.Length);

            // the server has the frame when it has started to wait for Update()
            Assert.True(WaitUntil(() => server.RequestHandlers.Count == 1 && server.RequestHandlers[0].IsReady, 5000));
        }

        Thread.Sleep(300);

        for (var i = 0; i < 20; i++)
        {
            server.Update();
            Thread.Sleep(20);
        }

        // Assert
        Assert.Equal(0, server.GetHoldingRegisters()[5]);

        lock (validated)
            Assert.DoesNotContain(ModbusFunctionCode.WriteSingleRegister, validated);
    }

    [Theory]
    [InlineData(0x2B, 0xAB)]
    [InlineData(0x7F, 0xFF)]
    [InlineData(0x80, 0x80)]
    [InlineData(0x83, 0x83)]
    [InlineData(0xFF, 0xFF)]
    public void ExceptionResponse_HasTheErrorBitSet(byte functionCode, byte expected)
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);

        using var client = new TcpClient();
        client.Connect(endpoint);
        client.ReceiveTimeout = 5000;

        // Act
        var stream = client.GetStream();
        stream.Write(new byte[] { 0, 1, 0, 0, 0, 2, 0, functionCode }, 0, 8);
        var response = ReadExactly(stream, 9);

        // Assert
        Assert.Equal(expected, response[7]);
        Assert.Equal((byte)ModbusExceptionCode.IllegalFunction, response[8]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Connection_ThatOnlyTalksToOtherUnits_IsClosedByTheIdleTimeout(bool isAsynchronous)
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer(isAsynchronous) { ConnectionTimeout = TimeSpan.FromSeconds(2) };
        server.AddUnit(1);
        server.Start(endpoint);

        using var cts = new CancellationTokenSource();
        var updating = isAsynchronous ? Task.CompletedTask : StartUpdating(server, cts.Token);

        using var client = new TcpClient();
        client.Connect(endpoint);
        Assert.True(WaitUntil(() => server.ConnectionCount == 1, 5000));

        var stream = client.GetStream();
        var foreignFrame = new byte[] { 0, 1, 0, 0, 0, 6, 9, 3, 0, 0, 0, 1 };

        // Act: a frame for unit 9 every 200 ms, for much longer than the idle timeout
        var isClosed = false;
        var stopwatch = Stopwatch.StartNew();

        while (stopwatch.ElapsedMilliseconds < 12000 && !isClosed)
        {
            try { stream.Write(foreignFrame, 0, foreignFrame.Length); }
            catch (IOException) { isClosed = true; }

            isClosed |= server.ConnectionCount == 0;
            Thread.Sleep(200);
        }

        // Assert
        Assert.True(isClosed, "The connection is still open.");

        cts.Cancel();
        updating.Wait(5000);
    }

    [Fact]
    public void SynchronousServer_KeepsAnswering_WhenAClientFloodsItWithFramesForOtherUnits()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer(isAsynchronous: false);
        server.AddUnit(1);
        server.Start(endpoint);

        using var cts = new CancellationTokenSource();
        var updating = StartUpdating(server, cts.Token);

        var foreignFrame = new byte[] { 0, 1, 0, 0, 0, 6, 9, 3, 0, 0, 0, 1 };
        var flood = Enumerable.Repeat(foreignFrame, 500).SelectMany(frame => frame).ToArray();

        using var attacker = new NonReadingClient(endpoint, flood);
        Assert.True(WaitUntil(() => attacker.Sent > 20, 10000));

        // Act
        using var good = new ModbusTcpClient { ReadTimeout = 5000 };
        good.Connect(endpoint);

        var stopwatch = Stopwatch.StartNew();

        for (var i = 0; i < 20; i++)
            good.ReadHoldingRegisters<short>(1, 0, 1);

        // Assert
        Assert.True(stopwatch.ElapsedMilliseconds < 5000, $"20 requests took {stopwatch.ElapsedMilliseconds} ms.");
        Assert.False(attacker.HasStopped, "The flood ended before the measurement.");

        cts.Cancel();
        updating.Wait(5000);
    }

    [Fact]
    public void SynchronousRtuServer_KeepsAnswering_AfterAFrameForAnotherUnit()
    {
        // Arrange
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1, isAsynchronous: false);
        server.Start(serialPort);

        // Act + Assert
        Assert.NotNull(RtuExchange(server, serialPort, 1, 3, 0, 0, 0, 1));
        Assert.Null(RtuExchange(server, serialPort, 2, 3, 0, 0, 0, 1));
        Assert.NotNull(RtuExchange(server, serialPort, 1, 3, 0, 0, 0, 1));
        Assert.NotNull(RtuExchange(server, serialPort, 1, 3, 0, 0, 0, 1));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RtuServer_KeepsAnswering_AfterAReadTimeout(bool isAsynchronous)
    {
        // Arrange
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1, isAsynchronous);
        server.Start(serialPort);

        // Act + Assert
        Assert.NotNull(RtuExchange(server, serialPort, 1, 3, 0, 0, 0, 1));

        serialPort.SendReadTimeout();
        serialPort.SendReadTimeout();

        Assert.NotNull(RtuExchange(server, serialPort, 1, 3, 0, 0, 0, 1));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RtuServer_KeepsAnswering_AfterAResponseCouldNotBeWritten(bool isAsynchronous)
    {
        // Arrange
        var serialPort = new DuplexSerialPort();

        using var server = new ModbusRtuServer(unitIdentifier: 1, isAsynchronous);
        server.Start(serialPort);

        // Act + Assert
        serialPort.FailNextWrite = true;
        Assert.Null(RtuExchange(server, serialPort, 1, 3, 0, 0, 0, 1));
        Assert.NotNull(RtuExchange(server, serialPort, 1, 3, 0, 0, 0, 1));
    }

    // ----- synchronous operation: only Update() processes -----

    private sealed class CountingTcpServer : ModbusTcpServer
    {
        private int _passes;

        public CountingTcpServer() : base(isAsynchronous: false) { }

        public int Passes => Volatile.Read(ref _passes);

        protected override void ProcessRequests()
        {
            Interlocked.Increment(ref _passes);
            base.ProcessRequests();
        }
    }

    private sealed class CountingRtuServer : ModbusRtuServer
    {
        private int _passes;

        public CountingRtuServer() : base(unitIdentifier: 1, isAsynchronous: false) { }

        public int Passes => Volatile.Read(ref _passes);

        protected override void ProcessRequests()
        {
            Interlocked.Increment(ref _passes);
            base.ProcessRequests();
        }
    }

    [Fact]
    public void SynchronousTcpServer_ProcessesRequestsOnlyWhenUpdateIsCalled()
    {
        // A request that is there when the server starts must wait for Update() like any other:
        // the application relies on its registers not being touched in between.
        using var server = new CountingTcpServer();

        server.Start(EndpointSource.GetNext());
        Thread.Sleep(500);
        Assert.Equal(0, server.Passes);

        server.Update();
        Assert.True(WaitUntil(() => server.Passes == 1, 5000));

        // started again, with and without Stop()
        server.Start(EndpointSource.GetNext());
        Thread.Sleep(500);
        Assert.Equal(1, server.Passes);

        server.Stop();
        server.Start(EndpointSource.GetNext());
        Thread.Sleep(500);
        Assert.Equal(1, server.Passes);

        server.Update();
        Assert.True(WaitUntil(() => server.Passes == 2, 5000));
    }

    [Fact]
    public void SynchronousRtuServer_ProcessesRequestsOnlyWhenUpdateIsCalled()
    {
        using var server = new CountingRtuServer();

        server.Start(new DuplexSerialPort());
        Thread.Sleep(500);
        Assert.Equal(0, server.Passes);

        server.Update();
        Assert.True(WaitUntil(() => server.Passes == 1, 5000));

        server.Start(new DuplexSerialPort());
        Thread.Sleep(500);
        Assert.Equal(1, server.Passes);
    }

    private static byte[]? RtuExchange(ModbusRtuServer server, DuplexSerialPort serialPort, params byte[] body)
    {
        serialPort.Send(RtuFrame(body));

        for (var i = 0; i < 40; i++)
        {
            server.Update();

            if (serialPort.Receive(TimeSpan.FromMilliseconds(50)) is { } response)
                return response;
        }

        return null;
    }

    private static byte[] RtuFrame(params byte[] body)
    {
        var crc = ModbusUtils.CalculateCRC(body);

        return body.Concat(new[] { (byte)(crc & 0xFF), (byte)(crc >> 8) }).ToArray();
    }
}
