using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// What the clients put on the line and what they do with the arguments of the caller before
/// anything is sent: the values of the caller stay as they are, a request that the protocol
/// cannot carry is refused instead of being cut off, and the serial client keeps the times the
/// serial line needs.
/// </summary>
public class ClientRequestTests : IClassFixture<XUnitFixture>
{
    private enum Mode : ushort
    {
        Off = 0,
        Automatic = 0x0102
    }

    #region A peer that records the requests

    /// <summary>
    /// Accepts one Modbus TCP connection, records every request (from the unit identifier on) and
    /// answers it the way a server would: a write is echoed, a read is answered with zeros.
    /// </summary>
    private sealed class RecordingPeer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Task _task;
        private readonly List<byte[]> _requests = new();

        public RecordingPeer()
        {
            Endpoint = EndpointSource.GetNext();
            _listener = new TcpListener(Endpoint);
            _listener.Start();
            _task = Task.Run(ServeAsync);
        }

        public IPEndPoint Endpoint { get; }

        public IReadOnlyList<byte[]> Requests
        {
            get
            {
                lock (_requests)
                    return _requests.ToArray();
            }
        }

        private async Task ServeAsync()
        {
            try
            {
                using var tcpClient = await _listener.AcceptTcpClientAsync();
                var stream = tcpClient.GetStream();
                var header = new byte[6];

                while (await ReadExactlyAsync(stream, header, 6))
                {
                    var length = header[4] << 8 | header[5];
                    var body = new byte[length];

                    if (!await ReadExactlyAsync(stream, body, length))
                        return;

                    lock (_requests)
                        _requests.Add(body);

                    var pdu = Answer(body);
                    var response = new byte[6 + pdu.Length];

                    response[0] = header[0];
                    response[1] = header[1];
                    response[4] = (byte)(pdu.Length >> 8);
                    response[5] = (byte)pdu.Length;
                    pdu.CopyTo(response, 6);

                    await stream.WriteAsync(response);
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or InvalidOperationException)
            {
                // the test is over (InvalidOperationException: the listener was stopped before anyone connected)
            }
        }

        private static byte[] Answer(byte[] request)
        {
            var functionCode = request[1];
            var quantity = request[4] << 8 | request[5];

            switch (functionCode)
            {
                case 1:
                case 2:
                    return Read(request, (quantity + 7) / 8);

                case 3:
                case 4:
                case 23:
                    return Read(request, quantity * 2);

                default:
                    // unit identifier, function code, address and value or quantity
                    return request.AsSpan(0, 6).ToArray();
            }
        }

        private static byte[] Read(byte[] request, int byteCount)
        {
            var response = new byte[3 + byteCount];

            response[0] = request[0];
            response[1] = request[1];
            response[2] = (byte)byteCount;

            return response;
        }

        private static async Task<bool> ReadExactlyAsync(Stream stream, byte[] buffer, int count)
        {
            var received = 0;

            while (received < count)
            {
                var length = await stream.ReadAsync(buffer.AsMemory(received, count - received));

                if (length == 0)
                    return false;

                received += length;
            }

            return true;
        }

        public void Dispose()
        {
            _listener.Stop();
            _task.Wait(TimeSpan.FromSeconds(5));
        }
    }

    private static ModbusTcpClient Connect(RecordingPeer peer, ModbusEndianness endianness)
    {
        var client = new ModbusTcpClient { ReadTimeout = 5000 };
        client.Connect(peer.Endpoint, endianness);

        return client;
    }

    /// <summary>The data bytes of a write request: what follows the byte count of FC16 or FC23.</summary>
    private static string WrittenData(byte[] request)
        => BitConverter.ToString(request, request[1] == 23 ? 11 : 7);

    #endregion

    #region The values of the caller

    [Theory]
    [InlineData(ModbusEndianness.BigEndian, false)]
    [InlineData(ModbusEndianness.BigEndian, true)]
    [InlineData(ModbusEndianness.LittleEndian, false)]
    [InlineData(ModbusEndianness.LittleEndian, true)]
    public async Task WriteMultipleRegisters_LeavesTheArrayOfTheCallerAsItIs(ModbusEndianness endianness, bool isAsync)
    {
        // Arrange
        using var peer = new RecordingPeer();
        using var client = Connect(peer, endianness);

        var setpoints = new short[] { 0x1234, 1 };
        var values = new[] { 1.0f };

        // Act: an application that writes the same array in every cycle
        for (var i = 0; i < 2; i++)
        {
            if (isAsync)
            {
                await client.WriteMultipleRegistersAsync(1, 10, setpoints);
                await client.WriteMultipleRegistersAsync(1, 20, values);
            }
            else
            {
                client.WriteMultipleRegisters(1, 10, setpoints);
                client.WriteMultipleRegisters(1, 20, values);
            }
        }

        // Assert
        Assert.Equal(new short[] { 0x1234, 1 }, setpoints);
        Assert.Equal(new[] { 1.0f }, values);

        var requests = peer.Requests;
        var isBigEndian = endianness == ModbusEndianness.BigEndian;

        Assert.Equal(4, requests.Count);
        Assert.Equal(isBigEndian ? "12-34-00-01" : "34-12-01-00", WrittenData(requests[0]));
        Assert.Equal(isBigEndian ? "3F-80-00-00" : "00-00-80-3F", WrittenData(requests[1]));
        Assert.Equal(WrittenData(requests[0]), WrittenData(requests[2]));
        Assert.Equal(WrittenData(requests[1]), WrittenData(requests[3]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadWriteMultipleRegisters_LeavesTheArrayOfTheCallerAsItIs(bool isAsync)
    {
        // Arrange
        using var peer = new RecordingPeer();
        using var client = Connect(peer, ModbusEndianness.BigEndian);

        var dataset = new ushort[] { 0xABCD };

        // Act
        for (var i = 0; i < 2; i++)
        {
            if (isAsync)
                await client.ReadWriteMultipleRegistersAsync<short, ushort>(1, 0, 1, 10, dataset);

            else
                client.ReadWriteMultipleRegisters<short, ushort>(1, 0, 1, 10, dataset);
        }

        // Assert
        Assert.Equal(new ushort[] { 0xABCD }, dataset);
        Assert.Equal(new[] { "AB-CD", "AB-CD" }, peer.Requests.Select(WrittenData));
    }

    #endregion

    #region Quantities

    public static TheoryData<string, int, bool> Quantities()
    {
        var data = new TheoryData<string, int, bool>();

        // the largest quantity of each request, the first one that is too large, and none at all
        foreach (var (name, maximum) in new[] { ("FC01", 2000), ("FC02", 2000), ("FC03", 125), ("FC04", 125), ("FC15", 1968), ("FC16", 123), ("FC23 read", 125), ("FC23 write", 121) })
        {
            data.Add(name, maximum, true);
            data.Add(name, maximum + 1, false);
            data.Add(name, 0, false);
        }

        // these do not fit into the fields of the frame at all
        data.Add("FC03", 32768 + 1, false);
        data.Add("FC16", 128, false);
        data.Add("FC16", 250, false);
        data.Add("FC15", 2048, false);
        data.Add("FC01", 65536 + 8, false);

        return data;
    }

    [Theory]
    [MemberData(nameof(Quantities))]
    public async Task Request_IsSentOnlyWithAQuantityTheProtocolAllows(string name, int quantity, bool isAllowed)
    {
        foreach (var isAsync in new[] { false, true })
        {
            // Arrange
            using var peer = new RecordingPeer();
            using var client = Connect(peer, ModbusEndianness.BigEndian);

            Func<Task> request = name switch
            {
                "FC01" => async () => { if (isAsync) await client.ReadCoilsAsync(1, 0, quantity); else client.ReadCoils(1, 0, quantity); },
                "FC02" => async () => { if (isAsync) await client.ReadDiscreteInputsAsync(1, 0, quantity); else client.ReadDiscreteInputs(1, 0, quantity); },
                "FC03" => async () => { if (isAsync) await client.ReadHoldingRegistersAsync<short>(1, 0, quantity); else client.ReadHoldingRegisters<short>(1, 0, quantity); },
                "FC04" => async () => { if (isAsync) await client.ReadInputRegistersAsync<short>(1, 0, quantity); else client.ReadInputRegisters<short>(1, 0, quantity); },
                "FC15" => async () => { if (isAsync) await client.WriteMultipleCoilsAsync(1, 0, new bool[quantity]); else client.WriteMultipleCoils(1, 0, new bool[quantity]); },
                "FC16" => async () => { if (isAsync) await client.WriteMultipleRegistersAsync(1, 0, new short[quantity]); else client.WriteMultipleRegisters(1, 0, new short[quantity]); },
                "FC23 read" => async () => { if (isAsync) await client.ReadWriteMultipleRegistersAsync<short, short>(1, 0, quantity, 0, new short[1]); else client.ReadWriteMultipleRegisters<short, short>(1, 0, quantity, 0, new short[1]); },
                "FC23 write" => async () => { if (isAsync) await client.ReadWriteMultipleRegistersAsync<short, short>(1, 0, 1, 0, new short[quantity]); else client.ReadWriteMultipleRegisters<short, short>(1, 0, 1, 0, new short[quantity]); },
                _ => throw new ArgumentOutOfRangeException(nameof(name))
            };

            // Act
            var exception = await Record.ExceptionAsync(request);

            // Assert
            if (isAllowed)
            {
                Assert.Null(exception);

                var sent = Assert.Single(peer.Requests);

                // unit identifier and a PDU of at most 253 bytes
                Assert.True(sent.Length <= 254, $"The request has {sent.Length} bytes.");
            }
            else
            {
                Assert.IsAssignableFrom<ArgumentException>(exception);
                Assert.Empty(peer.Requests);
                Assert.True(client.IsConnected);
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GenericRead_DoesNotAskForLessThanTheCallerDid(bool isAsync)
    {
        // Arrange: 32769 values of four bytes are 65538 registers, which is 2 when it is cut off at 16 bit
        using var peer = new RecordingPeer();
        using var client = Connect(peer, ModbusEndianness.BigEndian);

        // Act
        var exceptions = new[]
        {
            await Record.ExceptionAsync(async () => { if (isAsync) await client.ReadHoldingRegistersAsync<int>(1, 0, 32769); else client.ReadHoldingRegisters<int>(1, 0, 32769); }),
            await Record.ExceptionAsync(async () => { if (isAsync) await client.ReadInputRegistersAsync<double>(1, 0, 16385); else client.ReadInputRegisters<double>(1, 0, 16385); }),
            await Record.ExceptionAsync(async () => { if (isAsync) await client.ReadHoldingRegistersAsync<byte>(1, 0, 3); else client.ReadHoldingRegisters<byte>(1, 0, 3); }),
            await Record.ExceptionAsync(async () => { if (isAsync) await client.ReadHoldingRegistersAsync<short>(1, 0, -1); else client.ReadHoldingRegisters<short>(1, 0, -1); })
        };

        // Assert
        Assert.All(exceptions, exception => Assert.IsType<ArgumentOutOfRangeException>(exception));
        Assert.Empty(peer.Requests);
    }

    [Fact]
    public void InvalidArgument_IsReportedAsSuch()
    {
        // Arrange
        using var peer = new RecordingPeer();
        using var client = Connect(peer, ModbusEndianness.BigEndian);

        // Act
        var unit = Assert.Throws<ArgumentOutOfRangeException>(() => client.ReadHoldingRegisters<short>(256, 0, 1));
        var address = Assert.Throws<ArgumentOutOfRangeException>(() => client.ReadHoldingRegisters<short>(1, 65536, 1));
        var value = Assert.Throws<ArgumentOutOfRangeException>(() => client.WriteSingleRegister(1, 0, new byte[3]));
        var dataset = Assert.Throws<ArgumentOutOfRangeException>(() => client.WriteMultipleRegisters(1, 0, new byte[3]));

        // Assert: the name of the parameter is a name, and the message is a message
        Assert.Equal("unitIdentifier", unit.ParamName);
        Assert.Equal("startingAddress", address.ParamName);
        Assert.Equal("value", value.ParamName);
        Assert.Equal("dataset", dataset.ParamName);
        Assert.Contains("two bytes", dataset.Message);
        Assert.Empty(peer.Requests);
    }

    #endregion

    #region Types

    [Theory]
    [InlineData(ModbusEndianness.BigEndian)]
    [InlineData(ModbusEndianness.LittleEndian)]
    public void GenericReadAndWrite_UseTheSizeOfTheTypeInMemory(ModbusEndianness endianness)
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, endianness);

        // Act: an enumeration of two bytes is a register, a char is one, and two bool are one
        client.WriteMultipleRegisters(0, 0, new[] { Mode.Automatic, Mode.Off });
        var modes = client.ReadHoldingRegisters<Mode>(0, 0, 2).ToArray();
        var registers = client.ReadHoldingRegisters<ushort>(0, 0, 2).ToArray();

        client.WriteMultipleRegisters(0, 10, new[] { 'A', 'ß' });
        var chars = client.ReadHoldingRegisters<char>(0, 10, 2).ToArray();

        client.WriteMultipleRegisters(0, 20, new[] { true, false, false, true });
        var flags = client.ReadHoldingRegisters<bool>(0, 20, 4).ToArray();
        var flagBytes = client.ReadHoldingRegisters<byte>(0, 20, 4).ToArray();

        // Assert
        Assert.Equal(new[] { Mode.Automatic, Mode.Off }, modes);
        Assert.Equal(new ushort[] { 0x0102, 0 }, registers);
        Assert.Equal(new[] { 'A', 'ß' }, chars);
        Assert.Equal(new[] { true, false, false, true }, flags);
        Assert.Equal(new byte[] { 1, 0, 0, 1 }, flagBytes);
    }

    #endregion

    #region Connecting and disposing

    [Fact]
    public void Connect_ReportsARefusedConnectionAsSocketException()
    {
        // Arrange: nobody listens here
        var endpoint = EndpointSource.GetNext();

        using var tcpClient = new ModbusTcpClient { ConnectTimeout = 10000 };
        using var rtuClient = new ModbusRtuOverTcpClient { ConnectTimeout = 10000 };

        // Act
        var tcpException = Assert.Throws<SocketException>(() => tcpClient.Connect(endpoint));
        var rtuException = Assert.Throws<SocketException>(() => rtuClient.Connect(endpoint));

        // Assert
        Assert.Equal(SocketError.ConnectionRefused, tcpException.SocketErrorCode);
        Assert.Equal(SocketError.ConnectionRefused, rtuException.SocketErrorCode);
        Assert.False(tcpClient.IsConnected);
        Assert.False(rtuClient.IsConnected);
    }

    [Fact]
    public void Dispose_EndsAConnectionThatWasEstablishedAfterAnEarlierDispose()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);

        var tcpClient = new ModbusTcpClient();
        var rtuClient = new ModbusRtuOverTcpClient();
        var serialClient = new ModbusRtuClient();
        var serialPort = new TimedSerialPort();

        // Act
        tcpClient.Connect(endpoint);
        tcpClient.Dispose();
        tcpClient.Connect(endpoint);
        tcpClient.Dispose();

        rtuClient.Connect(endpoint);
        rtuClient.Dispose();
        rtuClient.Connect(endpoint);
        rtuClient.Dispose();

        serialClient.Initialize(serialPort, ModbusEndianness.BigEndian);
        serialClient.Dispose();
        serialClient.Initialize(serialPort, ModbusEndianness.BigEndian);
        serialClient.Dispose();

        // Assert
        Assert.False(tcpClient.IsConnected);
        Assert.False(rtuClient.IsConnected);
        Assert.False(serialClient.IsConnected);
        Assert.Throws<InvalidOperationException>(() => tcpClient.ReadHoldingRegisters<short>(0, 0, 1));
    }

    [Theory]
    [InlineData("127.0.0.1:65535", 65535)]
    [InlineData("127.0.0.1:1", 1)]
    [InlineData("[::1]:65535", 65535)]
    public void Endpoint_AcceptsEveryPort(string value, int expectedPort)
    {
        Assert.True(ModbusUtils.TryParseEndpoint(value.AsSpan(), out var endpoint));
        Assert.Equal(expectedPort, endpoint!.Port);
    }

    [Theory]
    [InlineData("127.0.0.1:65536")]
    [InlineData("127.0.0.1:65537")]
    [InlineData("[::1]:65536")]
    public void Endpoint_RefusesAPortThatDoesNotExist(string value)
    {
        Assert.False(ModbusUtils.TryParseEndpoint(value.AsSpan(), out _));

        using var client = new ModbusTcpClient();
        Assert.Throws<FormatException>(() => client.Connect(value));
    }

    #endregion

    #region The serial line

    /// <summary>
    /// A serial port that answers every request with the same response and notes when it was
    /// written to and when it returned the response.
    /// </summary>
    private sealed class TimedSerialPort : IModbusRtuSerialPort
    {
        private byte[]? _pending;

        /// <summary>The response to every request; <see langword="null"/> to return no data.</summary>
        public byte[]? Response { get; set; }

        public List<long> WriteTimes { get; } = new();

        public List<long> ResponseTimes { get; } = new();

        public int ReadCount { get; private set; }

        public string PortName => "timed test port";

        public bool IsOpen { get; private set; }

        public void Open() => IsOpen = true;

        public void Close() => IsOpen = false;

        public int Read(byte[] buffer, int offset, int count)
        {
            ReadCount++;

            if (_pending is null)
                return 0;

            var response = _pending;
            _pending = null;

            response.CopyTo(buffer, offset);
            ResponseTimes.Add(Stopwatch.GetTimestamp());

            return response.Length;
        }

        public Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token)
            => Task.FromResult(Read(buffer, offset, count));

        public void Write(byte[] buffer, int offset, int count)
        {
            WriteTimes.Add(Stopwatch.GetTimestamp());
            _pending = Response;
        }

        public Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }
    }

    private static double Milliseconds(long from, long to)
        => (to - from) * 1000.0 / Stopwatch.Frequency;

    /// <summary>The response of unit 1 to a read of one holding register, with its CRC.</summary>
    private static byte[] ReadResponse()
    {
        var body = new byte[] { 0x01, 0x03, 0x02, 0x00, 0x2A };
        var crc = ModbusUtils.CalculateCRC(body);

        return body.Concat(new[] { (byte)crc, (byte)(crc >> 8) }).ToArray();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_PortThatReturnsNoData_EndsTheRequest(bool isAsync)
    {
        // Arrange: Read returns without data, which is how a port reports that nothing arrived in time
        var serialPort = new TimedSerialPort { Response = null };

        using var client = new ModbusRtuClient();
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act
        var request = isAsync
            ? Task.Run(async () => { await client.ReadHoldingRegistersAsync<short>(1, 0, 1); })
            : Task.Run(() => { client.ReadHoldingRegisters<short>(1, 0, 1); });

        var completed = await Task.WhenAny(request, Task.Delay(TimeSpan.FromSeconds(10)));

        // Assert
        Assert.True(completed == request, "The request did not end.");
        await Assert.ThrowsAsync<TimeoutException>(() => request);
        Assert.Equal(1, serialPort.ReadCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_KeepsTheSilentIntervalBetweenTwoFrames(bool isAsync)
    {
        // Arrange: at 1200 baud 3.5 characters of 11 bits take 32 ms
        var serialPort = new TimedSerialPort { Response = ReadResponse() };

        using var client = new ModbusRtuClient { BaudRate = 1200 };
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act
        for (var i = 0; i < 3; i++)
        {
            var value = isAsync
                ? (await client.ReadHoldingRegistersAsync<short>(1, 0, 1)).Span[0]
                : client.ReadHoldingRegisters<short>(1, 0, 1)[0];

            Assert.Equal(42, value);
        }

        // Assert: the next request is not written before the line was silent for that time
        for (var i = 1; i < 3; i++)
        {
            var silence = Milliseconds(serialPort.ResponseTimes[i - 1], serialPort.WriteTimes[i]);

            Assert.True(silence >= 32, $"Request {i} followed the response after {silence:F2} ms.");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_GivesTheDevicesTimeAfterABroadcast(bool isAsync)
    {
        // Arrange: the frame of 8 bytes takes 9 ms at 9600 baud, the silent interval 4 ms
        var serialPort = new TimedSerialPort { Response = ReadResponse() };

        using var client = new ModbusRtuClient { BaudRate = 9600, BroadcastTurnaroundDelay = 150 };
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act
        if (isAsync)
        {
            await client.WriteSingleRegisterAsync(0, 5, (short)1);
            await client.ReadHoldingRegistersAsync<short>(1, 0, 1);
        }
        else
        {
            client.WriteSingleRegister(0, 5, (short)1);
            client.ReadHoldingRegisters<short>(1, 0, 1);
        }

        // Assert
        var gap = Milliseconds(serialPort.WriteTimes[0], serialPort.WriteTimes[1]);

        Assert.True(gap >= 150 + 9 + 4, $"The request followed the broadcast after {gap:F2} ms.");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_DropsWhatArrivesWhileItWaitsForTheLine(bool isAsync)
    {
        // Arrange: a device that answers a broadcast, which it should not (pymodbus does)
        var serialPort = new AnsweringSerialPort
        {
            AnswerToBroadcast = new byte[] { 0x00, 0x86, 0x0B, 0x52, 0x67 },
            Response = ReadResponse()
        };

        using var client = new ModbusRtuClient { BaudRate = 9600, BroadcastTurnaroundDelay = 150 };
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act
        short actual;

        if (isAsync)
        {
            await client.WriteSingleRegisterAsync(0, 5, (short)1);
            actual = (await client.ReadHoldingRegistersAsync<short>(1, 0, 1)).Span[0];
        }
        else
        {
            client.WriteSingleRegister(0, 5, (short)1);
            actual = client.ReadHoldingRegisters<short>(1, 0, 1)[0];
        }

        // Assert: the answer to the broadcast came 20 ms later and is not taken for the response
        Assert.Equal(42, actual);
        Assert.Equal(5, serialPort.Discarded);
    }

    /// <summary>
    /// A serial port with an input buffer: the answer to a broadcast arrives 20 ms after the
    /// broadcast, the response to another request with the request. The port looks at the clock
    /// whenever it is used; nothing in it depends on when a timer or another thread gets to run.
    /// </summary>
    private sealed class AnsweringSerialPort : IModbusRtuSerialPort, IModbusRtuSerialPortInput
    {
        private readonly List<byte> _input = new();
        private long _answerDueAt = long.MaxValue;

        public byte[] AnswerToBroadcast { get; set; } = Array.Empty<byte>();

        public byte[] Response { get; set; } = Array.Empty<byte>();

        public int Discarded { get; private set; }

        public string PortName => "answering test port";

        public bool IsOpen { get; private set; }

        public void Open() => IsOpen = true;

        public void Close() => IsOpen = false;

        public void DiscardInBuffer()
        {
            lock (_input)
            {
                ReceiveWhatIsDue();

                Discarded += _input.Count;
                _input.Clear();
            }
        }

        public int Read(byte[] buffer, int offset, int count)
        {
            lock (_input)
            {
                ReceiveWhatIsDue();

                var length = Math.Min(count, _input.Count);

                _input.CopyTo(0, buffer, offset, length);
                _input.RemoveRange(0, length);

                return length;
            }
        }

        public Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token)
            => Task.FromResult(Read(buffer, offset, count));

        public void Write(byte[] buffer, int offset, int count)
        {
            lock (_input)
            {
                ReceiveWhatIsDue();

                if (buffer[offset] == 0)
                    _answerDueAt = Stopwatch.GetTimestamp() + Stopwatch.Frequency / 50;

                else
                    _input.AddRange(Response);
            }
        }

        public Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }

        // the answer to the broadcast is in the input buffer from 20 ms after the broadcast on
        private void ReceiveWhatIsDue()
        {
            if (Stopwatch.GetTimestamp() >= _answerDueAt)
            {
                _answerDueAt = long.MaxValue;
                _input.AddRange(AnswerToBroadcast);
            }
        }
    }

    [Fact]
    public void Rtu_DoesNotWaitWhenTheLineHasBeenSilentAnyway()
    {
        // Arrange
        var serialPort = new TimedSerialPort { Response = ReadResponse() };

        using var client = new ModbusRtuClient { BaudRate = 300, BroadcastTurnaroundDelay = 2000 };
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        client.ReadHoldingRegisters<short>(1, 0, 1);

        // Act: the application comes back later than the silent interval of 128 ms
        Thread.Sleep(200);

        var watch = Stopwatch.StartNew();
        client.ReadHoldingRegisters<short>(1, 0, 1);
        watch.Stop();

        // Assert
        Assert.True(watch.ElapsedMilliseconds < 100, $"The request took {watch.ElapsedMilliseconds} ms.");
    }

    #endregion
}
