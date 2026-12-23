using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using Xunit.Sdk;

namespace FluentModbus.Tests;

/// <summary>
/// Lets the clients talk to a peer that answers with hand-built bytes. A well-behaved server never
/// produces most of these answers, which is why the peer is scripted here.
/// </summary>
public class ClientResponseValidationTests : IClassFixture<XUnitFixture>, IClassFixture<ClientResponseValidationTests.Certificates>
{
    /// <summary>The certificates of the TLS tests. They are created once, when the first test asks for them.</summary>
    public sealed class Certificates : IDisposable
    {
        private readonly Lazy<(X509Certificate2 Root, X509Certificate2 Server, X509Certificate2 Client)> _certificates = new(() =>
        {
            var root = TestPki.CreateRootCa();

            return (root, TestPki.Issue(root, CertificateSpec.Server()), TestPki.Issue(root, CertificateSpec.Client("client", "operator")));
        });

        public X509Certificate2 Root => _certificates.Value.Root;

        public X509Certificate2 Server => _certificates.Value.Server;

        public X509Certificate2 Client => _certificates.Value.Client;

        public void Dispose()
        {
            if (!_certificates.IsValueCreated)
                return;

            Root.Dispose();
            Server.Dispose();
            Client.Dispose();
        }
    }

    // No test waits this long when the client behaves; it only keeps a client that hangs from
    // blocking the test run.
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    private const ModbusExceptionCode NoExceptionCode = (ModbusExceptionCode)255;

    private readonly Certificates _certificates;

    public ClientResponseValidationTests(Certificates certificates) => _certificates = certificates;

    #region Scripted peer

    private sealed class PeerConnection
    {
        private readonly Stream _stream;

        public PeerConnection(int index, Stream stream)
        {
            Index = index;
            _stream = stream;
        }

        /// <summary>The number of the connection, starting at 0.</summary>
        public int Index { get; }

        public void Send(params byte[] data)
        {
            _stream.Write(data, 0, data.Length);
            _stream.Flush();
        }

        /// <summary>Reads exactly <paramref name="count"/> bytes.</summary>
        public byte[] Receive(int count)
        {
            var buffer = new byte[count];
            var received = 0;

            while (received < count)
            {
                var length = _stream.Read(buffer, received, count - received);

                if (length == 0)
                    throw new EndOfStreamException();

                received += length;
            }

            return buffer;
        }

        /// <summary>Reads one Modbus TCP request: the MBAP header and what its length field announces.</summary>
        public byte[] ReceiveTcpRequest()
        {
            var header = Receive(7);
            var pdu = Receive(((header[4] << 8) | header[5]) - 1);

            return header.Concat(pdu).ToArray();
        }

        /// <summary>Reads until the client closes the connection and returns what arrived.</summary>
        public byte[] ReceiveUntilClosed()
        {
            var received = new List<byte>();
            var buffer = new byte[256];

            try
            {
                while (true)
                {
                    var length = _stream.Read(buffer, 0, buffer.Length);

                    if (length == 0)
                        break;

                    received.AddRange(buffer.Take(length));
                }
            }
            catch (IOException)
            {
                // the client reset the connection
            }

            return received.ToArray();
        }
    }

    /// <summary>
    /// A TCP listener that runs <c>script</c> for every connection. The script ends when the
    /// client closes the connection (the read fails) or when it returns.
    /// </summary>
    private sealed class ScriptedPeer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly List<TcpClient> _clients = new();

        public ScriptedPeer(Action<PeerConnection> script, Func<Stream, Stream>? wrap = null)
        {
            Endpoint = EndpointSource.GetNext();
            _listener = new TcpListener(Endpoint);
            _listener.Start();

            _ = Task.Run(async () =>
            {
                try
                {
                    for (var index = 0; ; index++)
                    {
                        var tcpClient = await _listener.AcceptTcpClientAsync();
                        var connectionIndex = index;

                        lock (_clients)
                            _clients.Add(tcpClient);

                        _ = Task.Run(() =>
                        {
                            try
                            {
                                tcpClient.NoDelay = true;

                                using var stream = wrap is null
                                    ? tcpClient.GetStream()
                                    : wrap(tcpClient.GetStream());

                                script(new PeerConnection(connectionIndex, stream));
                            }
                            catch (Exception)
                            {
                                // the client went away or the test is over
                            }
                            finally
                            {
                                tcpClient.Dispose();
                            }
                        });
                    }
                }
                catch (Exception)
                {
                    // the listener was stopped
                }
            });
        }

        public IPEndPoint Endpoint { get; }

        public void Dispose()
        {
            _listener.Stop();

            lock (_clients)
            {
                foreach (var client in _clients)
                    client.Dispose();
            }
        }
    }

    /// <summary>An in-memory serial port: every request is answered with the chunks the script returns.</summary>
    private sealed class ScriptedSerialPort : IModbusRtuSerialPort
    {
        private readonly Func<byte[], IEnumerable<byte[]>> _answer;
        private IEnumerator<byte[]>? _chunks;

        public ScriptedSerialPort(Func<byte[], IEnumerable<byte[]>> answer) => _answer = answer;

        public string PortName => "scripted test port";

        public bool IsOpen { get; private set; }

        public int ReadCount { get; private set; }

        public List<byte[]> Requests { get; } = new();

        public void Open() => IsOpen = true;

        public void Close() => IsOpen = false;

        public int Read(byte[] buffer, int offset, int count)
        {
            ReadCount++;

            // like a serial port on which nothing arrives
            if (_chunks is null || !_chunks.MoveNext())
                throw new TimeoutException("The scripted serial port has no more data.");

            var chunk = _chunks.Current;

            if (chunk.Length > count)
                throw new InvalidOperationException("The scripted chunk does not fit into the buffer of the client.");

            Buffer.BlockCopy(chunk, 0, buffer, offset, chunk.Length);

            return chunk.Length;
        }

        public Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            try
            {
                return Task.FromResult(Read(buffer, offset, count));
            }
            catch (Exception ex)
            {
                return Task.FromException<int>(ex);
            }
        }

        public void Write(byte[] buffer, int offset, int count)
        {
            var request = buffer.AsSpan(offset, count).ToArray();

            Requests.Add(request);
            _chunks = _answer(request).GetEnumerator();
        }

        public Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// An in-memory serial port with an input buffer like a real one: what arrives stays there
    /// until it is read or discarded.
    /// </summary>
    private sealed class BufferingSerialPort : IModbusRtuSerialPort, IModbusRtuSerialPortInput
    {
        public Queue<byte[]> Input { get; } = new();

        /// <summary>What the device answers to a request; <see langword="null"/> means it stays silent.</summary>
        public Func<byte[], byte[]?> Answer { get; set; } = _ => null;

        public string PortName => "buffering test port";

        public bool IsOpen { get; private set; }

        public void Open() => IsOpen = true;

        public void Close() => IsOpen = false;

        public void DiscardInBuffer() => Input.Clear();

        public int Read(byte[] buffer, int offset, int count)
        {
            if (Input.Count == 0)
                throw new TimeoutException("The buffering serial port has no more data.");

            var chunk = Input.Dequeue();
            Buffer.BlockCopy(chunk, 0, buffer, offset, chunk.Length);

            return chunk.Length;
        }

        public Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            try
            {
                return Task.FromResult(Read(buffer, offset, count));
            }
            catch (Exception ex)
            {
                return Task.FromException<int>(ex);
            }
        }

        public void Write(byte[] buffer, int offset, int count)
        {
            if (Answer(buffer.AsSpan(offset, count).ToArray()) is byte[] response)
                Input.Enqueue(response);
        }

        public Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }
    }

    /// <summary>Thrown by a scripted peer that has sent far more than any client may accept.</summary>
    private sealed class FloodNotStoppedException : Exception
    {
        public FloodNotStoppedException() : base("The client kept reading although no valid frame can come out of this data.")
        {
            //
        }
    }

    #endregion

    #region Helpers

    private Stream WrapTls(Stream stream)
    {
        var sslStream = new SslStream(stream, leaveInnerStreamOpen: false, (_, _, _, _) => true);
        sslStream.AuthenticateAsServer(_certificates.Server, clientCertificateRequired: true, SslProtocols.Tls12 | SslProtocols.Tls13, checkCertificateRevocation: false);

        return sslStream;
    }

    private void Connect(ModbusTcpClient client, IPEndPoint endpoint, bool useTls)
    {
        if (useTls)
        {
            client.Connect(endpoint, new ModbusTcpClientSecurityOptions
            {
                Certificate = _certificates.Client,
                TrustedRootCertificates = new X509Certificate2Collection { _certificates.Root },
                TargetHost = "localhost"
            }, ModbusEndianness.BigEndian);
        }
        else
        {
            client.Connect(endpoint, ModbusEndianness.BigEndian);
        }
    }

    /// <summary>A Modbus TCP response that echoes the transaction and unit identifier of the request.</summary>
    private static byte[] TcpResponse(byte[] request, params byte[] pdu)
    {
        var length = pdu.Length + 1;
        var header = new byte[] { request[0], request[1], 0, 0, (byte)(length >> 8), (byte)length, request[6] };

        return header.Concat(pdu).ToArray();
    }

    private static byte[] Fc3Pdu(params ushort[] values)
    {
        var pdu = new List<byte> { 0x03, (byte)(values.Length * 2) };

        foreach (var value in values)
        {
            pdu.Add((byte)(value >> 8));
            pdu.Add((byte)value);
        }

        return pdu.ToArray();
    }

    /// <summary>Appends the CRC to a Modbus RTU frame.</summary>
    private static byte[] RtuFrame(params byte[] body)
    {
        ushort crc = 0xFFFF;

        foreach (var value in body)
        {
            crc ^= value;

            for (var i = 0; i < 8; i++)
                crc = (crc & 1) != 0 ? (ushort)((crc >> 1) ^ 0xA001) : (ushort)(crc >> 1);
        }

        return body.Concat(new[] { (byte)crc, (byte)(crc >> 8) }).ToArray();
    }

    /// <summary>Runs the synchronous variant on another thread, so that a client that hangs cannot block the test.</summary>
    private static Task Run(bool isAsync, Action sync, Func<Task> async)
        => isAsync ? async() : Task.Run(sync);

    private static async Task<short> ReadRegisterAsync(ModbusClient client, bool isAsync, int address)
    {
        short value = 0;

        await Within(Run(
            isAsync,
            () => value = client.ReadHoldingRegisters<short>(1, address, 1)[0],
            async () => value = (await client.ReadHoldingRegistersAsync<short>(1, address, 1)).Span[0]));

        return value;
    }

    /// <summary>Awaits the task, but not longer than <see cref="Guard"/>.</summary>
    private static async Task Within(Task task)
    {
        if (await Task.WhenAny(task, Task.Delay(Guard)) != task)
            throw new XunitException($"The client did not come back within {Guard.TotalSeconds:F0} s.");

        await task;
    }

    private static Task<Exception?> Catch(Task task)
        => Record.ExceptionAsync(() => Within(task));

    /// <summary>
    /// What the client does after a failure in the middle of a transaction: the connection is
    /// closed, and the next request says so instead of reading whatever the peer sends next.
    /// </summary>
    private static async Task AssertConnectionIsClosed(ModbusClient client, bool isAsync)
    {
        var isConnected = client.IsConnected;

        string? returned = null;

        var exception = await Catch(Run(
            isAsync,
            () => returned = "0x" + ((ushort)client.ReadHoldingRegisters<short>(1, 2, 1)[0]).ToString("X4"),
            async () => returned = "0x" + ((ushort)(await client.ReadHoldingRegistersAsync<short>(1, 2, 1)).Span[0]).ToString("X4")));

        Assert.True(
            exception is InvalidOperationException,
            returned is not null
                ? $"The request after the failure returned {returned}."
                : $"The request after the failure threw {exception?.GetType().Name}: {exception?.Message}");

        Assert.Contains("not connected", exception!.Message);
        Assert.False(isConnected, "IsConnected was still true after the failed request.");
    }

    private static void AssertMalformed(Exception? exception)
    {
        Assert.True(exception is ModbusException, $"Expected a ModbusException, but got {exception?.GetType().Name ?? "no exception"}: {exception?.Message}");
        Assert.Equal(NoExceptionCode, ((ModbusException)exception!).ExceptionCode);
    }

    #endregion

    #region R2-02: a response belongs to exactly one request

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Tcp_LateResponse_IsNotTakenAsTheAnswerToTheNextRequest(bool isAsync, bool useTls)
    {
        // Arrange
        using var clientGaveUp = new ManualResetEventSlim();
        using var lateAnswerSent = new ManualResetEventSlim();

        using var peer = new ScriptedPeer(connection =>
        {
            // The first request of the first connection is answered only after the client has
            // given up waiting. The value tells which request an answer belongs to.
            if (connection.Index == 0)
            {
                var first = connection.ReceiveTcpRequest();

                try
                {
                    if (clientGaveUp.Wait(Guard))
                        connection.Send(TcpResponse(first, Fc3Pdu((ushort)(0x1000 + first[9]))));
                }
                catch (IOException)
                {
                    // the client has closed the connection
                }
                finally
                {
                    lateAnswerSent.Set();
                }
            }

            while (true)
            {
                var request = connection.ReceiveTcpRequest();
                connection.Send(TcpResponse(request, Fc3Pdu((ushort)(0x1000 + request[9]))));
            }
        }, useTls ? WrapTls : null);

        using var client = new ModbusTcpClient { ReadTimeout = 500, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls);

        // Act
        var timeout = await Catch(Run(
            isAsync,
            () => client.ReadHoldingRegisters<short>(1, 1, 1),
            () => client.ReadHoldingRegistersAsync<short>(1, 1, 1)));

        clientGaveUp.Set();
        Assert.True(lateAnswerSent.Wait(Guard));

        // Assert
        Assert.True(timeout is IOException or TimeoutException, $"Expected a timeout, but got {timeout?.GetType().Name ?? "no exception"}: {timeout?.Message}");

        // the answer to request 1 must not be returned for request 2
        await AssertConnectionIsClosed(client, isAsync);

        // a new connection works again
        client.ReadTimeout = 10000;
        Connect(client, peer.Endpoint, useTls);

        Assert.True(client.IsConnected);
        Assert.Equal(0x1003, await ReadRegisterAsync(client, isAsync, address: 3));
        Assert.Equal(0x1004, await ReadRegisterAsync(client, isAsync, address: 4));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_CancelledRequest_ClosesTheConnection(bool useTls)
    {
        // Arrange
        using var requestReceived = new ManualResetEventSlim();

        using var peer = new ScriptedPeer(connection =>
        {
            connection.ReceiveTcpRequest();
            requestReceived.Set();
            connection.ReceiveUntilClosed();
        }, useTls ? WrapTls : null);

        using var client = new ModbusTcpClient { ReadTimeout = 20000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls);

        using var cts = new CancellationTokenSource();

        // Act
        var request = client.ReadHoldingRegistersAsync<short>(1, 1, 1, cts.Token);

        Assert.True(requestReceived.Wait(Guard));
        cts.Cancel();

        var exception = await Catch(request);

        // Assert
        Assert.True(exception is OperationCanceledException, $"Expected an OperationCanceledException, but got {exception?.GetType().Name ?? "no exception"}: {exception?.Message}");
        await AssertConnectionIsClosed(client, isAsync: true);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_ConnectionClosedByPeerInsteadOfAnAnswer_ClosesTheConnection(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection => connection.ReceiveTcpRequest());

        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls: false);

        // Act
        var exception = await Catch(Run(
            isAsync,
            () => client.ReadHoldingRegisters<short>(1, 1, 1),
            () => client.ReadHoldingRegistersAsync<short>(1, 1, 1)));

        // Assert
        Assert.NotNull(exception);
        Assert.IsNotType<XunitException>(exception);
        await AssertConnectionIsClosed(client, isAsync);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_ExternallyManagedTcpClient_FailedRequestClosesItsConnection(bool isAsync)
    {
        // Arrange: a peer that never answers
        using var peer = new ScriptedPeer(connection =>
        {
            connection.ReceiveTcpRequest();
            connection.ReceiveUntilClosed();
        });

        using var tcpClient = new TcpClient();
        tcpClient.Connect(peer.Endpoint);
        tcpClient.ReceiveTimeout = 500;

        using var client = new ModbusTcpClient();
        client.Initialize(tcpClient, ModbusEndianness.BigEndian);

        Assert.True(client.IsConnected);

        // Act
        var timeout = await Catch(Run(
            isAsync,
            () => client.ReadHoldingRegisters<short>(1, 1, 1),
            () => client.ReadHoldingRegistersAsync<short>(1, 1, 1)));

        // Assert
        Assert.True(timeout is IOException or TimeoutException, $"Expected a timeout, but got {timeout?.GetType().Name ?? "no exception"}: {timeout?.Message}");
        await AssertConnectionIsClosed(client, isAsync);
        Assert.False(tcpClient.Connected);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_ModbusExceptionResponse_KeepsTheConnection(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection =>
        {
            var first = connection.ReceiveTcpRequest();
            connection.Send(TcpResponse(first, 0x83, 0x02));

            while (true)
            {
                var request = connection.ReceiveTcpRequest();
                connection.Send(TcpResponse(request, Fc3Pdu((ushort)(0x1000 + request[9]))));
            }
        });

        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls: false);

        // Act
        var exception = await Catch(Run(
            isAsync,
            () => client.ReadHoldingRegisters<short>(1, 1, 1),
            () => client.ReadHoldingRegistersAsync<short>(1, 1, 1)));

        // Assert
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, Assert.IsType<ModbusException>(exception).ExceptionCode);
        Assert.True(client.IsConnected);
        Assert.Equal(0x1002, await ReadRegisterAsync(client, isAsync, address: 2));
    }

    #endregion

    #region Not connected

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_RequestBeforeConnect_SaysNotConnected(bool isAsync)
    {
        using var client = new ModbusTcpClient();

        await AssertConnectionIsClosed(client, isAsync);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_RequestAfterDisconnect_SaysNotConnected(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection =>
        {
            while (true)
            {
                var request = connection.ReceiveTcpRequest();
                connection.Send(TcpResponse(request, Fc3Pdu((ushort)(0x1000 + request[9]))));
            }
        });

        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls: false);

        Assert.Equal(0x1001, await ReadRegisterAsync(client, isAsync, address: 1));

        // Act
        client.Disconnect();

        // Assert
        await AssertConnectionIsClosed(client, isAsync);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_RequestAfterRejectedTlsHandshake_SaysNotConnected(bool isAsync)
    {
        // Arrange: the server presents a certificate of a CA the client does not trust
        using var otherRoot = TestPki.CreateRootCa("another CA");
        using var rogueCertificate = TestPki.Issue(otherRoot, CertificateSpec.Server());

        var clearText = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

        using var peer = new ScriptedPeer(connection =>
        {
            // whatever arrives after the failed handshake would have been sent without protection
            clearText.TrySetResult(connection.ReceiveUntilClosed());
        }, stream =>
        {
            var sslStream = new SslStream(stream, leaveInnerStreamOpen: true, (_, _, _, _) => true);

            try
            {
                sslStream.AuthenticateAsServer(rogueCertificate, clientCertificateRequired: false, SslProtocols.Tls12 | SslProtocols.Tls13, checkCertificateRevocation: false);
            }
            catch (Exception)
            {
                // the client rejects the certificate
            }

            return stream;
        });

        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };

        // Act
        var connectException = Record.Exception(() => Connect(client, peer.Endpoint, useTls: true));

        // Assert
        Assert.IsAssignableFrom<AuthenticationException>(connectException);
        await AssertConnectionIsClosed(client, isAsync);

        // The peer may still see the end of the TLS conversation, but never the request
        // (unit 1, read holding registers, address 2, quantity 1).
        await Within(clearText.Task);

        var received = await clearText.Task;
        var request = new byte[] { 0x01, 0x03, 0x00, 0x02, 0x00, 0x01 };

        Assert.DoesNotContain(
            Enumerable.Range(0, Math.Max(0, received.Length - request.Length + 1)),
            start => received.AsSpan(start, request.Length).SequenceEqual(request));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_RequestAfterConnectWithInvalidTimeout_SaysNotConnected(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection => connection.ReceiveUntilClosed());

        // a network stream does not accept a timeout of 0
        using var client = new ModbusTcpClient { ReadTimeout = 0 };

        // Act
        var connectException = Record.Exception(() => Connect(client, peer.Endpoint, useTls: false));

        // Assert
        Assert.IsType<ArgumentOutOfRangeException>(connectException);
        await AssertConnectionIsClosed(client, isAsync);
    }

    #endregion

    #region R2-17: the response must be the one the request implies

    private sealed record ResponseCase(Func<ModbusClient, bool, Task> Request, Func<byte[], byte[]> Response);

    private static Task ReadHolding(ModbusClient client, bool isAsync, int count = 1)
        => Run(isAsync, () => client.ReadHoldingRegisters<short>(1, 0x0200, count), () => client.ReadHoldingRegistersAsync<short>(1, 0x0200, count));

    private static Task ReadInput(ModbusClient client, bool isAsync)
        => Run(isAsync, () => client.ReadInputRegisters<short>(1, 0x0200, 1), () => client.ReadInputRegistersAsync<short>(1, 0x0200, 1));

    private static Task ReadCoils(ModbusClient client, bool isAsync, int quantity)
        => Run(isAsync, () => client.ReadCoils(1, 0x0200, quantity), () => client.ReadCoilsAsync(1, 0x0200, quantity));

    private static Task ReadDiscreteInputs(ModbusClient client, bool isAsync, int quantity)
        => Run(isAsync, () => client.ReadDiscreteInputs(1, 0x0200, quantity), () => client.ReadDiscreteInputsAsync(1, 0x0200, quantity));

    private static Task ReadWriteRegisters(ModbusClient client, bool isAsync)
        => Run(isAsync, () => client.ReadWriteMultipleRegisters<short, short>(1, 0x0200, 1, 0x0300, new short[] { 7 }), () => client.ReadWriteMultipleRegistersAsync<short, short>(1, 0x0200, 1, 0x0300, new short[] { 7 }));

    private static Task WriteCoil(ModbusClient client, bool isAsync)
        => Run(isAsync, () => client.WriteSingleCoil(1, 5, true), () => client.WriteSingleCoilAsync(1, 5, true));

    private static Task WriteRegister(ModbusClient client, bool isAsync)
        => Run(isAsync, () => client.WriteSingleRegister(1, 5, (short)0x1234), () => client.WriteSingleRegisterAsync(1, 5, (short)0x1234));

    private static Task WriteCoils(ModbusClient client, bool isAsync)
        => Run(isAsync, () => client.WriteMultipleCoils(1, 5, new bool[10]), () => client.WriteMultipleCoilsAsync(1, 5, new bool[10]));

    private static Task WriteRegisters(ModbusClient client, bool isAsync)
        => Run(isAsync, () => client.WriteMultipleRegisters(1, 5, new short[] { 1, 2 }), () => client.WriteMultipleRegistersAsync(1, 5, new short[] { 1, 2 }));

    private static readonly Dictionary<string, ResponseCase> MalformedResponses = new()
    {
        // MBAP header
        ["another transaction identifier"] = new((c, a) => ReadHolding(c, a), r => { var f = TcpResponse(r, Fc3Pdu(0xAAAA)); f[0] ^= 0xFF; f[1] ^= 0xFF; return f; }),
        ["the next transaction identifier"] = new((c, a) => ReadHolding(c, a), r => { var f = TcpResponse(r, Fc3Pdu(0xAAAA)); f[1]++; return f; }),
        ["protocol identifier not 0"] = new((c, a) => ReadHolding(c, a), r => { var f = TcpResponse(r, Fc3Pdu(0xAAAA)); f[3] = 1; return f; }),
        ["another unit identifier"] = new((c, a) => ReadHolding(c, a), r => { var f = TcpResponse(r, Fc3Pdu(0xAAAA)); f[6] = 99; return f; }),
        ["length field 0"] = new((c, a) => ReadHolding(c, a), r => new byte[] { r[0], r[1], 0, 0, 0, 0, r[6] }),
        ["length field 1"] = new((c, a) => ReadHolding(c, a), r => new byte[] { r[0], r[1], 0, 0, 0, 1, r[6] }),
        ["length field 255"] = new((c, a) => ReadHolding(c, a), r => new byte[] { r[0], r[1], 0, 0, 0, 255, r[6], 3, 2 }),
        ["length field 65535"] = new((c, a) => ReadHolding(c, a), r => new byte[] { r[0], r[1], 0, 0, 0xFF, 0xFF, r[6], 3, 2 }),
        ["length field 65535 and more data than the frame buffer holds"] = new((c, a) => ReadHolding(c, a), r => new byte[] { r[0], r[1], 0, 0, 0xFF, 0xFF, r[6], 3, 2 }.Concat(new byte[600]).ToArray()),

        // function code
        ["another function code"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x04, 0x02, 0xAA, 0xAA)),
        ["exception for another function code"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x84, 0x02)),
        ["exception without exception code"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x83)),
        ["exception with a byte too many"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x83, 0x02, 0x00)),
        ["function code only"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x03)),

        // read functions
        ["FC03 more registers than requested"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, Fc3Pdu(0xAAAA, 0xBBBB, 0xCCCC))),
        ["FC03 fewer registers than requested"] = new((c, a) => ReadHolding(c, a, count: 2), r => TcpResponse(r, Fc3Pdu(0xAAAA))),
        ["FC03 byte count 0 with data"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x03, 0x00, 0xAA, 0xAA)),
        ["FC03 byte count larger than the data"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x03, 0x04, 0xAA, 0xAA)),
        ["FC03 byte count smaller than the data"] = new((c, a) => ReadHolding(c, a), r => TcpResponse(r, 0x03, 0x02, 0xAA, 0xAA, 0xBB, 0xBB)),
        ["FC04 more registers than requested"] = new(ReadInput, r => TcpResponse(r, 0x04, 0x04, 0xAA, 0xAA, 0xBB, 0xBB)),
        ["FC01 more bytes than requested"] = new((c, a) => ReadCoils(c, a, quantity: 9), r => TcpResponse(r, 0x01, 0x03, 0x01, 0x02, 0x03)),
        ["FC01 fewer bytes than requested"] = new((c, a) => ReadCoils(c, a, quantity: 9), r => TcpResponse(r, 0x01, 0x01, 0xFF)),
        ["FC02 more bytes than requested"] = new((c, a) => ReadDiscreteInputs(c, a, quantity: 8), r => TcpResponse(r, 0x02, 0x02, 0x01, 0x02)),
        ["FC23 more registers than requested"] = new(ReadWriteRegisters, r => TcpResponse(r, 0x17, 0x04, 0xAA, 0xAA, 0xBB, 0xBB)),

        // write functions echo the request
        ["FC05 another address"] = new(WriteCoil, r => TcpResponse(r, 0x05, 0x00, 0x06, 0xFF, 0x00)),
        ["FC05 another value"] = new(WriteCoil, r => TcpResponse(r, 0x05, 0x00, 0x05, 0x00, 0x00)),
        ["FC05 too short"] = new(WriteCoil, r => TcpResponse(r, 0x05, 0x00, 0x05)),
        ["FC06 another address"] = new(WriteRegister, r => TcpResponse(r, 0x06, 0x00, 0x06, 0x12, 0x34)),
        ["FC06 another value"] = new(WriteRegister, r => TcpResponse(r, 0x06, 0x00, 0x05, 0x43, 0x21)),
        ["FC15 another quantity"] = new(WriteCoils, r => TcpResponse(r, 0x0F, 0x00, 0x05, 0x00, 0x09)),
        ["FC16 another address"] = new(WriteRegisters, r => TcpResponse(r, 0x10, 0x00, 0x06, 0x00, 0x02)),
        ["FC16 another quantity"] = new(WriteRegisters, r => TcpResponse(r, 0x10, 0x00, 0x05, 0x00, 0x03)),
        ["FC16 a byte too many"] = new(WriteRegisters, r => TcpResponse(r, 0x10, 0x00, 0x05, 0x00, 0x02, 0x00)),
    };

    public static IEnumerable<object[]> MalformedResponseCases()
        => MalformedResponses.Keys.SelectMany(name => new[] { new object[] { name, false }, new object[] { name, true } });

    [Theory]
    [MemberData(nameof(MalformedResponseCases))]
    public async Task Tcp_MalformedResponse_IsRejectedAndClosesTheConnection(string name, bool isAsync)
    {
        // Arrange
        var responseCase = MalformedResponses[name];

        using var peer = new ScriptedPeer(connection =>
        {
            connection.Send(responseCase.Response(connection.ReceiveTcpRequest()));
            connection.ReceiveUntilClosed();
        });

        // A frame is rejected by what it says, not by waiting for more: a rejection that only
        // comes with the read timeout is an IOException or TimeoutException and fails the test.
        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls: false);

        // Act
        var exception = await Catch(responseCase.Request(client, isAsync));

        // Assert
        AssertMalformed(exception);
        await AssertConnectionIsClosed(client, isAsync);
    }

    private static readonly Dictionary<string, ResponseCase> WellFormedResponses = new()
    {
        ["FC01, 8 coils"] = new((c, a) => ReadCoils(c, a, quantity: 8), r => TcpResponse(r, 0x01, 0x01, 0xFF)),
        ["FC01, 9 coils"] = new((c, a) => ReadCoils(c, a, quantity: 9), r => TcpResponse(r, 0x01, 0x02, 0xFF, 0x01)),
        ["FC02, 1 input"] = new((c, a) => ReadDiscreteInputs(c, a, quantity: 1), r => TcpResponse(r, 0x02, 0x01, 0x01)),
        ["FC03, 2 registers"] = new((c, a) => ReadHolding(c, a, count: 2), r => TcpResponse(r, Fc3Pdu(0xAAAA, 0xBBBB))),
        ["FC04, 1 register"] = new(ReadInput, r => TcpResponse(r, 0x04, 0x02, 0xAA, 0xAA)),
        ["FC05"] = new(WriteCoil, r => TcpResponse(r, 0x05, 0x00, 0x05, 0xFF, 0x00)),
        ["FC06"] = new(WriteRegister, r => TcpResponse(r, 0x06, 0x00, 0x05, 0x12, 0x34)),
        ["FC15"] = new(WriteCoils, r => TcpResponse(r, 0x0F, 0x00, 0x05, 0x00, 0x0A)),
        ["FC16"] = new(WriteRegisters, r => TcpResponse(r, 0x10, 0x00, 0x05, 0x00, 0x02)),
        ["FC23"] = new(ReadWriteRegisters, r => TcpResponse(r, 0x17, 0x02, 0xAA, 0xAA)),
    };

    public static IEnumerable<object[]> WellFormedResponseCases()
        => WellFormedResponses.Keys.SelectMany(name => new[] { new object[] { name, false }, new object[] { name, true } });

    [Theory]
    [MemberData(nameof(WellFormedResponseCases))]
    public async Task Tcp_WellFormedResponse_IsAccepted(string name, bool isAsync)
    {
        // Arrange
        var responseCase = WellFormedResponses[name];

        using var peer = new ScriptedPeer(connection =>
        {
            while (true)
                connection.Send(responseCase.Response(connection.ReceiveTcpRequest()));
        });

        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls: false);

        // Act / Assert: twice, to see that the connection stays usable
        await Within(responseCase.Request(client, isAsync));
        await Within(responseCase.Request(client, isAsync));

        Assert.True(client.IsConnected);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_ResponseInSmallPieces_IsAccepted(bool isAsync)
    {
        // Arrange: every byte of the answer arrives on its own
        using var peer = new ScriptedPeer(connection =>
        {
            while (true)
            {
                var request = connection.ReceiveTcpRequest();

                foreach (var value in TcpResponse(request, Fc3Pdu((ushort)(0x1000 + request[9]))))
                    connection.Send(value);
            }
        });

        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls: false);

        // Act / Assert
        Assert.Equal(0x1001, await ReadRegisterAsync(client, isAsync, address: 1));
        Assert.Equal(0x1002, await ReadRegisterAsync(client, isAsync, address: 2));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_ReadRegisters_ReturnsExactlyTheRequestedRegisters(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection =>
        {
            while (true)
                connection.Send(TcpResponse(connection.ReceiveTcpRequest(), Fc3Pdu(0x0102, 0x0304)));
        });

        using var client = new ModbusTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        Connect(client, peer.Endpoint, useTls: false);

        // Act
        var actual = isAsync
            ? (await client.ReadHoldingRegistersAsync<short>(1, 0, 2)).ToArray()
            : client.ReadHoldingRegisters<short>(1, 0, 2).ToArray();

        // Assert
        Assert.Equal(new short[] { 0x0102, 0x0304 }, actual);
    }

    #endregion

    #region R2-17: time limits

    [Fact]
    public void TimeoutsAreFiniteByDefault()
    {
        using var tcpClient = new ModbusTcpClient();
        using var rtuOverTcpClient = new ModbusRtuOverTcpClient();

        Assert.Equal(5000, tcpClient.ReadTimeout);
        Assert.Equal(5000, tcpClient.WriteTimeout);
        Assert.Equal(5000, rtuOverTcpClient.ReadTimeout);
        Assert.Equal(5000, rtuOverTcpClient.WriteTimeout);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tcp_InfiniteTimeout_IsStillAllowed(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection =>
        {
            while (true)
            {
                var request = connection.ReceiveTcpRequest();
                connection.Send(TcpResponse(request, Fc3Pdu((ushort)(0x1000 + request[9]))));
            }
        });

        using var client = new ModbusTcpClient { ReadTimeout = Timeout.Infinite, WriteTimeout = Timeout.Infinite };
        Connect(client, peer.Endpoint, useTls: false);

        // Act / Assert
        Assert.Equal(0x1001, await ReadRegisterAsync(client, isAsync, address: 1));
        Assert.Equal(0x1002, await ReadRegisterAsync(client, isAsync, address: 2));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task ResponseThatTricklesIn_DoesNotKeepTheRequestAliveBeyondTheReadTimeout(bool isAsync, bool rtuOverTcp)
    {
        // Arrange: a well-formed response of 100 registers, one byte every 100 ms. Every byte
        // arrives long before the read timeout of 1 s, the whole response takes more than 20 s.
        using var peer = new ScriptedPeer(connection =>
        {
            var registers = Fc3Pdu(Enumerable.Repeat((ushort)0xAAAA, 100).ToArray());

            var response = rtuOverTcp
                ? RtuFrame(new byte[] { 0x01 }.Concat(registers).ToArray())
                : TcpResponse(connection.ReceiveTcpRequest(), registers);

            if (rtuOverTcp)
                connection.Receive(RtuReadRequestLength);

            foreach (var value in response)
            {
                connection.Send(value);
                Thread.Sleep(100);
            }

            connection.ReceiveUntilClosed();
        });

        ModbusClient client;

        if (rtuOverTcp)
        {
            var rtuOverTcpClient = new ModbusRtuOverTcpClient { ReadTimeout = 1000, WriteTimeout = 5000 };
            rtuOverTcpClient.Connect(peer.Endpoint, ModbusEndianness.BigEndian);
            client = rtuOverTcpClient;
        }
        else
        {
            var tcpClient = new ModbusTcpClient { ReadTimeout = 1000, WriteTimeout = 5000 };
            Connect(tcpClient, peer.Endpoint, useTls: false);
            client = tcpClient;
        }

        using var _ = (IDisposable)client;

        // Act
        var exception = await Catch(Run(
            isAsync,
            () => client.ReadHoldingRegisters<short>(1, 0, 100),
            () => client.ReadHoldingRegistersAsync<short>(1, 0, 100)));

        // Assert
        Assert.True(exception is IOException or TimeoutException, $"Expected a timeout, but got {exception?.GetType().Name ?? "no exception"}: {exception?.Message}");
        Assert.Equal(isAsync, exception is TimeoutException);
        await AssertConnectionIsClosed(client, isAsync);
    }

    #endregion

    #region Modbus RTU over TCP

    private static Task<Exception?> RtuRead(ModbusClient client, bool isAsync, int address = 1, int count = 1)
        => Catch(Run(isAsync, () => client.ReadHoldingRegisters<short>(1, address, count), () => client.ReadHoldingRegistersAsync<short>(1, address, count)));

    // a request to read holding registers: unit, function code, address, quantity, CRC
    private const int RtuReadRequestLength = 8;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RtuOverTcp_LateResponse_IsNotTakenAsTheAnswerToTheNextRequest(bool isAsync)
    {
        // Arrange
        using var clientGaveUp = new ManualResetEventSlim();
        using var lateAnswerSent = new ManualResetEventSlim();

        using var peer = new ScriptedPeer(connection =>
        {
            if (connection.Index == 0)
            {
                var first = connection.Receive(RtuReadRequestLength);

                try
                {
                    if (clientGaveUp.Wait(Guard))
                        connection.Send(RtuFrame(0x01, 0x03, 0x02, 0x10, first[3]));
                }
                catch (IOException)
                {
                    // the client has closed the connection
                }
                finally
                {
                    lateAnswerSent.Set();
                }
            }

            while (true)
            {
                var request = connection.Receive(RtuReadRequestLength);
                connection.Send(RtuFrame(0x01, 0x03, 0x02, 0x10, request[3]));
            }
        });

        using var client = new ModbusRtuOverTcpClient { ReadTimeout = 500, WriteTimeout = 5000 };
        client.Connect(peer.Endpoint, ModbusEndianness.BigEndian);

        // Act
        var timeout = await RtuRead(client, isAsync, address: 1);

        clientGaveUp.Set();
        Assert.True(lateAnswerSent.Wait(Guard));

        // Assert
        Assert.True(timeout is IOException or TimeoutException, $"Expected a timeout, but got {timeout?.GetType().Name ?? "no exception"}: {timeout?.Message}");
        await AssertConnectionIsClosed(client, isAsync);

        client.ReadTimeout = 10000;
        client.Connect(peer.Endpoint, ModbusEndianness.BigEndian);

        Assert.True(client.IsConnected);
        Assert.Equal(0x1003, await ReadRegisterAsync(client, isAsync, address: 3));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RtuOverTcp_ConnectionClosedByPeerInsteadOfAnAnswer_EndsTheRequest(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection => connection.Receive(RtuReadRequestLength));

        using var client = new ModbusRtuOverTcpClient { ReadTimeout = 20000, WriteTimeout = 5000 };
        client.Connect(peer.Endpoint, ModbusEndianness.BigEndian);

        // Act
        var exception = await RtuRead(client, isAsync);

        // Assert
        Assert.NotNull(exception);
        Assert.False(exception is XunitException, exception!.Message);
        await AssertConnectionIsClosed(client, isAsync);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RtuOverTcp_DataWithoutValidFrame_EndsTheRequest(bool isAsync)
    {
        // Arrange: 64 kB that never become a frame, then silence
        using var peer = new ScriptedPeer(connection =>
        {
            connection.Receive(RtuReadRequestLength);

            var garbage = Enumerable.Repeat((byte)0x55, 1024).ToArray();

            try
            {
                for (var i = 0; i < 64; i++)
                    connection.Send(garbage);
            }
            catch (IOException)
            {
                // the client has closed the connection
            }

            connection.ReceiveUntilClosed();
        });

        // A rejection that only comes with the read timeout is an IOException or TimeoutException.
        using var client = new ModbusRtuOverTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        client.Connect(peer.Endpoint, ModbusEndianness.BigEndian);

        // Act
        var exception = await RtuRead(client, isAsync);

        // Assert
        AssertMalformed(exception);
        await AssertConnectionIsClosed(client, isAsync);
    }

    [Theory]
    [InlineData("another function code", false)]
    [InlineData("another function code", true)]
    [InlineData("more registers than requested", false)]
    [InlineData("more registers than requested", true)]
    [InlineData("byte count 0 with data", false)]
    [InlineData("byte count 0 with data", true)]
    public async Task RtuOverTcp_MalformedResponse_IsRejectedAndClosesTheConnection(string name, bool isAsync)
    {
        // Arrange
        var response = name switch
        {
            "another function code" => RtuFrame(0x01, 0x04, 0x02, 0xAA, 0xAA),
            "more registers than requested" => RtuFrame(0x01, 0x03, 0x06, 0xAA, 0xAA, 0xBB, 0xBB, 0xCC, 0xCC),
            "byte count 0 with data" => RtuFrame(0x01, 0x03, 0x00, 0xAA, 0xAA),
            _ => throw new ArgumentException(name)
        };

        using var peer = new ScriptedPeer(connection =>
        {
            connection.Receive(RtuReadRequestLength);
            connection.Send(response);
            connection.ReceiveUntilClosed();
        });

        using var client = new ModbusRtuOverTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        client.Connect(peer.Endpoint, ModbusEndianness.BigEndian);

        // Act
        var exception = await RtuRead(client, isAsync);

        // Assert
        AssertMalformed(exception);
        await AssertConnectionIsClosed(client, isAsync);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RtuOverTcp_ModbusExceptionResponse_KeepsTheConnection(bool isAsync)
    {
        // Arrange
        using var peer = new ScriptedPeer(connection =>
        {
            connection.Receive(RtuReadRequestLength);
            connection.Send(RtuFrame(0x01, 0x83, 0x02));

            while (true)
            {
                var request = connection.Receive(RtuReadRequestLength);
                connection.Send(RtuFrame(0x01, 0x03, 0x02, 0x10, request[3]));
            }
        });

        using var client = new ModbusRtuOverTcpClient { ReadTimeout = 10000, WriteTimeout = 5000 };
        client.Connect(peer.Endpoint, ModbusEndianness.BigEndian);

        // Act
        var exception = await RtuRead(client, isAsync);

        // Assert
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, Assert.IsType<ModbusException>(exception).ExceptionCode);
        Assert.True(client.IsConnected);
        Assert.Equal(0x1002, await ReadRegisterAsync(client, isAsync, address: 2));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RtuOverTcp_RequestBeforeConnect_SaysNotConnected(bool isAsync)
    {
        using var client = new ModbusRtuOverTcpClient();

        await AssertConnectionIsClosed(client, isAsync);
    }

    #endregion

    #region Modbus RTU on a serial line

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_DataWithoutValidFrame_EndsTheRequest(bool isAsync)
    {
        // Arrange: the line delivers the start of a frame for the right unit, over and over
        static IEnumerable<byte[]> Flood()
        {
            for (var i = 0; i < 10000; i++)
                yield return new byte[] { 0x01, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };

            throw new FloodNotStoppedException();
        }

        var serialPort = new ScriptedSerialPort(_ => Flood());

        using var client = new ModbusRtuClient();
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act
        var exception = await RtuRead(client, isAsync);

        // Assert
        AssertMalformed(exception);
        Assert.True(serialPort.ReadCount <= 256, $"The client read {serialPort.ReadCount} times.");
    }

    [Theory]
    [InlineData("more registers than requested", false)]
    [InlineData("more registers than requested", true)]
    [InlineData("another function code", false)]
    [InlineData("another function code", true)]
    [InlineData("FC16 another address", false)]
    [InlineData("FC16 another address", true)]
    public async Task Rtu_MalformedResponse_IsRejected(string name, bool isAsync)
    {
        // Arrange
        var response = name switch
        {
            "more registers than requested" => RtuFrame(0x01, 0x03, 0x06, 0xAA, 0xAA, 0xBB, 0xBB, 0xCC, 0xCC),
            "another function code" => RtuFrame(0x01, 0x04, 0x02, 0xAA, 0xAA),
            "FC16 another address" => RtuFrame(0x01, 0x10, 0x00, 0x06, 0x00, 0x02),
            _ => throw new ArgumentException(name)
        };

        var serialPort = new ScriptedSerialPort(_ => new[] { response });

        using var client = new ModbusRtuClient();
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act
        var exception = name.StartsWith("FC16")
            ? await Catch(WriteRegisters(client, isAsync))
            : await RtuRead(client, isAsync);

        // Assert
        AssertMalformed(exception);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_WellFormedResponses_AreAccepted(bool isAsync)
    {
        // Arrange
        var serialPort = new ScriptedSerialPort(request => request[1] switch
        {
            0x03 => new[] { RtuFrame(0x01, 0x03, 0x02, 0x10, request[3]) },
            0x10 => new[] { RtuFrame(0x01, 0x10, request[2], request[3], request[4], request[5]) },
            _ => Array.Empty<byte[]>()
        });

        using var client = new ModbusRtuClient();
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act / Assert
        Assert.Equal(0x1001, await ReadRegisterAsync(client, isAsync, address: 1));
        await Within(WriteRegisters(client, isAsync));
        Assert.Equal(0x1002, await ReadRegisterAsync(client, isAsync, address: 2));

        // a broadcast is not answered
        await Within(Run(
            isAsync,
            () => client.WriteMultipleRegisters(0, 5, new short[] { 1, 2 }),
            () => client.WriteMultipleRegistersAsync(0, 5, new short[] { 1, 2 })));

        Assert.Equal(4, serialPort.Requests.Count);
        Assert.Equal(0, serialPort.Requests[3][0]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_ResponseInTwoPieces_IsAccepted(bool isAsync)
    {
        // Arrange
        var serialPort = new ScriptedSerialPort(request =>
        {
            var response = RtuFrame(0x01, 0x03, 0x02, 0x10, request[3]);
            return new[] { response[..3], response[3..] };
        });

        using var client = new ModbusRtuClient();
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act / Assert
        Assert.Equal(0x1001, await ReadRegisterAsync(client, isAsync, address: 1));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_LateResponse_IsNotTakenAsTheAnswerToTheNextRequest(bool isAsync)
    {
        // Arrange
        var serialPort = new BufferingSerialPort();

        using var client = new ModbusRtuClient();
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        // Act: the device does not answer request 1 in time ...
        var timeout = await RtuRead(client, isAsync, address: 1);

        // ... its answer arrives afterwards and waits in the input buffer ...
        serialPort.Input.Enqueue(RtuFrame(0x01, 0x03, 0x02, 0x10, 0x01));

        // ... and request 2 is answered in time.
        serialPort.Answer = request => RtuFrame(0x01, 0x03, 0x02, 0x10, request[3]);

        var actual = await ReadRegisterAsync(client, isAsync, address: 2);

        // Assert
        Assert.IsType<TimeoutException>(timeout);
        Assert.Equal(0x1002, actual);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_RequestBeforeInitialize_SaysNotConnected(bool isAsync)
    {
        using var client = new ModbusRtuClient();

        await AssertConnectionIsClosed(client, isAsync);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rtu_RequestAfterClose_SaysNotConnected(bool isAsync)
    {
        // Arrange
        var serialPort = new ScriptedSerialPort(request => new[] { RtuFrame(0x01, 0x03, 0x02, 0x10, request[3]) });

        using var client = new ModbusRtuClient();
        client.Initialize(serialPort, ModbusEndianness.BigEndian);

        Assert.Equal(0x1001, await ReadRegisterAsync(client, isAsync, address: 1));

        // Act
        client.Close();

        // Assert
        await AssertConnectionIsClosed(client, isAsync);
    }

    #endregion
}
