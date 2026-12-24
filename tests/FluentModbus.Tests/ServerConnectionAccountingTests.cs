using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// The bookkeeping of the TCP server around its connections: disposing, starting again, the
/// limits, and what reaches the log.
/// </summary>
public class ServerConnectionAccountingTests : IClassFixture<XUnitFixture>, IDisposable
{
    private readonly X509Certificate2 _root = TestPki.CreateRootCa();
    private readonly X509Certificate2 _serverCertificate;
    private readonly X509Certificate2 _clientCertificate;

    public ServerConnectionAccountingTests()
    {
        _serverCertificate = TestPki.Issue(_root, CertificateSpec.Server());
        _clientCertificate = TestPki.Issue(_root, CertificateSpec.Client("client", "operator"));
    }

    public void Dispose()
    {
        _root.Dispose();
        _serverCertificate.Dispose();
        _clientCertificate.Dispose();
    }

    private ModbusTcpServerSecurityOptions ServerOptions() => new()
    {
        Certificate = _serverCertificate,
        TrustedRootCertificates = new X509Certificate2Collection { _root },
        Authorize = _ => true
    };

    private ModbusTcpClient ConnectSecure(IPEndPoint endpoint, X509Certificate2? certificate = null)
    {
        var client = new ModbusTcpClient { ReadTimeout = 5000 };

        try
        {
            client.Connect(endpoint, new ModbusTcpClientSecurityOptions
            {
                Certificate = certificate ?? _clientCertificate,
                TrustedRootCertificates = new X509Certificate2Collection { _root },
                TargetHost = "localhost"
            }, ModbusEndianness.BigEndian);
        }
        catch
        {
            client.Dispose();
            throw;
        }

        return client;
    }

    private static bool CanRead(ModbusTcpClient client)
    {
        try
        {
            client.ReadHoldingRegisters<short>(0, 0, 1);
            return true;
        }
        catch (Exception ex) when (ex is not ModbusException)
        {
            return false;
        }
    }

    private bool CanConnectAndRead(IPEndPoint endpoint, X509Certificate2? certificate = null)
    {
        try
        {
            using var client = ConnectSecure(endpoint, certificate);
            return CanRead(client);
        }
        catch (Exception)
        {
            return false;
        }
    }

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

    private static bool IsPortFree(IPEndPoint endpoint)
    {
        try
        {
            var probe = new TcpListener(endpoint);
            probe.Start();
            probe.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    /// <summary>A TCP connection that never starts the TLS handshake.</summary>
    private static TcpClient ConnectWithoutHandshake(IPEndPoint endpoint)
    {
        var client = new TcpClient();
        client.Connect(endpoint);
        return client;
    }

    /// <summary>Whether the server has not closed the connection.</summary>
    private static bool IsOpen(TcpClient client)
    {
        client.ReceiveTimeout = 200;

        try
        {
            return client.GetStream().Read(new byte[1], 0, 1) != 0;
        }
        catch (IOException ex) when (ex.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut })
        {
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    // ----- Dispose -----

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Dispose_WithoutStop_ClosesTheListenerAndTheConnections(bool isSecure)
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var server = new ModbusTcpServer();

        if (isSecure)
            server.StartSecure(endpoint, ServerOptions());
        else
            server.Start(endpoint);

        using var client = new ModbusTcpClient { ReadTimeout = 3000 };

        if (isSecure)
        {
            client.Connect(endpoint, new ModbusTcpClientSecurityOptions
            {
                Certificate = _clientCertificate,
                TrustedRootCertificates = new X509Certificate2Collection { _root },
                TargetHost = "localhost"
            }, ModbusEndianness.BigEndian);
        }
        else
        {
            client.Connect(endpoint, ModbusEndianness.BigEndian);
        }

        client.WriteSingleRegister(0, 1, (short)1);

        // Act
        server.Dispose();

        // Assert
        Assert.Equal(0, server.ConnectionCount);
        Assert.ThrowsAny<Exception>(() => client.WriteSingleRegister(0, 2, (short)0x7777));
        Assert.Equal(0, server.GetHoldingRegisters()[2]);
        Assert.True(WaitUntil(() => IsPortFree(endpoint), 5000), "The port is still in use.");
    }

    [Fact]
    public void Dispose_WithoutStop_ClosesTheSerialPortOfAnRtuServer()
    {
        var serialPort = new DuplexSerialPort();
        var server = new ModbusRtuServer(unitIdentifier: 1);
        server.Start(serialPort);
        Assert.True(serialPort.IsOpen);

        server.Dispose();

        Assert.False(serialPort.IsOpen);
    }

    // ----- starting again -----

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Restart_DoesNotChangeTheNumberOfHandshakePlaces(bool withStop)
    {
        // Arrange
        ModbusTcpServerSecurityOptions Options()
        {
            var options = ServerOptions();
            options.HandshakeTimeout = TimeSpan.FromSeconds(30);
            options.MaxPendingHandshakes = 3;
            options.MaxPendingHandshakesPerAddress = 0;
            return options;
        }

        var endpoint = EndpointSource.GetNext();
        var endpoint2 = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, Options());

        var stalled = Enumerable.Range(0, 3).Select(_ => ConnectWithoutHandshake(endpoint)).ToList();
        var second = new List<TcpClient>();

        try
        {
            Thread.Sleep(300);

            // Act: start again while three handshakes of the first start hold their places
            if (withStop)
                server.Stop();

            server.StartSecure(endpoint2, Options());
            Thread.Sleep(500);

            for (var i = 0; i < 8; i++)
                second.Add(ConnectWithoutHandshake(endpoint2));

            // Assert: three handshakes are in progress, the others had to make room. Seen from
            // the client a connection is also open as long as the server has not accepted it or
            // has not finished closing it, so the number is given time to settle, and then has
            // to stay where it is.
            Assert.True(WaitUntil(() => second.Count(IsOpen) == 3, 20000), "The number of open connections did not become three.");
            Thread.Sleep(500);
            Assert.Equal(3, second.Count(IsOpen));

            // and the places are not lost either
            Assert.True(CanConnectAndRead(endpoint2));
        }
        finally
        {
            stalled.ForEach(client => client.Dispose());
            second.ForEach(client => client.Dispose());
        }
    }

    [Fact]
    public void Start_WithoutStop_ReleasesTheListenerOfThePreviousStart()
    {
        var endpoint = EndpointSource.GetNext();
        var endpoint2 = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);
        server.Start(endpoint2);

        Assert.True(WaitUntil(() => IsPortFree(endpoint), 5000), "The first port is still in use.");

        // the same endpoint again, also without Stop()
        server.Start(endpoint2);

        using var client = new ModbusTcpClient { ReadTimeout = 3000 };
        client.Connect(endpoint2);
        client.ReadHoldingRegisters<short>(0, 0, 1);
    }

    private sealed class ListenerProvider : ITcpClientProvider
    {
        private readonly TcpListener _listener;

        public ListenerProvider(IPEndPoint endpoint)
        {
            _listener = new TcpListener(endpoint);
            _listener.Start();
        }

        public Task<TcpClient> AcceptTcpClientAsync() => _listener.AcceptTcpClientAsync();

        public void Dispose() => _listener.Stop();
    }

    [Fact]
    public void Restart_OnTheSameProvider_ServesTheFirstConnection()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        using var provider = new ListenerProvider(endpoint);

        using var server = new ModbusTcpServer();
        server.Start(provider, leaveOpen: true);

        // Act: the accept of the first start is still waiting when the second start begins
        server.Start(provider, leaveOpen: true);

        // Assert: every connection is served, also the one the first accept returns
        for (var i = 0; i < 3; i++)
        {
            using var client = new ModbusTcpClient { ReadTimeout = 3000 };
            client.Connect(endpoint);
            client.ReadHoldingRegisters<short>(0, 0, 1);
        }

        server.Stop();
    }

    // ----- limits -----

    [Fact]
    public void HandshakePlaces_HeldByStalledConnections_DoNotLockOutAClient()
    {
        // Arrange: the same address holds every place
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(30);

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        var stalled = Enumerable.Range(0, options.MaxPendingHandshakesPerAddress).Select(_ => ConnectWithoutHandshake(endpoint)).ToList();

        try
        {
            Thread.Sleep(300);

            // Act + Assert
            for (var i = 0; i < 3; i++)
                Assert.True(CanConnectAndRead(endpoint));
        }
        finally
        {
            stalled.ForEach(client => client.Dispose());
        }
    }

    [Fact]
    public void MaxConnections_ReachedByStalledHandshakes_DoesNotLockOutAClient()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(30);
        options.MaxPendingHandshakes = 0;
        options.MaxPendingHandshakesPerAddress = 0;

        using var server = new ModbusTcpServer { MaxConnections = 3 };
        server.StartSecure(endpoint, options);

        var stalled = Enumerable.Range(0, 3).Select(_ => ConnectWithoutHandshake(endpoint)).ToList();
        var clients = new List<ModbusTcpClient>();

        try
        {
            Thread.Sleep(300);

            // Act: three clients take the three connections ...
            for (var i = 0; i < 3; i++)
            {
                clients.Add(ConnectSecure(endpoint));
                Assert.True(CanRead(clients[i]));
            }

            // Assert: ... and connections that are served do not make room
            Assert.False(CanConnectAndRead(endpoint));
            Assert.Equal(3, server.ConnectionCount);
            Assert.All(clients, client => Assert.True(CanRead(client)));
        }
        finally
        {
            stalled.ForEach(client => client.Dispose());
            clients.ForEach(client => client.Dispose());
        }
    }

    [Fact]
    public void MaxConnectionsPerAddress_LimitsTheConnectionsOfOneAddress()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer { MaxConnectionsPerAddress = 2 };
        server.Start(endpoint);

        var clients = new List<ModbusTcpClient>();

        try
        {
            for (var i = 0; i < 2; i++)
            {
                var client = new ModbusTcpClient { ReadTimeout = 3000 };
                client.Connect(endpoint);
                client.ReadHoldingRegisters<short>(0, 0, 1);
                clients.Add(client);
            }

            // Act
            using var third = new ModbusTcpClient { ReadTimeout = 3000 };
            third.Connect(endpoint);

            // Assert
            Assert.False(CanRead(third));
            Assert.Equal(2, server.ConnectionCount);
            Assert.All(clients, client => Assert.True(CanRead(client)));
        }
        finally
        {
            clients.ForEach(client => client.Dispose());
        }
    }

    [Theory]
    [InlineData("192.0.2.7", "192.0.2.7")]
    [InlineData("::ffff:192.0.2.7", "192.0.2.7")]
    [InlineData("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::")]
    [InlineData("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::")]
    [InlineData("2001:db8:1:3::1", "2001:db8:1:3::")]
    public void AddressKey_TreatsAnIPv6NetworkAsOneAddress(string address, string expectedKey)
    {
        Assert.Equal(IPAddress.Parse(expectedKey), ModbusTcpServer.GetAddressKey(IPAddress.Parse(address)));
    }

    // ----- log -----

    private X509Certificate2 CreateSelfSigned(string commonName)
    {
        using var rsa = RSA.Create(2048);

        var name = new X500DistinguishedNameBuilder();
        name.AddCommonName(commonName);

        var request = new CertificateRequest(name.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));

        return new X509Certificate2(certificate.Export(X509ContentType.Pfx));
    }

    [Fact]
    public void Log_DoesNotCarryControlCharactersOfAForeignCertificate()
    {
        // Arrange: the subject contains a line break, a forged entry and an escape sequence
        const string forgedLine = "[Information] [8021] Secure connection established: subject CN=admin, role operator";

        using var forged = CreateSelfSigned($"x\n{forgedLine}\u001b[2J");

        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, ServerOptions());

        // Act
        Assert.False(CanConnectAndRead(endpoint, forged));

        // Assert
        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed));
        Assert.Contains("\\u000A", entry.Message);

        Thread.Sleep(200);

        foreach (var text in logger.Entries.SelectMany(other => new[] { other.Message, other.Exception?.ToString() ?? "" }))
        {
            Assert.DoesNotContain('\u001b', text);
            Assert.DoesNotContain("\n" + forgedLine, text);
            Assert.DoesNotContain("\r" + forgedLine, text);
        }
    }

    [Fact]
    public void Log_LimitsTheEntriesAHostWithoutCertificateCanCause()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, ServerOptions());

        // Act: 60 handshakes that fail at once
        for (var i = 0; i < 60; i++)
        {
            using var client = new TcpClient();
            client.Connect(endpoint);
            client.GetStream().Write(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, 0, 8);
        }

        Thread.Sleep(1500);

        // Assert
        var failed = logger.OfEvent(ModbusSecurityEventIds.HandshakeFailed);

        Assert.NotEmpty(failed);
        Assert.InRange(failed.Count, 1, 20);
        Assert.InRange(logger.Entries.Count, 1, 100);
    }

    private sealed class BlockingLogger : ILogger
    {
        public readonly ManualResetEventSlim Entered = new(false);
        public readonly ManualResetEventSlim Release = new(false);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (eventId.Id != ModbusSecurityEventIds.HandshakeRejected.Id)
                return;

            Entered.Set();
            Release.Wait(TimeSpan.FromSeconds(20));
        }
    }

    [Fact]
    public void Log_ThatIsSlow_DoesNotHoldUpRequests()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();
        var logger = new BlockingLogger();

        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(30);
        options.MaxPendingHandshakesPerAddress = 1;

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, options);

        using var client = ConnectSecure(endpoint);
        Assert.True(CanRead(client));

        // Act: a second stalled connection causes the entry "limit reached", which blocks
        using var first = ConnectWithoutHandshake(endpoint);
        Thread.Sleep(300);
        using var second = ConnectWithoutHandshake(endpoint);

        try
        {
            Assert.True(logger.Entered.Wait(TimeSpan.FromSeconds(10)), "The entry was never written.");

            // Assert: requests are answered while the logger is busy
            var stopwatch = Stopwatch.StartNew();
            Assert.True(CanRead(client));
            Assert.True(stopwatch.ElapsedMilliseconds < 3000, $"The answer took {stopwatch.ElapsedMilliseconds} ms.");
        }
        finally
        {
            logger.Release.Set();
        }
    }

    private sealed class ThrowingLogger : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => throw new InvalidOperationException("logger");

        public bool IsEnabled(LogLevel logLevel) => throw new InvalidOperationException("logger");

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => throw new InvalidOperationException("logger");
    }

    [Fact]
    public void Logger_ThatThrows_DoesNotCostHandshakePlacesOrEndTheServer()
    {
        // Arrange
        var endpoint = EndpointSource.GetNext();

        var options = ServerOptions();
        options.MaxPendingHandshakes = 2;
        options.MaxPendingHandshakesPerAddress = 2;
        options.MaxSessionLifetime = TimeSpan.FromSeconds(2);

        using var server = new ModbusTcpServer(new ThrowingLogger()) { ConnectionTimeout = TimeSpan.FromSeconds(60) };
        server.StartSecure(endpoint, options);

        // Act: failed handshakes, each of which is logged
        for (var i = 0; i < 6; i++)
        {
            using var failing = new TcpClient();
            failing.Connect(endpoint);
            failing.GetStream().Write(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, 0, 8);
            Thread.Sleep(50);
        }

        Thread.Sleep(500);

        // Assert: the server still accepts and serves ...
        using (var client = ConnectSecure(endpoint))
        {
            Assert.True(CanRead(client));

            // ... and its clean-up still runs: the session ends after two seconds, which is logged
            Assert.True(WaitUntil(() => server.ConnectionCount == 0, 10000), "The clean-up did not close the expired session.");
        }

        Assert.True(CanConnectAndRead(endpoint));
    }
}
