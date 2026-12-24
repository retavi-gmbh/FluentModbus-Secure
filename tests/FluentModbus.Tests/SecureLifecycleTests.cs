using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// What happens around a secure connection over time: stopping the server, handshakes that do
/// not finish, sessions that end.
/// </summary>
public class SecureLifecycleTests : IClassFixture<XUnitFixture>, IDisposable
{
    private readonly X509Certificate2 _root = TestPki.CreateRootCa();
    private readonly X509Certificate2 _serverCertificate;
    private readonly X509Certificate2 _clientCertificate;

    public SecureLifecycleTests()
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

    private ModbusTcpClientSecurityOptions ClientOptions(X509Certificate2? certificate = null) => new()
    {
        Certificate = certificate ?? _clientCertificate,
        TrustedRootCertificates = new X509Certificate2Collection { _root },
        TargetHost = "localhost"
    };

    private ModbusTcpClient Connect(IPEndPoint endpoint, X509Certificate2? certificate = null)
    {
        var client = new ModbusTcpClient { ReadTimeout = 3000 };
        client.Connect(endpoint, ClientOptions(certificate), ModbusEndianness.LittleEndian);
        return client;
    }

    private static bool CanRead(ModbusTcpClient client)
    {
        try
        {
            client.ReadHoldingRegisters<short>(0, 0, 1);
            return true;
        }
        catch (ModbusException)
        {
            throw;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Whether a request on an ended session gets no data: until the clean-up (once per second)
    /// has closed the connection, the server answers with "illegal function"; afterwards the
    /// connection is gone.
    /// </summary>
    private static bool IsRefused(ModbusTcpClient client)
    {
        try
        {
            client.ReadHoldingRegisters<short>(0, 0, 1);
            return false;
        }
        catch (ModbusException ex) when (ex.ExceptionCode == ModbusExceptionCode.IllegalFunction)
        {
            return true;
        }
        catch (Exception ex) when (ex is not ModbusException)
        {
            return true;
        }
    }

    private static void AssertNoConnectionsSoon(ModbusTcpServer server)
    {
        var stopwatch = Stopwatch.StartNew();

        while (server.ConnectionCount > 0 && stopwatch.Elapsed < TimeSpan.FromSeconds(10))
            Thread.Sleep(100);

        Assert.Equal(0, server.ConnectionCount);
    }

    /// <summary>A TCP connection that never starts the TLS handshake.</summary>
    private static TcpClient ConnectWithoutHandshake(IPEndPoint endpoint)
    {
        var client = new TcpClient();
        client.Connect(endpoint);
        client.ReceiveTimeout = 5000;
        return client;
    }

    /// <summary>Returns the time until the server closes the connection, or null if it stays open.</summary>
    private static TimeSpan? TimeUntilClosed(TcpClient client, TimeSpan limit)
    {
        var stopwatch = Stopwatch.StartNew();
        client.ReceiveTimeout = (int)limit.TotalMilliseconds;

        try
        {
            return client.GetStream().Read(new byte[1], 0, 1) == 0 ? stopwatch.Elapsed : null;
        }
        catch (IOException ex) when (ex.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut })
        {
            return null;
        }
        catch (IOException)
        {
            return stopwatch.Elapsed;
        }
    }

    [Fact]
    public async Task HandshakeThatFinishesAfterStop_IsNotServed()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();

        // hold the handshake inside the certificate validation until the server has stopped
        using var gate = new ManualResetEventSlim(false);
        using var handshakeIsHeld = new ManualResetEventSlim(false);

        options.RemoteCertificateValidationCallback = (_, _, _, _) =>
        {
            handshakeIsHeld.Set();
            gate.Wait(TimeSpan.FromSeconds(30));
            return true;
        };

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        var clientTask = Task.Run(() =>
        {
            try
            {
                using var client = Connect(endpoint);
                client.WriteSingleRegister(0, 7, (short)0x2222);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        });

        // No fixed waiting times: on a busy machine neither the handshake nor a task that is
        // only scheduled has got anywhere after a few hundred milliseconds.
        Assert.True(handshakeIsHeld.Wait(TimeSpan.FromSeconds(20)));

        // Stop does not wait for the handshake it ends; when it returns, the server has stopped.
        server.Stop();
        gate.Set();

        Assert.False(await clientTask);
        Assert.Equal(0, server.GetHoldingRegisters(0)[7]);
        Assert.Equal(0, server.ConnectionCount);
    }

    [Fact]
    public void Stop_EndsHandshakesInProgress()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(30);

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        using var stalled = ConnectWithoutHandshake(endpoint);
        Thread.Sleep(300);

        server.Stop();

        // long before the handshake timeout
        var closedAfter = TimeUntilClosed(stalled, TimeSpan.FromSeconds(5));

        Assert.NotNull(closedAfter);
    }

    [Fact]
    public void Stop_ClosesEstablishedConnections_AndTheServerCanBeStartedAgain()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, ServerOptions());

        using (var client = Connect(endpoint))
        {
            Assert.True(CanRead(client));
            Assert.Equal(1, server.ConnectionCount);

            server.Stop();

            Assert.Equal(0, server.ConnectionCount);
            Assert.False(CanRead(client));
        }

        server.StartSecure(endpoint, ServerOptions());

        using (var client = Connect(endpoint))
            Assert.True(CanRead(client));
    }

    [Fact]
    public void StalledHandshakes_AreLimitedPerAddress()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(30);
        options.MaxPendingHandshakesPerAddress = 3;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        var stalled = Enumerable.Range(0, 3).Select(_ => ConnectWithoutHandshake(endpoint)).ToList();

        try
        {
            Thread.Sleep(300);

            // The next connection of the same address takes the place of the oldest one. (Before,
            // the new connection was closed, so that stalled connections could lock out every
            // other client behind the same address.)
            using var fourth = ConnectWithoutHandshake(endpoint);

            Assert.NotNull(TimeUntilClosed(stalled[0], TimeSpan.FromSeconds(5)));

            // ... while the others keep their places: never more than three
            Assert.Null(TimeUntilClosed(stalled[1], TimeSpan.FromMilliseconds(300)));
            Assert.Null(TimeUntilClosed(stalled[2], TimeSpan.FromMilliseconds(300)));
            Assert.Null(TimeUntilClosed(fourth, TimeSpan.FromMilliseconds(300)));

            // a client gets through although all places are held
            using var client = Connect(endpoint);
            Assert.True(CanRead(client));
        }
        finally
        {
            stalled.ForEach(client => client.Dispose());
        }
    }

    [Fact]
    public void StalledHandshakes_AreLimitedInTotal()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(30);
        options.MaxPendingHandshakesPerAddress = 0;
        options.MaxPendingHandshakes = 2;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        using var first = ConnectWithoutHandshake(endpoint);
        using var second = ConnectWithoutHandshake(endpoint);
        Thread.Sleep(300);

        // the third connection takes the place of the oldest one
        using var third = ConnectWithoutHandshake(endpoint);

        Assert.NotNull(TimeUntilClosed(first, TimeSpan.FromSeconds(5)));
        Assert.Null(TimeUntilClosed(second, TimeSpan.FromMilliseconds(300)));
        Assert.Null(TimeUntilClosed(third, TimeSpan.FromMilliseconds(300)));

        // a client gets through although all places are held
        using var client = Connect(endpoint);
        Assert.True(CanRead(client));
    }

    [Fact]
    public void StalledHandshake_IsDroppedAfterTheHandshakeTimeout()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(1);
        options.MaxPendingHandshakesPerAddress = 1;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        using var stalled = ConnectWithoutHandshake(endpoint);
        var closedAfter = TimeUntilClosed(stalled, TimeSpan.FromSeconds(5));

        Assert.NotNull(closedAfter);
        Assert.InRange(closedAfter!.Value, TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(4));

        // the slot is free again
        using var client = Connect(endpoint);
        Assert.True(CanRead(client));
    }

    [Fact]
    public void EstablishedConnections_DoNotCountAsPendingHandshakes()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.MaxPendingHandshakes = 1;
        options.MaxPendingHandshakesPerAddress = 1;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        var clients = new List<ModbusTcpClient>();

        try
        {
            for (var i = 0; i < 5; i++)
            {
                clients.Add(Connect(endpoint));
                Assert.True(CanRead(clients[i]));
            }

            Assert.Equal(5, server.ConnectionCount);
        }
        finally
        {
            clients.ForEach(client => client.Dispose());
        }
    }

    [Fact]
    public void MaxSessionLifetime_ClosesTheConnection()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();
        options.MaxSessionLifetime = TimeSpan.FromSeconds(2);

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        using var client = Connect(endpoint);
        Assert.True(CanRead(client));

        Thread.Sleep(TimeSpan.FromSeconds(2.5));

        Assert.True(IsRefused(client));
        AssertNoConnectionsSoon(server);

        // a new connection starts a new session
        using var second = Connect(endpoint);
        Assert.True(CanRead(second));
    }

    [Fact]
    public void ConnectionEnds_WhenTheClientCertificateExpires()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, ServerOptions());

        using var shortLived = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "short-lived",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            NotAfter = DateTimeOffset.UtcNow.AddSeconds(4)
        });

        using var client = Connect(endpoint, shortLived);
        Assert.True(CanRead(client));

        Thread.Sleep(TimeSpan.FromSeconds(4.5));

        Assert.True(IsRefused(client));
        AssertNoConnectionsSoon(server);

        // and the expired certificate does not get in again
        using var again = new ModbusTcpClient { ReadTimeout = 3000 };

        Assert.False(TryConnectAndRead(again, endpoint, shortLived));
    }

    private bool TryConnectAndRead(ModbusTcpClient client, IPEndPoint endpoint, X509Certificate2 certificate)
    {
        try
        {
            client.Connect(endpoint, ClientOptions(certificate), ModbusEndianness.LittleEndian);
            return CanRead(client);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private sealed class FailingOnceProvider : ITcpClientProvider
    {
        private readonly TcpListener _listener;
        private int _calls;

        public FailingOnceProvider(IPEndPoint endpoint)
        {
            _listener = new TcpListener(endpoint);
            _listener.Start();
        }

        public Task<TcpClient> AcceptTcpClientAsync()
        {
            if (Interlocked.Increment(ref _calls) == 1)
                throw new SocketException((int)SocketError.ConnectionReset);

            return _listener.AcceptTcpClientAsync();
        }

        public void Dispose() => _listener.Stop();
    }

    [Fact]
    public void FailedAccept_DoesNotEndTheAcceptLoop()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(new FailingOnceProvider(endpoint), ServerOptions());

        // the loop pauses for a second after the failure
        Thread.Sleep(1500);

        using var client = Connect(endpoint);
        Assert.True(CanRead(client));
    }

    [Fact]
    public void ClientDisconnect_IsNoticedByTheServer()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, ServerOptions());

        for (var i = 0; i < 10; i++)
        {
            using var client = Connect(endpoint);
            Assert.True(CanRead(client));
            client.Disconnect();
        }

        // the clean-up runs once per second
        var stopwatch = Stopwatch.StartNew();

        while (server.ConnectionCount > 0 && stopwatch.Elapsed < TimeSpan.FromSeconds(5))
            Thread.Sleep(100);

        Assert.Equal(0, server.ConnectionCount);
    }

    [Fact]
    public void PlainServer_StopAndRestart_Works()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.Start(endpoint);

        using (var client = new ModbusTcpClient { ReadTimeout = 3000 })
        {
            client.Connect(endpoint);
            Assert.True(CanRead(client));

            server.Stop();
            Assert.False(CanRead(client));
        }

        server.Start(endpoint);

        using (var client = new ModbusTcpClient { ReadTimeout = 3000 })
        {
            client.Connect(endpoint);
            Assert.True(CanRead(client));
        }
    }
}
