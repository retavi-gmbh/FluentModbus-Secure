using Xunit;

namespace FluentModbus.E2E;

/// <summary>Our client and our server, each in its own process.</summary>
public class HostToHostTests : IClassFixture<PkiFixture>
{
    private readonly PkiFixture _pki;

    public HostToHostTests(PkiFixture pki) => _pki = pki;

    [Fact]
    public void Operator_ReadsAndWrites()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles");
        using var client = Programs.StartClient(_pki, port, "operator");

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));
        Assert.Equal("OK", client.Command("write 5 1234"));
        Assert.Equal("OK 1234", client.Command("read 5 1"));
        Assert.Equal("OK 1234", server.Command("dump 5 1"));
    }

    [Fact]
    public void Reader_WriteIsRejectedWithIllegalFunction()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles");
        using var client = Programs.StartClient(_pki, port, "reader");

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));
        Assert.Equal("MODBUS-ERR IllegalFunction", client.Command("write 5 1234"));
        Assert.Equal("OK 0", server.Command("dump 5 1"));
    }

    [Fact]
    public void ClientWithoutRole_IsRejectedByDefault()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles");
        using var client = Programs.StartClient(_pki, port, "norole");

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("MODBUS-ERR IllegalFunction", client.Command("read 10 1"));
    }

    [Fact]
    public void ClientWithoutRole_ReachesTheCallbackWhenAllowed()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles", "--allow-null-role");
        using var client = Programs.StartClient(_pki, port, "norole");

        // the example callback lets every role other than "operator" read only
        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));
        Assert.Equal("MODBUS-ERR IllegalFunction", client.Command("write 5 1"));
    }

    [Fact]
    public void Client_RejectsServerPresentingAClientCertificate()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServerWithCertificate(_pki, port, "client-usage-as-server");
        using var client = Programs.StartClient(_pki, port, "operator");

        Assert.StartsWith("CONNECT-ERR", client.ExpectLine());
    }

    [Fact]
    public void Client_RejectsServerCertificateOfAnotherHost()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServerWithCertificate(_pki, port, "other-host-server");

        using (var client = Programs.StartClient(_pki, port, "operator"))
            Assert.StartsWith("CONNECT-ERR", client.ExpectLine());

        // connecting by IP address without a host name does not match either
        using (var client = Programs.StartClient(_pki, port, "operator", "--no-target-host"))
            Assert.StartsWith("CONNECT-ERR", client.ExpectLine());

        // the same server is reachable once the check is turned off on purpose
        using (var client = Programs.StartClient(_pki, port, "operator", "--no-server-name-check"))
            Assert.Equal("READY", client.ExpectLine());
    }

    [Fact]
    public void Client_ConnectingByIpAddress_AcceptsCertificateWithThatAddress()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);
        using var client = Programs.StartClient(_pki, port, "operator", "--no-target-host");

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));
    }

    [Fact]
    public void TwoLevelPki_BothSidesSendTheirChain()
    {
        var port = E2EEnvironment.GetFreePort();

        // both certificates come from the intermediate CA; both sides trust the root only
        using var server = Programs.StartServerWithCertificate(_pki, port, "server-2", "--intermediate", _pki.Pem("intermediate"));
        using var client = Programs.StartClient(_pki, port, "operator-2", "--intermediate", _pki.Pem("intermediate"));

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));
    }

    [Fact]
    public void TwoLevelPki_ClientThatDoesNotSendItsChainIsRejected()
    {
        _pki.ForgetIntermediate();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);
        using var client = Programs.StartClient(_pki, port, "operator-2");

        var first = client.ExpectLine();

        if (first == "READY")
            Assert.StartsWith("ERR", client.Command("read 10 1"));
        else
            Assert.StartsWith("CONNECT-ERR", first);
    }

    [Fact]
    public void StoppedServer_NoLongerAnswers()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);
        using var client = Programs.StartClient(_pki, port, "operator");

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));

        Assert.Equal("OK", server.Command("stop"));
        Assert.Equal("OK 0", server.Command("connections"));

        Assert.StartsWith("ERR", client.Command("write 5 1234"));
        Assert.Equal("OK 0", server.Command("dump 5 1"));
    }

    [Fact]
    public void SessionLifetime_ForcesTheClientToReconnect()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--max-session-seconds", "2");

        using (var client = Programs.StartClient(_pki, port, "operator"))
        {
            Assert.Equal("READY", client.ExpectLine());
            Assert.Equal("OK 4711", client.Command("read 10 1"));

            Thread.Sleep(3500);

            // refused ("illegal function") until the server has closed the connection, an error after that
            Assert.Matches("^(ERR|MODBUS-ERR 1$)", client.Command("read 10 1"));
        }

        using (var client = Programs.StartClient(_pki, port, "operator"))
        {
            Assert.Equal("READY", client.ExpectLine());
            Assert.Equal("OK 4711", client.Command("read 10 1"));
        }
    }

    [Fact]
    public void ConnectionsThatNeverStartTheHandshake_DoNotBlockTheServerForLong()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--handshake-timeout-seconds", "2", "--max-pending-handshakes-per-address", "3");

        // three connections from this host that send nothing
        var idle = Enumerable.Range(0, 3).Select(_ =>
        {
            var tcpClient = new System.Net.Sockets.TcpClient();
            tcpClient.Connect(System.Net.IPAddress.Loopback, port);
            return tcpClient;
        }).ToList();

        try
        {
            Thread.Sleep(300);

            // They hold all handshake places of this address. A client from here gets in
            // nevertheless: the oldest idle connection makes room for it. (Before, the client was
            // turned away until the handshake timeout had freed a place.)
            using (var client = Programs.StartClient(_pki, port, "operator"))
            {
                Assert.Equal("READY", client.ExpectLine());
                Assert.Equal("OK 4711", client.Command("read 10 1"));
            }

            Assert.Contains("to make room", Programs.WaitForLog(server, "to make room"));

            // after the handshake timeout the idle connections are gone
            Thread.Sleep(2500);

            Assert.All(idle.Skip(1), tcpClient =>
            {
                tcpClient.ReceiveTimeout = 2000;
                Assert.True(IsClosedByServer(tcpClient));
            });
        }
        finally
        {
            idle.ForEach(tcpClient => tcpClient.Dispose());
        }
    }

    private static bool IsClosedByServer(System.Net.Sockets.TcpClient tcpClient)
    {
        try
        {
            return tcpClient.GetStream().Read(new byte[1], 0, 1) == 0;
        }
        catch (IOException ex) when (ex.InnerException is System.Net.Sockets.SocketException { SocketErrorCode: System.Net.Sockets.SocketError.TimedOut })
        {
            return false;
        }
        catch (IOException)
        {
            return true;
        }
    }

    [Fact]
    public void ServerRestart_ClientReconnects()
    {
        var port = E2EEnvironment.GetFreePort();

        using (var server = Programs.StartServer(_pki, port))
        using (var client = Programs.StartClient(_pki, port, "operator"))
        {
            Assert.Equal("READY", client.ExpectLine());
            Assert.Equal("OK 4711", client.Command("read 10 1"));
        }

        using (var server = Programs.StartServer(_pki, port))
        using (var client = Programs.StartClient(_pki, port, "operator"))
        {
            Assert.Equal("READY", client.ExpectLine());
            Assert.Equal("OK 4711", client.Command("read 10 1"));
        }
    }
}
