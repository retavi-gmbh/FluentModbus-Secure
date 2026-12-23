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
    public void DenyByDefault_RejectsClientWithoutRole()
    {
        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles", "--deny-by-default");
        using var client = Programs.StartClient(_pki, port, "norole");

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("MODBUS-ERR IllegalFunction", client.Command("read 10 1"));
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
