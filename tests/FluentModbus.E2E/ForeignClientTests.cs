using Xunit;

namespace FluentModbus.E2E;

/// <summary>A foreign Modbus implementation (pymodbus) as client against our server process.</summary>
public class ForeignClientTests : IClassFixture<PkiFixture>
{
    private readonly PkiFixture _pki;

    public ForeignClientTests(PkiFixture pki) => _pki = pki;

    [SkippableFact]
    public void Operator_ReadsAndWrites()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles");

        var lines = Programs.RunPymodbusClient(_pki, port, "operator",
            "read:10:1", "write:5:1234", "writemulti:20:1,2,3", "read:20:3", "readwrite:20:3:30:7,8");

        Assert.Equal(new[] { "READY", "OK 4711", "OK", "OK", "OK 1,2,3", "OK 1,2,3" }, lines);

        // the values arrived in the server's own register memory
        Assert.Equal("OK 1234", server.Command("dump 5 1"));
        Assert.Equal("OK 7,8", server.Command("dump 30 2"));
    }

    [SkippableTheory]
    [InlineData(0)]
    [InlineData(1)]     // the default of most Modbus TCP clients
    [InlineData(255)]   // what the specification recommends for a device addressed by IP
    public void EveryUnitIdentifier_IsServed(int unit)
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        var lines = Programs.RunPymodbusClient(_pki, port, "operator", unit, new[] { "read:10:1", "write:5:1234", "read:5:1" });

        Assert.Equal(new[] { "READY", "OK 4711", "OK", "OK 1234" }, lines);
    }

    [SkippableFact]
    public void WriteProtection_HoldsForAllWriteFunctions()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();

        // the application allows writes below register 4 only
        using var server = Programs.StartServer(_pki, port, "--validator-write-limit", "4");

        var lines = Programs.RunPymodbusClient(_pki, port, "operator",
            "write:3:11", "write:4:12", "writemulti:2:21,22", "writemulti:3:31,32", "readwrite:0:1:3:41,42", "read:0:6");

        // 2 = Illegal Data Address, as returned by the application's validator
        Assert.Equal(new[] { "READY", "OK", "MODBUS-ERR 2", "OK", "MODBUS-ERR 2", "MODBUS-ERR 2", "OK 0,0,21,22,0,0" }, lines);
    }

    [SkippableFact]
    public void Reader_MayReadButNotWrite()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles");

        var lines = Programs.RunPymodbusClient(_pki, port, "reader", "read:10:1", "write:5:1234", "writemulti:6:1,2");

        // 1 = Illegal Function, as the specification requires for a missing right
        Assert.Equal(new[] { "READY", "OK 4711", "MODBUS-ERR 1", "MODBUS-ERR 1" }, lines);
        Assert.Equal("OK 0,0,0", server.Command("dump 5 3"));
    }

    [SkippableFact]
    public void ClientWithoutCertificate_IsNotServed()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        var lines = Programs.RunPymodbusClient(_pki, port, certificate: null, "read:10:1", "write:5:1234");

        AssertNotServed(lines);
        Assert.Equal("OK 0", server.Command("dump 5 1"));
    }

    [SkippableFact]
    public void ClientFromUntrustedCa_IsNotServed()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        var lines = Programs.RunPymodbusClient(_pki, port, "rogue", "read:10:1", "write:5:1234");

        AssertNotServed(lines);
        Assert.Equal("OK 0", server.Command("dump 5 1"));
    }

    [SkippableFact]
    public void TwoLevelPki_ForeignClientSendsItsChain()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServerWithCertificate(_pki, port, "server-2", "--intermediate", _pki.Pem("intermediate"), "--authorize-roles");

        var lines = Programs.RunPymodbusClient(_pki, port, "operator-2", "read:10:1", "write:5:1234");

        Assert.Equal(new[] { "READY", "OK 4711", "OK" }, lines);
    }

    // With TLS 1.3 the client finishes its handshake before the server has checked the client
    // certificate, so the rejection shows either at connect or at the first request.
    private static void AssertNotServed(string[] lines)
    {
        Assert.DoesNotContain(lines, line => line.StartsWith("OK", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.StartsWith("MODBUS-ERR", StringComparison.Ordinal));
    }
}
