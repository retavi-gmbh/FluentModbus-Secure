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
    public void RightsPerRoleAndRegister_AreEnforcedForAForeignClient()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();

        // "reader" may write registers 100..109, every other role everything
        using var server = Programs.StartServer(_pki, port, "--reader-write-range", "100-109");

        var reader = Programs.RunPymodbusClient(_pki, port, "reader",
            "write:100:1",              // inside
            "write:99:1",               // below
            "writemulti:108:1,2",       // inside
            "writemulti:109:1,2",       // one register beyond
            "readwrite:0:2:105:5,6",    // reads outside, writes inside
            "readwrite:105:2:0:5,6",    // reads inside, writes outside
            "read:98:4");

        // 2 = Illegal Data Address, from the application's validator
        Assert.Equal(new[] { "READY", "OK", "MODBUS-ERR 2", "OK", "MODBUS-ERR 2", "OK 0,0", "MODBUS-ERR 2", "OK 0,0,1,0" }, reader);

        var op = Programs.RunPymodbusClient(_pki, port, "operator", "write:99:7", "read:99:1");
        Assert.Equal(new[] { "READY", "OK", "OK 7" }, op);
    }

    [SkippableFact]
    public void AuditLog_NamesAcceptedAndRejectedClients()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--authorize-roles");

        Programs.RunPymodbusClient(_pki, port, "reader", "write:5:1", "write:6:1", "write:7:1");
        Programs.RunPymodbusClient(_pki, port, "rogue", "read:10:1");

        var log = Programs.WaitForLog(server, @"\[8020\]");

        // 8021: connection established, with the identity of the client
        Assert.Matches(@"\[Information\] \[8021\] Secure connection established: client 127\.0\.0\.1:\d+, subject CN=reader-client, thumbprint [0-9A-F]{40}, role reader", log);

        // 8022: request denied, once for the three denied writes of the connection
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(log, @"\[Warning\] \[8022\] Request denied: function code 6, unit 1, client 127\.0\.0\.1:\d+, subject CN=reader-client, role reader"));

        // 8020: the client of the unknown CA never got a connection, and the entry says why
        Assert.Matches(@"\[Warning\] \[8020\] TLS handshake with 127\.0\.0\.1 failed: .*'CN=rogue-client' was not issued by a trusted CA", log);
        Assert.DoesNotMatch(@"\[8021\][^|]*rogue-client", log);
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
