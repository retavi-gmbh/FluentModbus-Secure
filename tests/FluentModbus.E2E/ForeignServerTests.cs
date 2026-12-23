using Xunit;

namespace FluentModbus.E2E;

/// <summary>Our client process against a foreign Modbus implementation (pymodbus) as server.</summary>
public class ForeignServerTests : IClassFixture<PkiFixture>
{
    private readonly PkiFixture _pki;

    public ForeignServerTests(PkiFixture pki) => _pki = pki;

    [SkippableFact]
    public void Client_ReadsAndWrites()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartPymodbusServer(_pki, port);
        // pymodbus treats unit 0 as broadcast and does not answer it
        using var client = Programs.StartClient(_pki, port, "operator", "--unit", "1");

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));
        Assert.Equal("OK", client.Command("write 5 1234"));
        Assert.Equal("OK", client.Command("writemulti 20 1,2,3"));
        Assert.Equal("OK 1234", client.Command("read 5 1"));
        Assert.Equal("OK 1,2,3", client.Command("read 20 3"));
    }

    [SkippableTheory]
    [InlineData("client-usage-as-server")]  // issued for client authentication only
    [InlineData("other-host-server")]       // issued to another host
    public void Client_RejectsForeignServerWithUnsuitableCertificate(string certificate)
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartPymodbusServer(_pki, port, certificate);
        using var client = Programs.StartClient(_pki, port, "operator", "--unit", "1");

        Assert.StartsWith("CONNECT-ERR", client.ExpectLine());
    }

    [SkippableFact]
    public void TwoLevelPki_ClientSendsItsChainToForeignServer()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();

        // the foreign server requires a client certificate and knows the root only
        using var server = Programs.StartPymodbusServer(_pki, port);
        using var client = Programs.StartClient(_pki, port, "operator-2", "--unit", "1", "--intermediate", _pki.Pem("intermediate"));

        Assert.Equal("READY", client.ExpectLine());
        Assert.Equal("OK 4711", client.Command("read 10 1"));
    }

    [SkippableFact]
    public void Client_RejectsServerFromUntrustedCa()
    {
        E2EEnvironment.RequirePymodbus();

        var port = E2EEnvironment.GetFreePort();

        // the foreign server presents a certificate of a CA our client does not trust
        using var server = Programs.StartPymodbusServer(_pki, port, certificate: "rogue-server");
        using var client = Programs.StartClient(_pki, port, "operator");

        Assert.StartsWith("CONNECT-ERR", client.ExpectLine());
    }
}
