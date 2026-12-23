using Xunit;

namespace FluentModbus.E2E;

/// <summary>
/// The offline revocation check with revocation lists issued by OpenSSL, against foreign and
/// own clients.
/// </summary>
public class RevocationTests : IClassFixture<PkiFixture>
{
    private readonly PkiFixture _pki;

    public RevocationTests(PkiFixture pki) => _pki = pki;

    // With TLS 1.3 the client finishes the handshake before the server has judged the client
    // certificate, so a rejected client may still report "READY". What counts is that no request
    // is answered.
    private bool IsServed(int port, string certificate)
    {
        using var client = Programs.StartClient(_pki, port, certificate);

        return client.ExpectLine() == "READY" && client.Command("read 10 1") == "OK 4711";
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void RevokedClientCertificate_IsTurnedAway(bool der)
    {
        E2EEnvironment.RequireOpenSsl();
        E2EEnvironment.RequirePymodbus();

        var ca = new OpenSslCa(_pki, "root", _pki.Root);
        ca.Revoke("reader");

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--crl", ca.IssueList(der));

        Assert.Equal(new[] { "READY", "OK 4711" }, Programs.RunPymodbusClient(_pki, port, "operator", "read:10:1"));

        var revoked = Programs.RunPymodbusClient(_pki, port, "reader", "read:10:1");
        Assert.DoesNotContain("OK 4711", revoked);

        var log = Programs.WaitForLog(server, "is revoked");

        Assert.Matches(@"\[Warning\] \[8020\] TLS handshake with 127\.0\.0\.1 failed: .*CN=reader-client.* is revoked", log);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(log, @"\[8021\]"));
    }

    [SkippableFact]
    public void RevocationWhileTheServerRuns_TakesEffectForNewConnections()
    {
        E2EEnvironment.RequireOpenSsl();

        var ca = new OpenSslCa(_pki, "root", _pki.Root);

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--crl", ca.IssueList());

        using (var client = Programs.StartClient(_pki, port, "operator"))
        {
            Assert.Equal("READY", client.ExpectLine());
            Assert.Equal("OK 4711", client.Command("read 10 1"));
        }

        ca.Revoke("operator");
        Assert.Equal("OK", server.Command("reload-crl " + ca.IssueList()));

        Assert.False(IsServed(port, "operator"));

        using (var client = Programs.StartClient(_pki, port, "reader"))
        {
            Assert.Equal("READY", client.ExpectLine());
            Assert.Equal("OK 4711", client.Command("read 10 1"));
        }
    }

    [SkippableFact]
    public void ExpiredList_ClosesTheDoor_UnlessTheOperatorAllowsIt()
    {
        E2EEnvironment.RequireOpenSsl();

        var ca = new OpenSslCa(_pki, "root", _pki.Root);

        // a list whose validity ended years ago
        var list = ca.IssueList(validity: "-crl_lastupdate 20200101000000Z -crl_nextupdate 20200108000000Z");

        var port = E2EEnvironment.GetFreePort();

        using (var server = Programs.StartServer(_pki, port, "--crl", list))
        {
            Assert.False(IsServed(port, "operator"));
            Assert.Contains("expired", Programs.WaitForLog(server, "expired"));
        }

        port = E2EEnvironment.GetFreePort();

        using (var server = Programs.StartServer(_pki, port, "--crl", list, "--allow-expired-crl"))
        {
            Assert.True(IsServed(port, "operator"));
        }
    }

    [SkippableFact]
    public void TwoLevelPki_NeedsTheListsOfBothCas()
    {
        E2EEnvironment.RequireOpenSsl();
        E2EEnvironment.RequirePymodbus();

        var rootCa = new OpenSslCa(_pki, "root", _pki.Root);
        var intermediateCa = new OpenSslCa(_pki, "intermediate", _pki.Intermediate);

        var rootList = rootCa.IssueList();
        var intermediateList = intermediateCa.IssueList();

        var port = E2EEnvironment.GetFreePort();

        using (var server = Programs.StartServer(_pki, port, "--crl", rootList + "," + intermediateList))
            Assert.Equal(new[] { "READY", "OK 4711" }, Programs.RunPymodbusClient(_pki, port, "operator-2", "read:10:1"));

        // without the list of the intermediate CA its certificates are not accepted
        port = E2EEnvironment.GetFreePort();

        using (var server = Programs.StartServer(_pki, port, "--crl", rootList))
        {
            Assert.DoesNotContain("OK 4711", Programs.RunPymodbusClient(_pki, port, "operator-2", "read:10:1"));
            Assert.Contains("no revocation list of 'CN=FluentModbus Test Intermediate CA'", Programs.WaitForLog(server, "no revocation list"));

            // certificates of the root are not affected
            Assert.Equal(new[] { "READY", "OK 4711" }, Programs.RunPymodbusClient(_pki, port, "operator", "read:10:1"));
        }

        // the intermediate CA itself is revoked by the root
        rootCa.Revoke("intermediate");
        port = E2EEnvironment.GetFreePort();

        using (var server = Programs.StartServer(_pki, port, "--crl", rootCa.IssueList() + "," + intermediateList))
        {
            Assert.DoesNotContain("OK 4711", Programs.RunPymodbusClient(_pki, port, "operator-2", "read:10:1"));
            Assert.Matches("CN=FluentModbus Test Intermediate CA.* is revoked", Programs.WaitForLog(server, "is revoked"));
        }
    }

    [SkippableFact]
    public void Client_RejectsRevokedServerCertificate()
    {
        E2EEnvironment.RequireOpenSsl();
        E2EEnvironment.RequirePymodbus();

        var ca = new OpenSslCa(_pki, "root", _pki.Root);
        var before = ca.IssueList();

        ca.Revoke("server");
        var after = ca.IssueList();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartPymodbusServer(_pki, port);

        using (var client = Programs.StartClient(_pki, port, "operator", "--unit", "1", "--crl", before))
            Assert.Equal("READY", client.ExpectLine());

        using (var client = Programs.StartClient(_pki, port, "operator", "--unit", "1", "--crl", after))
        {
            var line = client.ExpectLine();

            Assert.StartsWith("CONNECT-ERR", line);
            Assert.Contains("is revoked", line);
        }
    }
}
