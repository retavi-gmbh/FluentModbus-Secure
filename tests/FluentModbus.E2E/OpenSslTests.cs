using FluentModbus.Tests;
using Xunit;

namespace FluentModbus.E2E;

/// <summary>
/// Our server process examined with the OpenSSL command line client: what is negotiated on the
/// wire, and that the Modbus frame inside the tunnel is the unchanged MBAP frame.
/// </summary>
public class OpenSslTests : IClassFixture<PkiFixture>
{
    // FC 3, read one holding register at address 10, transaction 0x0102
    private static readonly byte[] ReadRegister10 = { 0x01, 0x02, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x0A, 0x00, 0x01 };

    private readonly PkiFixture _pki;

    public OpenSslTests(PkiFixture pki) => _pki = pki;

    [SkippableFact]
    public void FrameInsideTls_IsPlainMbap()
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        var result = Programs.RunOpenSslClient(_pki, port, "operator", Array.Empty<string>(), ReadRegister10);

        // same transaction and unit identifier, length 5, FC 3, 2 bytes, 4711 = 0x1267
        Assert.Equal(new byte[] { 0x01, 0x02, 0x00, 0x00, 0x00, 0x05, 0x01, 0x03, 0x02, 0x12, 0x67 }, result.Received);
    }

    [SkippableFact]
    public void Fc16_ByteCountBeyondQuantity_DoesNotBypassWriteProtection()
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();

        // the application allows writes to register 0 only
        using var server = Programs.StartServer(_pki, port, "--validator-write-limit", "1");

        // FC 16: address 0, quantity 1, but 20 data bytes
        var request = new byte[] { 0x00, 0x07, 0x00, 0x00, 0x00, 27, 0x01, 0x10, 0x00, 0x00, 0x00, 0x01, 20 }
            .Concat(Enumerable.Repeat((byte)0xAB, 20))
            .ToArray();

        var result = Programs.RunOpenSslClient(_pki, port, "operator", Array.Empty<string>(), request);

        // exception response: FC 0x90, Illegal Data Value
        Assert.Equal(new byte[] { 0x00, 0x07, 0x00, 0x00, 0x00, 0x03, 0x01, 0x90, 0x03 }, result.Received);
        Assert.Equal("OK 0,0,0,0,0,0,0,0,0,0", server.Command("dump 0 10"));
    }

    [SkippableFact]
    public void HeaderOnlyFrame_DoesNotReplayThePreviousWrite()
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        // a valid FC 6 (register 5 = 0x1234), directly followed by a header without PDU
        var request = new byte[]
        {
            0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x05, 0x12, 0x34,
            0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x01
        };

        var result = Programs.RunOpenSslClient(_pki, port, "operator", Array.Empty<string>(), request);

        // only the first request is answered, then the server closes the connection
        Assert.Equal(new byte[] { 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x05, 0x12, 0x34 }, result.Received);
    }

    [SkippableTheory]
    [InlineData("-tls1_2", "TLSv1.2")]
    [InlineData("-tls1_3", "TLSv1.3")]
    public void Negotiates_Tls12AndTls13(string argument, string expectedProtocol)
    {
        E2EEnvironment.RequireOpenSsl();
        Skip.If(expectedProtocol == "TLSv1.3" && !TestPki.SupportsTls13, "This version of Windows has no TLS 1.3.");

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        var result = Programs.RunOpenSslClient(_pki, port, "operator", new[] { argument }, ReadRegister10);

        Assert.Contains("Protocol version: " + expectedProtocol, result.Diagnostics);
        Assert.Equal(11, result.Received.Length);
    }

    [SkippableFact]
    public void Tls12_UsesAeadCipherWithForwardSecrecy()
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--enforce-ciphers");

        var result = Programs.RunOpenSslClient(_pki, port, "operator", new[] { "-tls1_2" }, ReadRegister10);

        Assert.Matches("Ciphersuite: ECDHE-RSA-AES(128|256)-GCM-SHA(256|384)", result.Diagnostics);
        Assert.Equal(11, result.Received.Length);
    }

    [SkippableFact]
    public void MandatoryCipherSuite_IsAccepted()
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--enforce-ciphers");

        // the suite every Modbus/TCP Security device must support
        var result = Programs.RunOpenSslClient(_pki, port, "operator", new[] { "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256" }, ReadRegister10);

        Assert.Contains("Ciphersuite: ECDHE-RSA-AES128-GCM-SHA256", result.Diagnostics);
        Assert.Equal(11, result.Received.Length);
    }

    [SkippableFact]
    public void CbcCipherSuite_IsRefusedWhenEnforcing()
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--enforce-ciphers");

        var result = Programs.RunOpenSslClient(_pki, port, "operator", new[] { "-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA256:AES128-SHA256" }, ReadRegister10);

        Assert.Empty(result.Received);
        Assert.NotEqual(0, result.ExitCode);
    }

    [SkippableTheory]
    [InlineData("-tls1_1")]
    [InlineData("-tls1")]
    public void OldTlsVersions_AreRefused(string argument)
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        // lower OpenSSL's own security level so that the refusal comes from our server
        var result = Programs.RunOpenSslClient(_pki, port, "operator", new[] { argument, "-cipher", "DEFAULT@SECLEVEL=0" }, ReadRegister10);

        Assert.Empty(result.Received);
        Assert.NotEqual(0, result.ExitCode);
    }

    [SkippableTheory]
    [InlineData("server-usage-as-client")]  // issued for server authentication only
    [InlineData("bad-role")]                // role extension with trailing bytes
    [InlineData("rogue")]                   // issued by an unknown CA
    public void UnacceptableClientCertificate_NoResponse(string certificate)
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port, "--allow-null-role");

        var result = Programs.RunOpenSslClient(_pki, port, certificate, new[] { "-tls1_2" }, ReadRegister10);

        Assert.Empty(result.Received);
    }

    [SkippableFact]
    public void TwoLevelPki_ServerSendsItsChainAndAcceptsAClientChain()
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServerWithCertificate(_pki, port, "server-2", "--intermediate", _pki.Pem("intermediate"));

        // OpenSSL knows the root only and aborts the handshake if it cannot build the chain
        var result = Programs.RunOpenSslClient(_pki, port, "operator-2", new[] { "-verify_return_error" }, ReadRegister10);

        Assert.Contains("Verification: OK", result.Diagnostics);
        Assert.Equal(11, result.Received.Length);
    }

    [SkippableFact]
    public void TwoLevelPki_WithoutTheIntermediateTheChainCannotBeBuilt()
    {
        E2EEnvironment.RequireOpenSsl();
        _pki.ForgetIntermediate();

        var port = E2EEnvironment.GetFreePort();

        // the server does not send the intermediate certificate
        using var server = Programs.StartServerWithCertificate(_pki, port, "server-2");

        var result = Programs.RunOpenSslClient(_pki, port, "operator-2", new[] { "-verify_return_error" }, ReadRegister10);

        Assert.Empty(result.Received);
        Assert.NotEqual(0, result.ExitCode);
    }

    [SkippableTheory]
    [InlineData("-tls1_2")]
    [InlineData("-tls1_3")]
    public void WithoutClientCertificate_NoResponse(string argument)
    {
        E2EEnvironment.RequireOpenSsl();

        var port = E2EEnvironment.GetFreePort();
        using var server = Programs.StartServer(_pki, port);

        var result = Programs.RunOpenSslClient(_pki, port, certificate: null, new[] { argument }, ReadRegister10);

        Assert.Empty(result.Received);
    }
}
