using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// Which certificates the secure server and client accept, and which option combinations they
/// refuse to start with.
/// </summary>
public class SecureCertificateTests : IClassFixture<XUnitFixture>
{
    private static X509Certificate2Collection Collection(params X509Certificate2[] certificates)
    {
        var collection = new X509Certificate2Collection();
        collection.AddRange(certificates);
        return collection;
    }

    private static ModbusTcpServerSecurityOptions ServerOptions(X509Certificate2 trusted, X509Certificate2 certificate) => new()
    {
        Certificate = certificate,
        TrustedRootCertificates = Collection(trusted),
        Authorize = _ => true
    };

    private static ModbusTcpClientSecurityOptions ClientOptions(X509Certificate2 trusted, X509Certificate2? certificate) => new()
    {
        Certificate = certificate!,
        TrustedRootCertificates = Collection(trusted),
        TargetHost = "localhost"
    };

    /// <summary>Connects and reads one register; returns whether the server answered.</summary>
    private static bool IsServed(IPEndPoint endpoint, ModbusTcpClientSecurityOptions clientOptions)
    {
        using var client = new ModbusTcpClient { ReadTimeout = 3000 };

        try
        {
            // With TLS 1.3 a rejected client certificate shows at the first request, not at connect.
            client.Connect(endpoint, clientOptions, ModbusEndianness.LittleEndian);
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

    private static bool Roundtrip(X509Certificate2 serverTrust, X509Certificate2 serverCertificate, X509Certificate2 clientTrust, X509Certificate2? clientCertificate,
        Action<ModbusTcpServerSecurityOptions>? configureServer = null, Action<ModbusTcpClientSecurityOptions>? configureClient = null)
    {
        var endpoint = EndpointSource.GetNext();

        var serverOptions = ServerOptions(serverTrust, serverCertificate);
        configureServer?.Invoke(serverOptions);

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        var clientOptions = ClientOptions(clientTrust, clientCertificate);
        configureClient?.Invoke(clientOptions);

        return IsServed(endpoint, clientOptions);
    }

    // ----- extended key usage -----

    [Fact]
    public void Server_RejectsCertificateIssuedForServerAuthenticationOnly()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var wrongUsage = TestPki.Issue(root, new CertificateSpec { CommonName = "a-server", ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth }, Role = "operator" });

        Assert.False(Roundtrip(root, serverCertificate, root, wrongUsage));
    }

    [Fact]
    public void Client_RejectsServerPresentingAClientCertificate()
    {
        using var root = TestPki.CreateRootCa();

        // right name, right CA, but issued for client authentication
        using var impostor = TestPki.Issue(root, new CertificateSpec
        {
            CommonName = "localhost",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            DnsNames = new[] { "localhost" },
            IpAddresses = new[] { IPAddress.Loopback }
        });

        using var clientCertificate = TestPki.Issue(root, CertificateSpec.Client("client", "operator"));

        Assert.False(Roundtrip(root, impostor, root, clientCertificate));
    }

    [Fact]
    public void CertificatesWithoutExtendedKeyUsage_AreAccepted()
    {
        // RFC 5280: a certificate without the extension is not restricted to particular purposes
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, new CertificateSpec { CommonName = "localhost", DnsNames = new[] { "localhost" } });
        using var clientCertificate = TestPki.Issue(root, new CertificateSpec { CommonName = "client", Role = "operator" });

        Assert.True(Roundtrip(root, serverCertificate, root, clientCertificate));
    }

    // ----- server name -----

    [Fact]
    public void Client_RejectsServerNameMismatchByDefault()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var clientCertificate = TestPki.Issue(root, CertificateSpec.Client("client", "operator"));

        Assert.False(Roundtrip(root, serverCertificate, root, clientCertificate, configureClient: options => options.TargetHost = "plc-17.example"));
    }

    [Fact]
    public void Client_AcceptsServerNameMismatchOnlyWhenValidationIsTurnedOff()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var clientCertificate = TestPki.Issue(root, CertificateSpec.Client("client", "operator"));

        Assert.True(Roundtrip(root, serverCertificate, root, clientCertificate, configureClient: options =>
        {
            options.TargetHost = "plc-17.example";
            options.ValidateServerName = false;
        }));
    }

    [Fact]
    public void Client_ConnectingByIpAddress_MatchesTheIpAddressOfTheCertificate()
    {
        using var root = TestPki.CreateRootCa();
        using var clientCertificate = TestPki.Issue(root, CertificateSpec.Client("client", "operator"));

        // no TargetHost: the address the client connects to (127.0.0.1) is checked
        using var withAddress = TestPki.Issue(root, new CertificateSpec { CommonName = "plc", ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth }, IpAddresses = new[] { IPAddress.Loopback } });
        using var otherAddress = TestPki.Issue(root, new CertificateSpec { CommonName = "plc", ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth }, IpAddresses = new[] { IPAddress.Parse("192.0.2.1") } });

        Assert.True(Roundtrip(root, withAddress, root, clientCertificate, configureClient: options => options.TargetHost = null));
        Assert.False(Roundtrip(root, otherAddress, root, clientCertificate, configureClient: options => options.TargetHost = null));
    }

    // ----- validity period -----

    [Fact]
    public void Server_RejectsExpiredAndNotYetValidClientCertificates()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());

        using var expired = TestPki.Issue(root, new CertificateSpec { CommonName = "expired", ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth }, Role = "operator", NotAfter = DateTimeOffset.UtcNow.AddHours(-1) });
        using var future = TestPki.Issue(root, new CertificateSpec { CommonName = "future", ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth }, Role = "operator", NotBefore = DateTimeOffset.UtcNow.AddDays(1), NotAfter = DateTimeOffset.UtcNow.AddDays(30) });

        Assert.False(Roundtrip(root, serverCertificate, root, expired));
        Assert.False(Roundtrip(root, serverCertificate, root, future));
    }

    [Fact]
    public void Client_RejectsExpiredServerCertificate()
    {
        using var root = TestPki.CreateRootCa();
        using var clientCertificate = TestPki.Issue(root, CertificateSpec.Client("client", "operator"));

        using var expired = TestPki.Issue(root, new CertificateSpec
        {
            CommonName = "localhost",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            DnsNames = new[] { "localhost" },
            NotAfter = DateTimeOffset.UtcNow.AddHours(-1)
        });

        Assert.False(Roundtrip(root, expired, root, clientCertificate));
    }

    // ----- intermediate CAs -----

    [Fact]
    public void IntermediateCa_WorksWhenBothSidesSendTheirChain()
    {
        using var root = TestPki.CreateRootCa();
        using var intermediate = TestPki.CreateIntermediateCa(root);
        using var serverCertificate = TestPki.Issue(intermediate, CertificateSpec.Server());
        using var clientCertificate = TestPki.Issue(intermediate, CertificateSpec.Client("client", "operator"));

        // both sides trust the root only
        Assert.True(Roundtrip(root, serverCertificate, root, clientCertificate,
            configureServer: options => options.IntermediateCertificates = Collection(intermediate),
            configureClient: options => options.IntermediateCertificates = Collection(intermediate)));
    }

    [Fact]
    public void IntermediateCa_ClientChainIsRejectedWhenTheIntermediateIsUnknown()
    {
        using var root = TestPki.CreateRootCa();
        using var intermediate = TestPki.CreateIntermediateCa(root);
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var clientCertificate = TestPki.Issue(intermediate, CertificateSpec.Client("client", "operator"));

        // the client does not send the intermediate and the server does not know it
        Assert.False(Roundtrip(root, serverCertificate, root, clientCertificate));
    }

    [Fact]
    public void IntermediateCa_CanBeTheTrustAnchor()
    {
        using var root = TestPki.CreateRootCa();
        using var intermediate = TestPki.CreateIntermediateCa(root);
        using var otherIntermediate = TestPki.CreateIntermediateCa(root, "Other Intermediate");
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var clientCertificate = TestPki.Issue(intermediate, CertificateSpec.Client("client", "operator"));
        using var otherClient = TestPki.Issue(otherIntermediate, CertificateSpec.Client("other", "operator"));

        // The server trusts one intermediate CA only: its clients are accepted, clients of a
        // sibling CA under the same root are not, even when they send their chain.
        Assert.True(Roundtrip(intermediate, serverCertificate, root, clientCertificate));

        Assert.False(Roundtrip(intermediate, serverCertificate, root, otherClient,
            configureClient: options => options.IntermediateCertificates = Collection(otherIntermediate, root)));
    }

    [Fact]
    public void ForgedIntermediate_WithTheNameOfATrustedCa_IsRejected()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());

        // an attacker's CA that copies the subject name of the trusted root
        using var forgedRoot = TestPki.CreateRootCa();
        using var forgedClient = TestPki.Issue(forgedRoot, CertificateSpec.Client("client", "operator"));

        Assert.False(Roundtrip(root, serverCertificate, root, forgedClient,
            configureClient: options => options.IntermediateCertificates = Collection(forgedRoot)));
    }

    // ----- role extension -----

    public static IEnumerable<object[]> MalformedRoles => new[]
    {
        new object[] { "wrong type (OCTET STRING)", new byte[] { 0x04, 0x02, 0x41, 0x42 } },
        new object[] { "trailing bytes", new byte[] { 0x0C, 0x02, 0x41, 0x42, 0xFF, 0xFF } },
        new object[] { "invalid UTF-8", new byte[] { 0x0C, 0x02, 0xC3, 0x28 } },
        new object[] { "empty string", new byte[] { 0x0C, 0x00 } },
        new object[] { "length beyond the value", new byte[] { 0x0C, 0x05, 0x41, 0x42 } },
        new object[] { "non-minimal length", new byte[] { 0x0C, 0x81, 0x02, 0x41, 0x42 } },
        new object[] { "length with leading zero", new byte[] { 0x0C, 0x82, 0x00, 0x80, 0x41 } },
        new object[] { "indefinite length", new byte[] { 0x0C, 0x80, 0x41, 0x42, 0x00, 0x00 } },
        new object[] { "tag only", new byte[] { 0x0C } }
    };

    [Theory]
    [MemberData(nameof(MalformedRoles))]
    public void MalformedRoleExtension_IsAnErrorAndNotTheNullRole(string description, byte[] rawExtension)
    {
        using var root = TestPki.CreateRootCa();
        using var certificate = TestPki.Issue(root, new CertificateSpec { CommonName = "client", ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth }, RawRoleExtension = rawExtension });

        Assert.False(ModbusRoleCertificate.TryGetRole(certificate, out var role), description);
        Assert.Null(role);
        Assert.Throws<CryptographicException>(() => ModbusRoleCertificate.GetRole(certificate));
    }

    [Fact]
    public void Server_RejectsClientWithMalformedRoleExtension()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var malformed = TestPki.Issue(root, new CertificateSpec { CommonName = "client", ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth }, RawRoleExtension = new byte[] { 0x04, 0x02, 0x41, 0x42 } });

        // even a server that allows clients without a role must not serve this one
        Assert.False(Roundtrip(root, serverCertificate, root, malformed, configureServer: options => options.DenyByDefault = false));
    }

    [Fact]
    public void Role_RoundTrips_IncludingNonAsciiAndLongValues()
    {
        using var root = TestPki.CreateRootCa();

        foreach (var role in new[] { "operator", "Bediener-Süd", "ロール", new string('r', 127), new string('r', 128), new string('r', 300) })
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=role", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(ModbusRoleCertificate.CreateRoleExtension(role));
            using var certificate = request.Create(root, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1), new byte[] { 1, 2, 3, 4 });

            Assert.Equal(role, ModbusRoleCertificate.GetRole(certificate));
        }

        Assert.Throws<ArgumentException>(() => ModbusRoleCertificate.CreateRoleExtension(""));
    }

    [Fact]
    public void CertificateWithoutRoleExtension_HasTheNullRole()
    {
        using var root = TestPki.CreateRootCa();
        using var certificate = TestPki.Issue(root, CertificateSpec.Client("client", role: null));

        Assert.True(ModbusRoleCertificate.TryGetRole(certificate, out var role));
        Assert.Null(role);
        Assert.Null(ModbusRoleCertificate.GetRole(certificate));
        Assert.Null(ModbusRoleCertificate.GetRole(null));
    }

    // ----- option validation -----

    [Fact]
    public void Server_RefusesToStartWithoutATrustDecision()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var server = new ModbusTcpServer();

        var options = new ModbusTcpServerSecurityOptions { Certificate = serverCertificate, Authorize = _ => true };

        Assert.Throws<ArgumentException>(() => server.StartSecure(EndpointSource.GetNext(), options));

        // each of these is an explicit decision
        options.UseSystemTrustStore = true;
        server.StartSecure(EndpointSource.GetNext(), options);
        server.Stop();
    }

    [Fact]
    public void Server_RefusesToStartWithoutAuthorization()
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var server = new ModbusTcpServer();

        var options = new ModbusTcpServerSecurityOptions { Certificate = serverCertificate, TrustedRootCertificates = Collection(root) };

        Assert.Throws<ArgumentException>(() => server.StartSecure(EndpointSource.GetNext(), options));

        options.DenyByDefault = false;
        server.StartSecure(EndpointSource.GetNext(), options);
        server.Stop();
    }

    [Fact]
    public void CertificateWithoutPrivateKey_IsRefused()
    {
        using var root = TestPki.CreateRootCa();
        using var withKey = TestPki.Issue(root, CertificateSpec.Server());
        using var publicOnly = new X509Certificate2(withKey.RawData);
        using var server = new ModbusTcpServer();
        using var client = new ModbusTcpClient();

        Assert.Throws<ArgumentException>(() => server.StartSecure(EndpointSource.GetNext(), ServerOptions(root, publicOnly)));
        Assert.Throws<ArgumentException>(() => client.Connect(EndpointSource.GetNext(), ClientOptions(root, publicOnly), ModbusEndianness.LittleEndian));
    }

    [Theory]
    [InlineData(SslProtocols.None)]
#pragma warning disable SYSLIB0039, CS0618 // the old protocol versions are named here to prove they are refused
    [InlineData(SslProtocols.Tls11)]
    [InlineData(SslProtocols.Tls)]
    [InlineData(SslProtocols.Tls12 | SslProtocols.Tls11)]
    [InlineData(SslProtocols.Ssl3)]
#pragma warning restore SYSLIB0039, CS0618
    public void ProtocolVersionsBelowTls12_AreRefused(SslProtocols protocols)
    {
        using var root = TestPki.CreateRootCa();
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var clientCertificate = TestPki.Issue(root, CertificateSpec.Client("client", "operator"));
        using var server = new ModbusTcpServer();
        using var client = new ModbusTcpClient();

        var serverOptions = ServerOptions(root, serverCertificate);
        serverOptions.SslProtocols = protocols;

        var clientOptions = ClientOptions(root, clientCertificate);
        clientOptions.SslProtocols = protocols;

        Assert.Throws<ArgumentException>(() => server.StartSecure(EndpointSource.GetNext(), serverOptions));
        Assert.Throws<ArgumentException>(() => client.Connect(EndpointSource.GetNext(), clientOptions, ModbusEndianness.LittleEndian));
    }

    [Fact]
    public void Defaults_AreTheSecureChoice()
    {
        var serverOptions = new ModbusTcpServerSecurityOptions();
        var clientOptions = new ModbusTcpClientSecurityOptions();

        Assert.True(serverOptions.RequireClientCertificate);
        Assert.True(serverOptions.DenyByDefault);
        Assert.False(serverOptions.UseSystemTrustStore);
        Assert.True(clientOptions.ValidateServerName);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, serverOptions.SslProtocols);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, clientOptions.SslProtocols);
    }
}
