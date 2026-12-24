#if SECURE
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using FluentModbus.Tests;
using Xunit;

namespace FluentModbus.NetStandard.Tests;

/// <summary>
/// Modbus/TCP Security with the netstandard2.1 build of the library. That build has code paths of
/// its own: no certificate context, properties of newer runtimes set by reflection, and features
/// it must refuse instead of silently not providing them.
/// </summary>
public class SecureModbusTests : IDisposable
{
    private readonly X509Certificate2 _root = TestPki.CreateRootCa();
    private readonly X509Certificate2 _serverCertificate;
    private readonly X509Certificate2 _operator;
    private readonly X509Certificate2 _reader;

    public SecureModbusTests()
    {
        _serverCertificate = TestPki.Issue(_root, CertificateSpec.Server());
        _operator = TestPki.Issue(_root, CertificateSpec.Client("operator-client", "operator"));
        _reader = TestPki.Issue(_root, CertificateSpec.Client("reader-client", "reader"));
    }

    public void Dispose()
    {
        _root.Dispose();
        _serverCertificate.Dispose();
        _operator.Dispose();
        _reader.Dispose();
    }

    private static X509Certificate2Collection Collection(params X509Certificate2[] certificates) => new(certificates);

    private static bool IsRead(ModbusFunctionCode functionCode) => functionCode is
        ModbusFunctionCode.ReadHoldingRegisters or
        ModbusFunctionCode.ReadInputRegisters or
        ModbusFunctionCode.ReadCoils or
        ModbusFunctionCode.ReadDiscreteInputs;

    private ModbusTcpServerSecurityOptions ServerOptions() => new()
    {
        Certificate = _serverCertificate,
        TrustedRootCertificates = Collection(_root),
        Authorize = context => context.Role == "operator" || (context.Role == "reader" && IsRead(context.FunctionCode)),
        HandshakeTimeout = TimeSpan.FromSeconds(30)
    };

    private ModbusTcpClientSecurityOptions ClientOptions(X509Certificate2? certificate) => new()
    {
        Certificate = certificate!,
        TrustedRootCertificates = Collection(_root),
        TargetHost = "localhost",
        HandshakeTimeout = TimeSpan.FromSeconds(30)
    };

    private static ModbusTcpClient Connect(IPEndPoint endpoint, ModbusTcpClientSecurityOptions options)
    {
        var client = new ModbusTcpClient { ConnectTimeout = 10000, ReadTimeout = 20000 };

        try
        {
            client.Connect(endpoint, options, ModbusEndianness.BigEndian);
        }
        catch
        {
            client.Dispose();
            throw;
        }

        return client;
    }

    /// <summary>
    /// Whether a client with these options gets a write answered. A rejected client certificate
    /// may show only at the first request, so connecting alone says nothing.
    /// </summary>
    private static bool IsServed(IPEndPoint endpoint, ModbusTcpClientSecurityOptions options)
    {
        try
        {
            using var client = Connect(endpoint, options);
            client.WriteSingleRegister(1, 5, (short)1);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // a write of register 5 over TLS, without this library on the client side
    private static bool IsServedAsPlainTlsClient(IPEndPoint endpoint, X509Certificate2 certificate)
    {
        try
        {
            using var tcpClient = new TcpClient();
            tcpClient.Connect(endpoint);

            using var stream = new System.Net.Security.SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);

            stream.AuthenticateAsClient(new System.Net.Security.SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                ClientCertificateContext = System.Net.Security.SslStreamCertificateContext.Create(certificate, additionalCertificates: null, offline: true)
            });

            stream.ReadTimeout = 10000;
            stream.Write(new byte[] { 0, 1, 0, 0, 0, 6, 1, 6, 0, 5, 0, 1 });

            var response = new byte[12];
            var length = 0;

            while (length < response.Length)
            {
                var read = stream.Read(response, length, response.Length - length);

                if (read == 0)
                    return false;

                length += read;
            }

            return response[7] == 6;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private bool IsServed(ModbusTcpServerSecurityOptions serverOptions, ModbusTcpClientSecurityOptions clientOptions)
    {
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        return IsServed(endpoint, clientOptions);
    }

    [Fact]
    public void RolesDecideWhatAClientMayDo()
    {
        // Arrange
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, ServerOptions());

        // Act + Assert: the operator writes and reads
        using (var client = Connect(endpoint, ClientOptions(_operator)))
        {
            client.WriteMultipleRegisters(1, 0, new short[] { 5, 6 });
            Assert.Equal(new short[] { 5, 6 }, client.ReadHoldingRegisters<short>(1, 0, 2).ToArray());
        }

        // the reader reads, and a write is answered with the Modbus exception the specification names
        using (var client = Connect(endpoint, ClientOptions(_reader)))
        {
            Assert.Equal((short)5, client.ReadHoldingRegisters<short>(1, 0, 1)[0]);

            var exception = Assert.Throws<ModbusException>(() => client.WriteSingleRegister(1, 0, (short)9));
            Assert.Equal(ModbusExceptionCode.IllegalFunction, exception.ExceptionCode);

            // the connection stays, and nothing was written
            Assert.Equal((short)5, client.ReadHoldingRegisters<short>(1, 0, 1)[0]);
        }
    }

    [Fact]
    public async Task AsynchronousClient_Works()
    {
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, ServerOptions());

        using var client = Connect(endpoint, ClientOptions(_operator));

        await client.WriteMultipleRegistersAsync(1, 0, new short[] { 1, 2, 3 });
        var values = await client.ReadHoldingRegistersAsync<short>(1, 0, 3);

        Assert.Equal(new short[] { 1, 2, 3 }, values.ToArray());
    }

    [Fact]
    public void ClientCertificateOfAnotherCa_IsRejected()
    {
        using var otherRoot = TestPki.CreateRootCa("Other CA");
        using var rogue = TestPki.Issue(otherRoot, CertificateSpec.Client("rogue", "operator"));

        Assert.False(IsServed(ServerOptions(), ClientOptions(rogue)));
        Assert.True(IsServed(ServerOptions(), ClientOptions(_operator)));
    }

    [Fact]
    public void ClientWithoutCertificate_IsRejected()
    {
        Assert.False(IsServed(ServerOptions(), ClientOptions(certificate: null)));
    }

    [Fact]
    public void ServerCertificateOfAnotherCa_IsRejectedByTheClient()
    {
        using var otherRoot = TestPki.CreateRootCa("Other CA");
        using var otherServer = TestPki.Issue(otherRoot, CertificateSpec.Server());

        var serverOptions = ServerOptions();
        serverOptions.Certificate = otherServer;

        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        using var client = new ModbusTcpClient { ConnectTimeout = 10000 };

        Assert.ThrowsAny<Exception>(() => client.Connect(endpoint, ClientOptions(_operator), ModbusEndianness.BigEndian));
        Assert.False(client.IsConnected);
    }

    [Fact]
    public void ServerName_MustMatch()
    {
        var clientOptions = ClientOptions(_operator);
        clientOptions.TargetHost = "another-host.example";

        Assert.False(IsServed(ServerOptions(), clientOptions));
    }

    [Fact]
    public void ClientCertificateForAnotherPurpose_IsRejected()
    {
        using var serverOnly = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "server-only",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            Role = "operator"
        });

        Assert.False(IsServed(ServerOptions(), ClientOptions(serverOnly)));
    }

    [Fact]
    public void ExpiredClientCertificate_IsRejected()
    {
        using var expired = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "expired",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            NotBefore = DateTimeOffset.UtcNow.AddHours(-12),
            NotAfter = DateTimeOffset.UtcNow.AddHours(-1)
        });

        Assert.False(IsServed(ServerOptions(), ClientOptions(expired)));
    }

    [Fact]
    public void PinnedPeerCertificate_IsAccepted_ButCannotIssueCertificates()
    {
        // a self-signed certificate that says of itself that it is a CA, and what it issued
        using var pinned = TestPki.CreateRootCa("pinned-client");
        using var minted = TestPki.Issue(pinned, CertificateSpec.Client("minted", "operator"));

        ModbusTcpServerSecurityOptions Pinning()
        {
            var options = ServerOptions();
            options.TrustedRootCertificates = null;
            options.TrustedPeerCertificates = Collection(pinned);
            options.DenyByDefault = false;
            options.Authorize = _ => true;
            return options;
        }

        Assert.True(IsServed(Pinning(), ClientOptions(pinned)));
        Assert.False(IsServed(Pinning(), ClientOptions(minted)));

        // listed where authorities belong, it is not accepted as a peer
        var asRoot = Pinning();
        asRoot.TrustedPeerCertificates = null;
        asRoot.TrustedRootCertificates = Collection(pinned);

        Assert.False(IsServed(asRoot, ClientOptions(pinned)));
    }

    [Fact]
    public void RoleExtensionMarkedCritical_IsAccepted()
    {
        using var critical = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "critical-role",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            ExtraExtensions = new[] { ModbusRoleCertificate.CreateRoleExtension("operator", critical: true) }
        });

        Assert.True(IsServed(ServerOptions(), ClientOptions(critical)));
    }

    // stands in for the address a certificate names for its issuer, and counts who connects
    private sealed class CountingListener : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private int _connections;

        public CountingListener()
        {
            _listener.Start();

            _ = Task.Run(() =>
            {
                try
                {
                    while (true)
                    {
                        using var client = _listener.AcceptTcpClient();
                        Interlocked.Increment(ref _connections);
                    }
                }
                catch (Exception)
                {
                    // the listener was stopped
                }
            });
        }

        public int Connections => Volatile.Read(ref _connections);

        public X509Extension IssuerAddress()
            => new X509AuthorityInformationAccessExtension(Array.Empty<string>(), new[] { $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/issuer.cer" });

        public void Dispose() => _listener.Stop();
    }

    [FactExceptOnWindows("On Windows the side that presents the certificate fetches its issuer itself, so a test with both sides on one machine cannot tell who asked; see Validation_DoesNotFetchAnIssuerCertificate.")]
    public void Server_DoesNotFetchAnIssuerCertificateFromTheAddressInAClientCertificate()
    {
        // Arrange: a CA the server has never seen issues the certificate through an intermediate
        // the client does not send; the certificate says where to fetch it
        using var address = new CountingListener();
        using var unknownCa = TestPki.CreateRootCa("unknown CA");
        using var hiddenIntermediate = TestPki.CreateIntermediateCa(unknownCa, "hidden intermediate");

        using var stranger = TestPki.Issue(hiddenIntermediate, new CertificateSpec
        {
            CommonName = "stranger",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new[] { address.IssuerAddress() }
        });

        // Act: The certificate is presented by a plain TLS client that does not look for the
        // issuers of its own certificate, so that every connection to the address is the
        // server's doing.
        var endpoint = TestEndpoint.GetFree();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, ServerOptions());

        Assert.False(IsServedAsPlainTlsClient(endpoint, stranger));
        Thread.Sleep(1500);

        // Assert
        Assert.Equal(0, address.Connections);
    }

    [Fact]
    public void Validation_DoesNotFetchAnIssuerCertificate()
    {
        // the two chains a handshake builds for a peer certificate, without a handshake around
        // them: the one of the library and the one of SslStream
        using var address = new CountingListener();
        using var unknownCa = TestPki.CreateRootCa("unknown CA");
        using var hiddenIntermediate = TestPki.CreateIntermediateCa(unknownCa, "hidden intermediate");

        using var stranger = TestPki.Issue(hiddenIntermediate, new CertificateSpec
        {
            CommonName = "stranger",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new[] { address.IssuerAddress() }
        });

        // Act
        var outcome = new ModbusTls.ValidationOutcome();
        var callback = ModbusTls.BuildValidationCallback(ServerOptions(), requiredName: null, allowNoCertificate: false, ModbusTls.ClientAuthenticationOid, outcome)!;
        var accepted = callback(this, stranger, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors);

        using var transportChain = new X509Chain { ChainPolicy = ModbusTls.CreateTransportChainPolicy(ServerOptions(), hasBuiltInValidation: true) };
        transportChain.Build(stranger);

        Thread.Sleep(1500);

        // Assert
        Assert.False(accepted);
        Assert.Equal(0, address.Connections);
    }

    [FactExceptOnWindows("On Windows the operating system completes the chain of the certificate a side presents and fetches a missing issuer itself; the library has no say in that.")]
    public void Client_DoesNotFetchTheIssuerOfItsOwnCertificate()
    {
        // Arrange: the client's certificate comes from an intermediate CA the application did
        // not provide, and names an address for it
        using var address = new CountingListener();
        using var intermediate = TestPki.CreateIntermediateCa(_root);

        using var certificate = TestPki.Issue(intermediate, new CertificateSpec
        {
            CommonName = "client-of-intermediate",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new[] { address.IssuerAddress() }
        });

        // Act: the server cannot build the chain, which is not the point here
        IsServed(ServerOptions(), ClientOptions(certificate));
        Thread.Sleep(1500);

        // Assert
        Assert.Equal(0, address.Connections);
    }

    [FactExceptOnWindows("On Windows the operating system completes the chain of the certificate a side presents and fetches a missing issuer itself; the library has no say in that.")]
    public void Server_DoesNotFetchTheIssuerOfItsOwnCertificate()
    {
        using var address = new CountingListener();
        using var intermediate = TestPki.CreateIntermediateCa(_root);

        using var certificate = TestPki.Issue(intermediate, new CertificateSpec
        {
            CommonName = "localhost",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            DnsNames = new[] { "localhost" },
            ExtraExtensions = new[] { address.IssuerAddress() }
        });

        var serverOptions = ServerOptions();
        serverOptions.Certificate = certificate;

        IsServed(serverOptions, ClientOptions(_operator));
        Thread.Sleep(1500);

        Assert.Equal(0, address.Connections);
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("localhost.", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("plc-17.example", false)]
    [InlineData("192.0.2.1", false)]
    public void Client_ComparesTheServerNameItself(string expectedName, bool isAccepted)
    {
        // Arrange: Windows does not report a name mismatch when the chain SslStream built has a
        // more severe defect. The report then says "chain errors", whatever the name is. This
        // build reaches the comparison of the runtime by reflection.
        using var serverCertificate = TestPki.Issue(_root, CertificateSpec.Server());

        var outcome = new ModbusTls.ValidationOutcome();
        var callback = ModbusTls.BuildValidationCallback(ClientOptions(_operator), expectedName, allowNoCertificate: false, ModbusTls.ServerAuthenticationOid, outcome)!;

        // Act
        var accepted = callback(this, serverCertificate, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors);

        // Assert
        Assert.Equal(isAccepted, accepted);
    }

    [Fact]
    public void FeaturesOfTheNet8Build_AreRefusedInsteadOfIgnored()
    {
        using var intermediate = TestPki.CreateIntermediateCa(_root);
        using var server = new ModbusTcpServer();

        // sending intermediate certificates
        var options = ServerOptions();
        options.IntermediateCertificates = Collection(intermediate);
        Assert.Throws<PlatformNotSupportedException>(() => server.StartSecure(TestEndpoint.GetFree(), options));

        // revocation lists of the application
        options = ServerOptions();
        options.RevocationMode = ModbusRevocationMode.Offline;
        Assert.Throws<PlatformNotSupportedException>(() => server.StartSecure(TestEndpoint.GetFree(), options));

        // online revocation for a private CA
        options = ServerOptions();
        options.RevocationMode = ModbusRevocationMode.Online;
        Assert.Throws<PlatformNotSupportedException>(() => server.StartSecure(TestEndpoint.GetFree(), options));

        // the client refuses them as well
        var clientOptions = ClientOptions(_operator);
        clientOptions.RevocationMode = ModbusRevocationMode.Offline;

        var endpoint = TestEndpoint.GetFree();
        server.StartSecure(endpoint, ServerOptions());

        using var client = new ModbusTcpClient { ConnectTimeout = 10000 };
        Assert.Throws<PlatformNotSupportedException>(() => client.Connect(endpoint, clientOptions, ModbusEndianness.BigEndian));
    }

    [Fact]
    public void Server_RefusesToStartWithoutATrustDecision()
    {
        var options = ServerOptions();
        options.TrustedRootCertificates = null;

        using var server = new ModbusTcpServer();

        Assert.ThrowsAny<ArgumentException>(() => server.StartSecure(TestEndpoint.GetFree(), options));
    }

    [Fact]
    public void Session_EndsAfterItsMaximumLifetime()
    {
        var endpoint = TestEndpoint.GetFree();

        var options = ServerOptions();
        options.MaxSessionLifetime = TimeSpan.FromSeconds(2);

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        using var client = Connect(endpoint, ClientOptions(_operator));
        client.WriteSingleRegister(1, 0, (short)1);

        var stopwatch = System.Diagnostics.Stopwatch.StartNew();

        while (server.ConnectionCount > 0 && stopwatch.Elapsed < TimeSpan.FromSeconds(20))
            Thread.Sleep(100);

        Assert.Equal(0, server.ConnectionCount);
    }
}
#endif
