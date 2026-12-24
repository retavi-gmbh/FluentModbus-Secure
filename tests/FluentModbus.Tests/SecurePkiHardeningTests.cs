using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// Whom the built-in certificate validation trusts for what: authorities and individual peer
/// certificates, what it fetches from the network, online revocation, and options that change
/// while the server runs.
/// </summary>
public class SecurePkiHardeningTests : IClassFixture<XUnitFixture>, IDisposable
{
    private readonly X509Certificate2 _root = TestPki.CreateRootCa();
    private readonly X509Certificate2 _serverCertificate;
    private readonly X509Certificate2 _clientCertificate;

    public SecurePkiHardeningTests()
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

    private static X509Certificate2Collection Collection(params X509Certificate2[] certificates) => new(certificates);

    private ModbusTcpServerSecurityOptions ServerOptions() => new()
    {
        Certificate = _serverCertificate,
        TrustedRootCertificates = Collection(_root),
        Authorize = context => context.Role == "operator"
    };

    private ModbusTcpClientSecurityOptions ClientOptions(X509Certificate2? certificate, X509Certificate2Collection? intermediates = null) => new()
    {
        Certificate = certificate!,
        IntermediateCertificates = intermediates,
        TrustedRootCertificates = Collection(_root),
        TargetHost = "localhost",
        HandshakeTimeout = TimeSpan.FromSeconds(30)
    };

    /// <summary>
    /// Whether a client with these options gets a write answered. A rejected client certificate
    /// shows only at the first request (TLS 1.3), so connecting alone says nothing.
    /// </summary>
    private static bool IsServed(IPEndPoint endpoint, ModbusTcpClientSecurityOptions options)
    {
        using var client = new ModbusTcpClient { ReadTimeout = 20000 };

        try
        {
            client.Connect(endpoint, options, ModbusEndianness.BigEndian);
            client.WriteSingleRegister(1, 5, (short)1);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private bool IsServed(ModbusTcpServerSecurityOptions serverOptions, X509Certificate2? certificate, RecordingLogger? logger = null, X509Certificate2Collection? intermediates = null)
    {
        var endpoint = EndpointSource.GetNext();

        using var server = logger is null ? new ModbusTcpServer() : new ModbusTcpServer(logger);
        server.StartSecure(endpoint, serverOptions);

        var isServed = IsServed(endpoint, ClientOptions(certificate, intermediates));

        // The client learns of the rejection before the server has written its log entry, and a
        // server that stops does not log the handshakes it ends. Wait while the server runs.
        if (!isServed)
            logger?.WaitFor(ModbusSecurityEventIds.HandshakeFailed);

        return isServed;
    }

    // a minimal HTTP server that counts requests and answers with the given body (or 404)
    private sealed class HttpStub : IDisposable
    {
        private readonly TcpListener _listener;
        private int _requests;

        public HttpStub(IPEndPoint endpoint, byte[]? body)
        {
            _listener = new TcpListener(endpoint);
            _listener.Start();

            _ = Task.Run(() =>
            {
                try
                {
                    while (true)
                    {
                        using var client = _listener.AcceptTcpClient();
                        Interlocked.Increment(ref _requests);

                        var stream = client.GetStream();
                        client.ReceiveTimeout = 1000;

                        try { stream.Read(new byte[2048], 0, 2048); }
                        catch (Exception) { }

                        var head = body is null
                            ? "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            : $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";

                        var headBytes = System.Text.Encoding.ASCII.GetBytes(head);
                        stream.Write(headBytes, 0, headBytes.Length);

                        if (body is not null)
                            stream.Write(body, 0, body.Length);
                    }
                }
                catch (Exception)
                {
                    // the listener was stopped
                }
            });
        }

        public int Requests => Volatile.Read(ref _requests);

        public void Dispose() => _listener.Stop();
    }

    // ----- authorities and individual peer certificates -----

    [Fact]
    public void PinnedPeerCertificate_IsAccepted_ButCannotIssueCertificates()
    {
        // Arrange: a self-signed client certificate as "openssl req -x509" creates it - it says
        // of itself that it is a CA. Its holder issues a certificate with a role of their choice.
        using var pinned = TestPki.CreateRootCa("pinned-client");
        using var minted = TestPki.Issue(pinned, CertificateSpec.Client("minted", "operator"));

        var roles = new List<string?>();

        var serverOptions = ServerOptions();
        serverOptions.TrustedRootCertificates = null;
        serverOptions.TrustedPeerCertificates = Collection(pinned);
        serverOptions.DenyByDefault = false;
        serverOptions.Authorize = context => { lock (roles) roles.Add(context.Role); return true; };

        var logger = new RecordingLogger();

        // Act + Assert: the pinned certificate itself is the peer ...
        Assert.True(IsServed(serverOptions, pinned));

        // ... but what it signs is not trusted
        Assert.False(IsServed(serverOptions, minted, logger, Collection(pinned)));
        Assert.Contains("not one of the trusted peer certificates", Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed)).Message);

        lock (roles)
            Assert.DoesNotContain("operator", roles);
    }

    [Fact]
    public void CertificateOfTrustedRoots_PresentedAsPeer_IsRejectedWithAHint()
    {
        // Arrange: the same certificate, but listed where authorities belong
        using var pinned = TestPki.CreateRootCa("pinned-client");

        var serverOptions = ServerOptions();
        serverOptions.TrustedRootCertificates = Collection(pinned);
        serverOptions.DenyByDefault = false;
        serverOptions.Authorize = _ => true;

        var logger = new RecordingLogger();

        // Act + Assert
        Assert.False(IsServed(serverOptions, pinned, logger));

        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed));
        Assert.Contains(nameof(ModbusTcpSecurityOptions.TrustedPeerCertificates), entry.Message);
    }

    [Fact]
    public void TrustedRoots_AndPinnedPeers_WorkSideBySide()
    {
        using var otherRoot = TestPki.CreateRootCa("Other CA");
        using var pinned = TestPki.Issue(otherRoot, CertificateSpec.Client("pinned", "operator"));
        using var sibling = TestPki.Issue(otherRoot, CertificateSpec.Client("sibling", "operator"));

        var serverOptions = ServerOptions();
        serverOptions.TrustedPeerCertificates = Collection(pinned);

        // issued by the trusted CA
        Assert.True(IsServed(serverOptions, _clientCertificate));

        // pinned, although its CA is unknown
        Assert.True(IsServed(serverOptions, pinned));

        // another certificate of that unknown CA
        Assert.False(IsServed(serverOptions, sibling));
    }

    [Fact]
    public void PinnedPeerCertificate_MustBeValidAndFitForThePurpose()
    {
        using var otherRoot = TestPki.CreateRootCa("Other CA");

        using var expired = TestPki.Issue(otherRoot, new CertificateSpec
        {
            CommonName = "expired",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            NotBefore = DateTimeOffset.UtcNow.AddHours(-12),
            NotAfter = DateTimeOffset.UtcNow.AddHours(-1)
        });

        using var notYetValid = TestPki.Issue(otherRoot, new CertificateSpec
        {
            CommonName = "not-yet-valid",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            NotBefore = DateTimeOffset.UtcNow.AddHours(1),
            NotAfter = DateTimeOffset.UtcNow.AddHours(12)
        });

        using var serverOnly = TestPki.Issue(otherRoot, new CertificateSpec
        {
            CommonName = "server-only",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            Role = "operator"
        });

        var serverOptions = ServerOptions();
        serverOptions.TrustedRootCertificates = null;
        serverOptions.TrustedPeerCertificates = Collection(expired, notYetValid, serverOnly);

        Assert.False(IsServed(serverOptions, expired));
        Assert.False(IsServed(serverOptions, notYetValid));
        Assert.False(IsServed(serverOptions, serverOnly));
    }

    [Fact]
    public void Client_PinsTheServerCertificate()
    {
        // Arrange: a self-signed server certificate that could issue, and a certificate it issued
        using var pinnedServer = TestPki.CreateRootCa("localhost");
        using var mintedServer = TestPki.Issue(pinnedServer, CertificateSpec.Server());

        ModbusTcpClientSecurityOptions PinningClient() => new()
        {
            Certificate = _clientCertificate,
            TrustedPeerCertificates = Collection(pinnedServer),

            // the self-signed certificate has no name for the host
            ValidateServerName = false,
            HandshakeTimeout = TimeSpan.FromSeconds(30)
        };

        bool Served(X509Certificate2 serverCertificate, X509Certificate2Collection? intermediates)
        {
            var endpoint = EndpointSource.GetNext();

            var serverOptions = ServerOptions();
            serverOptions.Certificate = serverCertificate;
            serverOptions.IntermediateCertificates = intermediates;

            using var server = new ModbusTcpServer();
            server.StartSecure(endpoint, serverOptions);

            return IsServed(endpoint, PinningClient());
        }

        // Act + Assert
        Assert.True(Served(pinnedServer, null));
        Assert.False(Served(mintedServer, Collection(pinnedServer)));
        Assert.False(Served(_serverCertificate, null));
    }

    // ----- nothing is fetched for a peer that has proven nothing -----

    [FactExceptOnWindows("On Windows the side that presents the certificate fetches its issuer itself, so a test with both sides on one machine cannot tell who asked; see Validation_DoesNotFetchAnIssuerCertificate.")]
    public void Server_DoesNotFetchAnIssuerCertificateFromTheAddressInAClientCertificate()
    {
        // Arrange: a CA the server has never seen issues the certificate through an intermediate
        // the client does not send; the certificate says where to fetch it
        using var unknownCa = TestPki.CreateRootCa("unknown CA");
        using var hiddenIntermediate = TestPki.CreateIntermediateCa(unknownCa, "hidden intermediate");

        var aiaEndpoint = EndpointSource.GetNext();
        using var http = new HttpStub(aiaEndpoint, body: null);

        var aia = new X509AuthorityInformationAccessExtension(Array.Empty<string>(), new[] { $"http://127.0.0.1:{aiaEndpoint.Port}/issuer.cer" });

        using var stranger = TestPki.Issue(hiddenIntermediate, new CertificateSpec
        {
            CommonName = "stranger",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new X509Extension[] { aia }
        });

        var serverOptions = ServerOptions();
        serverOptions.HandshakeTimeout = TimeSpan.FromSeconds(30);

        // Act
        Assert.False(IsServed(serverOptions, stranger));
        Thread.Sleep(1500);

        // Assert
        Assert.Equal(0, http.Requests);
    }

    [FactExceptOnWindows("On Windows the side that presents the certificate fetches its issuer itself, so a test with both sides on one machine cannot tell who asked; see Validation_DoesNotFetchAnIssuerCertificate.")]
    public void Client_DoesNotFetchAnIssuerCertificateFromTheAddressInAServerCertificate()
    {
        using var unknownCa = TestPki.CreateRootCa("unknown CA");
        using var hiddenIntermediate = TestPki.CreateIntermediateCa(unknownCa, "hidden intermediate");

        var aiaEndpoint = EndpointSource.GetNext();
        using var http = new HttpStub(aiaEndpoint, body: null);

        var aia = new X509AuthorityInformationAccessExtension(Array.Empty<string>(), new[] { $"http://127.0.0.1:{aiaEndpoint.Port}/issuer.cer" });

        using var strangeServer = TestPki.Issue(hiddenIntermediate, new CertificateSpec
        {
            CommonName = "localhost",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            DnsNames = new[] { "localhost" },
            ExtraExtensions = new X509Extension[] { aia }
        });

        var endpoint = EndpointSource.GetNext();

        var serverOptions = ServerOptions();
        serverOptions.Certificate = strangeServer;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        Assert.False(IsServed(endpoint, ClientOptions(_clientCertificate)));
        Thread.Sleep(1500);

        Assert.Equal(0, http.Requests);
    }

    [Fact]
    public void Validation_DoesNotFetchAnIssuerCertificate()
    {
        // the two chains a handshake builds for a peer certificate, without a handshake around
        // them: the one of the library and the one of SslStream
        using var unknownCa = TestPki.CreateRootCa("unknown CA");
        using var hiddenIntermediate = TestPki.CreateIntermediateCa(unknownCa, "hidden intermediate");

        var aiaEndpoint = EndpointSource.GetNext();
        using var http = new HttpStub(aiaEndpoint, body: null);

        var aia = new X509AuthorityInformationAccessExtension(Array.Empty<string>(), new[] { $"http://127.0.0.1:{aiaEndpoint.Port}/issuer.cer" });

        using var stranger = TestPki.Issue(hiddenIntermediate, new CertificateSpec
        {
            CommonName = "stranger",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new X509Extension[] { aia }
        });

        // Act
        var outcome = new ModbusTls.ValidationOutcome();
        var accepted = ServerCallback(ServerOptions(), outcome)(this, stranger, null, SslPolicyErrors.RemoteCertificateChainErrors);

        using var transportChain = new X509Chain { ChainPolicy = ModbusTls.CreateTransportChainPolicy(ServerOptions(), hasBuiltInValidation: true) };
        transportChain.Build(stranger);

        Thread.Sleep(1500);

        // Assert
        Assert.False(accepted);
        Assert.Equal(0, http.Requests);
    }

    [FactExceptOnWindows("On Windows the operating system completes the chain of the certificate a side presents and fetches a missing issuer itself; the library has no say in that.")]
    public void Client_DoesNotFetchTheIssuerOfItsOwnCertificate()
    {
        // Arrange: the client's certificate comes from an intermediate CA the application did
        // not provide, and names an address for it
        using var intermediate = TestPki.CreateIntermediateCa(_root);

        var aiaEndpoint = EndpointSource.GetNext();
        using var http = new HttpStub(aiaEndpoint, body: null);

        var aia = new X509AuthorityInformationAccessExtension(Array.Empty<string>(), new[] { $"http://127.0.0.1:{aiaEndpoint.Port}/issuer.cer" });

        using var certificate = TestPki.Issue(intermediate, new CertificateSpec
        {
            CommonName = "client-of-intermediate",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new X509Extension[] { aia }
        });

        // Act: the server cannot build the chain, which is not the point here
        IsServed(ServerOptions(), certificate);
        Thread.Sleep(1500);

        // Assert
        Assert.Equal(0, http.Requests);
    }

    [FactExceptOnWindows("On Windows the operating system completes the chain of the certificate a side presents and fetches a missing issuer itself; the library has no say in that.")]
    public void Server_DoesNotFetchTheIssuerOfItsOwnCertificate()
    {
        using var intermediate = TestPki.CreateIntermediateCa(_root);

        var aiaEndpoint = EndpointSource.GetNext();
        using var http = new HttpStub(aiaEndpoint, body: null);

        var aia = new X509AuthorityInformationAccessExtension(Array.Empty<string>(), new[] { $"http://127.0.0.1:{aiaEndpoint.Port}/issuer.cer" });

        using var certificate = TestPki.Issue(intermediate, new CertificateSpec
        {
            CommonName = "localhost",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            DnsNames = new[] { "localhost" },
            ExtraExtensions = new X509Extension[] { aia }
        });

        var serverOptions = ServerOptions();
        serverOptions.Certificate = certificate;

        IsServed(serverOptions, _clientCertificate);
        Thread.Sleep(1500);

        Assert.Equal(0, http.Requests);
    }

    // ----- online revocation -----

    private X509Certificate2 IssueWithCrlAddress(X509Certificate2 issuer, string name, IPEndPoint crlEndpoint)
    {
        var distributionPoint = CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(new[] { $"http://127.0.0.1:{crlEndpoint.Port}/ca.crl" });

        return TestPki.Issue(issuer, new CertificateSpec
        {
            CommonName = name,
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new[] { distributionPoint }
        });
    }

    private ModbusTcpServerSecurityOptions OnlineOptions(X509Certificate2 root, X509Certificate2 serverCertificate) => new()
    {
        Certificate = serverCertificate,
        TrustedRootCertificates = Collection(root),
        Authorize = _ => true,
        RevocationMode = ModbusRevocationMode.Online,
        HandshakeTimeout = TimeSpan.FromSeconds(30)
    };

    // The operating system keeps fetched lists; every scenario therefore has a CA of its own.
    private bool IsServedOnline(Func<X509Certificate2, X509Certificate2, byte[]?> createCrl, out int requests, out string? reason)
    {
        using var root = TestPki.CreateRootCa("Online CA " + Guid.NewGuid().ToString("N"));
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());

        var crlEndpoint = EndpointSource.GetNext();
        using var certificate = IssueWithCrlAddress(root, "online-client", crlEndpoint);
        using var http = new HttpStub(crlEndpoint, createCrl(root, certificate));

        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, OnlineOptions(root, serverCertificate));

        var clientOptions = ClientOptions(certificate);
        clientOptions.TrustedRootCertificates = Collection(root);

        var isServed = IsServed(endpoint, clientOptions);

        requests = http.Requests;
        reason = isServed ? null : logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed).FirstOrDefault()?.Message;

        return isServed;
    }

    [Fact]
    public void OnlineRevocation_FetchesTheList_AndAcceptsACertificateThatIsNotOnIt()
    {
        Assert.True(IsServedOnline((root, _) => TestPki.CreateCrl(root), out var requests, out _));
        Assert.True(requests > 0, "The revocation list was never fetched.");
    }

    [Fact]
    public void OnlineRevocation_RejectsARevokedCertificate()
    {
        Assert.False(IsServedOnline((root, certificate) => TestPki.CreateCrl(root, certificate), out var requests, out var reason));
        Assert.True(requests > 0, "The revocation list was never fetched.");
        Assert.Contains("Revoked", reason);
    }

    [Fact]
    public void OnlineRevocation_RejectsWhenTheListCannotBeFetched()
    {
        Assert.False(IsServedOnline((_, _) => null, out var requests, out var reason));
        Assert.True(requests > 0, "The address of the revocation list was never asked.");
        Assert.Contains("RevocationStatusUnknown", reason);
    }

    [Fact]
    public void OnlineRevocation_RequiresSelfSignedTrustedRoots()
    {
        using var intermediate = TestPki.CreateIntermediateCa(_root);

        var options = OnlineOptions(_root, _serverCertificate);
        options.TrustedRootCertificates = Collection(intermediate);

        using var server = new ModbusTcpServer();
        var exception = Assert.Throws<ArgumentException>(() => server.StartSecure(EndpointSource.GetNext(), options));

        Assert.Contains("self-signed", exception.Message);
    }

    // ----- options -----

    [Fact]
    public void Server_WorksWithTheOptionsItWasStartedWith()
    {
        // Arrange
        using var otherRoot = TestPki.CreateRootCa("Other CA");
        using var rogue = TestPki.Issue(otherRoot, CertificateSpec.Client("rogue", "operator"));

        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        Assert.False(IsServed(endpoint, ClientOptions(rogue)));

        // Act: the application changes its options object while the server runs
        options.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        options.TrustedRootCertificates!.Clear();
        options.TrustedRootCertificates.Add(otherRoot);
        options.Authorize = _ => true;
        options.DenyByDefault = false;

        // Assert: the running server still decides as it was configured
        Assert.False(IsServed(endpoint, ClientOptions(rogue)));
        Assert.True(IsServed(endpoint, ClientOptions(_clientCertificate)));

        // a new start takes the options as they are then
        server.StartSecure(endpoint, options);

        Assert.True(IsServed(endpoint, ClientOptions(rogue)));
    }

    [Fact]
    public void ClientWithoutCertificate_IsAccepted_WhenTheServerDoesNotRequireOne()
    {
        // Arrange
        var roles = new List<string?>();

        var serverOptions = ServerOptions();
        serverOptions.RequireClientCertificate = false;
        serverOptions.DenyByDefault = false;
        serverOptions.Authorize = context => { lock (roles) roles.Add(context.Role ?? "(none)"); return context.ClientCertificate is null; };

        // Act + Assert: without a certificate there is no role
        Assert.True(IsServed(serverOptions, certificate: null));

        // The server does not ask for a certificate then, so a client that has one is anonymous
        // as well: its role does not reach the authorization.
        Assert.True(IsServed(serverOptions, _clientCertificate));

        lock (roles)
            Assert.Equal(new[] { "(none)" }, roles.Distinct());
    }

    [Fact]
    public void ClientWithoutCertificate_IsDeniedByDefault()
    {
        // not requiring a certificate does not open the server: without a role nothing is allowed
        var serverOptions = ServerOptions();
        serverOptions.RequireClientCertificate = false;

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        using var client = new ModbusTcpClient { ReadTimeout = 5000 };
        client.Connect(endpoint, ClientOptions(certificate: null), ModbusEndianness.BigEndian);

        var exception = Assert.Throws<ModbusException>(() => client.WriteSingleRegister(1, 5, (short)1));
        Assert.Equal(ModbusExceptionCode.IllegalFunction, exception.ExceptionCode);
    }

    [Fact]
    public void ClientWithoutCertificate_IsRejected_WhenTheServerRequiresOne()
    {
        var serverOptions = ServerOptions();
        serverOptions.DenyByDefault = false;
        serverOptions.Authorize = _ => true;

        Assert.False(IsServed(serverOptions, certificate: null));
    }

    [Fact]
    public void RoleExtensionMarkedCritical_IsAccepted()
    {
        // Arrange: created the way the library's own helper creates it
        var roleExtension = ModbusRoleCertificate.CreateRoleExtension("operator", critical: true);

        using var critical = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "critical-role",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            ExtraExtensions = new[] { roleExtension }
        });

        string? seenRole = null;

        var serverOptions = ServerOptions();
        serverOptions.Authorize = context => { seenRole = context.Role; return context.Role == "operator"; };

        // Act + Assert
        Assert.True(IsServed(serverOptions, critical));
        Assert.Equal("operator", seenRole);
    }

    [Fact]
    public void UnknownCriticalExtension_IsStillRejected()
    {
        // next to a critical role extension, and alone
        var roleExtension = ModbusRoleCertificate.CreateRoleExtension("operator", critical: true);
        var unknown = new X509Extension(new Oid("1.2.3.4.5"), new byte[] { 0x05, 0x00 }, critical: true);

        using var both = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "both",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            ExtraExtensions = new[] { roleExtension, unknown }
        });

        using var unknownOnly = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "unknown-only",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            ExtraExtensions = new[] { unknown }
        });

        Assert.False(IsServed(ServerOptions(), both));
        Assert.False(IsServed(ServerOptions(), unknownOnly));
    }

    [Fact]
    public void CriticalRoleExtension_DoesNotExcuseOtherDefects()
    {
        // expired, and from another CA
        var roleExtension = ModbusRoleCertificate.CreateRoleExtension("operator", critical: true);

        using var expired = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "expired",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            ExtraExtensions = new[] { roleExtension },
            NotBefore = DateTimeOffset.UtcNow.AddHours(-12),
            NotAfter = DateTimeOffset.UtcNow.AddHours(-1)
        });

        using var otherRoot = TestPki.CreateRootCa("Other CA");

        using var foreign = TestPki.Issue(otherRoot, new CertificateSpec
        {
            CommonName = "foreign",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            ExtraExtensions = new[] { roleExtension }
        });

        using var serverOnly = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "server-only",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            ExtraExtensions = new[] { roleExtension }
        });

        Assert.False(IsServed(ServerOptions(), expired));
        Assert.False(IsServed(ServerOptions(), foreign));
        Assert.False(IsServed(ServerOptions(), serverOnly));

        // an extension that cannot be read (Windows reports it the same way as the critical role)
        using var unreadable = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "unreadable",
            ExtraExtensions = new[] { roleExtension, new X509Extension(new Oid("2.5.29.37"), new byte[] { 0x04, 0x01, 0xFF }, critical: false) }
        });

        Assert.False(IsAcceptedByTheServer(ServerOptions(), unreadable));
    }

    // ----- the decision does not depend on what the platform reports or remembers -----

    private RemoteCertificateValidationCallback ServerCallback(ModbusTcpServerSecurityOptions options, ModbusTls.ValidationOutcome outcome)
        => ModbusTls.BuildValidationCallback(options, requiredName: null, allowNoCertificate: false, ModbusTls.ClientAuthenticationOid, outcome)!;

    /// <summary>The verdict of the server's validation for a certificate, without a handshake around it.</summary>
    private bool IsAcceptedByTheServer(ModbusTcpServerSecurityOptions options, X509Certificate2 certificate, params X509Certificate2[] sentAlong)
    {
        using var transportChain = new X509Chain();
        transportChain.ChainPolicy.ExtraStore.AddRange(sentAlong);

        try
        {
            return ServerCallback(options, new ModbusTls.ValidationOutcome())(this, certificate, transportChain, SslPolicyErrors.RemoteCertificateChainErrors);
        }
        catch (CryptographicException)
        {
            // a certificate the platform cannot process ends the handshake as well
            return false;
        }
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("LOCALHOST", true)]
    [InlineData("localhost.", true)]
    [InlineData("plc-17.example", false)]
    [InlineData("localhost.example", false)]
    [InlineData("xlocalhost", false)]
    [InlineData("192.0.2.1", false)]
    public void Client_ComparesTheServerNameItself(string expectedName, bool isAccepted)
    {
        // Arrange: Windows does not report a name mismatch when the chain SslStream built has a
        // more severe defect. The report then says "chain errors", whatever the name is.
        var outcome = new ModbusTls.ValidationOutcome();
        var callback = ModbusTls.BuildValidationCallback(ClientOptions(_clientCertificate), expectedName, allowNoCertificate: false, ModbusTls.ServerAuthenticationOid, outcome)!;

        // Act
        var accepted = callback(this, _serverCertificate, null, SslPolicyErrors.RemoteCertificateChainErrors);

        // Assert
        Assert.Equal(isAccepted, accepted);

        if (!isAccepted)
            Assert.Contains("name in the certificate", outcome.RejectionReason);
    }

    [Theory]
    [InlineData("192.0.2.1", true)]
    [InlineData("2001:db8::1", true)]
    [InlineData("2001:db8:0:0:0:0:0:1", true)]
    [InlineData("192.0.2.2", false)]
    [InlineData("2001:db8::2", false)]
    [InlineData("localhost", false)]
    public void Client_ComparesTheServerAddressItself(string expectedAddress, bool isAccepted)
    {
        using var forAddresses = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "plc",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            IpAddresses = new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("2001:db8::1") }
        });

        var outcome = new ModbusTls.ValidationOutcome();
        var callback = ModbusTls.BuildValidationCallback(ClientOptions(_clientCertificate), expectedAddress, allowNoCertificate: false, ModbusTls.ServerAuthenticationOid, outcome)!;

        Assert.Equal(isAccepted, callback(this, forAddresses, null, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Client_DoesNotTakeAnAddressFromTheCommonName(bool hasDnsNames)
    {
        // An address must be listed as an address. The name comparison of .NET would also take
        // it from the common name of a certificate that lists no addresses.
        using var certificate = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "192.0.2.1",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            DnsNames = hasDnsNames ? new[] { "plc.example" } : Array.Empty<string>()
        });

        var outcome = new ModbusTls.ValidationOutcome();
        var callback = ModbusTls.BuildValidationCallback(ClientOptions(_clientCertificate), "192.0.2.1", allowNoCertificate: false, ModbusTls.ServerAuthenticationOid, outcome)!;

        Assert.False(callback(this, certificate, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.Contains("name in the certificate", outcome.RejectionReason);
    }

    [Theory]
    [InlineData("my_plc", true)]
    [InlineData("MY_PLC", true)]
    [InlineData("press.line-3.example", true)]
    [InlineData("press.line-3.example.", true)]
    [InlineData("m\u00FCnchen.example", true)]
    [InlineData("xn--mnchen-3ya.example", true)]
    [InlineData("line-3.example", false)]
    [InlineData("a.press.line-3.example", false)]
    [InlineData("my-plc", false)]
    [InlineData("common-name-only", false)]
    public void Client_NameComparison_HandlesWildcardsAndUnusualNames(string expectedName, bool isAccepted)
    {
        // the names a certificate is accepted for must stay the ones SslStream accepts
        using var certificate = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "common-name-only",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            DnsNames = new[] { "my_plc", "*.line-3.example", "xn--mnchen-3ya.example" }
        });

        var outcome = new ModbusTls.ValidationOutcome();
        var callback = ModbusTls.BuildValidationCallback(ClientOptions(_clientCertificate), expectedName, allowNoCertificate: false, ModbusTls.ServerAuthenticationOid, outcome)!;

        Assert.Equal(isAccepted, callback(this, certificate, null, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Fact]
    public void Client_AcceptsTheSameNamesInAHandshake()
    {
        // the comparison of the library and the one of SslStream have to agree, or a certificate
        // that is in order would be rejected
        using var certificate = TestPki.Issue(_root, new CertificateSpec
        {
            CommonName = "common-name-only",
            ExtendedKeyUsages = new[] { CertificateSpec.ServerAuth },
            DnsNames = new[] { "my_plc", "*.line-3.example", "xn--mnchen-3ya.example" }
        });

        var endpoint = EndpointSource.GetNext();

        var serverOptions = ServerOptions();
        serverOptions.Certificate = certificate;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        bool Served(string targetHost)
        {
            var clientOptions = ClientOptions(_clientCertificate);
            clientOptions.TargetHost = targetHost;
            return IsServed(endpoint, clientOptions);
        }

        Assert.True(Served("my_plc"));
        Assert.True(Served("press.line-3.example"));
        Assert.True(Served("press.line-3.example."));
        Assert.True(Served("m\u00FCnchen.example"));
        Assert.False(Served("a.press.line-3.example"));
        Assert.False(Served("common-name-only"));
    }

    [Fact]
    public void Client_RejectsAnotherName_AlsoWhenTheServerSendsACertificateWithTheNameOfTheCa()
    {
        // Arrange: the holder of a valid server certificate wants to pass as another device. It
        // sends along a certificate that carries the name and the key identifier of the CA, which
        // is what makes Windows drop the name mismatch from its report.
        using var someCa = TestPki.CreateRootCa("Some CA");
        using var impostor = TestPki.CreateImpostor(_root, issuer: someCa);

        var serverOptions = ServerOptions();
        serverOptions.IntermediateCertificates = Collection(impostor);

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        var clientOptions = ClientOptions(_clientCertificate);
        clientOptions.TargetHost = "plc-17.example";

        // Act + Assert
        Assert.False(IsServed(endpoint, clientOptions));
    }

    [Fact]
    public void CertificateOfACaThatOnlyLooksLikeTheTrustedOne_IsRejected()
    {
        // Arrange: same name and key identifier as the trusted CA, but another key
        using var impostor = TestPki.CreateImpostor(_root);
        using var forged = TestPki.Issue(impostor, CertificateSpec.Client("forged", "operator"));

        // Act + Assert: alone, and with the impostor certificate sent along
        Assert.False(IsAcceptedByTheServer(ServerOptions(), forged));
        Assert.False(IsAcceptedByTheServer(ServerOptions(), forged, impostor));
        Assert.False(IsServed(ServerOptions(), forged));
        Assert.False(IsServed(ServerOptions(), forged, intermediates: Collection(impostor)));
    }

    [Fact]
    public void TrustedIntermediate_IsNotAffectedByACertificateThatPosesAsItsIssuer()
    {
        // Arrange: the server trusts the intermediate CA alone. A certificate with the name of
        // its issuer is around - sent by the client or, on Windows, remembered from anyone who
        // connected before - and the chain continues with it above the trusted certificate.
        using var intermediate = TestPki.CreateIntermediateCa(_root);
        using var client = TestPki.Issue(intermediate, CertificateSpec.Client("deep", "operator"));
        using var impostorOfRoot = TestPki.CreateImpostor(_root);

        var options = ServerOptions();
        options.TrustedRootCertificates = Collection(intermediate);

        // Act + Assert
        Assert.True(IsAcceptedByTheServer(options, client));
        Assert.True(IsAcceptedByTheServer(options, client, impostorOfRoot));

        // below the trusted certificate every link still has to hold
        using var impostorOfIntermediate = TestPki.CreateImpostor(intermediate);
        using var forged = TestPki.Issue(impostorOfIntermediate, CertificateSpec.Client("forged", "operator"));

        Assert.False(IsAcceptedByTheServer(options, forged));
        Assert.False(IsAcceptedByTheServer(options, forged, impostorOfIntermediate));
        Assert.False(IsAcceptedByTheServer(options, forged, impostorOfIntermediate, impostorOfRoot));
    }

    [Fact]
    public void PinnedCertificate_IsNotAffectedByACertificateThatPosesAsItsIssuer()
    {
        using var pinned = TestPki.Issue(_root, CertificateSpec.Client("pinned", "operator"));
        using var impostorOfRoot = TestPki.CreateImpostor(_root);

        var options = new ModbusTcpServerSecurityOptions
        {
            Certificate = _serverCertificate,
            TrustedPeerCertificates = Collection(pinned),
            Authorize = _ => true
        };

        Assert.True(IsAcceptedByTheServer(options, pinned));
        Assert.True(IsAcceptedByTheServer(options, pinned, impostorOfRoot));
        Assert.False(IsAcceptedByTheServer(options, _clientCertificate, impostorOfRoot));
    }

    // ----- end of a session -----

    [Fact]
    public void Session_EndsWhenACaCertificateOfTheChainExpires()
    {
        // Arrange: the intermediate CA expires in a few seconds, the client certificate much later
        using var intermediate = TestPki.CreateIntermediateCa(_root, notAfter: DateTimeOffset.UtcNow.AddSeconds(6));
        using var client = TestPki.Issue(intermediate, new CertificateSpec
        {
            CommonName = "deep",
            ExtendedKeyUsages = new[] { CertificateSpec.ClientAuth },
            Role = "operator",
            MayOutliveIssuer = true
        });

        Assert.True(client.NotAfter > intermediate.NotAfter.AddDays(1));

        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, ServerOptions());

        using var modbusClient = new ModbusTcpClient { ReadTimeout = 5000 };
        modbusClient.Connect(endpoint, ClientOptions(client, Collection(intermediate)), ModbusEndianness.BigEndian);
        modbusClient.WriteSingleRegister(1, 5, (short)1);

        // Act + Assert: the connection is closed although the client certificate is still valid
        var stopwatch = Stopwatch.StartNew();

        while (server.ConnectionCount > 0 && stopwatch.Elapsed < TimeSpan.FromSeconds(20))
            Thread.Sleep(100);

        Assert.Equal(0, server.ConnectionCount);

        // the server writes the entry after it has closed the connection
        Assert.NotEmpty(logger.WaitFor(ModbusSecurityEventIds.SessionExpired));
    }
}
