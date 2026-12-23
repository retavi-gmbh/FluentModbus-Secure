using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// The revocation check against lists the application provides (no network access).
/// </summary>
public class SecureRevocationTests : IClassFixture<XUnitFixture>, IDisposable
{
    private static readonly X509Certificate2[] None = Array.Empty<X509Certificate2>();

    private readonly X509Certificate2 _root = TestPki.CreateRootCa();
    private readonly X509Certificate2 _serverCertificate;
    private readonly X509Certificate2 _good;
    private readonly X509Certificate2 _revoked;

    public SecureRevocationTests()
    {
        _serverCertificate = TestPki.Issue(_root, CertificateSpec.Server());
        _good = TestPki.Issue(_root, CertificateSpec.Client("good", "operator"));
        _revoked = TestPki.Issue(_root, CertificateSpec.Client("revoked", "operator"));
    }

    public void Dispose()
    {
        _root.Dispose();
        _serverCertificate.Dispose();
        _good.Dispose();
        _revoked.Dispose();
    }

    private static ModbusCertificateRevocationList[] Lists(params byte[][] crls)
        => crls.Select(crl => ModbusCertificateRevocationList.Load(crl)).ToArray();

    private ModbusTcpServerSecurityOptions ServerOptions(params byte[][] crls) => new()
    {
        Certificate = _serverCertificate,
        TrustedRootCertificates = new X509Certificate2Collection { _root },
        Authorize = _ => true,
        RevocationMode = ModbusRevocationMode.Offline,
        RevocationLists = Lists(crls)
    };

    private ModbusTcpClientSecurityOptions ClientOptions(X509Certificate2 certificate) => new()
    {
        Certificate = certificate,
        TrustedRootCertificates = new X509Certificate2Collection { _root },
        TargetHost = "localhost"
    };

    /// <summary>Whether a client with this certificate gets a request answered.</summary>
    private bool IsServed(IPEndPoint endpoint, X509Certificate2 certificate, ModbusTcpClientSecurityOptions? options = null)
    {
        using var client = new ModbusTcpClient { ReadTimeout = 3000 };

        try
        {
            client.Connect(endpoint, options ?? ClientOptions(certificate), ModbusEndianness.LittleEndian);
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

    private bool IsServed(ModbusTcpServerSecurityOptions options, X509Certificate2 certificate, RecordingLogger? logger = null)
    {
        var endpoint = EndpointSource.GetNext();

        using var server = logger is null ? new ModbusTcpServer() : new ModbusTcpServer(logger);
        server.StartSecure(endpoint, options);

        var isServed = IsServed(endpoint, certificate);

        // The client learns of the rejection before the server has written its log entry, and a
        // server that stops does not log the handshakes it ends. Wait while the server runs.
        if (!isServed)
            logger?.WaitFor(ModbusSecurityEventIds.HandshakeFailed);

        return isServed;
    }

    // ----- the list itself -----

    [Fact]
    public void Load_ReadsDerAndPem()
    {
        var der = TestPki.CreateCrl(_root, _revoked);
        var pem = System.Text.Encoding.ASCII.GetBytes(TestPki.CrlToPem(der));

        foreach (var list in new[] { ModbusCertificateRevocationList.Load(der), ModbusCertificateRevocationList.Load(pem) })
        {
            Assert.Equal("CN=FluentModbus Test Root CA", list.Issuer);
            Assert.Equal(1, list.RevokedCertificateCount);
            Assert.Null(list.UnsupportedReason);
            Assert.InRange(list.ThisUpdate, DateTimeOffset.UtcNow.AddMinutes(-10), DateTimeOffset.UtcNow.AddMinutes(1));
            Assert.InRange(list.NextUpdate!.Value, DateTimeOffset.UtcNow.AddDays(6), DateTimeOffset.UtcNow.AddDays(8));
        }
    }

    [Fact]
    public void Load_ReadsFile()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".crl");
        File.WriteAllBytes(path, TestPki.CreateCrl(_root, _revoked, _good));

        try
        {
            Assert.Equal(2, ModbusCertificateRevocationList.LoadFromFile(path).RevokedCertificateCount);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Load_RejectsWhatIsNotARevocationList()
    {
        var crl = TestPki.CreateCrl(_root, _revoked);

        Assert.Throws<CryptographicException>(() => ModbusCertificateRevocationList.Load(Array.Empty<byte>()));
        Assert.Throws<CryptographicException>(() => ModbusCertificateRevocationList.Load(new byte[] { 1, 2, 3 }));
        Assert.Throws<CryptographicException>(() => ModbusCertificateRevocationList.Load(_root.RawData));
        Assert.Throws<CryptographicException>(() => ModbusCertificateRevocationList.Load(System.Text.Encoding.ASCII.GetBytes(TestPki.ToPem(_root))));
        Assert.Throws<CryptographicException>(() => ModbusCertificateRevocationList.Load(crl.AsSpan(0, crl.Length - 10)));
        Assert.Throws<CryptographicException>(() => ModbusCertificateRevocationList.Load(crl.Concat(new byte[] { 0 }).ToArray()));
    }

    [Fact]
    public void Load_NamesDeltaListsAndUnknownCriticalExtensionsAsUnsupported()
    {
        var now = DateTimeOffset.UtcNow.AddMinutes(-1);

        var delta = TestPki.CreateCrl(_root, None, now, now.AddDays(1), ("2.5.29.27", true, new byte[] { 0x02, 0x01, 0x01 }));
        var partitioned = TestPki.CreateCrl(_root, None, now, now.AddDays(1), ("2.5.29.28", true, new byte[] { 0x30, 0x00 }));
        var partitionedNotCritical = TestPki.CreateCrl(_root, None, now, now.AddDays(1), ("2.5.29.28", false, new byte[] { 0x30, 0x00 }));
        var unknownCritical = TestPki.CreateCrl(_root, None, now, now.AddDays(1), ("1.2.3.4", true, new byte[] { 0x05, 0x00 }));
        var harmless = TestPki.CreateCrl(_root, None, now, now.AddDays(1), ("1.2.3.4", false, new byte[] { 0x05, 0x00 }), ("2.5.29.20", false, new byte[] { 0x02, 0x01, 0x05 }));

        Assert.Contains("delta", ModbusCertificateRevocationList.Load(delta).UnsupportedReason);
        Assert.Contains("issuing distribution point", ModbusCertificateRevocationList.Load(partitioned).UnsupportedReason);

        // A list for a part of the certificates is not a complete list, whether the CA marked the
        // extension critical or not.
        Assert.Contains("issuing distribution point", ModbusCertificateRevocationList.Load(partitionedNotCritical).UnsupportedReason);
        Assert.Contains("1.2.3.4", ModbusCertificateRevocationList.Load(unknownCritical).UnsupportedReason);
        Assert.Null(ModbusCertificateRevocationList.Load(harmless).UnsupportedReason);
    }

    // ----- server checks the client -----

    [Fact]
    public void Server_AcceptsCertificateThatIsNotOnTheList()
        => Assert.True(IsServed(ServerOptions(TestPki.CreateCrl(_root, _revoked)), _good));

    [Fact]
    public void Server_AcceptsWithAnEmptyList()
        => Assert.True(IsServed(ServerOptions(TestPki.CreateCrl(_root)), _good));

    [Fact]
    public void Server_RejectsRevokedCertificate_AndLogsWhy()
    {
        var logger = new RecordingLogger();

        Assert.False(IsServed(ServerOptions(TestPki.CreateCrl(_root, _revoked)), _revoked, logger));

        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed));

        Assert.Contains("is revoked", entry.Message);
        Assert.Contains("CN=revoked", entry.Message);
    }

    [Fact]
    public void Server_RejectsEveryone_WhenThereIsNoListOfTheCa()
    {
        var logger = new RecordingLogger();

        Assert.False(IsServed(ServerOptions(), _good, logger));
        Assert.Contains("no revocation list", Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed)).Message);
    }

    [Fact]
    public void Server_IgnoresListOfAnotherCa()
    {
        using var otherRoot = TestPki.CreateRootCa("Some Other CA");

        // a list of an unrelated CA neither helps ...
        Assert.False(IsServed(ServerOptions(TestPki.CreateCrl(otherRoot)), _good));

        // ... nor harms
        Assert.True(IsServed(ServerOptions(TestPki.CreateCrl(otherRoot, _good), TestPki.CreateCrl(_root)), _good));
    }

    [Fact]
    public void Server_DoesNotTrustListSignedByAnotherKeyUnderTheSameName()
    {
        // an attacker's CA with the name of ours issues an empty list
        using var impostor = TestPki.CreateRootCa();
        var logger = new RecordingLogger();

        Assert.False(IsServed(ServerOptions(TestPki.CreateCrl(impostor)), _revoked, logger));
        Assert.Contains("signature is not valid", Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed)).Message);

        // and it cannot hide a revocation of the real list
        Assert.False(IsServed(ServerOptions(TestPki.CreateCrl(impostor), TestPki.CreateCrl(_root, _revoked)), _revoked));
    }

    [Fact]
    public void Server_DoesNotTrustAlteredList()
    {
        var crl = TestPki.CreateCrl(_root, _revoked);

        // change one byte of the revoked serial number, so the entry no longer matches
        var serial = _revoked.SerialNumberBytes.ToArray();
        var index = crl.AsSpan().IndexOf(serial);

        Assert.True(index > 0);
        crl[index + serial.Length - 1] ^= 0x01;

        Assert.False(IsServed(ServerOptions(crl), _revoked));
        Assert.False(IsServed(ServerOptions(crl), _good));
    }

    [Fact]
    public void Server_DoesNotUseListOfCaThatMayNotSignLists()
    {
        using var root = TestPki.CreateRootCa("No CRL Sign CA", X509KeyUsageFlags.KeyCertSign);
        using var serverCertificate = TestPki.Issue(root, CertificateSpec.Server());
        using var client = TestPki.Issue(root, CertificateSpec.Client("client", "operator"));

        var options = new ModbusTcpServerSecurityOptions
        {
            Certificate = serverCertificate,
            TrustedRootCertificates = new X509Certificate2Collection { root },
            Authorize = _ => true,
            RevocationMode = ModbusRevocationMode.Offline,
            RevocationLists = Lists(TestPki.CreateCrl(root, None, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1)))
        };

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        var clientOptions = new ModbusTcpClientSecurityOptions
        {
            Certificate = client,
            TrustedRootCertificates = new X509Certificate2Collection { root },
            TargetHost = "localhost"
        };

        Assert.False(IsServed(endpoint, client, clientOptions));
    }

    [Fact]
    public void Server_RejectsWithExpiredList_UnlessAllowed()
    {
        var expired = TestPki.CreateCrl(_root, new[] { _revoked }, DateTimeOffset.UtcNow.AddDays(-8), DateTimeOffset.UtcNow.AddDays(-1));
        var logger = new RecordingLogger();

        Assert.False(IsServed(ServerOptions(expired), _good, logger));
        Assert.Contains("expired", Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed)).Message);

        var lenient = ServerOptions(expired);
        lenient.AllowExpiredRevocationLists = true;

        Assert.True(IsServed(lenient, _good));

        // what the old list says still holds
        lenient = ServerOptions(expired);
        lenient.AllowExpiredRevocationLists = true;

        Assert.False(IsServed(lenient, _revoked));
    }

    [Fact]
    public void Server_ToleratesSmallClockDifferences()
    {
        var justExpired = TestPki.CreateCrl(_root, None, DateTimeOffset.UtcNow.AddDays(-7), DateTimeOffset.UtcNow.AddMinutes(-2));
        var slightlyAhead = TestPki.CreateCrl(_root, None, DateTimeOffset.UtcNow.AddMinutes(2), DateTimeOffset.UtcNow.AddDays(7));

        Assert.True(IsServed(ServerOptions(justExpired), _good));
        Assert.True(IsServed(ServerOptions(slightlyAhead), _good));
    }

    [Fact]
    public void Server_RejectsWithListFromTheFuture()
    {
        var future = TestPki.CreateCrl(_root, None, DateTimeOffset.UtcNow.AddHours(2), DateTimeOffset.UtcNow.AddDays(7));

        Assert.False(IsServed(ServerOptions(future), _good));
    }

    [Fact]
    public void Server_AcceptsListWithoutNextUpdate()
    {
        var open = TestPki.CreateCrl(_root, new[] { _revoked }, DateTimeOffset.UtcNow.AddYears(-1), nextUpdate: null);

        Assert.True(IsServed(ServerOptions(open), _good));
        Assert.False(IsServed(ServerOptions(open), _revoked));
    }

    [Fact]
    public void Server_DoesNotUseDeltaList()
    {
        var now = DateTimeOffset.UtcNow.AddMinutes(-1);
        var delta = TestPki.CreateCrl(_root, None, now, now.AddDays(1), ("2.5.29.27", true, new byte[] { 0x02, 0x01, 0x01 }));

        Assert.False(IsServed(ServerOptions(delta), _good));
    }

    [Fact]
    public void Server_UsesTheNewestOfSeveralLists()
    {
        // an old list without the revocation and a current one with it: revoked
        var old = TestPki.CreateCrl(_root, None, DateTimeOffset.UtcNow.AddDays(-3), DateTimeOffset.UtcNow.AddDays(4));
        var current = TestPki.CreateCrl(_root, _revoked);

        Assert.False(IsServed(ServerOptions(old, current), _revoked));
        Assert.False(IsServed(ServerOptions(current, old), _revoked));
        Assert.True(IsServed(ServerOptions(old, current), _good));
    }

    [Fact]
    public void Server_PicksUpReplacedLists_ForNewConnections()
    {
        var endpoint = EndpointSource.GetNext();
        var options = ServerOptions(TestPki.CreateCrl(_root));

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        Assert.True(IsServed(endpoint, _revoked));

        // The certificate is revoked while the server runs. Changing the options object has no
        // effect on the running server ...
        var newLists = Lists(TestPki.CreateCrl(_root, new[] { _revoked }, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1), CrlNumber(2)));
        options.RevocationLists = newLists;

        Assert.True(IsServed(endpoint, _revoked));

        // ... the lists are replaced through the server
        server.UpdateRevocationLists(newLists);

        Assert.False(IsServed(endpoint, _revoked));
        Assert.True(IsServed(endpoint, _good));
    }

    private static (string Oid, bool Critical, byte[] Value) CrlNumber(byte number)
        => ("2.5.29.20", false, new byte[] { 0x02, 0x01, number });

    [Fact]
    public void Server_DoesNotReplaceListsByOlderOnes()
    {
        var endpoint = EndpointSource.GetNext();
        var issued = DateTimeOffset.UtcNow.AddHours(-2);

        byte[] List(byte number, DateTimeOffset thisUpdate, params X509Certificate2[] revoked)
            => TestPki.CreateCrl(_root, revoked, thisUpdate, DateTimeOffset.UtcNow.AddDays(1), CrlNumber(number));

        var current = List(5, issued.AddHours(1), _revoked);
        var options = ServerOptions(current);

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, options);

        Assert.False(IsServed(endpoint, _revoked));

        // an older list, on which the certificate is not revoked yet, is replayed
        var older = Lists(List(4, issued));
        var exception = Assert.Throws<ArgumentException>(() => server.UpdateRevocationLists(older));

        Assert.Contains("older", exception.Message);
        Assert.False(IsServed(endpoint, _revoked));

        // the same list again and a newer one are fine
        server.UpdateRevocationLists(Lists(current));
        server.UpdateRevocationLists(Lists(List(6, issued.AddHours(1.5), _revoked)));
        Assert.False(IsServed(endpoint, _revoked));

        // the application can insist
        server.UpdateRevocationLists(older, allowOlderLists: true);
        Assert.True(IsServed(endpoint, _revoked));
    }

    [Fact]
    public void UpdateRevocationLists_RequiresASecureServer()
    {
        using var server = new ModbusTcpServer();

        Assert.Throws<InvalidOperationException>(() => server.UpdateRevocationLists(Lists(TestPki.CreateCrl(_root))));

        server.Start(EndpointSource.GetNext());

        Assert.Throws<InvalidOperationException>(() => server.UpdateRevocationLists(Lists(TestPki.CreateCrl(_root))));
    }

    [Fact]
    public void List_ThatNamesTheLastRepresentableDate_CanBeUsed()
    {
        var crl = TestPki.CreateCrl(_root, new[] { _revoked }, DateTimeOffset.UtcNow.AddMinutes(-1), new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero));

        Assert.True(IsServed(ServerOptions(crl), _good));
        Assert.False(IsServed(ServerOptions(crl), _revoked));
    }

    [Fact]
    public void Load_RefusesSeveralListsInOnePemText_AndLoadAllReturnsThem()
    {
        using var otherRoot = TestPki.CreateRootCa("Other CA");

        var pem = TestPki.CrlToPem(TestPki.CreateCrl(_root)) + "\n" + TestPki.CrlToPem(TestPki.CreateCrl(otherRoot, _revoked)) + "\n";
        var data = System.Text.Encoding.ASCII.GetBytes(pem);

        var exception = Assert.Throws<CryptographicException>(() => ModbusCertificateRevocationList.Load(data));
        Assert.Contains("2 certificate revocation lists", exception.Message);

        var lists = ModbusCertificateRevocationList.LoadAll(data);

        Assert.Equal(2, lists.Count);
        Assert.Equal(0, lists[0].RevokedCertificateCount);
        Assert.Equal(1, lists[1].RevokedCertificateCount);
        Assert.Contains("Other CA", lists[1].Issuer);
    }

    [Fact]
    public void Load_ReadsTheCrlNumber()
    {
        var now = DateTimeOffset.UtcNow.AddMinutes(-1);

        Assert.Equal(7, ModbusCertificateRevocationList.Load(TestPki.CreateCrl(_root, None, now, now.AddDays(1), CrlNumber(7))).CrlNumber);
        Assert.Null(ModbusCertificateRevocationList.Load(TestPki.CreateCrl(_root, None, now, now.AddDays(1))).CrlNumber);
    }

    // ----- two-level PKI -----

    [Fact]
    public void TwoLevels_EveryCaNeedsItsList()
    {
        using var intermediate = TestPki.CreateIntermediateCa(_root);
        using var client = TestPki.Issue(intermediate, CertificateSpec.Client("deep", "operator"));
        using var revokedClient = TestPki.Issue(intermediate, CertificateSpec.Client("deep-revoked", "operator"));

        var rootList = TestPki.CreateCrl(_root);
        var intermediateList = TestPki.CreateCrl(intermediate, revokedClient);

        bool Served(X509Certificate2 certificate, params byte[][] crls)
        {
            var endpoint = EndpointSource.GetNext();

            using var server = new ModbusTcpServer();
            server.StartSecure(endpoint, ServerOptions(crls));

            var clientOptions = ClientOptions(certificate);
            clientOptions.IntermediateCertificates = new X509Certificate2Collection { intermediate };

            return IsServed(endpoint, certificate, clientOptions);
        }

        Assert.True(Served(client, rootList, intermediateList));
        Assert.False(Served(revokedClient, rootList, intermediateList));

        // one list missing
        Assert.False(Served(client, rootList));
        Assert.False(Served(client, intermediateList));

        // the intermediate CA itself is revoked
        Assert.False(Served(client, TestPki.CreateCrl(_root, intermediate), intermediateList));
    }

    [Fact]
    public void TrustedIntermediate_NeedsOnlyItsOwnList()
    {
        using var intermediate = TestPki.CreateIntermediateCa(_root);
        using var serverCertificate = TestPki.Issue(intermediate, CertificateSpec.Server());
        using var client = TestPki.Issue(intermediate, CertificateSpec.Client("deep", "operator"));

        // the server trusts the intermediate CA directly; the root does not take part
        var options = new ModbusTcpServerSecurityOptions
        {
            Certificate = _serverCertificate,
            TrustedRootCertificates = new X509Certificate2Collection { intermediate },
            Authorize = _ => true,
            RevocationMode = ModbusRevocationMode.Offline,
            RevocationLists = Lists(TestPki.CreateCrl(intermediate))
        };

        Assert.True(IsServed(options, client));
    }

    // ----- client checks the server -----

    [Fact]
    public void Client_RejectsRevokedServerCertificate_AndSaysWhy()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, ServerOptions(TestPki.CreateCrl(_root)));

        var options = ClientOptions(_good);
        options.RevocationMode = ModbusRevocationMode.Offline;
        options.RevocationLists = Lists(TestPki.CreateCrl(_root));

        Assert.True(IsServed(endpoint, _good, options));

        options = ClientOptions(_good);
        options.RevocationMode = ModbusRevocationMode.Offline;
        options.RevocationLists = Lists(TestPki.CreateCrl(_root, _serverCertificate));

        using var client = new ModbusTcpClient();
        var exception = Assert.Throws<AuthenticationException>(() => client.Connect(endpoint, options, ModbusEndianness.LittleEndian));

        Assert.Contains("is revoked", exception.Message);
    }

    // ----- options -----

    [Fact]
    public void Offline_RequiresListsAndTrustedCertificates()
    {
        var endpoint = EndpointSource.GetNext();
        using var server = new ModbusTcpServer();

        var withoutLists = ServerOptions();
        withoutLists.RevocationLists = null;
        Assert.Throws<ArgumentException>(() => server.StartSecure(endpoint, withoutLists));

        var withCallback = ServerOptions(TestPki.CreateCrl(_root));
        withCallback.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        Assert.Throws<ArgumentException>(() => server.StartSecure(endpoint, withCallback));

        var withoutRoots = ServerOptions(TestPki.CreateCrl(_root));
        withoutRoots.TrustedRootCertificates = null;
        withoutRoots.UseSystemTrustStore = true;
        Assert.Throws<ArgumentException>(() => server.StartSecure(endpoint, withoutRoots));

        // the rejected attempts have not left a listener behind
        server.StartSecure(endpoint, ServerOptions(TestPki.CreateCrl(_root)));

        var clientOptions = ClientOptions(_good);
        clientOptions.RevocationMode = ModbusRevocationMode.Offline;

        using var client = new ModbusTcpClient();
        Assert.Throws<ArgumentException>(() => client.Connect(endpoint, clientOptions, ModbusEndianness.LittleEndian));
    }

    [Fact]
    public void ListsAreIgnored_WhenTheModeIsNotOffline()
    {
        var options = ServerOptions(TestPki.CreateCrl(_root, _revoked));
        options.RevocationMode = ModbusRevocationMode.NoCheck;

        Assert.True(IsServed(options, _revoked));
    }

    [Fact]
    public void ObsoleteSwitch_MapsToTheMode()
    {
#pragma warning disable CS0618
        var options = new ModbusTcpServerSecurityOptions();
        Assert.False(options.CheckCertificateRevocation);
        Assert.Equal(ModbusRevocationMode.NoCheck, options.RevocationMode);

        options.CheckCertificateRevocation = true;
        Assert.Equal(ModbusRevocationMode.Online, options.RevocationMode);

        options.CheckCertificateRevocation = false;
        Assert.Equal(ModbusRevocationMode.NoCheck, options.RevocationMode);
#pragma warning restore CS0618
    }
}
