using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace FluentModbus.Tests;

public class SecureModbusTests : IClassFixture<XUnitFixture>
{
    private static ModbusTcpServerSecurityOptions CreateServerOptions(
        X509Certificate2 rootCa,
        X509Certificate2 serverCertificate,
        Func<ModbusAuthorizationContext, bool>? authorize = null)
    {
        return new ModbusTcpServerSecurityOptions
        {
            Certificate = serverCertificate,
            TrustedRootCertificates = new X509Certificate2Collection { rootCa },
            RequireClientCertificate = true,

            // an authorization callback is mandatory; tests that are not about roles allow everything
            Authorize = authorize ?? (_ => true)
        };
    }

    private static ModbusTcpClientSecurityOptions CreateClientOptions(
        X509Certificate2 rootCa,
        X509Certificate2? clientCertificate)
    {
        return new ModbusTcpClientSecurityOptions
        {
            Certificate = clientCertificate!,
            TrustedRootCertificates = new X509Certificate2Collection { rootCa },
            TargetHost = "localhost"
        };
    }

    [Fact]
    public void SecureRoundtrip_ReadHoldingRegisters_Works()
    {
        // Arrange
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "test-client", role: "operator");

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, CreateServerOptions(rootCa, serverCertificate));

        server.GetHoldingRegisters(0)[10] = 4711;

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, CreateClientOptions(rootCa, clientCertificate), ModbusEndianness.LittleEndian);

        // Act
        var result = client.ReadHoldingRegisters<short>(0, 10, 1);

        // Assert
        Assert.Equal((short)4711, result[0]);
    }

    [Fact]
    public void SecureServer_RejectsClientWithoutCertificate()
    {
        // Arrange
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, CreateServerOptions(rootCa, serverCertificate));

        using var client = new ModbusTcpClient() { ReadTimeout = 5000 };

        // Act / Assert - a client that presents no certificate must be rejected. With TLS 1.3 the
        // client completes its handshake before the server's rejection arrives, so the failure may
        // surface either during Connect or on the first request.
        Assert.ThrowsAny<Exception>(() =>
        {
            client.Connect(endpoint, CreateClientOptions(rootCa, clientCertificate: null), ModbusEndianness.LittleEndian);
            client.ReadHoldingRegisters<short>(0, 0, 1);
        });
    }

    [Fact]
    public void SecureServer_RejectsClientWithUntrustedCertificate()
    {
        // Arrange
        using var rootCa = TestCertificates.CreateRootCa();
        using var otherCa = TestCertificates.CreateRootCa("Other CA");
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var untrustedClientCertificate = TestCertificates.IssueClientCertificate(otherCa, "rogue-client", role: "operator");

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, CreateServerOptions(rootCa, serverCertificate));

        using var client = new ModbusTcpClient() { ReadTimeout = 5000 };

        // The client trusts the server's root, but its own certificate chains to an untrusted root.
        var clientOptions = CreateClientOptions(rootCa, untrustedClientCertificate);

        // Act / Assert - with TLS 1.3 the server's rejection of the untrusted client certificate may
        // surface either during Connect or on the first request.
        Assert.ThrowsAny<Exception>(() =>
        {
            client.Connect(endpoint, clientOptions, ModbusEndianness.LittleEndian);
            client.ReadHoldingRegisters<short>(0, 0, 1);
        });
    }

    [Fact]
    public void Authorization_DeniesWriteForReadOnlyRole_ReturnsIllegalFunction()
    {
        // Arrange
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "reader-client", role: "reader");

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, CreateServerOptions(rootCa, serverCertificate, authorize: IsAuthorized));

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, CreateClientOptions(rootCa, clientCertificate), ModbusEndianness.LittleEndian);

        // Act / Assert - a read-only role may read ...
        var read = client.ReadHoldingRegisters<short>(0, 0, 1);
        Assert.Equal((short)0, read[0]);

        // ... but writing must be rejected with 0x01 Illegal Function.
        var exception = Assert.Throws<ModbusException>(() => client.WriteSingleRegister(0, 0, (short)1234));
        Assert.Equal(ModbusExceptionCode.IllegalFunction, exception.ExceptionCode);
    }

    [Fact]
    public void Authorization_AllowsWriteForOperatorRole()
    {
        // Arrange
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "operator-client", role: "operator");

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, CreateServerOptions(rootCa, serverCertificate, authorize: IsAuthorized));

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, CreateClientOptions(rootCa, clientCertificate), ModbusEndianness.LittleEndian);

        // Act
        client.WriteSingleRegister(0, 5, (short)1234);
        var read = client.ReadHoldingRegisters<short>(0, 5, 1);

        // Assert
        Assert.Equal((short)1234, read[0]);
    }

    [Fact]
    public void RoleCertificate_RoundTripsRole()
    {
        // Arrange
        using var rootCa = TestCertificates.CreateRootCa();
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "role-client", role: "operator");
        using var noRoleCertificate = TestCertificates.IssueClientCertificate(rootCa, "no-role-client", role: null);

        // Act / Assert
        Assert.Equal("operator", ModbusRoleCertificate.GetRole(clientCertificate));
        Assert.Null(ModbusRoleCertificate.GetRole(noRoleCertificate));
        Assert.Equal("1.3.6.1.4.1.50316.802.1", ModbusRoleCertificate.RoleOid);
    }

    [Fact]
    public void Server_RejectsTlsVersionBelowMinimum()
    {
        // Arrange: server requires TLS 1.3, client offers only TLS 1.2 -> no shared version.
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "test-client", role: "operator");

        var endpoint = EndpointSource.GetNext();

        var serverOptions = CreateServerOptions(rootCa, serverCertificate);
        serverOptions.SslProtocols = SslProtocols.Tls13;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        var clientOptions = CreateClientOptions(rootCa, clientCertificate);
        clientOptions.SslProtocols = SslProtocols.Tls12;

        using var client = new ModbusTcpClient() { ReadTimeout = 5000 };

        // Act / Assert - the version mismatch must fail the handshake.
        Assert.ThrowsAny<Exception>(() =>
        {
            client.Connect(endpoint, clientOptions, ModbusEndianness.LittleEndian);
            client.ReadHoldingRegisters<short>(0, 0, 1);
        });
    }

    [Fact]
    public void Client_ValidateServerName_RejectsNameMismatch()
    {
        // Arrange: the server certificate is valid for "localhost", but the client requires the name
        // "wrong.example.com" to match.
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "test-client", role: "operator");

        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, CreateServerOptions(rootCa, serverCertificate));

        var clientOptions = CreateClientOptions(rootCa, clientCertificate);
        clientOptions.TargetHost = "wrong.example.com";
        clientOptions.ValidateServerName = true;

        using var client = new ModbusTcpClient() { ReadTimeout = 5000 };

        // Act / Assert
        Assert.ThrowsAny<Exception>(() =>
        {
            client.Connect(endpoint, clientOptions, ModbusEndianness.LittleEndian);
            client.ReadHoldingRegisters<short>(0, 0, 1);
        });
    }

    [Fact]
    public void DenyByDefault_RejectsNullRoleClient()
    {
        // Arrange: deny-by-default server; client certificate carries no role -> every request denied.
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "no-role-client", role: null);

        var endpoint = EndpointSource.GetNext();

        var serverOptions = CreateServerOptions(rootCa, serverCertificate, authorize: IsAuthorized);
        serverOptions.DenyByDefault = true;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, CreateClientOptions(rootCa, clientCertificate), ModbusEndianness.LittleEndian);

        // Act / Assert - even a read is rejected because the client has the NULL role.
        var exception = Assert.Throws<ModbusException>(() => client.ReadHoldingRegisters<short>(0, 0, 1));
        Assert.Equal(ModbusExceptionCode.IllegalFunction, exception.ExceptionCode);
    }

    [Fact]
    public void EnforceSpecCipherSuites_StillCompletesHandshake()
    {
        // Arrange: enforcing the spec cipher suites must not break a normal RSA handshake.
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "test-client", role: "operator");

        var endpoint = EndpointSource.GetNext();

        var serverOptions = CreateServerOptions(rootCa, serverCertificate);
        serverOptions.EnforceSpecCipherSuites = true;

        using var server = new ModbusTcpServer();
        server.StartSecure(endpoint, serverOptions);
        server.GetHoldingRegisters(0)[3] = 1234;

        var clientOptions = CreateClientOptions(rootCa, clientCertificate);
        clientOptions.EnforceSpecCipherSuites = true;

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, clientOptions, ModbusEndianness.LittleEndian);

        // Act / Assert
        Assert.Equal((short)1234, client.ReadHoldingRegisters<short>(0, 3, 1)[0]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ThrowingAuthorize_DeniesTheRequestAndKeepsServing(bool isAsynchronous)
    {
        // Arrange
        using var rootCa = TestCertificates.CreateRootCa();
        using var serverCertificate = TestCertificates.IssueServerCertificate(rootCa);
        using var clientCertificate = TestCertificates.IssueClientCertificate(rootCa, "test-client", role: "operator");

        var endpoint = EndpointSource.GetNext();
        var shouldThrow = true;

        using var server = new ModbusTcpServer(isAsynchronous);

        server.StartSecure(endpoint, CreateServerOptions(rootCa, serverCertificate, authorize: _ =>
            shouldThrow ? throw new InvalidOperationException("The authorization failed.") : true));

        using var cts = new CancellationTokenSource();

        if (!isAsynchronous)
        {
            _ = Task.Run(async () =>
            {
                while (!cts.IsCancellationRequested)
                {
                    server.Update();
                    await Task.Delay(10);
                }
            });
        }

        using var client = new ModbusTcpClient();
        client.Connect(endpoint, CreateClientOptions(rootCa, clientCertificate), ModbusEndianness.LittleEndian);

        // Act / Assert - a failing callback never grants access ...
        var exception = Assert.Throws<ModbusException>(() => client.WriteSingleRegister(0, 0, (short)1234));
        Assert.Equal(ModbusExceptionCode.ServerDeviceFailure, exception.ExceptionCode);
        Assert.Equal(0, server.GetHoldingRegisters(0)[0]);

        // ... and the server keeps working afterwards
        shouldThrow = false;
        client.WriteSingleRegister(0, 0, (short)1234);
        Assert.Equal((short)1234, client.ReadHoldingRegisters<short>(0, 0, 1)[0]);

        cts.Cancel();
    }

    // Example roles-to-rights algorithm: the "operator" role may do anything; every other role is
    // restricted to read-only function codes.
    private static bool IsAuthorized(ModbusAuthorizationContext context)
    {
        if (context.Role == "operator")
            return true;

        return context.FunctionCode is
            ModbusFunctionCode.ReadHoldingRegisters or
            ModbusFunctionCode.ReadInputRegisters or
            ModbusFunctionCode.ReadCoils or
            ModbusFunctionCode.ReadDiscreteInputs;
    }
}
