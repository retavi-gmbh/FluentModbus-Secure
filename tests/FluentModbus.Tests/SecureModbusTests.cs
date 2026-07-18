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
            Authorize = authorize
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
