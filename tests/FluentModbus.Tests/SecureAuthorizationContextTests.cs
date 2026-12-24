using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Xunit;

namespace FluentModbus.Tests;

/// <summary>
/// What the request validator learns about the client, and what the server writes to the log
/// about accepted and rejected clients.
/// </summary>
public class SecureAuthorizationContextTests : IClassFixture<XUnitFixture>, IDisposable
{
    private readonly X509Certificate2 _root = TestPki.CreateRootCa();
    private readonly X509Certificate2 _serverCertificate;
    private readonly X509Certificate2 _operator;
    private readonly X509Certificate2 _reader;

    public SecureAuthorizationContextTests()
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

    private ModbusTcpServerSecurityOptions ServerOptions(Func<ModbusAuthorizationContext, bool>? authorize = null) => new()
    {
        Certificate = _serverCertificate,
        TrustedRootCertificates = new X509Certificate2Collection { _root },
        Authorize = authorize ?? (_ => true)
    };

    private ModbusTcpClient Connect(IPEndPoint endpoint, X509Certificate2 certificate)
    {
        var client = new ModbusTcpClient { ReadTimeout = 3000 };

        client.Connect(endpoint, new ModbusTcpClientSecurityOptions
        {
            Certificate = certificate,
            TrustedRootCertificates = new X509Certificate2Collection { _root },
            TargetHost = "localhost"
        }, ModbusEndianness.LittleEndian);

        return client;
    }

    [Fact]
    public void Validator_SeesRoleAndCertificateOfTheClient()
    {
        var endpoint = EndpointSource.GetNext();
        var seen = new ConcurrentQueue<(string? Role, string? Subject, bool IsSecure, string Connection)>();

        using var server = new ModbusTcpServer();

        server.RequestValidator = args =>
        {
            seen.Enqueue((args.Role, args.ClientCertificate?.Subject, args.IsSecureConnection, args.ConnectionName));
            return ModbusExceptionCode.OK;
        };

        server.StartSecure(endpoint, ServerOptions());

        using (var client = Connect(endpoint, _operator))
            client.ReadHoldingRegisters<short>(0, 0, 1);

        using (var client = Connect(endpoint, _reader))
            client.ReadHoldingRegisters<short>(0, 0, 1);

        Assert.Equal(
            new[]
            {
                ("operator", "CN=operator-client", true, "127.0.0.1"),
                ("reader", "CN=reader-client", true, "127.0.0.1")
            },
            seen.Select(entry => (entry.Role!, entry.Subject!, entry.IsSecure, entry.Connection)).ToArray());
    }

    [Fact]
    public void Validator_OnPlainConnection_SeesNoRole()
    {
        var endpoint = EndpointSource.GetNext();
        RequestValidatorArgs? seen = null;

        using var server = new ModbusTcpServer();
        server.RequestValidator = args => { seen = args; return ModbusExceptionCode.OK; };
        server.Start(endpoint);

        using var client = new ModbusTcpClient();
        client.Connect(endpoint);
        client.WriteSingleRegister(0, 3, (short)1);

        Assert.NotNull(seen);
        Assert.False(seen!.Value.IsSecureConnection);
        Assert.Null(seen.Value.Role);
        Assert.Null(seen.Value.ClientCertificate);
        Assert.Equal(ModbusAccessType.Write, seen.Value.AccessType);
    }

    [Fact]
    public void Validator_CanGrantRegistersPerRole()
    {
        var endpoint = EndpointSource.GetNext();

        using var server = new ModbusTcpServer();

        // the kind of rule the function-code based callback cannot express:
        // "reader" may write registers 100..109 only, "operator" may write everything
        server.RequestValidator = args =>
        {
            if (args.AccessType == ModbusAccessType.Read || args.Role == "operator")
                return ModbusExceptionCode.OK;

            var isInOwnRange = args.Address >= 100 && args.Address + args.QuantityOfRegisters <= 110;

            return args.Role == "reader" && isInOwnRange
                ? ModbusExceptionCode.OK
                : ModbusExceptionCode.IllegalDataAddress;
        };

        server.StartSecure(endpoint, ServerOptions());

        using var reader = Connect(endpoint, _reader);

        reader.WriteSingleRegister(0, 100, (short)1);
        reader.WriteMultipleRegisters(0, 108, new short[] { 1, 2 });

        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, Assert.Throws<ModbusException>(() => reader.WriteSingleRegister(0, 99, (short)1)).ExceptionCode);
        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, Assert.Throws<ModbusException>(() => reader.WriteMultipleRegisters(0, 109, new short[] { 1, 2 })).ExceptionCode);

        using var op = Connect(endpoint, _operator);
        op.WriteSingleRegister(0, 99, (short)1);
    }

    [Fact]
    public void Validator_DistinguishesReadAndWritePartOfFunctionCode23()
    {
        var endpoint = EndpointSource.GetNext();
        var seen = new ConcurrentQueue<(ModbusFunctionCode FunctionCode, ModbusAccessType AccessType, ushort Address, ushort Quantity)>();

        using var server = new ModbusTcpServer();

        // read everything, write only below register 50
        server.RequestValidator = args =>
        {
            seen.Enqueue((args.FunctionCode, args.AccessType, args.Address, args.QuantityOfRegisters));

            return args.AccessType == ModbusAccessType.Write && args.Address + args.QuantityOfRegisters > 50
                ? ModbusExceptionCode.IllegalDataAddress
                : ModbusExceptionCode.OK;
        };

        server.Start(endpoint);

        using var client = new ModbusTcpClient();
        client.Connect(endpoint);

        // reads 200..203 (allowed although above 50), writes 10..11
        client.ReadWriteMultipleRegisters<short, short>(0, 200, 4, 10, new short[] { 7, 8 });

        Assert.Equal(
            new[]
            {
                (ModbusFunctionCode.ReadWriteMultipleRegisters, ModbusAccessType.Read, (ushort)200, (ushort)4),
                (ModbusFunctionCode.ReadWriteMultipleRegisters, ModbusAccessType.Write, (ushort)10, (ushort)2)
            },
            seen.ToArray());

        // reads 10..11, writes 200..201: the write part is refused
        var exception = Assert.Throws<ModbusException>(() => client.ReadWriteMultipleRegisters<short, short>(0, 10, 2, 200, new short[] { 7, 8 }));

        Assert.Equal(ModbusExceptionCode.IllegalDataAddress, exception.ExceptionCode);
        Assert.Equal(0, server.GetHoldingRegisters(0)[200]);
    }

    [Theory]
    [InlineData(ModbusFunctionCode.ReadCoils, ModbusAccessType.Read)]
    [InlineData(ModbusFunctionCode.ReadDiscreteInputs, ModbusAccessType.Read)]
    [InlineData(ModbusFunctionCode.ReadHoldingRegisters, ModbusAccessType.Read)]
    [InlineData(ModbusFunctionCode.ReadInputRegisters, ModbusAccessType.Read)]
    [InlineData(ModbusFunctionCode.WriteSingleCoil, ModbusAccessType.Write)]
    [InlineData(ModbusFunctionCode.WriteSingleRegister, ModbusAccessType.Write)]
    [InlineData(ModbusFunctionCode.WriteMultipleCoils, ModbusAccessType.Write)]
    [InlineData(ModbusFunctionCode.WriteMultipleRegisters, ModbusAccessType.Write)]
    public void Validator_SeesTheAccessTypeOfEveryFunctionCode(ModbusFunctionCode functionCode, ModbusAccessType expected)
    {
        var endpoint = EndpointSource.GetNext();
        ModbusAccessType? seen = null;

        using var server = new ModbusTcpServer();
        server.RequestValidator = args => { seen = args.AccessType; return ModbusExceptionCode.OK; };
        server.Start(endpoint);

        using var client = new ModbusTcpClient();
        client.Connect(endpoint);

        switch (functionCode)
        {
            case ModbusFunctionCode.ReadCoils: client.ReadCoils(0, 0, 1); break;
            case ModbusFunctionCode.ReadDiscreteInputs: client.ReadDiscreteInputs(0, 0, 1); break;
            case ModbusFunctionCode.ReadHoldingRegisters: client.ReadHoldingRegisters<short>(0, 0, 1); break;
            case ModbusFunctionCode.ReadInputRegisters: client.ReadInputRegisters<short>(0, 0, 1); break;
            case ModbusFunctionCode.WriteSingleCoil: client.WriteSingleCoil(0, 0, true); break;
            case ModbusFunctionCode.WriteSingleRegister: client.WriteSingleRegister(0, 0, (short)1); break;
            case ModbusFunctionCode.WriteMultipleCoils: client.WriteMultipleCoils(0, 0, new[] { true, false }); break;
            case ModbusFunctionCode.WriteMultipleRegisters: client.WriteMultipleRegisters(0, 0, new short[] { 1 }); break;
        }

        Assert.Equal(expected, seen);
    }

    // ----- log -----

    [Fact]
    public void Log_NamesTheAcceptedClient()
    {
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, ServerOptions());

        using var client = Connect(endpoint, _operator);
        client.ReadHoldingRegisters<short>(0, 0, 1);

        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.ConnectionEstablished));

        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains("CN=operator-client", entry.Message);
        Assert.Contains(_operator.Thumbprint, entry.Message);
        Assert.Contains("role operator", entry.Message);
        Assert.Contains("127.0.0.1:", entry.Message);
        Assert.Contains(TestPki.SupportsTls13 ? "Tls13" : "Tls12", entry.Message);
    }

    [Fact]
    public void Log_ReportsRejectedHandshakeWithTheReason()
    {
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var otherRoot = TestPki.CreateRootCa("Other CA");
        using var rogue = TestPki.Issue(otherRoot, CertificateSpec.Client("rogue", "operator"));

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, ServerOptions());

        try
        {
            using var client = Connect(endpoint, rogue);
            client.ReadHoldingRegisters<short>(0, 0, 1);
        }
        catch (Exception)
        {
            // expected
        }

        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed));

        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("127.0.0.1", entry.Message);

        // The audit entry carries the description only; the exception object is part of a
        // separate entry for diagnosis.
        Assert.Null(entry.Exception);
        Assert.Contains(logger.Entries, other => other.Level == LogLevel.Debug && other.Exception is not null);
        Assert.Empty(logger.OfEvent(ModbusSecurityEventIds.ConnectionEstablished));
    }

    [Fact]
    public void Log_ReportsConnectionWithoutHandshake()
    {
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        var options = ServerOptions();
        options.HandshakeTimeout = TimeSpan.FromSeconds(1);

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, options);

        using var idle = new TcpClient();
        idle.Connect(endpoint);

        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeFailed));
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    [Fact]
    public void Log_ReportsDeniedRequests_WithoutFloodingTheLog()
    {
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, ServerOptions(context => context.Role == "operator"));

        using var client = Connect(endpoint, _reader);

        for (var i = 0; i < 50; i++)
            Assert.Throws<ModbusException>(() => client.WriteSingleRegister(0, 0, (short)1));

        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.RequestDenied));

        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("CN=reader-client", entry.Message);
        Assert.Contains("role reader", entry.Message);
        Assert.Contains("function code 6", entry.Message);

        // another connection gets its own entry
        using var second = Connect(endpoint, _reader);
        Assert.Throws<ModbusException>(() => second.WriteSingleRegister(0, 0, (short)1));

        Assert.Equal(2, logger.WaitFor(ModbusSecurityEventIds.RequestDenied, count: 2).Count);
    }

    [Fact]
    public void Log_ReportsHandshakeLimit()
    {
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        var options = ServerOptions();
        options.MaxPendingHandshakesPerAddress = 1;

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, options);

        using var first = new TcpClient();
        first.Connect(endpoint);
        Thread.Sleep(300);

        using var second = new TcpClient();
        second.Connect(endpoint);

        var entry = Assert.Single(logger.WaitFor(ModbusSecurityEventIds.HandshakeRejected));
        Assert.Equal(LogLevel.Warning, entry.Level);
    }

    [Fact]
    public void Log_DoesNotReportHandshakesEndedByStop()
    {
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, ServerOptions());

        using var idle = new TcpClient();
        idle.Connect(endpoint);
        Thread.Sleep(300);

        server.Stop();
        Thread.Sleep(500);

        Assert.Empty(logger.OfEvent(ModbusSecurityEventIds.HandshakeFailed));
    }

    [Fact]
    public void Log_ReportsExpiredSession()
    {
        var endpoint = EndpointSource.GetNext();
        var logger = new RecordingLogger();

        var options = ServerOptions();
        options.MaxSessionLifetime = TimeSpan.FromSeconds(1);

        using var server = new ModbusTcpServer(logger);
        server.StartSecure(endpoint, options);

        // No request: the server notices the end of a session on its own, and on a slow machine
        // a session of one second can be over before a first request arrives.
        using var client = Connect(endpoint, _operator);

        Assert.Single(logger.WaitFor(ModbusSecurityEventIds.SessionExpired, timeoutMilliseconds: 20000));
    }
}
