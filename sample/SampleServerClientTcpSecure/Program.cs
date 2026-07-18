using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace FluentModbus.SampleServerClientTcpSecure;

/// <summary>
/// Demonstrates Modbus/TCP Security (mbaps): a TLS-secured Modbus server (slave) and client (master)
/// that run at the same time and continuously exchange data over a mutually authenticated TLS
/// channel, with certificate-role-based authorization.
///
/// For demonstration purposes an in-memory root CA and server/client certificates are created at
/// runtime. In production you would load real certificates (e.g. from a file or the certificate store).
/// </summary>
class Program
{
    static async Task Main()
    {
        var loggerFactory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Information);
            builder.AddSimpleConsole(options => options.SingleLine = true);
        });

        var serverLogger = loggerFactory.CreateLogger("Slave ");
        var operatorLogger = loggerFactory.CreateLogger("Operator");
        var readerLogger = loggerFactory.CreateLogger("Reader  ");

        /* --- certificates (root CA + server + two client roles) --- */
        using var rootCa = CreateRootCa();
        using var serverCertificate = IssueCertificate(rootCa, "localhost", isServer: true, role: null);
        using var operatorCertificate = IssueCertificate(rootCa, "operator-client", isServer: false, role: "operator");
        using var readerCertificate = IssueCertificate(rootCa, "reader-client", isServer: false, role: "reader");

        var trustedRoots = new X509Certificate2Collection { rootCa };
        var endpoint = new IPEndPoint(IPAddress.Loopback, 8802);

        /* --- start the secure server (slave) --- */
        using var server = new ModbusTcpServer(serverLogger) { EnableRaisingEvents = true };

        server.StartSecure(endpoint, new ModbusTcpServerSecurityOptions
        {
            Certificate = serverCertificate,
            TrustedRootCertificates = trustedRoots,
            RequireClientCertificate = true,

            // roles-to-rights: the "operator" role may do anything; every other role is read-only.
            Authorize = context =>
            {
                var allowed = context.Role == "operator" || IsReadFunction(context.FunctionCode);

                if (!allowed)
                    serverLogger.LogWarning("DENY {Function} for role '{Role}' from {Connection}", context.FunctionCode, context.Role ?? "<none>", context.ConnectionName);

                return allowed;
            }
        });

        serverLogger.LogInformation("Secure server (slave) started on {Endpoint}.", endpoint);

        var cts = new CancellationTokenSource();

        /* --- slave loop: update an input register (simulated sensor) once per second --- */
        var slaveTask = Task.Run(async () =>
        {
            var random = new Random();

            while (!cts.IsCancellationRequested)
            {
                lock (server.Lock)
                {
                    // input register 0 = a simulated measurement the master reads back
                    server.GetInputRegisters()[0] = (short)random.Next(0, 1000);
                }

                await Task.Delay(TimeSpan.FromSeconds(1));
            }
        });

        /* --- master loop (operator): read the sensor and write a setpoint every second --- */
        var operatorTask = Task.Run(async () =>
        {
            using var client = new ModbusTcpClient();
            client.Connect(endpoint, new ModbusTcpClientSecurityOptions
            {
                Certificate = operatorCertificate,
                TrustedRootCertificates = trustedRoots,
                TargetHost = "localhost"
            });

            operatorLogger.LogInformation("Connected (role: operator).");

            short setpoint = 0;

            while (!cts.IsCancellationRequested)
            {
                var measurement = client.ReadInputRegisters<short>(unitIdentifier: 0, startingAddress: 0, count: 1)[0];

                setpoint = (short)(measurement / 2);
                client.WriteSingleRegister(unitIdentifier: 0, registerAddress: 0, value: setpoint);

                operatorLogger.LogInformation("read measurement={Measurement}, wrote setpoint={Setpoint}", measurement, setpoint);

                await Task.Delay(TimeSpan.FromSeconds(1));
            }

            client.Disconnect();
        });

        /* --- second master (reader): allowed to read, denied to write --- */
        var readerTask = Task.Run(() =>
        {
            using var client = new ModbusTcpClient();
            client.Connect(endpoint, new ModbusTcpClientSecurityOptions
            {
                Certificate = readerCertificate,
                TrustedRootCertificates = trustedRoots,
                TargetHost = "localhost"
            });

            readerLogger.LogInformation("Connected (role: reader).");

            var setpoint = client.ReadHoldingRegisters<short>(unitIdentifier: 0, startingAddress: 0, count: 1)[0];
            readerLogger.LogInformation("read setpoint={Setpoint} (allowed)", setpoint);

            try
            {
                client.WriteSingleRegister(unitIdentifier: 0, registerAddress: 0, value: (short)999);
                readerLogger.LogError("write unexpectedly succeeded!");
            }
            catch (ModbusException ex) when (ex.ExceptionCode == ModbusExceptionCode.IllegalFunction)
            {
                readerLogger.LogInformation("write was correctly rejected with {Code} (0x01).", ex.ExceptionCode);
            }

            client.Disconnect();
        });

        /* run the exchange for a few seconds, then shut down */
        await readerTask;
        await Task.Delay(TimeSpan.FromSeconds(5));

        cts.Cancel();
        await Task.WhenAll(slaveTask, operatorTask);

        server.Stop();
        serverLogger.LogInformation("Secure server (slave) stopped.");
    }

    static bool IsReadFunction(ModbusFunctionCode functionCode) => functionCode is
        ModbusFunctionCode.ReadHoldingRegisters or
        ModbusFunctionCode.ReadInputRegisters or
        ModbusFunctionCode.ReadCoils or
        ModbusFunctionCode.ReadDiscreteInputs;

    static X509Certificate2 CreateRootCa()
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest("CN=FluentModbus Sample Root CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, true));

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
    }

    static X509Certificate2 IssueCertificate(X509Certificate2 issuer, string commonName, bool isServer, string? role)
    {
        using var rsa = RSA.Create(2048);

        var request = new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));

        var eku = isServer ? new Oid("1.3.6.1.5.5.7.3.1") : new Oid("1.3.6.1.5.5.7.3.2");
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { eku }, false));

        if (isServer)
        {
            var sanBuilder = new SubjectAlternativeNameBuilder();
            sanBuilder.AddIpAddress(IPAddress.Loopback);
            sanBuilder.AddDnsName("localhost");
            request.CertificateExtensions.Add(sanBuilder.Build());
        }

        if (role is not null)
            request.CertificateExtensions.Add(ModbusRoleCertificate.CreateRoleExtension(role));

        var serialNumber = new byte[8];
        RandomNumberGenerator.Fill(serialNumber);

        using var issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), serialNumber);
        using var withKey = issued.CopyWithPrivateKey(rsa);

        return new X509Certificate2(withKey.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
    }
}
