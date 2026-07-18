// Interop peer built on our FluentModbus (Modbus/TCP Security) implementation. Runs either as a
// TLS server or a TLS client depending on $MODE, talking to the Go (simonvetter/modbus) peer.
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using FluentModbus;

var mode = Environment.GetEnvironmentVariable("MODE") ?? "";
var host = Environment.GetEnvironmentVariable("HOST") ?? "127.0.0.1";
var port = int.Parse(Environment.GetEnvironmentVariable("PORT") ?? "5802");
var role = Environment.GetEnvironmentVariable("ROLE") ?? "operator";
var certDir = Environment.GetEnvironmentVariable("CERT_DIR") ?? "/certs";

// CA certificate without a private key (CreateFromPemFile would try to pair a key).
var ca = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(certDir, "ca.cert.pem")));
var trustedRoots = new X509Certificate2Collection { ca };

X509Certificate2 LoadWithKey(string certFile, string keyFile)
{
    using var pem = X509Certificate2.CreateFromPemFile(Path.Combine(certDir, certFile), Path.Combine(certDir, keyFile));
    // export/re-import so the private key is reliably usable with SslStream.
    return new X509Certificate2(pem.Export(X509ContentType.Pfx));
}

static bool IsRead(ModbusFunctionCode fc) => fc is
    ModbusFunctionCode.ReadHoldingRegisters or ModbusFunctionCode.ReadInputRegisters or
    ModbusFunctionCode.ReadCoils or ModbusFunctionCode.ReadDiscreteInputs;

if (mode == "server")
{
    var serverCert = LoadWithKey("server.cert.pem", "server.key.pem");

    using var server = new ModbusTcpServer();
    server.StartSecure(new IPEndPoint(IPAddress.Any, port), new ModbusTcpServerSecurityOptions
    {
        Certificate = serverCert,
        TrustedRootCertificates = trustedRoots,
        RequireClientCertificate = true,
        Authorize = ctx => ctx.Role == "operator" || IsRead(ctx.FunctionCode)
    });

    // preset holding register 10 = 4711 (big-endian on the wire) for the Go client.
    server.GetHoldingRegisters(0).SetBigEndian<short>(10, 4711);

    Console.WriteLine($"[dotnet-server] listening on :{port}");
    await Task.Delay(Timeout.Infinite);
    return 0;
}

if (mode == "client")
{
    var clientCert = LoadWithKey($"client-{role}.cert.pem", $"client-{role}.key.pem");
    var address = Dns.GetHostAddresses(host).First(a => a.AddressFamily == AddressFamily.InterNetwork);

    using var client = new ModbusTcpClient() { ReadTimeout = 5000 };

    // retry the initial connection while the peer server is still coming up.
    for (var attempt = 1; ; attempt++)
    {
        try
        {
            client.Connect(new IPEndPoint(address, port), new ModbusTcpClientSecurityOptions
            {
                Certificate = clientCert,
                TrustedRootCertificates = trustedRoots,
                TargetHost = host
            }, ModbusEndianness.BigEndian);
            break;
        }
        catch when (attempt < 10)
        {
            await Task.Delay(1000);
        }
    }

    Console.WriteLine($"[dotnet-client] connected to {host}:{port} as {role}");

    var read = client.ReadHoldingRegisters<short>(0, 10, 1)[0];
    Console.WriteLine($"[dotnet-client] read holding[10] = {read}");
    if (read != 4711)
    {
        Console.WriteLine("[dotnet-client] FAIL: expected holding[10]=4711");
        return 1;
    }

    if (role == "operator")
    {
        client.WriteSingleRegister(0, 20, (short)1234);
        var back = client.ReadHoldingRegisters<short>(0, 20, 1)[0];
        Console.WriteLine($"[dotnet-client] wrote holding[20]=1234, read back {back}");
        if (back != 1234)
        {
            Console.WriteLine("[dotnet-client] FAIL: round-trip mismatch");
            return 1;
        }
    }
    else
    {
        try
        {
            client.WriteSingleRegister(0, 20, (short)999);
            Console.WriteLine("[dotnet-client] FAIL: reader write should have been denied");
            return 1;
        }
        catch (ModbusException ex) when (ex.ExceptionCode == ModbusExceptionCode.IllegalFunction)
        {
            Console.WriteLine("[dotnet-client] reader write correctly denied (0x01)");
        }
    }

    Console.WriteLine("[dotnet-client] PASS");
    return 0;
}

Console.WriteLine("MODE must be 'server' or 'client'");
return 2;
