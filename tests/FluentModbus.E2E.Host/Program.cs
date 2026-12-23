using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using FluentModbus;
using Microsoft.Extensions.Logging;

// Host process for the end-to-end tests. It uses the library the way an application would and is
// driven through its standard streams:
//
//   server --port <p> --pfx <file> --ca <pem> [options]
//   client --port <p> --pfx <file> --ca <pem> [options]
//
// After start-up it prints "READY" (or "CONNECT-ERR <type>: <message>" and exits with code 2) and
// then executes one command per input line. Log output of the library goes to standard error.

var mode = args.Length > 0 ? args[0] : "";
var options = HostOptions.Parse(args.Skip(1).ToArray());

Console.OutputEncoding = System.Text.Encoding.UTF8;

return mode switch
{
    "server" => RunServer(options),
    "client" => RunClient(options),
    _ => Fail($"Unknown mode '{mode}'.")
};

static int Fail(string message)
{
    Console.Error.WriteLine(message);
    return 64;
}

static int RunServer(HostOptions options)
{
    using var server = new ModbusTcpServer(new StderrLogger(), isAsynchronous: !options.Has("sync"));

    // Optional write protection through the request validator: writes are only allowed below the
    // given address.
    if (options.TryGetInt("validator-write-limit", out var writeLimit))
    {
        server.RequestValidator = validatorArgs =>
        {
            var isWrite = validatorArgs.FunctionCode is
                ModbusFunctionCode.WriteSingleRegister or
                ModbusFunctionCode.WriteMultipleRegisters or
                ModbusFunctionCode.ReadWriteMultipleRegisters or
                ModbusFunctionCode.WriteSingleCoil or
                ModbusFunctionCode.WriteMultipleCoils;

            return isWrite && validatorArgs.Address + validatorArgs.QuantityOfRegisters > writeLimit
                ? ModbusExceptionCode.IllegalDataAddress
                : ModbusExceptionCode.OK;
        };
    }

    // Optional rights per role and register, which needs the role in the validator: the role
    // "reader" may write the given range ("100-109") only, every other role may write everywhere.
    if (options.Has("reader-write-range"))
    {
        var range = options.Get("reader-write-range").Split('-').Select(part => int.Parse(part, CultureInfo.InvariantCulture)).ToArray();

        server.RequestValidator = validatorArgs =>
        {
            if (validatorArgs.AccessType == ModbusAccessType.Read || validatorArgs.Role != "reader")
                return ModbusExceptionCode.OK;

            return validatorArgs.Address >= range[0] && validatorArgs.Address + validatorArgs.QuantityOfRegisters - 1 <= range[1]
                ? ModbusExceptionCode.OK
                : ModbusExceptionCode.IllegalDataAddress;
        };
    }

    var endpoint = new IPEndPoint(IPAddress.Loopback, options.GetInt("port"));

    ModbusTcpServerSecurityOptions? activeSecurityOptions = null;

    if (options.Has("plain"))
    {
        server.Start(endpoint);
    }
    else
    {
        var securityOptions = activeSecurityOptions = new ModbusTcpServerSecurityOptions
        {
            Certificate = LoadPfx(options.Get("pfx")),
            TrustedRootCertificates = LoadPemCollection(options.Get("ca"))
        };

        HostSecurity.ApplyServerOptions(securityOptions, options);
        server.StartSecure(endpoint, securityOptions);
    }

    var registers = server.GetHoldingRegisters(0);
    registers[10] = unchecked((short)Swap(4711));
    server.GetInputRegisters(0)[3] = unchecked((short)Swap(77));

    Console.WriteLine("READY");

    if (!server.IsAsynchronous)
        _ = Task.Run(async () => { while (true) { server.Update(); await Task.Delay(10); } });

    string? line;

    while ((line = Console.ReadLine()) is not null)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        if (parts.Length == 0)
            continue;

        try
        {
            switch (parts[0])
            {
                case "quit":
                    return 0;

                case "dump":
                {
                    var address = int.Parse(parts[1], CultureInfo.InvariantCulture);
                    var count = int.Parse(parts[2], CultureInfo.InvariantCulture);
                    string values;

                    lock (server.Lock)
                        values = string.Join(",", server.GetHoldingRegisters(0).Slice(address, count).ToArray().Select(Swap));

                    Console.WriteLine("OK " + values);
                    break;
                }

                case "set":
                {
                    var address = int.Parse(parts[1], CultureInfo.InvariantCulture);
                    var value = ushort.Parse(parts[2], CultureInfo.InvariantCulture);

                    lock (server.Lock)
                        server.GetHoldingRegisters(0)[address] = unchecked((short)Swap(unchecked((short)value)));

                    Console.WriteLine("OK");
                    break;
                }

                // replaces the revocation lists while the server runs
                case "reload-crl":
                    activeSecurityOptions!.RevocationLists = HostSecurity.LoadRevocationLists(parts[1]);
                    Console.WriteLine("OK");
                    break;

                // what the library has logged so far, for assertions on the audit entries
                case "log":
                    Console.WriteLine("OK " + string.Join(" || ", StderrLogger.Entries));
                    break;

                case "connections":
                    Console.WriteLine("OK " + server.ConnectionCount.ToString(CultureInfo.InvariantCulture));
                    break;

                case "stop":
                    server.Stop();
                    Console.WriteLine("OK");
                    break;

                default:
                    Console.WriteLine("ERR unknown command");
                    break;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ERR {ex.GetType().Name}: {ex.Message}");
        }
    }

    return 0;
}

static int RunClient(HostOptions options)
{
    using var client = new ModbusTcpClient { ReadTimeout = 5000, ConnectTimeout = 5000 };

    var securityOptions = new ModbusTcpClientSecurityOptions
    {
        TrustedRootCertificates = LoadPemCollection(options.Get("ca")),
        TargetHost = options.Has("no-target-host") ? null : options.GetOrDefault("target-host", "localhost")
    };

    if (options.Has("pfx"))
        securityOptions.Certificate = LoadPfx(options.Get("pfx"));

    HostSecurity.ApplyClientOptions(securityOptions, options);

    var unit = (byte)(options.TryGetInt("unit", out var unitValue) ? unitValue : 0);

    try
    {
        // Registers are exchanged in network byte order, so that values match other implementations.
        client.Connect(new IPEndPoint(IPAddress.Loopback, options.GetInt("port")), securityOptions, ModbusEndianness.BigEndian);
    }
    catch (Exception ex)
    {
        Console.WriteLine($"CONNECT-ERR {ex.GetType().Name}: {Flatten(ex)}");
        return 2;
    }

    Console.WriteLine("READY");

    string? line;

    while ((line = Console.ReadLine()) is not null)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        if (parts.Length == 0)
            continue;

        try
        {
            switch (parts[0])
            {
                case "quit":
                    return 0;

                case "read":
                {
                    var values = client.ReadHoldingRegisters<ushort>(unit, ushort.Parse(parts[1], CultureInfo.InvariantCulture), ushort.Parse(parts[2], CultureInfo.InvariantCulture));
                    Console.WriteLine("OK " + string.Join(",", values.ToArray()));
                    break;
                }

                case "write":
                    client.WriteSingleRegister(unit, ushort.Parse(parts[1], CultureInfo.InvariantCulture), ushort.Parse(parts[2], CultureInfo.InvariantCulture));
                    Console.WriteLine("OK");
                    break;

                case "writemulti":
                {
                    var values = parts[2].Split(',').Select(value => ushort.Parse(value, CultureInfo.InvariantCulture)).ToArray();
                    client.WriteMultipleRegisters(unit, ushort.Parse(parts[1], CultureInfo.InvariantCulture), values);
                    Console.WriteLine("OK");
                    break;
                }

                default:
                    Console.WriteLine("ERR unknown command");
                    break;
            }
        }
        catch (ModbusException ex)
        {
            Console.WriteLine($"MODBUS-ERR {ex.ExceptionCode}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ERR {ex.GetType().Name}: {Flatten(ex)}");
        }
    }

    return 0;
}

// The server keeps registers in host byte order; Modbus transfers them big-endian.
static ushort Swap(short value)
{
    var unsigned = unchecked((ushort)value);
    return BitConverter.IsLittleEndian ? (ushort)((unsigned << 8) | (unsigned >> 8)) : unsigned;
}

static string Flatten(Exception exception)
{
    var message = exception.Message;

    while (exception.InnerException is not null)
    {
        exception = exception.InnerException;
        message += " <- " + exception.Message;
    }

    return message.Replace('\n', ' ').Replace('\r', ' ');
}

static X509Certificate2 LoadPfx(string path)
    => new(File.ReadAllBytes(path), (string?)null, X509KeyStorageFlags.Exportable);

static X509Certificate2Collection LoadPemCollection(string path)
{
    var collection = new X509Certificate2Collection();
    collection.ImportFromPemFile(path);
    return collection;
}

internal sealed class HostOptions
{
    private readonly Dictionary<string, string?> _values = new();

    public static HostOptions Parse(string[] args)
    {
        var options = new HostOptions();

        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
                throw new ArgumentException($"Unexpected argument '{args[i]}'.");

            var name = args[i][2..];
            var hasValue = i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal);

            options._values[name] = hasValue ? args[++i] : null;
        }

        return options;
    }

    public bool Has(string name) => _values.ContainsKey(name);

    public string Get(string name)
        => _values.TryGetValue(name, out var value) && value is not null
            ? value
            : throw new ArgumentException($"Option --{name} is required.");

    public string GetOrDefault(string name, string defaultValue)
        => _values.TryGetValue(name, out var value) && value is not null ? value : defaultValue;

    public int GetInt(string name) => int.Parse(Get(name), CultureInfo.InvariantCulture);

    public bool TryGetInt(string name, out int value)
    {
        value = 0;
        return _values.TryGetValue(name, out var text) && int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }
}

internal sealed class StderrLogger : ILogger
{
    public static System.Collections.Concurrent.ConcurrentQueue<string> Entries { get; } = new();

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        var message = formatter(state, exception);

        if (exception is not null)
            message += " | " + exception.GetType().Name + ": " + exception.Message.Replace('\n', ' ');

        var line = $"[{logLevel}] [{eventId.Id}] {message}";

        Entries.Enqueue(line);
        Console.Error.WriteLine(line);
    }
}
