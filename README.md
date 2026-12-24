# FluentModbus.Secure

[![Build and test](https://github.com/retavi-gmbh/FluentModbus-Secure/actions/workflows/build-and-publish.yml/badge.svg?branch=dev)](https://github.com/retavi-gmbh/FluentModbus-Secure/actions/workflows/build-and-publish.yml) [![NuGet](https://img.shields.io/nuget/vpre/FluentModbus.Secure.svg?label=NuGet)](https://www.nuget.org/packages/FluentModbus.Secure)

A Modbus TCP/RTU client and server library for .NET, with **Modbus/TCP Security**: Modbus TCP
over TLS with mutual X.509 authentication and roles from the client certificate, as specified by
the Modbus Organization.

This is a fork of [FluentModbus](https://github.com/Apollo3zehn/FluentModbus) by Apollo3zehn. The
namespace and the assembly name are still `FluentModbus`, so existing code compiles against it
with one exception (the request validator of the server); some defaults differ, see
[What differs from FluentModbus](#what-differs-from-fluentmodbus).

```
dotnet add package FluentModbus.Secure --prerelease
```

| Build in the package | Used by | Modbus/TCP Security |
|---|---|---|
| `net8.0` | .NET 8 and later | complete |
| `netstandard2.1` | .NET Core 3.x, .NET 5 to 7 | without offline revocation lists and intermediate certificates |
| `netstandard2.0` | .NET Framework 4.6.2 and later | none, plain Modbus only |

## Status

The package is a preview. What stands behind it:

- Unit tests run on every push on Linux and on Windows, also against the two netstandard
  builds; end-to-end tests against foreign implementations (`pymodbus`, `openssl`) run on Linux.
- A Docker harness tests both directions against a second implementation of Modbus/TCP Security
  (`simonvetter/modbus`, Go).
- Two security reviews of the code are in [`doc/`](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/security-review-2.md), with what was
  found and how it was fixed.

What it does not have: an audit by an independent party, and field experience. Judge it
accordingly before it goes into a plant.

## Functions

Client and server implement the function codes of class 0 and 1 and two of class 2:

| | |
|---|---|
| FC01 ReadCoils | FC05 WriteSingleCoil |
| FC02 ReadDiscreteInputs | FC06 WriteSingleRegister |
| FC03 ReadHoldingRegisters | FC15 WriteMultipleCoils |
| FC04 ReadInputRegisters | FC16 WriteMultipleRegisters |
| | FC23 ReadWriteMultipleRegisters |

Transports: Modbus TCP, Modbus/TCP Security, Modbus RTU, and RTU frames over TCP (client).

## Plain Modbus TCP

```csharp
using var server = new ModbusTcpServer();
server.Start(new IPEndPoint(IPAddress.Loopback, 502));

// Modbus transmits registers in big-endian byte order
server.GetHoldingRegisters().SetBigEndian<short>(address: 10, value: 4711);

using var client = new ModbusTcpClient();
client.Connect(new IPEndPoint(IPAddress.Loopback, 502), ModbusEndianness.BigEndian);

short value = client.ReadHoldingRegisters<short>(unitIdentifier: 0, startingAddress: 10, count: 1)[0];
client.WriteSingleRegister(unitIdentifier: 0, registerAddress: 20, value: (short)1234);
```

The [introduction](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/index.md) of the original project covers the client and server API in
detail and applies unchanged.

## Modbus/TCP Security

```csharp
// server
using var server = new ModbusTcpServer();

server.StartSecure(new IPEndPoint(IPAddress.Any, 802), new ModbusTcpServerSecurityOptions
{
    Certificate = serverCertificate,                                      // with its private key
    TrustedRootCertificates = new X509Certificate2Collection { rootCa },  // who may issue client certificates
    Authorize = context => context.Role == "operator"                     // decides for every request
});

// client
using var client = new ModbusTcpClient();

client.Connect(new IPEndPoint(address, 802), new ModbusTcpClientSecurityOptions
{
    Certificate = clientCertificate,                                      // carries the role
    TrustedRootCertificates = new X509Certificate2Collection { rootCa },
    TargetHost = "plc-17.example"                                         // the name in the server certificate
});
```

The defaults are the strict ones: the server requires a client certificate, rejects clients
without a role and does not start without a trust decision and an `Authorize` callback; the
client checks the name in the server certificate. The role is the X.509 extension
`1.3.6.1.4.1.50316.802.1` of the client certificate.

- [Guide](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/secure-modbus-guide.md) (English and German): certificates, roles, revocation,
  what to watch out for.
- [Configuration reference](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/configuration.md): every setting with its default.
- `sample/SampleServerClientTcpSecure`: a runnable example.

## What differs from FluentModbus

Code written for FluentModbus 5.x compiles, with one exception: `RequestValidator` of the server
takes one argument now. (The change comes from the development branch of the original project,
on which this fork is based.)

```csharp
// FluentModbus 5.x
server.RequestValidator = (unitIdentifier, functionCode, address, quantity) => ModbusExceptionCode.OK;

// FluentModbus.Secure
server.RequestValidator = args => ModbusExceptionCode.OK;   // args.UnitIdentifier, args.FunctionCode, args.Address, args.QuantityOfRegisters, ...
```

The public API of both packages was compared by program (5.3.2 against 6.0.0-preview.1), and the
tests of an application written for 5.3.2 pass after this one change. These defaults and
behaviours are different:

- **Client timeouts.** `ReadTimeout` and `WriteTimeout` of the TCP clients default to 5 seconds
  instead of infinite.
- **A failed request closes the connection.** After a timeout, an I/O error or a response that
  does not belong to the request, the client disconnects, so that a late response is not taken
  as the answer to the next request. Reconnect before the next request. An exception response of
  the server leaves the connection open, as before.
- **Responses are checked.** Transaction identifier, unit identifier, function code, length and,
  for writes, the echoed address and value must fit the request.
- **Server limits.** At most 100 connections at a time (`MaxConnections`), and a client that does
  not read its responses loses the connection after `SendTimeout`.
- **Requests are checked.** Quantities outside the limits of the specification and byte counts
  that do not fit are answered with an exception response.
- **`RequestValidatorArgs`** has additional members (`AccessType`, `Role`, `ClientCertificate`,
  `IsSecureConnection`); function code 23 is validated once for the read and once for the write.

In the source after 6.0.0-preview.1 (part of the next version):

- **The clients check a request before they send it.** A quantity the protocol does not allow
  (for example more than 125 registers in one read) throws an `ArgumentOutOfRangeException`
  instead of going to the device, and the generic write methods no longer change the array they
  are given.
- **Synchronous servers.** `Update()` processes the pending requests itself, on the calling
  thread, instead of waking up a background thread.
- **Request validator.** It is called after the checks of the server, with well-formed requests
  only, and the change events are raised only when a value changed.
- **RTU.** The client keeps the silent interval between two frames and waits after a broadcast
  (`BroadcastTurnaroundDelay`); the server executes broadcasts and finds its requests on a line
  it shares with other devices.

The complete list is in the [changelog](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/CHANGELOG.md).

## Documentation

| | |
|---|---|
| [doc/index.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/index.md) | Introduction to the client and server API (from the original project) |
| [doc/configuration.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/configuration.md) | All settings, their defaults, platform differences |
| [doc/secure-modbus-guide.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/secure-modbus-guide.md) | Modbus/TCP Security step by step (EN/DE) |
| [doc/testing.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/testing.md) | What is tested how, and how to run it |
| [doc/security-review-2.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/security-review-2.md) | Security review of the current code and how the findings were fixed |
| [doc/publishing.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/doc/publishing.md) | How a release is made |
| [CHANGELOG.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/CHANGELOG.md) | Changes per version |

## Reporting a vulnerability

Please do not open a public issue. Use "Report a vulnerability" on the
[Security tab](https://github.com/retavi-gmbh/FluentModbus-Secure/security) of the repository.

## License

MIT, see [LICENSE.md](https://github.com/retavi-gmbh/FluentModbus-Secure/blob/dev/LICENSE.md). FluentModbus is the work of Apollo3zehn and its contributors;
this fork keeps its license and its copyright notice.
