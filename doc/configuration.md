# Configuration reference

Every setting of the servers, the clients and Modbus/TCP Security, with its default and what it
does. The defaults are those of this fork; where they differ from the original FluentModbus, the
table says so.

- [Target frameworks](#target-frameworks) · [Linux and Windows](#linux-and-windows)
- [TCP server](#tcp-server) · [RTU server](#rtu-server) · [All servers](#all-servers)
- [TCP client](#tcp-client) · [RTU over TCP client](#rtu-over-tcp-client) · [RTU client](#rtu-client)
- [Modbus/TCP Security](#modbustcp-security): [both sides](#options-of-both-sides),
  [server](#server-options), [client](#client-options),
  [revocation lists](#revocation-lists), [roles](#roles), [log entries](#log-entries)

## Target frameworks

The package contains three builds. NuGet picks the one that fits the application.

| Build | Used by | Modbus/TCP Security |
|---|---|---|
| `net8.0` | .NET 8 and later | complete |
| `netstandard2.1` | .NET Core 3.x, .NET 5 to 7, Mono/Xamarin | TLS, mutual authentication, roles, pinned certificates. Not available: offline revocation lists, sending intermediate certificates, online revocation together with `TrustedRootCertificates`, `EnforceSpecCipherSuites`. A setting that needs the `net8.0` build throws `PlatformNotSupportedException` instead of being ignored. TLS 1.3 is not enabled by default. |
| `netstandard2.0` | .NET Framework 4.6.2 and later | none – plain Modbus TCP and RTU only |

## Linux and Windows

The settings mean the same on both. What the platform does differently:

| | Linux (OpenSSL) | Windows (Schannel) |
|---|---|---|
| Issuer of a **peer** certificate | never fetched | never fetched |
| Issuer of the **own** certificate | never fetched | Windows completes the chain of the certificate a side presents; if it cannot from its certificate stores, it contacts the address the certificate names (authority information access). Not controlled by the library. |
| `IntermediateCertificates` | sent | sent; .NET also copies them into the store "Intermediate Certification Authorities" of the machine (or of the user), where they stay |
| `EnforceSpecCipherSuites` | effective (`net8.0`): only these suites are offered | effective (`net8.0`): Windows offers what it is configured to offer, and a connection that was negotiated with another suite is closed right after the handshake, before a request passes over it |
| TLS 1.3 | yes (OpenSSL 1.1.1 and later) | Windows 11 and Windows Server 2022 and later. Windows 10 and Windows Server 2019 end at TLS 1.2; with the default `SslProtocols` a connection there uses TLS 1.2, and a side that allows only TLS 1.3 gets no connection. |
| A peer that does not send its intermediate certificates | rejected: the chain cannot be built | accepted if Windows finds the intermediate certificate in its store "Intermediate Certification Authorities" - for example because an earlier connection of a .NET program on this machine put it there. The chain still has to end at one of the `TrustedRootCertificates`. |
| Server name check of the client | by the library and by OpenSSL | by the library; the report of Windows alone is not reliable, see the changelog |

Tested in CI: Ubuntu 24.04 and Windows Server 2022, .NET 8. Also run by hand: Windows 10 22H2
(see [testing](testing.md)). Not tested: macOS.

## TCP server

`ModbusTcpServer`. Constructor: `ModbusTcpServer(bool isAsynchronous = true)` or
`ModbusTcpServer(ILogger logger, bool isAsynchronous = true)`.

| Setting | Default | Meaning |
|---|---|---|
| `isAsynchronous` (constructor) | `true` | `true`: every request is processed when it arrives. `false`: requests wait until the application calls `Update()`, which processes them on the calling thread and returns when it is done. The registers only change, and the events are only raised, inside `Update()`; the thread that calls it needs no lock, every other thread does (`lock (server.Lock)`). |
| `ConnectionTimeout` | 1 minute | A connection is closed when the client has not sent a request the server answered for this long. Frames for unit identifiers the server does not serve do not count. `Timeout.InfiniteTimeSpan` keeps idle connections. Also applies to a connection handed over with `Start(TcpClient)`. |
| `SendTimeout` | 5 seconds | How long a client may take to accept a response. A client that sends requests but does not read the responses loses its connection. *New in this fork.* |
| `MaxConnections` | 100 | Connections served at the same time; `0` = no limit. *Original: no limit.* |
| `MaxConnectionsPerAddress` | 0 (no limit) | Connections served at the same time from one remote address. For IPv6 a /64 network counts as one address. Mind clients behind one address (NAT, gateways). *New in this fork.* |
| `ConnectionCount` (read-only) | – | Number of connections that are served. |

Starting: `Start()` (all interfaces, port 502), `Start(IPAddress)`, `Start(IPEndPoint)`,
`Start(ITcpClientProvider, leaveOpen)` and, for Modbus/TCP Security, `StartSecure(...)` (default
port 802). A second start ends the first one. `Stop()` and `Dispose()` close the listener and all
connections.

## RTU server

`ModbusRtuServer`. Constructor: `ModbusRtuServer(byte unitIdentifier, bool isAsynchronous = true)`
or with several unit identifiers, each optionally with an `ILogger` first.

| Setting | Default | Meaning |
|---|---|---|
| `BaudRate` | 9600 | Serial baud rate. |
| `Parity` | `Even` | Parity. With `None`, the specification asks for two stop bits; this is not enforced. |
| `StopBits` | `One` | Stop bits. |
| `Handshake` | `None` | Serial handshake. |
| `ReadTimeout` | 1000 ms | Serial read timeout. |
| `WriteTimeout` | 1000 ms | Serial write timeout. A response that cannot be written is dropped; the server keeps running. |
| `IsConnected` (read-only) | – | Whether the serial port is open. `false` after the port has failed; the server logs a warning and has to be started again. |

The serial settings apply to `Start(string port)`. A port passed to `Start(IModbusRtuSerialPort)`
is used as it is. `Start` ends an earlier start of the same server.

How the RTU server finds a request: a serial port delivers bytes, not frames, and not the pause
between two frames. The server collects what arrives and looks for a request by the length its
function code implies and by its CRC. What cannot be a request - noise, requests to other devices
on the bus and their responses - is skipped, one byte at a time, until a request is found
again; what follows a request in the same read is kept. A pause on the line (a read timeout, or
a read that returns nothing) ends an incomplete frame. A request for another unit is not answered.

Broadcast: a write request (function codes 5, 6, 15, 16) to unit identifier 0 is executed for
every unit of the server and not answered, as the specification asks. A read request to unit 0
is ignored. A server that was given a unit 0 of its own (`AddUnit(0)`) treats such a frame as a
request to that unit and answers it, as before. *Original: unit 0 was ignored unless the server
had such a unit.*

## All servers

| Setting | Default | Meaning |
|---|---|---|
| `RequestValidator` | none | Called for every request after the built-in checks. Returns `ModbusExceptionCode.OK` to allow it or the exception code to answer with; an exception in the callback is answered with exception code 0x04 (server device failure). It receives: `UnitIdentifier`, `FunctionCode`, `Address`, `QuantityOfRegisters`, `AccessType` (read or write; function code 23 is validated once for each), `ConnectionName`, and for secure connections `Role`, `ClientCertificate`, `IsSecureConnection`. |
| `EnableRaisingEvents` | `false` | Raises `RegistersChanged` and `CoilsChanged` when a client changes data. The events name the addresses that changed and are not raised for a write that changed nothing. They are raised on the thread that processes the request, under `Lock`; `Stop()` and `Dispose()` may be called in a handler. |
| `AlwaysRaiseChangedEvent` | `false` | Raises these events also when a write did not change the value. |
| `Lock` | – | The lock the server holds while it processes a request. Use it when reading or writing several registers that belong together. |
| `UnitIdentifiers`, `AddUnit`, `RemoveUnit` | unit 0 (TCP) | The units the server serves, each with its own registers. Frames for other units are not answered. |

Registers: `GetHoldingRegisters()`, `GetInputRegisters()`, `GetCoils()`, `GetDiscreteInputs()`
(each with an optional unit identifier) return the server's memory as a `Span`. Each unit has
65536 holding registers, input registers, coils and discrete inputs. The extension methods
`SetBigEndian`, `GetBigEndian`, `SetLittleEndian`, `GetLittleEndian`, `SetMidLittleEndian` and
`GetMidLittleEndian` read and write values of any unmanaged type and throw an
`ArgumentOutOfRangeException` when the value would not fit into the buffer. The byte order is
applied to the value as a whole: a type with several fields is reversed across its fields, so use
these methods for single numbers and write the fields of a structure one by one. "Mid-little-endian"
(bytes in the order of the specification within a register, the two registers in reverse order)
exists for 4-byte values only; the methods throw for any other size.

The server answers a request with an exception response when it is malformed or out of range,
in the order of the specification: an unknown function code (exception code 1), a quantity
outside the limits of the specification or a byte count that does not match the quantity (3), an
address range beyond the last address 65535 (2), and then what the `RequestValidator` returns. A frame that is too long, too
short or carries a wrong protocol identifier closes the connection.

## TCP client

`ModbusTcpClient`.

| Setting | Default | Meaning |
|---|---|---|
| `ConnectTimeout` | 1000 ms | Time for establishing the TCP connection. When it runs out, `Connect` throws a `TimeoutException`; a connection the peer refuses is a `SocketException`. |
| `ReadTimeout` | 5000 ms | Time for the next part of a response and for the whole response. `Timeout.Infinite` waits without a limit. *Original: infinite, and not for the whole response.* |
| `WriteTimeout` | 5000 ms | Time for sending the request. *Original: infinite.* |
| `IsConnected` (read-only) | – | `false` before `Connect`, after `Disconnect` and after a request that failed in a way that made the client close the connection. |

The timeouts are applied when the client connects. They are not applied to a `TcpClient` passed
to `Initialize(TcpClient, ...)`; its own socket timeouts are used.

What the client does with a response:

- It must carry the transaction identifier, the unit identifier and the function code of the
  request, the protocol identifier 0 and a length between 2 and 254. A read response must contain
  exactly the requested amount of data, a write response must repeat the address and the value
  or quantity. Anything else is a `ModbusException`.
- An exception response of the server is a `ModbusException` with the server's `ExceptionCode`;
  the connection stays open.
- After every other failure (timeout, I/O error, cancelled asynchronous request, response that
  does not match) the connection is closed, because a response that arrives late must not be
  taken as the answer to the next request. Call `Connect` again.
- A request on a client that is not connected throws an `InvalidOperationException`.

What the client does with a request before it sends it (all clients):

- The quantity must be one a request of this kind can carry: 1 to 125 registers or 2000 coils
  for a read, 123 registers or 1968 coils for a write, and 125 read plus 121 written registers
  for function code 23. The generic methods count in values of `T`, so the limit is lower for
  larger types (62 values of a 4-byte type per read). Address and unit identifier must be in
  range, and a value must have an even number of bytes. Otherwise the method throws an
  `ArgumentOutOfRangeException` and sends nothing. *Original: such a request was sent, and the
  answer of the device - an exception response, or data for fewer registers - came back.*
- The array passed to a write method stays as it is. *Original: with `ModbusEndianness.BigEndian`
  on a little-endian machine, the generic write methods reversed the bytes in the array of the
  caller.*

The result of a read (`Span<T>` or `Memory<T>`) lies in the client's buffer and is valid until
the next request. Copy it (`ToArray()`) if it is needed for longer. The clients are not
thread-safe: one request at a time per client.

## RTU over TCP client

`ModbusRtuOverTcpClient`: RTU frames (with CRC, without MBAP header) over a TCP connection, for
serial device servers. Same settings and the same behaviour after a failure as the TCP client.
An RTU frame has no transaction identifier, so closing the connection after a failure is the only
protection against a late response.

## RTU client

`ModbusRtuClient`.

| Setting | Default | Meaning |
|---|---|---|
| `BaudRate` | 9600 | Serial baud rate. Also determines the silent interval the client keeps between two frames (see below), also for a port passed to `Initialize`. |
| `Parity` | `Even` | Parity. |
| `StopBits` | `One` | Stop bits. |
| `Handshake` | `None` | Serial handshake. |
| `ReadTimeout` | 1000 ms | Serial read timeout, for each part of a response. There is no limit for the whole response other than 256 bytes times this timeout. |
| `WriteTimeout` | 1000 ms | Serial write timeout. |
| `BroadcastTurnaroundDelay` | 100 ms | Time the client gives the devices after a broadcast (unit identifier 0, which no device answers) before it sends the next request. The specification suggests 100 to 200 ms. *New in this fork.* |

Timing on the line: the specification separates two frames by a silent interval of 3.5 character
times (at 9600 baud about 4 ms; 1.75 ms above 19200 baud). The client waits before a request
until this time has passed since the end of the previous frame; when the line has been silent
anyway, it does not wait. A serial port that returns no data although its read timeout should
have thrown ends the request with a `TimeoutException`. The RTU-over-TCP client does none of
this; the timing on the serial side is the job of the device server there.

The serial settings apply to `Connect(string port)`. Before each request the client discards
what the port has received but not delivered yet, so that a late response is not taken as the
answer to the next request. This works for a port the client opened itself and for a
`SerialPort` wrapped in `ModbusRtuSerialPort`; another implementation of `IModbusRtuSerialPort`
has to take care of it itself. 256 received bytes without a valid frame end the request with a
`ModbusException`.

## Modbus/TCP Security

TLS for Modbus TCP as specified by the Modbus Organization (mbaps): mutual authentication with
X.509 certificates, and a role in the client certificate that decides what the client may do. A
walk-through is in the [guide](secure-modbus-guide.md); this section lists the settings.

Server: `server.StartSecure(endpoint, new ModbusTcpServerSecurityOptions { ... })`.
Client: `client.Connect(endpoint, new ModbusTcpClientSecurityOptions { ... })`.

### Options of both sides

| Setting | Default | Meaning |
|---|---|---|
| `Certificate` | – (required) | The certificate this side presents, with its private key. The client may leave it out if the server does not require one. |
| `TrustedRootCertificates` | none | Certificate authorities. A peer certificate is accepted if a certificate above it in its chain is in this collection. Every certificate in here is trusted as an issuer: whoever holds its private key can issue certificates with any role. A certificate from this collection presented as the peer certificate itself is rejected. An intermediate CA can be listed alone; what is above it then takes no part in the decision. |
| `TrustedPeerCertificates` | none | Individual certificates that are accepted as they are (pinning), for example a self-signed device certificate. Never used as issuers. Validity period and key usage are still checked; revocation is not. |
| `IntermediateCertificates` | none | Intermediate CA certificates to send along with the own certificate. `net8.0` only. Peers do not fetch missing intermediates from the network, so a certificate issued by an intermediate CA needs this. |
| `RemoteCertificateValidationCallback` | none | Replaces the built-in validation completely, including the trust collections, the name check and the offline revocation check. |
| `RevocationMode` | `NoCheck` | `NoCheck`: revoked certificates are not detected. `Online`: the operating system fetches the revocation information named in the certificate during the handshake and rejects the certificate if it cannot. Together with `TrustedRootCertificates` this needs the `net8.0` build and self-signed certificates in that collection. `Offline`: the application provides the revocation lists (`net8.0` only). |
| `RevocationLists` | none | The lists for `Offline`. One for every CA that issued a certificate of the peer's chain below the trusted certificate. |
| `AllowExpiredRevocationLists` | `false` | `Offline`: keep using a list after its "next update" time. Off: without a current list the certificate is rejected. |
| `SslProtocols` | TLS 1.2 and 1.3 (`net8.0`), TLS 1.2 (`netstandard2.1`) | Only TLS 1.2 and TLS 1.3 can be enabled. Windows 10 and Windows Server 2019 have no TLS 1.3. |
| `EnforceSpecCipherSuites` | `false` | Restricts the cipher suites to AEAD suites with forward secrecy, including the one the specification requires. `net8.0` only. On Linux and macOS only these suites are offered. On Windows the operating system decides what is offered, and the library closes a connection that was negotiated with another suite right after the handshake. |
| `HandshakeTimeout` | 10 seconds | Time for the TLS handshake. With `Online` it also limits fetching the revocation information. |

A side that has no trust decision does not start: a server needs `TrustedRootCertificates`,
`TrustedPeerCertificates`, a callback or `UseSystemTrustStore`; a client without any of the
first three validates the server against the operating system's trust store.

### Server options

| Setting | Default | Meaning |
|---|---|---|
| `Authorize` | – (required unless `DenyByDefault` is off) | Decides for every request. Receives `Role`, `FunctionCode`, `UnitIdentifier`, `ConnectionName` and `ClientCertificate`; returns `false` to answer with exception code 0x01 (illegal function). An exception in the callback rejects the request. For decisions that depend on the address, use `RequestValidator`, which also receives the role. |
| `DenyByDefault` | `true` | A client without a role gets every request rejected, and the server does not start without `Authorize`. Off: clients without a role reach `Authorize`, and without `Authorize` every authenticated client may do everything. |
| `RequireClientCertificate` | `true` | Mutual TLS. Off: the server does not ask for a certificate; every client is anonymous and has no role. |
| `UseSystemTrustStore` | `false` | Validate client certificates against the operating system's trust store when no trust collection and no callback is set. That store usually contains public CAs. |
| `MaxSessionLifetime` | none | Closes a connection after this time, so that the client has to pass the certificate checks again. A connection always ends when the client certificate or a CA certificate of its chain expires. |
| `MaxPendingHandshakes` | 32 | Handshakes in progress at the same time; `0` = no limit. When the limit is reached, the oldest handshake in progress is ended to make room. |
| `MaxPendingHandshakesPerAddress` | 4 | The same per remote address (IPv6: per /64 network). |

The server works with a copy of the options taken when `StartSecure` is called. Changing the
options object later has no effect. Revocation lists are replaced with
`server.UpdateRevocationLists(lists)`, which refuses a list older than the one in use unless
`allowOlderLists` is set.

### Client options

| Setting | Default | Meaning |
|---|---|---|
| `TargetHost` | the address connected to | Name for server name indication and for the name check. |
| `ValidateServerName` | `true` | The server certificate must be issued for `TargetHost` (subject alternative name; an IP address needs an IP entry; a wildcard stands for the leftmost label; the common name counts only for a name, and only if the certificate has no DNS names). Off: every server certificate of the trusted CA is accepted, whatever device it was issued to. `netstandard2.1` build: the comparison of the address is left to the runtime, and with a runtime older than .NET 7 the whole comparison is the one of the platform alone. |

### Revocation lists

`ModbusCertificateRevocationList.LoadFromFile(path)` / `Load(bytes)` read one list (DER or PEM),
`LoadAllFromFile` / `LoadAll` a PEM text with several. A list exposes `Issuer`, `ThisUpdate`,
`NextUpdate`, `CrlNumber`, `RevokedCertificateCount` and `UnsupportedReason`. Delta lists, lists
with an issuing distribution point and lists signed with another key than the CA's are not
supported and count as missing. Signatures: RSA (PKCS#1 v1.5) and ECDSA with SHA-256/384/512.

### Roles

The role is the content of the X.509 extension with the OID `1.3.6.1.4.1.50316.802.1`
(`ModbusRoleCertificate.RoleOid`): one non-empty `UTF8String`.
`ModbusRoleCertificate.CreateRoleExtension(role, critical)` creates the extension for a
certificate request; `GetRole` / `TryGetRole` read it. A certificate with a malformed role
extension is refused. With OpenSSL the extension is written as
`1.3.6.1.4.1.50316.802.1 = ASN1:UTF8String:operator`.

### Log entries

With an `ILogger` passed to the server, these entries are written (`ModbusSecurityEventIds`):

| Id | Name | Level | When |
|---|---|---|---|
| 8020 | `HandshakeFailed` | Warning | A TLS handshake failed, with the reason (for example why the certificate was rejected). |
| 8021 | `ConnectionEstablished` | Information | A secure connection is served, with subject and role. |
| 8022 | `RequestDenied` | Warning | A request was rejected by the authorization. |
| 8023 | `HandshakeRejected` | Warning | A connection was closed without being served, or a handshake was ended to make room. |
| 8024 | `SessionExpired` | Information | A connection was closed because its session or a certificate expired. |

Text that comes from the peer (certificate subject, role) is escaped and shortened before it is
logged. 8020 and 8023 are limited in number; an entry says how many were left out. The exception
of a failed handshake follows in a separate entry at level Debug. An exception thrown by the
logger is swallowed.
