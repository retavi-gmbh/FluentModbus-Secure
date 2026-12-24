## vNext - xxxx-xx-xx

The code taken over from FluentModbus 5.x was reviewed (clients, servers, RTU, data access,
documentation), and the library was run against simulated devices and on Windows 10. What that
found is fixed here. Each entry says what an application notices.

### Changed behaviour
- **Clients check a request before they send it.** A quantity a request of that kind cannot
  carry (more than 125 registers or 2000 coils in a read, 123 registers or 1968 coils in a
  write, 121 written registers in function code 23, or none at all), an address or a unit
  identifier out of range, or a value with an odd number of bytes throws an
  `ArgumentOutOfRangeException`, and nothing is sent. Before, the request went out; depending on
  the device the application got a `ModbusException` with exception code 3, or - for the
  generic methods with large counts - data for fewer registers than it had asked for, because
  the quantity or the byte count was cut to its low bits.
- **Synchronous servers** (`isAsynchronous: false`): `Update()` processes the requests that have
  arrived on the thread that calls it and returns when it is done. Before, it only woke up a
  background thread: the request was processed at some time after `Update()` had returned, while
  the application was accessing the registers again without a lock - which is the one thing this
  mode exists to prevent. Events are now raised on the thread that calls `Update()`.
- **Order of the server's checks**: quantity (exception code 3), then address range (2), then
  the `RequestValidator`. Before, the validator was called first, with requests whose quantity
  was 0 or beyond the limits, and a request with both a bad quantity and a bad address was
  answered with code 2. The documentation already described the new order.
- `RegistersChanged` and `CoilsChanged` are not raised with an empty list any more when a write
  changed nothing.
- **RTU server, broadcast**: a write request to unit identifier 0 is executed for every unit of
  the server and not answered. Before, it was ignored (unless the server had a unit 0, in which
  case it was answered, which collides with the answers of the other devices).
- **RTU server, port failure**: when the serial port fails, the server closes it, logs a warning
  and reports `IsConnected == false`. Before, it kept retrying silently once per read timeout.
- **RTU client, timing**: the client keeps the silent interval of 3.5 character times between
  two frames and gives the devices `BroadcastTurnaroundDelay` (new, 100 ms) after a broadcast.
  For a port passed to `Initialize`, set `BaudRate` to the speed of the line. A sequence of
  requests is slower by the silent interval per request (4 ms at 9600 baud).
- `Connect` of the TCP clients throws a `SocketException` when the connection is refused (before:
  an `AggregateException` around it) and a `TimeoutException` when `ConnectTimeout` runs out
  (before: an exception with a message only).
- Invalid arguments of the clients are reported as `ArgumentOutOfRangeException` naming the
  parameter (before partly `Exception` or `ArgumentException` with the message in the wrong
  place).
- Modbus/TCP Security, Windows: `EnforceSpecCipherSuites` is effective. Windows cannot be told
  which suites to offer, so the library closes a connection that was negotiated with another
  suite right after the handshake. Before, the setting was ignored on Windows.

### Bug fixes
- Clients: the generic write methods (`WriteMultipleRegisters<T>`,
  `ReadWriteMultipleRegisters<TRead, TWrite>`) reversed the bytes **in the array of the caller**
  when the client was connected with `ModbusEndianness.BigEndian` on a little-endian machine.
  Writing the same array twice sent wrong values the second time. The array stays as it is now.
- Clients: the generic methods took the size of `T` from the marshaller instead of from memory.
  `bool` (4 instead of 1) and `char` (1 instead of 2) were sized wrongly, and enums were refused.
- Clients: `Dispose()` did nothing the second time. A client that was disposed of, connected
  again and disposed of again kept its connection (or its serial port) open.
- TCP clients: an endpoint with port 65536 was accepted.
- RTU client: a serial port that returned 0 bytes instead of throwing at its read timeout made
  the request spin at full processor load without an end. The request ends with a
  `TimeoutException`.
- RTU client: what arrived on the line while the client was waiting (for example the answer of
  a device to a broadcast) is discarded before the next request, and no longer taken as the
  start of its response.
- RTU server: after a single stray byte, or after traffic between the master and other devices
  on the same bus, the server did not find the start of a request any more until the line had
  been quiet for a read timeout; on a busy bus it could stay deaf for good. It now looks for a
  request by length and CRC, drops what cannot be one byte by byte, and keeps what follows a
  request in the same read.
- RTU server: `Start` on a server that was running left the previous receive loop alive on the
  old port, and its watchdog could stop the new one.
- Servers: the last address 65535 could not be read or written (the range check was off by
  one).
- Servers: `Stop()` or `Dispose()` called in an event handler, in the `RequestValidator` or
  inside `lock (server.Lock)` blocked for 10 seconds or for good.
- Servers: `Dispose()` did nothing the second time; a server that was disposed of, started again
  and disposed of again kept running.
- Servers: function code 23 accepted 123 registers in its write part; the specification allows
  121.
- TCP server: `ConnectionTimeout = Timeout.InfiniteTimeSpan` closed every connection at once
  instead of keeping it.
- TCP server: a connection handed over with `Start(TcpClient)` was never closed for inactivity.
- The synchronous server could answer slowly or not at all under load on machines with few
  processors (seen on Windows with two); with the new `Update()` the cause is gone.

### Compatibility with FluentModbus 5.x
- The public API of FluentModbus 5.3.2 and of this package was compared by program. One member
  differs in a way that breaks existing source code: `ModbusServer.RequestValidator` is a
  `Func<RequestValidatorArgs, ModbusExceptionCode>` (5.x: four arguments). The change comes from
  the development branch of the original project and was not listed here before.
- `ModbusServer` has the protected constructor with one argument again, for classes derived
  from it.

### Documentation
- The request validator examples checked only the start address of a request. A validator
  written after them let a request through that started inside the allowed range and read or
  wrote up to 124 registers beyond it. The examples check the whole range now, and the text says
  why. **If you wrote a validator after the old examples, check it.**
- The introduction and the samples were compiled and corrected: several snippets did not
  compile, the synchronous mode was described with the wrong constructor argument, and the
  example of the synchronous mode accessed the registers without saying when that is safe.
- New in the configuration reference: what the clients check, the timing of the RTU client,
  how the RTU server finds a request, broadcast, and what differs on Windows (TLS 1.3 only from
  Windows 11 and Windows Server 2022 on; intermediate certificates Windows finds in its store).

### Tests
- The end-to-end tests run on Windows, also in CI (the Python interpreter is called `python`
  there; `FLUENTMODBUS_E2E_PYTHON` names another one).
- All suites were run on Windows 10 22H2 in addition to the CI platforms.
- New test classes for the findings above: `ClientRequestTests`, `ServerRequestTests`.
- Field run against simulated devices, see `doc/testing.md`.

## v6.0.0-preview.1 - 2026-12-24

### Features
- Added support for **Modbus/TCP Security** (mbaps): TLS-secured Modbus TCP with mutual X.509
  certificate authentication and certificate-role-based authorization (`ModbusTcpClient.Connect(...)`
  / `ModbusTcpServer.StartSecure(...)` with `ModbusTcpClientSecurityOptions` /
  `ModbusTcpServerSecurityOptions`). Available on `netstandard2.1` and `net8.0`.
  Includes a bounded TLS handshake (`HandshakeTimeout`), validation of the server name
  (`ValidateServerName`, on by default), deny-by-default authorization (`DenyByDefault`, on by
  default), and opt-in spec cipher-suite enforcement (`EnforceSpecCipherSuites`,
  net8.0/non-Windows). Every setting with its default: `doc/configuration.md`.

- `RequestValidatorArgs` carries the certificate role and the certificate of the client
  (`Role`, `ClientCertificate`, `IsSecureConnection`), so that rights can be granted per role and
  register, and `AccessType` (read or write), which tells the two validations of a read/write
  multiple registers request (function code 23) apart.
- Modbus/TCP Security, server: security-related log entries with fixed event identifiers
  (`ModbusSecurityEventIds`): failed handshake, established connection with subject, thumbprint
  and role, denied request, handshake limit reached, expired session.

- Modbus/TCP Security: offline revocation check. `RevocationMode = ModbusRevocationMode.Offline`
  checks the peer's certificate chain against revocation lists the application provides
  (`RevocationLists`, `ModbusCertificateRevocationList.Load`), without network access. Without a
  valid, current list of every CA in the chain the certificate is rejected. net8.0 only.
  `CheckCertificateRevocation` is obsolete; use `RevocationMode`.
- Modbus/TCP Security: when the built-in validation rejects a certificate, the reason is part of
  the exception (client) and of the log entry (server).

### Build
- Packages are restored from nuget.org only (`nuget.config` with source mapping); the additional
  MyGet feed is gone.
- CI runs the unit and the end-to-end tests in a job separate from the one that builds the
  package, GitHub Actions are pinned to commits, and jobs only get read access by default.
- New test projects run against the netstandard2.0 and the netstandard2.1 build of the library,
  which the main test project never loads.
- CI runs the unit tests and the netstandard tests on Windows as well; a release needs both
  platforms to pass.
- The package contains the license text.
- Releases: only tags that start with `v` publish, the tagged commit must be on `dev` and the tag
  must name the version in `version.json`. The publish job runs in the environment `nuget`, takes
  its condition from the event instead of from a variable the build could overwrite, and pushes
  to nuget.org before it creates the GitHub release (a version that exists already fails the
  run). `doc/publishing.md` lists the repository settings that belong to it.
- `build/release.py` reads the GitHub token from the environment instead of the command line.
- Test and sample projects no longer pull in packages with known vulnerabilities
  (`Microsoft.NET.Test.Sdk` 17.11.1, xunit 2.9.2, `Microsoft.Extensions.Logging.Console` 8.0.1);
  two unused test dependencies are gone.

### Security fixes
- Server: FC 16 and FC 23 took the amount of data to write from the byte count field while the
  request validator and the bounds check looked at the quantity field. A request with a small
  quantity and a large byte count wrote registers the validator never saw. The two fields must
  now agree, otherwise the request is answered with `IllegalDataValue`.
- Server: a request shorter than its function code requires was processed with leftovers of
  earlier frames from the connection's buffer (for example a header-only frame repeated the
  previous write). The length of every request is now checked before it is processed.
- Server: a TCP frame that arrives in several parts is reassembled; before, a later part
  overwrote the earlier one. Several requests in one TCP segment are answered one after another.
- Server: a frame with a non-zero protocol identifier or an impossible length closes the connection.

- Modbus/TCP Security: the built-in certificate validation (`TrustedRootCertificates`) now checks
  the extended key usage. Before, a certificate issued for server authentication was accepted as a
  client certificate and vice versa.
- Modbus/TCP Security, client: the server name is validated by default (`ValidateServerName`).
  Before, every certificate of the trusted CA was accepted as the server.
- Modbus/TCP Security, server: a client certificate with a malformed role extension is refused.
  Before, it was treated like a certificate without a role, and trailing bytes or invalid UTF-8
  in the role were ignored.
- Modbus/TCP Security: only TLS 1.2 and TLS 1.3 can be enabled, renegotiation is turned off, and a
  certificate without its private key is reported when the connection is set up.

- Modbus/TCP Security, server: a connection whose TLS handshake finished after `Stop()` was still
  served, without any timeout. `Stop()` now ends handshakes in progress and no connection can be
  added afterwards.
- Modbus/TCP Security, server: TLS handshakes in progress are limited in total and per remote
  address (`MaxPendingHandshakes`, `MaxPendingHandshakesPerAddress`), so that connections which
  never finish the handshake cannot occupy the server.
- Modbus/TCP Security, server: a connection is closed when the client certificate expires, and
  optionally after `MaxSessionLifetime`. Before, a certificate was only checked at the handshake.

- TCP server: a client that sent requests but did not read the responses stopped a synchronous
  server completely (also `Stop()`) and held one thread per connection of an asynchronous server.
  Responses are now sent without blocking a thread and outside the server lock, and a client that
  does not accept a response within `ModbusTcpServer.SendTimeout` (new, default 5 seconds) loses
  its connection.
- TCP server, synchronous operation: when a response could not be sent, the rest of the request
  could be processed as another request at the next `Update()`. A request is now processed
  exactly once.
- RTU server, synchronous operation: after a frame for another unit or a read timeout the server
  never answered again. It now keeps listening.
- Server: the exception response to a function code of 0x80 or above lost the error bit (0x83 was
  answered as function code 0x03).

- TCP server: `Dispose()` without `Stop()` left the listener and the connections open; clients
  were still served by the disposed server, without any timeout. `Dispose()` now does what
  `Stop()` does. The same applies to the serial port of the RTU server.
- TCP server: starting the server again made the count of handshakes in progress negative, which
  raised the limits with every restart. `Start` without `Stop` also left the previous listener
  bound.
- Modbus/TCP Security, server: the handshake limits rejected the new connection when they were
  reached, so connections that were only held open could lock out every other client (also
  through `MaxConnections`). Now the oldest handshake in progress makes room. For IPv6 a /64
  network counts as one address. New: `MaxConnectionsPerAddress`.
- Modbus/TCP Security, server: text from a client certificate (subject, role) reached the log
  with its control characters, so a certificate could forge log entries. Such text is now
  written with control characters made visible and limited in length. The entries for failed
  and rejected handshakes are limited to 20 in 10 seconds each.
- Server: an exception thrown by the logger could leave a handshake place occupied or end the
  loops of the server. Such exceptions are now swallowed. Log entries are no longer written
  while the server lock is held.

- Modbus/TCP Security: a certificate in `TrustedRootCertificates` that was meant to be trusted
  as one particular peer (for example a self-signed certificate, which usually says of itself
  that it is a CA) could be used by its holder to issue certificates with any role. Individual
  peer certificates now go into the new `TrustedPeerCertificates`, where they are accepted as
  they are and never used as issuers; a certificate from `TrustedRootCertificates` that is
  presented as the peer certificate itself is rejected.
- Modbus/TCP Security: during the handshake both sides fetched a missing issuer certificate from
  the address named in the peer's certificate (authority information access), for a peer that had
  not proven anything yet. Nothing is fetched for the certificate of a peer anymore; peers have
  to send their intermediate certificates. (On Windows the operating system still completes the
  chain of the certificate a side presents itself, see the guide.)
- Modbus/TCP Security, client on Windows: a server could pass as another device. The check of
  the server name relied on what `SslStream` reports, and on Windows that report does not mention
  a name mismatch when the chain `SslStream` builds on its own has a more severe defect. A server
  causes one by sending along a certificate that merely carries the name of the CA. Whoever holds
  any server certificate of the trusted CA could do that. The library now compares the name
  itself, on every platform.
- Modbus/TCP Security: a certificate chain is judged from the peer certificate up to the trusted
  certificate, not beyond. Before, a defect above an intermediate CA that is trusted directly, or
  above a pinned certificate, made valid certificates invalid; on Windows any certificate of the
  same name in the certificate store could be that defect.
- Modbus/TCP Security, Windows: a role extension marked critical was rejected, because Windows
  reports it as an invalid extension as well.
- Modbus/TCP Security, client: when it connects to an IP address, the certificate has to list
  that address as an address in its subject alternative name. The comparison of .NET also takes
  it from the common name of a certificate that lists none (net8.0 build).
- Modbus/TCP Security: the validity period of every certificate up to the trusted one is compared
  by the library as well, and a trusted CA whose public key cannot be read does not vouch for a
  certificate. Both close cases in which older versions of OpenSSL (1.1.1g and before) leave a
  check out; neither was reproduced, they follow from reading the sources.
- Modbus/TCP Security, netstandard2.1 build: client and server looked for the issuers of their
  own certificate on the network (at the address the certificate names) during every handshake.
  The certificate is now handed over the same way as in the net8.0 build, without that search,
  on every runtime that offers it (.NET 5 and later).
- Modbus/TCP Security: `RevocationMode.Online` together with `TrustedRootCertificates` never
  fetched a revocation list and rejected every certificate (observed with .NET 10 on Linux). It
  now works on net8.0 with self-signed roots in that collection; other combinations are refused
  when the connection is set up.
- Modbus/TCP Security, offline revocation: a list with an issuing distribution point that was
  not marked critical was used as if it were the complete list of the CA. A list whose "next
  update" was the last representable date made every handshake fail. `Load` silently returned
  only the first list of a PEM text with several lists; it now refuses such text, and `LoadAll`
  / `LoadAllFromFile` load all of them.
- Modbus/TCP Security, server: the options object was read again for every connection but only
  validated at the start. Emptying `TrustedRootCertificates` while the server ran let the
  operating system's trust store decide, and setting a callback switched the offline revocation
  check off. The server now works with a copy of the options taken when it starts. Revocation
  lists are replaced with the new `ModbusTcpServer.UpdateRevocationLists`, which refuses lists
  older than the ones in use.
- Modbus/TCP Security, server: a connection is also closed when a CA certificate of the client's
  chain expires, and `MaxSessionLifetime` is measured with a clock that cannot be set back.
- `SpanExtensions`: `SetBigEndian`, `GetBigEndian` and their little-endian and mid-little-endian
  counterparts checked the address but not the size of the value, so a value at one of the last
  addresses of a buffer was written to or read from the memory behind it. They now throw an
  `ArgumentOutOfRangeException`. The library itself does not call them with addresses from the
  network; applications that do were affected.
- Clients: after a request had run into a timeout, the response that arrived late was returned
  as the answer to the next request, and so on for every request that followed (TCP, also over
  TLS, RTU over TCP and RTU). The TCP client now compares the transaction identifier and the unit
  identifier of a response with the request, and the TCP and RTU over TCP clients close the
  connection after every request that did not end with a complete, matching response. The RTU
  client discards what was received before it sends a request.
- Clients: a server could return more data than requested, a wrong byte count, a write response
  that names another address or value, or an exception response without an exception code; all
  of these were accepted or misreported. Responses are now checked against the request, and read
  methods return exactly the requested amount.
- TCP and RTU over TCP clients: the read and write timeouts were infinite by default, and the
  read timeout started anew with every part of a response, so a server that sent a byte now and
  then could hold a request for a very long time. The RTU over TCP client looped forever at full
  CPU load when the server closed the connection instead of answering. The RTU clients kept
  reading without end when the received data never became a valid frame.

### Changed behaviour
- Modbus/TCP Security: self-signed or otherwise individually trusted certificates must be moved
  from `TrustedRootCertificates` to `TrustedPeerCertificates`.
- Modbus/TCP Security, server: with `RequireClientCertificate = false` and
  `TrustedRootCertificates` a client without a certificate is accepted (before: rejected). The
  server does not ask for a certificate then, so every client is anonymous and has no role.
- Modbus/TCP Security: a client certificate whose role extension is marked critical is accepted
  (before: rejected as an unknown critical extension). New: `ModbusCertificateRevocationList.CrlNumber`.
- TCP server: `MaxConnections` is 100 by default (before: no limit). Set it to zero for no limit.
- `ModbusTcpClient`, `ModbusRtuOverTcpClient`: `ReadTimeout` and `WriteTimeout` are 5000 ms by
  default (before: infinite; `Timeout.Infinite` is still accepted). `ReadTimeout` also limits the
  whole response: a synchronous request ends after at most twice that time with an `IOException`
  (inner exception `TimeoutException`), an asynchronous one with a `TimeoutException`. As
  before, the values are not applied to an externally managed `TcpClient`.
- `ModbusTcpClient`, `ModbusRtuOverTcpClient`: after a timeout, an I/O error, a cancelled
  asynchronous request or a response that does not match the request, the connection is closed
  and `IsConnected` is false; the application has to connect again. This also closes the
  connection of a `TcpClient` passed to `Initialize`. A Modbus exception response keeps the
  connection.
- `ModbusTcpClient`: a response whose unit identifier differs from the request is rejected. A
  device that answers with another unit identifier than it was asked with no longer works.
- Clients: a request on a client that is not connected throws an `InvalidOperationException`
  (before: `NullReferenceException` or `ObjectDisposedException`). `IsConnected` is false after
  `Disconnect()` / `Close()` also for an externally managed `TcpClient` or serial port.
- Clients, asynchronous requests: a token that is already cancelled throws
  `OperationCanceledException` without touching the connection; cancelling a running request
  closes the connection. The write is limited by `WriteTimeout`.
- RTU clients: 256 received bytes without a valid frame end the request with a
  `ModbusException`. `ModbusRtuClient` discards the input buffer before each request (for a port
  it opened itself and for a `SerialPort` wrapped in `ModbusRtuSerialPort`; other
  implementations of `IModbusRtuSerialPort` are used as before).
- Modbus/TCP Security, server: the log entry for a failed handshake (8020) no longer carries the
  exception object; it follows in a separate entry at level Debug.
- TCP server: a single failed accept no longer costs a pause of one second.
- TCP server: only requests the server answers reset the idle timeout (`ConnectionTimeout`). A
  connection that only sends frames for unit identifiers the server does not serve is closed.
- TCP server, synchronous operation: `Update()` processes the waiting requests; the responses are
  sent right afterwards on other threads instead of inside `Update()`'s processing.
- RTU server: a response that cannot be written (for example a write timeout) no longer stops an
  asynchronous server.

### Bug fixes
- Servers in synchronous operation (`isAsynchronous: false`): after every start the server
  processed the waiting requests once without `Update()` having been called. A request that
  arrived right after the start could be processed at a moment the application did not choose,
  while it accessed the registers itself. Now only `Update()` processes requests.
- RTU server: `IsConnected` was always false for a serial port passed to
  `Start(IModbusRtuSerialPort)` (fixed in the original project as #144 in v5.3.2).
- Server: `StartSecure` with invalid options no longer leaves a listener behind that holds the port.
- Server: a failed accept no longer ends the accept loop; before, the server stayed up but took
  no new connections. Loops of an earlier `Start` end reliably when the server is started again.
- Server: `Stop()` removes the closed connections, so `ConnectionCount` is zero afterwards.
- Client: `Disconnect()` closes the TLS stream, which tells the server that the connection ends.
- Modbus/TCP Security: intermediate certificates sent by the peer are used to build its chain, and
  `IntermediateCertificates` sends the own chain (net8.0). Certificates issued by an intermediate CA
  could not be used before.
- Server: an exception thrown by the `RequestValidator`, the `Authorize` callback or an event
  handler is answered with `ServerDeviceFailure` and logged. Before, it closed the connection and,
  in synchronous mode, stopped the processing of all connections for good.
- Server (synchronous mode): a client that disappears before its response is sent no longer stops
  the server, and a frame addressed to another unit no longer blocks the connection.
- Server: without explicitly added units, requests for every unit identifier are served. Before,
  only unit 0 worked and any other unit identifier closed the connection.
- Server: FC 15 sent two responses in one frame when the request was rejected, and FC 5 answered
  an invalid value with the function code of FC 3.

### Breaking changes
- Modbus/TCP Security, server: `DenyByDefault` is now `true` by default and `StartSecure` throws
  without an `Authorize` callback. Set `DenyByDefault = false` to keep the old behaviour.
- Modbus/TCP Security, server: `StartSecure` throws when client certificates are required but
  neither `TrustedRootCertificates` nor a validation callback is set. Set `UseSystemTrustStore = true`
  to validate against the operating system's store as before.
- Modbus/TCP Security, client: `ValidateServerName` is now `true` by default. The server
  certificate needs a subject alternative name that matches `TargetHost` or the IP address.
- `ModbusRoleCertificate.GetRole` throws a `CryptographicException` for a malformed role extension
  (use `TryGetRole` to test), and `CreateRoleExtension` rejects an empty role.
- Server: requests that were accepted although they are malformed (see "Security fixes") are now rejected.
- The constructors of `ModbusTcpClient` and `ModbusRtuClient` have been unified so that both accept an `ILogger`.

## v5.2.0 - 2024-04-23

### Features
- Make IsConnected an abstract member of ModbusClient (#115)

## v5.1.0 - 2024-02-21

### Features
- Add option for raising event even if values of buffer have not changed (#96) 
- support for WriteMultipleCoils (#111)

### Bugs Fixed
- Fixed propagation of cancellationToken (#100)
- Fixed exception for malformed messages (#101)
- typo in ModbusClient docstring (#95)
- SampleServerClientTCP broken? (#102)

## v5.0.3 - 2023-08-03

- The Modbus TCP server now returns the received unit identifier even when its own unit identifier is set to zero (the default) (solves #93).
- The protected methods `AddUnit()` and `RemoveUnit()` have been made public.

## v5.0.2 - 2022-11-14

### Bugs Fixed

- The Modbus RTU client did not correctly detect response frames (thanks @zhangchaoza, fixes https://github.com/Apollo3zehn/FluentModbus/issues/83)

## v5.0.1 - 2022-11-14

### Bugs Fixed

- The Modbus RTU server did not correctly detect request frames (thanks @jmsqlr, https://github.com/Apollo3zehn/FluentModbus/pull/75#issuecomment-1304653670)

## v5.0.0 - 2022-09-08

### Breaking Changes
- The previously introduced TCP client constructor overload was called `Connect` although it expected a totally externally managed TCP client which should already be connected. This constructor is now named `Initialize` and its signature has been adapted to better fit its purpose. The passed TCP client (or `IModbusRtuSerialPort` in case of the RTU client) is now not modified at all, i.e. configured timeouts or other things are not applied to these externally managed instances (#78).

### Features
- Modbus TCP and RTU clients implement `IDisposable` so you can do the following now: `using var client = new ModbusTcpClient(...)` (#67)
- Modbus server base class has now a virtual `Stop` method so the actual server can be stopped using a base class reference (#79).

### Bugs Fixed
- The Modbus server ignored the unit identifier and responded to all requests (#79).
- Modbus server side read timeout exception handling is more defined now: 
    - The TCP server closes the connection.
    - The Modbus RTU server ignores the exception as there is only a single connection and if that one is closed, there would be no point in keeping the RTU server running.
- Modbus server did not properly handle asynchronous cancellation (#79).

> [See API changes on Fuget.org](https://www.fuget.org/packages/FluentModbus/5.0.0/lib/netstandard2.1/diff/4.1.0/)

Thanks @schotime and @LukasKarel for your PRs!