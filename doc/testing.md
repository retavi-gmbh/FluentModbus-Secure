# Testing

What is tested, with what, and how to run it.

## Overview

| Suite | Project | What it runs against | Where it runs |
|---|---|---|---|
| Unit tests | `tests/FluentModbus.Tests` | the `net8.0` build; client and server of the library against each other and against hand-made frames and certificates | CI: Linux and Windows |
| netstandard tests | `tests/FluentModbus.NetStandard.Tests/NetStandard20` and `/NetStandard21` | the `netstandard2.0` and `netstandard2.1` builds, loaded into a .NET 8 process | CI: Linux and Windows |
| End-to-end tests | `tests/FluentModbus.E2E` | the library in a process of its own against `pymodbus` and `openssl` | CI: Linux and Windows |
| Interop harness | `interop/` | Docker containers: the library against `simonvetter/modbus` (Go) and `pymodbus`, each as server and as client | by hand |

All certificates and keys are generated when a test runs. Nothing of that kind is in the
repository.

## Running the tests

```
dotnet build FluentModbus.sln

dotnet test --no-build tests/FluentModbus.Tests
dotnet test --no-build tests/FluentModbus.NetStandard.Tests/NetStandard20
dotnet test --no-build tests/FluentModbus.NetStandard.Tests/NetStandard21
dotnet test --no-build tests/FluentModbus.E2E
```

Build first and pass `--no-build`: two `dotnet test` runs that build at the same time get in
each other's way.

The test projects target .NET 8. On a machine that only has a newer runtime, set
`DOTNET_ROLL_FORWARD=LatestMajor`.

The unit and netstandard test projects start the thread pool with 64 threads
(`ThreadPoolMinThreads`). xunit runs the tests on pool threads, and most tests block there; with
the default of one thread per processor the servers under test waited up to 3.7 seconds for a
thread on a machine with two processors (measured with a work item queued every 50 ms: 5 % of
them waited longer than half a second), and tests with a timeout failed now and then. With the
setting the longest wait was 49 ms. An application that uses the library is not affected by
this: the servers do not block pool threads.

| Variable | Effect |
|---|---|
| `DOTNET_ROLL_FORWARD=LatestMajor` | Runs the .NET 8 test projects on a newer runtime. |
| `FLUENTMODBUS_TEST_PORT_BASE` | First port of the unit tests (default 10000). They listen on fixed loopback ports, counted up from there. A run that was killed can leave listeners behind that make the next run fail with "address already in use". |
| `FLUENTMODBUS_E2E_REQUIRE_TOOLS=1` | An end-to-end test whose foreign program is missing fails instead of being skipped. Set in CI. |

### End-to-end tests

They need Python (`python3`, on Windows `python`; `FLUENTMODBUS_E2E_PYTHON` names another
interpreter) with `pymodbus`, and `openssl` 3 or later on the path:

```
python -m pip install --require-hashes -r tests/FluentModbus.E2E/requirements.txt
```

Details and the peculiarities of the foreign programs are in
[`tests/FluentModbus.E2E/README.md`](../tests/FluentModbus.E2E/README.md).

### Interop harness

```
cd interop
./run.sh
```

Needs `docker` and `openssl` and prints `INTEROP: ALL PASSED` at the end. It is the only place
where a second implementation of the role extension (the Go library) takes part. See
[`interop/README.md`](../interop/README.md).

## What the unit tests cover

| Area | Test classes |
|---|---|
| Function codes, byte order, client and server API | `ProtocolTests`, `ProtocolTestsAsync`, `ModbusServerTests`, `ModbusTcpServerTests`, `ModbusTcpClientTests`, `ModbusRtuServerTests`, `ModbusUtilsTests`, `SpanExtensionsTests` |
| What a client sends: quantities, sizes of types, the caller's data, timing on a serial line | `ClientRequestTests` |
| Servers: order of the checks, last address, events, synchronous operation, stopping from inside, RTU framing on a noisy or shared line, broadcast, port failure | `ServerRequestTests` |
| Malformed and hostile requests to the server | `ProtocolHardeningTests`, `ServerResponsePathTests` |
| Malformed and hostile responses to the clients | `ClientResponseValidationTests` |
| Connections: limits, timeouts, restart, clients that do not read | `ServerConnectionAccountingTests`, `SecureLifecycleTests` |
| TLS and certificates: usage, names, validity, chains, pinning, what is fetched from the network | `SecureModbusTests`, `SecureCertificateTests`, `SecurePkiHardeningTests` |
| Roles and authorization | `SecureAuthorizationContextTests`, `SecureModbusTests` |
| Revocation, offline and online | `SecureRevocationTests`, `SecurePkiHardeningTests` |

The netstandard tests are a smaller selection of the same kind. Their purpose is to prove that
the code paths that only exist in those builds work: the builds reach newer features of the
runtime by reflection, and refuse what they cannot do.

## Windows

TLS is done by the operating system there (Schannel) instead of OpenSSL, and the certificate
chain is built by Windows. Three things follow for the tests:

- Tests that count whether a side fetches the issuer of **its own** certificate from the network
  are skipped on Windows and say so. Windows completes that chain itself. That a **peer**
  certificate makes nothing fetch is tested on every platform (`Validation_DoesNotFetchAnIssuerCertificate`).
- .NET copies the intermediate certificates a side sends into the Windows store "Intermediate
  Certification Authorities". The test certificates are removed again when the test process
  ends (`TestPki.RemoveFromIntermediateStore`). A test run that is killed leaves them there;
  they carry names that start with "FluentModbus Test" or are named in the tests.
- Windows also reads that store: a peer that does not send its intermediate certificate is
  accepted when the certificate is there. The two tests that expect such a peer to be rejected
  take the intermediate certificate of their test class out of the store first
  (`PkiFixture.ForgetIntermediate`); run after a test that sent the chain, they would fail
  otherwise.
- Windows 10 and Windows Server 2019 have no TLS 1.3. Tests that need it are skipped there and
  say so; the run in CI (Windows Server 2022) has it.

The suites were also run by hand on Windows 10 22H2 (.NET 8 SDK 8.0.428, OpenSSL 4.1,
pymodbus 3.13): all four pass (unit 557, netstandard 10 and 29, end-to-end 51). Skipped there:
the test that needs TLS 1.3, and the tests that count what a side fetches from the network
while Windows builds a chain (4 in the unit tests, 3 in the netstandard2.1 tests).

## Field run against simulated devices

Not part of the repository and not run in CI; done by hand for this version, on Linux, with the
library as it is built from this source.

| Counterpart | Transport | What was run | Result |
|---|---|---|---|
| Six `pymodbus` 3.12 servers with different device models (plain, little-endian words, unit 5 only, SunSpec model chain, RTU over TCP, one that drops its connections) and the library's own server | TCP, RTU over TCP | all function codes, sync and async, byte orders, exception responses, wrong unit, reconnect after dropped connections; 45 s of load with 6 clients per server | 165 of 165 checks; 2.2 million, 221,000 and 241,000 answers under load, none wrong |
| `pymodbus` serial server, two units | RTU on a pseudo-terminal pair | all function codes, largest frames, unit nobody answers for, broadcast, 1000 write/read pairs | 27 of 27 |
| `pymodbus` serial client and raw bytes against the library's RTU server | RTU on a pseudo-terminal pair | all function codes on two units, last address, noise and stray bytes in front of a request, requests and responses of another device on the bus, requests in pieces, two requests in one read, wrong CRC, truncated request, unknown function code, broadcast | 49 of 49 |
| Simulated frequency converter (Schneider ATV320 register map, CiA402 state machine, `pymodbus`) | TCP | drive through its states to running and back, setpoints, function code 23, gaps in the register map | 13 of 13 |
| The Modbus server module of an application built on this library | its own test suite | against FluentModbus 5.3.2, against 6.0.0-preview.1 and against this source | 96 of 96 each |

The field run found two defects the unit tests had not: `pymodbus` answers a broadcast with an
exception response, which the RTU client took for the start of the next response (fixed, see
the changelog), and a call in the tests that only compiles with a newer SDK than the one CI
uses.

## Continuous integration

`.github/workflows/build-and-publish.yml` runs on every push and pull request:

| Job | Does |
|---|---|
| Build | Builds the solution and the package on Linux with .NET 8. |
| Test | Linux: unit tests, both netstandard suites, end-to-end tests with pinned versions of the foreign tools. |
| Test (Windows) | Windows Server 2022: the same four suites. |
| Release gate, Publish | Only for a tag `v…`, see [publishing.md](publishing.md). |

## Not covered

- Serial lines with hardware: the RTU tests use an in-memory port, the field run a pair of
  pseudo-terminals (the operating system's serial driver, but no UART, no RS-485 transceiver and
  no real timing). The silent interval of the RTU client was measured against a fake port only.
  How a Windows serial driver reports a read timeout was not tested.
- macOS.
- The netstandard builds on runtimes older than .NET 8, and on .NET Framework.
- Load and long-running operation, beyond the limits the connection tests exercise.
