# Testing

What is tested, with what, and how to run it.

## Overview

| Suite | Project | What it runs against | Where it runs |
|---|---|---|---|
| Unit tests | `tests/FluentModbus.Tests` | the `net8.0` build; client and server of the library against each other and against hand-made frames and certificates | CI: Linux and Windows |
| netstandard tests | `tests/FluentModbus.NetStandard.Tests/NetStandard20` and `/NetStandard21` | the `netstandard2.0` and `netstandard2.1` builds, loaded into a .NET 8 process | CI: Linux and Windows |
| End-to-end tests | `tests/FluentModbus.E2E` | the library in a process of its own against `pymodbus` and `openssl` | CI: Linux |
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

| Variable | Effect |
|---|---|
| `DOTNET_ROLL_FORWARD=LatestMajor` | Runs the .NET 8 test projects on a newer runtime. |
| `FLUENTMODBUS_TEST_PORT_BASE` | First port of the unit tests (default 10000). They listen on fixed loopback ports, counted up from there. A run that was killed can leave listeners behind that make the next run fail with "address already in use". |
| `FLUENTMODBUS_E2E_REQUIRE_TOOLS=1` | An end-to-end test whose foreign program is missing fails instead of being skipped. Set in CI. |

### End-to-end tests

They need `python3` with `pymodbus` and `openssl` 3:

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
- The end-to-end tests are not run on Windows in CI.

## Continuous integration

`.github/workflows/build-and-publish.yml` runs on every push and pull request:

| Job | Does |
|---|---|
| Build | Builds the solution and the package on Linux with .NET 8. |
| Test | Linux: unit tests, both netstandard suites, end-to-end tests with pinned versions of the foreign tools. |
| Test (Windows) | Windows: unit tests and both netstandard suites. |
| Release gate, Publish | Only for a tag `v…`, see [publishing.md](publishing.md). |

## Not covered

- Serial lines: the RTU tests use an in-memory port, no hardware and no operating system driver.
- macOS.
- The netstandard builds on runtimes older than .NET 8, and on .NET Framework.
- Load and long-running operation, beyond the limits the connection tests exercise.
