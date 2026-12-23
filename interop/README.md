# Interop harness (Docker)

Cross-implementation interoperability tests for our Modbus/TCP Security (mbaps) implementation
against two **independent reference stacks**:

- [`simonvetter/modbus`](https://github.com/simonvetter/modbus) (Go) — full mbaps: mutual TLS +
  the role X.509 extension (OID `1.3.6.1.4.1.50316.802.1`, ASN.1 UTF8String, one role per cert).
- [`pymodbus`](https://github.com/pymodbus-dev/pymodbus) (Python) — Modbus/TLS transport + mutual
  TLS (no role authorization).

Everything runs in Docker; nothing is installed on the host except `docker` and `openssl`
(for generating the test certificates).

The harness is run by hand; it is not part of the CI. Last run: 2026-12-23 against
`simonvetter/modbus` v1.6.4 and `pymodbus` 3.7.4, all four scenarios passed. The automated
end-to-end tests in `tests/FluentModbus.E2E` cover `pymodbus` and `openssl` in more depth;
this harness adds the Go implementation, which also evaluates the role extension.

## Run

```bash
./run.sh
```

This will:
1. `gen-certs.sh` – create a shared test PKI (root CA, server cert, `operator`/`reader` client certs).
2. Build four images (Go server/client, C# server/client).
3. Run two scenarios and print `INTEROP: ALL PASSED` / `INTEROP: FAILURES`.

## Scenarios

| # | Server | Client | Checks |
|---|--------|--------|--------|
| 1 | Go (`simonvetter/modbus`) | **C# (FluentModbus)** | operator reads `4711` + writes `1234` round-trip; **reader** read OK but write denied with `0x01` |
| 2 | **C# (FluentModbus)** | Go (`simonvetter/modbus`) | reads preset `4711`, writes `1234` round-trip |
| 3 | Python (`pymodbus`) | **C# (FluentModbus)** | reads `4711`, writes `1234` round-trip (transport + mutual TLS) |
| 4 | **C# (FluentModbus)** | Python (`pymodbus`) | reads preset `4711`, writes `1234` round-trip (transport + mutual TLS) |

Together these exercise our implementation as **both client and server** against two independent
implementations: TLS 1.2+ transport, mutual X.509 authentication (custom root trust), and (with the
Go peer) certificate-role-based authorization.

## Notes

- Register values use big-endian on the wire (Modbus standard). The C# client connects with
  `ModbusEndianness.BigEndian`; the C# server presets the register via `SetBigEndian<short>`.
- The Go client sets unit id `0` because the C# server runs in single-zero-unit mode.
- **pymodbus** defaults to a TLS framer that carries *no* MBAP header (not spec-compliant); the peer
  forces `FramerType.SOCKET` so the standard MBAP header is kept inside TLS (mbaps). The pymodbus
  **async** client is used — the sync TLS client did not keep the connection open reliably.
- Observed minor quirk: when a peer opens a TLS connection and closes it without sending a request,
  the FluentModbus server logs a benign `There is no valid request available` and closes it; the
  real transaction is unaffected.
- Certificates are ephemeral test material generated on each run (never committed).

## Layout

```
interop/
  gen-certs.sh          # openssl: shared CA + server + operator/reader client certs (role OID)
  go/                   # Go peer (simonvetter/modbus), MODE=server|client
  py/                   # Python peer (pymodbus), MODE=server|client
  dotnet/               # C# peer (FluentModbus, project reference), MODE=server|client
  docker-compose.yml
  run.sh
```
