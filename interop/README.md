# Interop harness (Docker)

Cross-implementation interoperability tests for our Modbus/TCP Security (mbaps) implementation
against a **reference stack**: the [`simonvetter/modbus`](https://github.com/simonvetter/modbus) Go
library, which implements the same spec (mutual TLS, role in an X.509 extension under OID
`1.3.6.1.4.1.50316.802.1`, ASN.1 UTF8String, one role per certificate).

Everything runs in Docker; nothing is installed on the host except `docker` and `openssl`
(for generating the test certificates).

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

Together these exercise our implementation as **both client and server** against an independent
implementation: TLS 1.2+ transport, mutual X.509 authentication (custom root trust), and
certificate-role-based authorization.

## Notes

- Register values use big-endian on the wire (Modbus standard). The C# client connects with
  `ModbusEndianness.BigEndian`; the C# server presets the register via `SetBigEndian<short>`.
- The Go client sets unit id `0` because the C# server runs in single-zero-unit mode.
- Certificates are ephemeral test material generated on each run (never committed).

## Layout

```
interop/
  gen-certs.sh          # openssl: shared CA + server + operator/reader client certs (role OID)
  go/                   # Go peer (simonvetter/modbus), MODE=server|client
  dotnet/               # C# peer (FluentModbus, project reference), MODE=server|client
  docker-compose.yml
  run.sh
```
