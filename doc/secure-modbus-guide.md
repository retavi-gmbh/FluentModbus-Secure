# Secure Modbus – Guide (EN) / Anleitung (DE)

> ⚠️ **Development project – not production-tested.**
> This Modbus/TCP Security feature is a work in progress. It has unit tests and a working sample,
> but it has **not** been tested or audited for production use. Use it at your own risk.
>
> ⚠️ **Entwicklungsprojekt – nicht für den Produktivbetrieb getestet.**
> Diese Modbus/TCP-Security-Funktion ist in Entwicklung. Es gibt Unit-Tests und ein lauffähiges
> Beispiel, aber sie wurde **nicht** für den Produktiveinsatz getestet oder geprüft. Nutzung auf
> eigenes Risiko.

---

## English

### What is it?

Secure Modbus ("mbaps") is normal Modbus TCP, but inside a TLS tunnel. It adds:

- **Encryption** – nobody can read the data on the wire.
- **Authentication** – both sides prove who they are with certificates (mutual TLS).
- **Authorization** – the client's certificate carries a *role*; the server decides what each role may do.

The default port is **802** (normal Modbus TCP uses 502). It works on `netstandard2.1` and `net8.0`.

### What you need

1. A **root CA** certificate (trusts both sides).
2. A **server certificate** (with private key), signed by the CA.
3. A **client certificate** (with private key and a *role*), signed by the CA.

Roles are stored in the certificate using the OID `1.3.6.1.4.1.50316.802.1`.
Use `ModbusRoleCertificate.CreateRoleExtension("operator")` when you create a client certificate.

### Server (slave)

```csharp
using var server = new ModbusTcpServer();

server.StartSecure(new IPEndPoint(IPAddress.Any, 802), new ModbusTcpServerSecurityOptions
{
    Certificate = serverCertificate,                                     // must include the private key
    TrustedRootCertificates = new X509Certificate2Collection { rootCa }, // which clients to trust

    // Decide what each role may do. Return false -> the client gets Modbus error 0x01.
    Authorize = ctx => ctx.Role == "operator" || IsReadOnly(ctx.FunctionCode)
});
```

### Client (master)

```csharp
using var client = new ModbusTcpClient();

client.Connect("192.168.0.1:802", new ModbusTcpClientSecurityOptions
{
    Certificate = clientCertificate,                                     // carries the role
    TrustedRootCertificates = new X509Certificate2Collection { rootCa }
});

var value = client.ReadHoldingRegisters<short>(0, 0, 1)[0];
client.WriteSingleRegister(0, 0, (short)42);
```

If the client is not allowed to do something, the call throws a `ModbusException` with
`ExceptionCode == ModbusExceptionCode.IllegalFunction`.

### Options you can set

- `SslProtocols` – TLS version (default: TLS 1.2, plus TLS 1.3 on net8.0).
- `RequireClientCertificate` (server) – require mutual TLS (default: true).
- `DenyByDefault` (server) – reject clients with no role and reject everything if no `Authorize` is set (default: false).
- `CheckCertificateRevocation` – check if a certificate was revoked (default: false).
- `HandshakeTimeout` – abort a stalled TLS handshake (default: 10 seconds).
- `EnforceSpecCipherSuites` – limit to modern, spec-compliant cipher suites (net8.0 + non-Windows only; default: false).
- `TargetHost` (client) – host name for the TLS check.
- `ValidateServerName` (client) – also require the server certificate name to match `TargetHost` (default: false).
- `RemoteCertificateValidationCallback` – your own certificate check (replaces the built-in one).

### Full example

See `sample/SampleServerClientTcpSecure` – a server and two clients (an "operator" and a "reader")
that talk to each other over TLS.

---

## Deutsch

### Was ist das?

Secure Modbus ("mbaps") ist normales Modbus TCP, aber in einem TLS-Tunnel. Es ergänzt:

- **Verschlüsselung** – niemand kann die Daten auf der Leitung mitlesen.
- **Authentifizierung** – beide Seiten weisen sich mit Zertifikaten aus (gegenseitiges TLS).
- **Autorisierung** – das Client-Zertifikat trägt eine *Rolle*; der Server entscheidet, was jede Rolle darf.

Der Standard-Port ist **802** (normales Modbus TCP nutzt 502). Läuft auf `netstandard2.1` und `net8.0`.

### Was du brauchst

1. Ein **Root-CA**-Zertifikat (dem beide Seiten vertrauen).
2. Ein **Server-Zertifikat** (mit privatem Schlüssel), signiert von der CA.
3. Ein **Client-Zertifikat** (mit privatem Schlüssel und einer *Rolle*), signiert von der CA.

Rollen stehen im Zertifikat unter der OID `1.3.6.1.4.1.50316.802.1`.
Beim Erstellen eines Client-Zertifikats hilft `ModbusRoleCertificate.CreateRoleExtension("operator")`.

### Server (Slave)

```csharp
using var server = new ModbusTcpServer();

server.StartSecure(new IPEndPoint(IPAddress.Any, 802), new ModbusTcpServerSecurityOptions
{
    Certificate = serverCertificate,                                     // muss den privaten Schlüssel enthalten
    TrustedRootCertificates = new X509Certificate2Collection { rootCa }, // welchen Clients vertraut wird

    // Festlegen, was jede Rolle darf. false -> Client bekommt Modbus-Fehler 0x01.
    Authorize = ctx => ctx.Role == "operator" || IstNurLesen(ctx.FunctionCode)
});
```

### Client (Master)

```csharp
using var client = new ModbusTcpClient();

client.Connect("192.168.0.1:802", new ModbusTcpClientSecurityOptions
{
    Certificate = clientCertificate,                                     // trägt die Rolle
    TrustedRootCertificates = new X509Certificate2Collection { rootCa }
});

var wert = client.ReadHoldingRegisters<short>(0, 0, 1)[0];
client.WriteSingleRegister(0, 0, (short)42);
```

Darf der Client etwas nicht, wirft der Aufruf eine `ModbusException` mit
`ExceptionCode == ModbusExceptionCode.IllegalFunction`.

### Optionen

- `SslProtocols` – TLS-Version (Standard: TLS 1.2, plus TLS 1.3 auf net8.0).
- `RequireClientCertificate` (Server) – gegenseitiges TLS erzwingen (Standard: true).
- `DenyByDefault` (Server) – Clients ohne Rolle ablehnen und ohne `Authorize` alles ablehnen (Standard: false).
- `CheckCertificateRevocation` – prüfen, ob ein Zertifikat gesperrt wurde (Standard: false).
- `HandshakeTimeout` – hängenden TLS-Handshake abbrechen (Standard: 10 Sekunden).
- `EnforceSpecCipherSuites` – auf moderne, spec-konforme Cipher-Suites beschränken (nur net8.0 + nicht-Windows; Standard: false).
- `TargetHost` (Client) – Hostname für die TLS-Prüfung.
- `ValidateServerName` (Client) – zusätzlich verlangen, dass der Server-Zertifikatsname zu `TargetHost` passt (Standard: false).
- `RemoteCertificateValidationCallback` – eigene Zertifikatsprüfung (ersetzt die eingebaute).

### Vollständiges Beispiel

Siehe `sample/SampleServerClientTcpSecure` – ein Server und zwei Clients (ein "operator" und ein
"reader"), die über TLS miteinander kommunizieren.
