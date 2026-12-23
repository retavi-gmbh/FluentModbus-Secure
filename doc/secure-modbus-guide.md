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
- `DenyByDefault` (server) – reject clients with no role and require an `Authorize` callback (default: true).
- `UseSystemTrustStore` (server) – validate client certificates against the operating system's store when no `TrustedRootCertificates` are set (default: false; the server refuses to start without a trust decision).
- `IntermediateCertificates` – intermediate CA certificates to send along with your own certificate (net8.0 only).
- `RevocationMode` – whether and how revoked certificates are detected: `NoCheck` (default), `Online` or `Offline` with `RevocationLists` (see "Revoked certificates").
- `HandshakeTimeout` – abort a stalled TLS handshake (default: 10 seconds).
- `MaxPendingHandshakes`, `MaxPendingHandshakesPerAddress` (server) – how many handshakes may run at the same time, in total and per remote address (default: 32 and 4). When a limit is reached, the oldest handshake in progress is ended to make room for the new connection, so that connections which are only held open cannot lock out other clients. For IPv6 a /64 network counts as one address.
- `ModbusTcpServer.MaxConnections`, `MaxConnectionsPerAddress` – how many connections are served at the same time, in total (default: 100) and per remote address (default: no limit). Connections that are served never make room for new ones.
- `ModbusTcpServer.SendTimeout` – how long a client may take to accept a response before its connection is closed (default: 5 seconds).
- `MaxSessionLifetime` (server) – close a connection after this time, so the client has to present a valid certificate again (default: no limit; a connection always ends when the client certificate expires).
- `EnforceSpecCipherSuites` – limit to modern, spec-compliant cipher suites (net8.0 + non-Windows only; default: false).
- `TargetHost` (client) – host name for the TLS check.
- `ValidateServerName` (client) – require the server certificate name to match `TargetHost`, or the IP address you connect to (default: true).
- `RemoteCertificateValidationCallback` – your own certificate check (replaces the built-in one).

### Rights per register

`Authorize` decides per function code. For rights per register use the `RequestValidator` of the
server; on a secure connection it also receives the role and the certificate of the client:

```csharp
server.RequestValidator = args =>
{
    // everybody may read; "operator" may write everything; "tuner" only registers 100..109
    if (args.AccessType == ModbusAccessType.Read || args.Role == "operator")
        return ModbusExceptionCode.OK;

    var inOwnRange = args.Address >= 100 && args.Address + args.QuantityOfRegisters <= 110;

    return args.Role == "tuner" && inOwnRange
        ? ModbusExceptionCode.OK
        : ModbusExceptionCode.IllegalDataAddress;
};
```

A read/write multiple registers request (function code 23) is validated twice, once with
`AccessType.Read` for the range it reads and once with `AccessType.Write` for the range it writes.

### Audit log

The server logs through the `ILogger` passed to its constructor. Security-related entries carry
fixed event identifiers (`ModbusSecurityEventIds`):

| Id | Level | Meaning |
|---|---|---|
| 8020 | Warning | TLS handshake failed (no or unacceptable certificate, protocol error, timeout). The exception follows in a separate entry at level Debug. |
| 8021 | Information | Secure connection established: remote endpoint, subject, thumbprint, role, TLS version, cipher suite |
| 8022 | Warning | Request denied by the authorization (at most one entry per connection every 10 seconds) |
| 8023 | Warning | Connection closed without being served, or handshake ended to make room, because a limit was reached |
| 8024 | Information | Connection closed because the certificate expired or the session lifetime ended |

Text that comes from a certificate (subject, role) is written with control characters made
visible (`\u000A`) and cut after 256 characters, so that a certificate cannot forge log entries.
The entries 8020 and 8023 can be caused by any host that reaches the port; at most 20 of each are
written in 10 seconds, and the next entry tells how many were left out. An exception thrown by
the logger is swallowed.

### Revoked certificates

A certificate that was lost or stolen stays valid until it expires, unless the peer checks for
revocation. There are three modes:

- `NoCheck` (default) – no check.
- `Online` – the operating system fetches the revocation information from the address named in the
  certificate. If that address cannot be reached, the certificate is rejected. Most OT networks
  cannot reach it.
- `Offline` – the application provides the revocation lists (CRLs) of its CAs; nothing is fetched
  from the network (net8.0 only, requires `TrustedRootCertificates`):

```csharp
options.RevocationMode = ModbusRevocationMode.Offline;
options.RevocationLists = new[]
{
    ModbusCertificateRevocationList.LoadFromFile("root-ca.crl"),      // DER or PEM
    ModbusCertificateRevocationList.LoadFromFile("issuing-ca.crl")
};
```

Rules of the offline check:

- A list is needed for every CA that issued a certificate of the chain below the trusted
  certificate. If one is missing, has an invalid signature or has passed its "next update" time,
  the certificate is rejected. `AllowExpiredRevocationLists = true` keeps using an outdated list.
- To update the lists while the server runs, assign a new collection to `RevocationLists`. It
  applies to new connections. Connections that already exist are not closed; set
  `MaxSessionLifetime` so that every client has to pass the check again after that time.
- Delta lists, partitioned lists (issuing distribution point) and lists signed by another key than
  the CA's (indirect CRLs) are not supported and count as missing. Signatures: RSA (PKCS#1 v1.5)
  and ECDSA with SHA-256/384/512.

### What a certificate must contain

- **Server certificate:** a subject alternative name with the host name or IP address the clients
  connect to. If it has an extended key usage, it must include *server authentication*.
- **Client certificate:** if it has an extended key usage, it must include *client authentication*.
  The role extension must be a single, non-empty `UTF8String`; a certificate with a broken role
  extension is refused.
- Certificates issued by an intermediate CA: set `IntermediateCertificates` on the side that owns
  the certificate, so the other side can build the chain to the root it trusts.
- Other implementations may be stricter. Python 3.13, for example, requires the subject and
  authority key identifier extensions on every certificate below the root.
- Only TLS 1.2 and TLS 1.3 can be enabled.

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
- `DenyByDefault` (Server) – Clients ohne Rolle ablehnen und einen `Authorize`-Callback verlangen (Standard: true).
- `UseSystemTrustStore` (Server) – Client-Zertifikate gegen den Speicher des Betriebssystems prüfen, wenn keine `TrustedRootCertificates` gesetzt sind (Standard: false; ohne Vertrauensentscheidung startet der Server nicht).
- `IntermediateCertificates` – Zwischen-CA-Zertifikate, die zusammen mit dem eigenen Zertifikat gesendet werden (nur net8.0).
- `RevocationMode` – ob und wie gesperrte Zertifikate erkannt werden: `NoCheck` (Standard), `Online` oder `Offline` mit `RevocationLists` (siehe „Gesperrte Zertifikate").
- `HandshakeTimeout` – hängenden TLS-Handshake abbrechen (Standard: 10 Sekunden).
- `MaxPendingHandshakes`, `MaxPendingHandshakesPerAddress` (Server) – wie viele Handshakes gleichzeitig laufen dürfen, insgesamt und je Gegenadresse (Standard: 32 und 4). Ist eine Grenze erreicht, wird der älteste laufende Handshake beendet und macht der neuen Verbindung Platz; Verbindungen, die nur offen gehalten werden, können so keine anderen Clients aussperren. Bei IPv6 zählt ein /64-Netz als eine Adresse.
- `ModbusTcpServer.MaxConnections`, `MaxConnectionsPerAddress` – wie viele Verbindungen gleichzeitig bedient werden, insgesamt (Standard: 100) und je Gegenadresse (Standard: keine Grenze). Bediente Verbindungen machen neuen nie Platz.
- `ModbusTcpServer.SendTimeout` – wie lange ein Client brauchen darf, um eine Antwort abzunehmen, bevor seine Verbindung geschlossen wird (Standard: 5 Sekunden).
- `MaxSessionLifetime` (Server) – Verbindung nach dieser Zeit schließen, damit der Client erneut ein gültiges Zertifikat vorlegen muss (Standard: keine Grenze; eine Verbindung endet immer, wenn das Client-Zertifikat abläuft).
- `EnforceSpecCipherSuites` – auf moderne, spec-konforme Cipher-Suites beschränken (nur net8.0 + nicht-Windows; Standard: false).
- `TargetHost` (Client) – Hostname für die TLS-Prüfung.
- `ValidateServerName` (Client) – verlangen, dass der Name im Server-Zertifikat zu `TargetHost` passt, oder zur IP-Adresse, zu der verbunden wird (Standard: true).
- `RemoteCertificateValidationCallback` – eigene Zertifikatsprüfung (ersetzt die eingebaute).

### Rechte je Register

`Authorize` entscheidet je Function Code. Für Rechte je Register dient der `RequestValidator` des
Servers; bei einer gesicherten Verbindung erhält er auch die Rolle und das Zertifikat des Clients:

```csharp
server.RequestValidator = args =>
{
    // alle dürfen lesen; "operator" darf alles schreiben; "tuner" nur die Register 100..109
    if (args.AccessType == ModbusAccessType.Read || args.Role == "operator")
        return ModbusExceptionCode.OK;

    var imEigenenBereich = args.Address >= 100 && args.Address + args.QuantityOfRegisters <= 110;

    return args.Role == "tuner" && imEigenenBereich
        ? ModbusExceptionCode.OK
        : ModbusExceptionCode.IllegalDataAddress;
};
```

Eine Anfrage „Read/Write Multiple Registers" (Function Code 23) wird zweimal geprüft: einmal mit
`AccessType.Read` für den gelesenen und einmal mit `AccessType.Write` für den geschriebenen Bereich.

### Audit-Log

Der Server protokolliert über den `ILogger`, der seinem Konstruktor übergeben wird.
Sicherheitsrelevante Einträge tragen feste Ereigniskennungen (`ModbusSecurityEventIds`):

| Id | Level | Bedeutung |
|---|---|---|
| 8020 | Warning | TLS-Handshake fehlgeschlagen (kein oder unzulässiges Zertifikat, Protokollfehler, Zeitüberschreitung). Die Exception folgt in einem eigenen Eintrag mit Level Debug. |
| 8021 | Information | Gesicherte Verbindung aufgebaut: Gegenstelle, Betreff, Fingerabdruck, Rolle, TLS-Version, Cipher-Suite |
| 8022 | Warning | Anfrage von der Autorisierung abgelehnt (höchstens ein Eintrag je Verbindung alle 10 Sekunden) |
| 8023 | Warning | Verbindung nicht bedient oder Handshake beendet, um Platz zu machen, weil eine Grenze erreicht war |
| 8024 | Information | Verbindung geschlossen, weil das Zertifikat abgelaufen oder die Sitzungsdauer erreicht ist |

Text aus einem Zertifikat (Betreff, Rolle) wird mit sichtbar gemachten Steuerzeichen (`\u000A`)
geschrieben und nach 256 Zeichen abgeschnitten, damit ein Zertifikat keine Log-Einträge fälschen
kann. Die Einträge 8020 und 8023 kann jeder Host auslösen, der den Port erreicht; von jedem werden
höchstens 20 in 10 Sekunden geschrieben, und der nächste Eintrag nennt die Zahl der ausgelassenen.
Wirft der Logger eine Exception, wird sie verschluckt.

### Gesperrte Zertifikate

Ein verlorenes oder gestohlenes Zertifikat bleibt bis zu seinem Ablauf gültig, solange die
Gegenstelle nicht auf Sperrung prüft. Es gibt drei Betriebsarten:

- `NoCheck` (Standard) – keine Prüfung.
- `Online` – das Betriebssystem holt die Sperrinformation von der Adresse, die im Zertifikat steht.
  Ist sie nicht erreichbar, wird das Zertifikat abgelehnt. Aus den meisten OT-Netzen ist sie nicht
  erreichbar.
- `Offline` – die Anwendung liefert die Sperrlisten (CRLs) ihrer CAs; es wird nichts aus dem Netz
  geholt (nur net8.0, setzt `TrustedRootCertificates` voraus):

```csharp
options.RevocationMode = ModbusRevocationMode.Offline;
options.RevocationLists = new[]
{
    ModbusCertificateRevocationList.LoadFromFile("root-ca.crl"),      // DER oder PEM
    ModbusCertificateRevocationList.LoadFromFile("issuing-ca.crl")
};
```

Regeln der Offline-Prüfung:

- Für jede CA, die ein Zertifikat der Kette unterhalb des vertrauten Zertifikats ausgestellt hat,
  wird eine Liste gebraucht. Fehlt eine, ist ihre Signatur ungültig oder ihr „Next Update"
  überschritten, wird das Zertifikat abgelehnt. Mit `AllowExpiredRevocationLists = true` wird eine
  veraltete Liste weiterverwendet.
- Um die Listen im laufenden Betrieb zu erneuern, wird `RevocationLists` eine neue Sammlung
  zugewiesen. Sie gilt für neue Verbindungen. Bestehende Verbindungen werden nicht geschlossen;
  mit `MaxSessionLifetime` muss jeder Client nach dieser Zeit erneut durch die Prüfung.
- Delta-Listen, partitionierte Listen (Issuing Distribution Point) und Listen, die mit einem anderen
  Schlüssel als dem der CA signiert sind (indirekte CRLs), werden nicht unterstützt und gelten als
  fehlend. Signaturen: RSA (PKCS#1 v1.5) und ECDSA mit SHA-256/384/512.

### Was ein Zertifikat enthalten muss

- **Server-Zertifikat:** ein Subject Alternative Name mit dem Hostnamen oder der IP-Adresse, zu der
  die Clients verbinden. Hat es eine erweiterte Schlüsselverwendung, muss sie *Serverauthentifizierung*
  enthalten.
- **Client-Zertifikat:** Hat es eine erweiterte Schlüsselverwendung, muss sie *Clientauthentifizierung*
  enthalten. Die Rollen-Erweiterung muss ein einzelner, nicht leerer `UTF8String` sein; ein Zertifikat
  mit fehlerhafter Rollen-Erweiterung wird abgelehnt.
- Zertifikate einer Zwischen-CA: `IntermediateCertificates` auf der Seite setzen, der das Zertifikat
  gehört, damit die Gegenseite die Kette bis zu ihrer vertrauten Root bilden kann.
- Andere Implementierungen können strenger sein. Python 3.13 verlangt zum Beispiel die Erweiterungen
  Subject Key Identifier und Authority Key Identifier auf jedem Zertifikat unterhalb der Root.
- Es lassen sich nur TLS 1.2 und TLS 1.3 aktivieren.

### Vollständiges Beispiel

Siehe `sample/SampleServerClientTcpSecure` – ein Server und zwei Clients (ein "operator" und ein
"reader"), die über TLS miteinander kommunizieren.
