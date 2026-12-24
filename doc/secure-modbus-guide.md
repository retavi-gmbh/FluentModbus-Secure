# Secure Modbus – Guide (EN) / Anleitung (DE)

> **Status: preview.** The feature is covered by unit tests, end-to-end tests against other
> implementations and two security reviews that are part of this repository
> ([testing](testing.md), [review](security-review-2.md)). It has not been audited by an
> independent party and has no field experience yet.
>
> **Stand: Vorabversion.** Die Funktion ist durch Unit-Tests, Ende-zu-Ende-Tests gegen andere
> Implementierungen und zwei Security-Reviews abgedeckt, die in diesem Repository liegen
> ([Tests](testing.md), [Review](security-review-2.md)). Eine Prüfung durch Dritte und
> Erfahrung aus dem Feld gibt es noch nicht.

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

A request that fails in any other way (timeout, I/O error, a response that does not belong to
the request) closes the connection, because a response that arrives late must not be taken as
the answer to the next request. `IsConnected` is then false; call `Connect` again. `ReadTimeout`
and `WriteTimeout` are 5 seconds by default.

### Options you can set

- `SslProtocols` – TLS version (default: TLS 1.2, plus TLS 1.3 on net8.0).
- `TrustedRootCertificates` – the certificate authorities whose certificates are accepted. Every certificate in this collection is trusted as an issuer.
- `TrustedPeerCertificates` – individual certificates that are accepted as they are (pinning), for example a self-signed device certificate. Such a certificate is never used as an issuer. See "Whom to trust".
- `RequireClientCertificate` (server) – require mutual TLS (default: true). When false, the server does not ask for a certificate; every client is anonymous and has no role.
- `DenyByDefault` (server) – reject clients with no role and require an `Authorize` callback (default: true).
- `UseSystemTrustStore` (server) – validate client certificates against the operating system's store when neither `TrustedRootCertificates` nor `TrustedPeerCertificates` are set (default: false; the server refuses to start without a trust decision).
- `IntermediateCertificates` – intermediate CA certificates to send along with your own certificate (net8.0 only).
- `RevocationMode` – whether and how revoked certificates are detected: `NoCheck` (default), `Online` or `Offline` with `RevocationLists` (see "Revoked certificates").
- `HandshakeTimeout` – abort a stalled TLS handshake (default: 10 seconds).
- `MaxPendingHandshakes`, `MaxPendingHandshakesPerAddress` (server) – how many handshakes may run at the same time, in total and per remote address (default: 32 and 4). When a limit is reached, the oldest handshake in progress is ended to make room for the new connection, so that connections which are only held open cannot lock out other clients. For IPv6 a /64 network counts as one address.
- `ModbusTcpServer.MaxConnections`, `MaxConnectionsPerAddress` – how many connections are served at the same time, in total (default: 100) and per remote address (default: no limit). Connections that are served never make room for new ones.
- `ModbusTcpServer.SendTimeout` – how long a client may take to accept a response before its connection is closed (default: 5 seconds).
- `MaxSessionLifetime` (server) – close a connection after this time, so the client has to present a valid certificate again (default: no limit; a connection always ends when the client certificate or a CA certificate of its chain expires).

A server reads its options when `StartSecure` is called and works with a copy. Changing the options
object afterwards has no effect until the server is started again; revocation lists are replaced
with `server.UpdateRevocationLists(...)`.

### Whom to trust

- **A CA of your own** (recommended): put the CA certificate into `TrustedRootCertificates`. Every
  certificate that CA issues is accepted, with the role the CA wrote into it. Whoever holds the
  private key of a certificate in this collection can issue certificates with any role.
- **Individual certificates:** put the certificate of each peer into `TrustedPeerCertificates`.
  Only exactly these certificates are accepted. This is the place for self-signed certificates:
  tools like `openssl req -x509` create certificates that say of themselves that they are a CA,
  and in `TrustedRootCertificates` their holder could issue further certificates with any role.
  A certificate from `TrustedRootCertificates` that is presented as the peer certificate itself
  is therefore rejected.
- The library never fetches a missing issuer certificate from the address a certificate names
  (authority information access). A peer whose certificate was issued by an intermediate CA has
  to send that intermediate certificate (`IntermediateCertificates`).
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
  cannot reach it. Together with `TrustedRootCertificates` this requires the net8.0 build and
  self-signed root certificates in that collection (the server refuses to start otherwise). The
  fetch happens during the handshake and may take as long as `HandshakeTimeout`; the operating
  system keeps a fetched list until its "next update" time.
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
- To update the lists while the server runs, call `server.UpdateRevocationLists(lists)` with the
  lists of all CAs. They apply to new connections. Connections that already exist are not closed;
  set `MaxSessionLifetime` so that every client has to pass the check again after that time.
- `UpdateRevocationLists` refuses a list that is older than the one in use for the same CA (by
  CRL number, or by time of issue where a list has no number), so that an old list cannot be
  replayed to make a revoked certificate usable again. The library does not remember lists across
  restarts: the application decides which lists it loads at start.
- `LoadFromFile` and `Load` expect exactly one list; a PEM file with several lists is loaded with
  `LoadAllFromFile` / `LoadAll`.
- Delta lists, lists with an issuing distribution point (lists for a part of the CA's
  certificates, whether the extension is marked critical or not) and lists signed by another key
  than the CA's (indirect CRLs) are not supported and count as missing. Signatures: RSA
  (PKCS#1 v1.5) and ECDSA with SHA-256/384/512.
- Pinned certificates (`TrustedPeerCertificates`) are not checked for revocation; remove the
  certificate from the collection instead.

### What a certificate must contain

- **Server certificate:** a subject alternative name with the host name or IP address the clients
  connect to. If it has an extended key usage, it must include *server authentication*.
- **Client certificate:** if it has an extended key usage, it must include *client authentication*.
  The role extension must be a single, non-empty `UTF8String`; a certificate with a broken role
  extension is refused. The extension may be marked critical.
- Certificates issued by an intermediate CA: set `IntermediateCertificates` on the side that owns
  the certificate, so the other side can build the chain to the root it trusts.
- Other implementations may be stricter. Python 3.13, for example, requires the subject and
  authority key identifier extensions on every certificate below the root.
- Only TLS 1.2 and TLS 1.3 can be enabled.

### Linux and Windows

The library behaves the same on both. Two things are done by the platform and differ:

- **Linux** (TLS by OpenSSL): neither side fetches anything from the network during a handshake,
  unless `RevocationMode` is `Online`.
- **Windows** (TLS by Schannel):
  - Windows completes the chain of the certificate a side **presents** on its own. If it cannot
    do so from its certificate stores, it contacts the address that certificate names for its
    issuer. The library cannot turn that off. To avoid it, issue certificates without such an
    address (authority information access) or install the CA certificates in the Windows store.
    Certificates of a **peer** never make either side fetch anything, on no platform.
  - .NET copies the certificates in `IntermediateCertificates` into the Windows store
    "Intermediate Certification Authorities" (of the machine, or of the user if the process may
    not write there). They stay there after the process has ended.
  - `EnforceSpecCipherSuites` has no effect; Windows decides on the cipher suites.

CI runs the tests on Ubuntu 24.04 and Windows Server 2022. macOS is not tested.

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

Eine Anfrage, die auf andere Weise scheitert (Zeitüberschreitung, E/A-Fehler, eine Antwort, die
nicht zur Anfrage gehört), schließt die Verbindung, damit eine verspätete Antwort nicht als Antwort
auf die nächste Anfrage gilt. `IsConnected` ist dann false; `Connect` muss erneut aufgerufen
werden. `ReadTimeout` und `WriteTimeout` stehen standardmäßig auf 5 Sekunden.

### Optionen

- `SslProtocols` – TLS-Version (Standard: TLS 1.2, plus TLS 1.3 auf net8.0).
- `TrustedRootCertificates` – die Zertifizierungsstellen, deren Zertifikate angenommen werden. Jedem Zertifikat in dieser Sammlung wird als Aussteller vertraut.
- `TrustedPeerCertificates` – einzelne Zertifikate, die so angenommen werden, wie sie sind (Pinning), zum Beispiel ein selbstsigniertes Gerätezertifikat. Ein solches Zertifikat wird nie als Aussteller verwendet. Siehe „Wem vertraut wird".
- `RequireClientCertificate` (Server) – gegenseitiges TLS erzwingen (Standard: true). Bei false fragt der Server nicht nach einem Zertifikat; jeder Client ist anonym und hat keine Rolle.
- `DenyByDefault` (Server) – Clients ohne Rolle ablehnen und einen `Authorize`-Callback verlangen (Standard: true).
- `UseSystemTrustStore` (Server) – Client-Zertifikate gegen den Speicher des Betriebssystems prüfen, wenn weder `TrustedRootCertificates` noch `TrustedPeerCertificates` gesetzt sind (Standard: false; ohne Vertrauensentscheidung startet der Server nicht).
- `IntermediateCertificates` – Zwischen-CA-Zertifikate, die zusammen mit dem eigenen Zertifikat gesendet werden (nur net8.0).
- `RevocationMode` – ob und wie gesperrte Zertifikate erkannt werden: `NoCheck` (Standard), `Online` oder `Offline` mit `RevocationLists` (siehe „Gesperrte Zertifikate").
- `HandshakeTimeout` – hängenden TLS-Handshake abbrechen (Standard: 10 Sekunden).
- `MaxPendingHandshakes`, `MaxPendingHandshakesPerAddress` (Server) – wie viele Handshakes gleichzeitig laufen dürfen, insgesamt und je Gegenadresse (Standard: 32 und 4). Ist eine Grenze erreicht, wird der älteste laufende Handshake beendet und macht der neuen Verbindung Platz; Verbindungen, die nur offen gehalten werden, können so keine anderen Clients aussperren. Bei IPv6 zählt ein /64-Netz als eine Adresse.
- `ModbusTcpServer.MaxConnections`, `MaxConnectionsPerAddress` – wie viele Verbindungen gleichzeitig bedient werden, insgesamt (Standard: 100) und je Gegenadresse (Standard: keine Grenze). Bediente Verbindungen machen neuen nie Platz.
- `ModbusTcpServer.SendTimeout` – wie lange ein Client brauchen darf, um eine Antwort abzunehmen, bevor seine Verbindung geschlossen wird (Standard: 5 Sekunden).
- `MaxSessionLifetime` (Server) – Verbindung nach dieser Zeit schließen, damit der Client erneut ein gültiges Zertifikat vorlegen muss (Standard: keine Grenze; eine Verbindung endet immer, wenn das Client-Zertifikat oder ein CA-Zertifikat seiner Kette abläuft).

Ein Server liest seine Optionen beim Aufruf von `StartSecure` und arbeitet mit einer Kopie. Wird
das Optionsobjekt danach geändert, wirkt das erst nach einem erneuten Start; Sperrlisten werden mit
`server.UpdateRevocationLists(...)` ersetzt.

### Wem vertraut wird

- **Eine eigene CA** (empfohlen): Das CA-Zertifikat kommt in `TrustedRootCertificates`. Jedes
  Zertifikat, das diese CA ausstellt, wird angenommen, mit der Rolle, die die CA hineingeschrieben
  hat. Wer den privaten Schlüssel eines Zertifikats dieser Sammlung besitzt, kann Zertifikate mit
  jeder Rolle ausstellen.
- **Einzelne Zertifikate:** Das Zertifikat jeder Gegenstelle kommt in `TrustedPeerCertificates`.
  Angenommen werden genau diese Zertifikate. Hierhin gehören selbstsignierte Zertifikate:
  Werkzeuge wie `openssl req -x509` erzeugen Zertifikate, die sich selbst als CA ausweisen, und in
  `TrustedRootCertificates` könnte ihr Inhaber weitere Zertifikate mit jeder Rolle ausstellen. Ein
  Zertifikat aus `TrustedRootCertificates`, das selbst als Gegenstellen-Zertifikat vorgelegt wird,
  wird deshalb abgelehnt.
- Die Bibliothek ruft nie ein fehlendes Aussteller-Zertifikat von der Adresse ab, die ein
  Zertifikat nennt (Authority Information Access). Eine Gegenstelle, deren Zertifikat von einer
  Zwischen-CA stammt, muss das Zwischenzertifikat mitsenden (`IntermediateCertificates`).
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
  erreichbar. Zusammen mit `TrustedRootCertificates` setzt das den net8.0-Build und
  selbstsignierte Root-Zertifikate in dieser Sammlung voraus (sonst startet der Server nicht). Der
  Abruf geschieht während des Handshakes und darf so lange dauern wie `HandshakeTimeout`; das
  Betriebssystem behält eine abgerufene Liste bis zu ihrem „Next Update".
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
- Um die Listen im laufenden Betrieb zu erneuern, wird `server.UpdateRevocationLists(lists)` mit
  den Listen aller CAs aufgerufen. Sie gelten für neue Verbindungen. Bestehende Verbindungen
  werden nicht geschlossen; mit `MaxSessionLifetime` muss jeder Client nach dieser Zeit erneut
  durch die Prüfung.
- `UpdateRevocationLists` lehnt eine Liste ab, die älter ist als die verwendete Liste derselben CA
  (nach CRL-Nummer, oder nach Ausstellungszeit, wenn eine Liste keine Nummer hat). So lässt sich
  keine alte Liste zurückspielen, um ein gesperrtes Zertifikat wieder nutzbar zu machen. Über
  Neustarts hinweg merkt sich die Bibliothek keine Listen: Welche Listen beim Start geladen
  werden, entscheidet die Anwendung.
- `LoadFromFile` und `Load` erwarten genau eine Liste; eine PEM-Datei mit mehreren Listen wird mit
  `LoadAllFromFile` / `LoadAll` geladen.
- Delta-Listen, Listen mit Issuing Distribution Point (Listen für einen Teil der Zertifikate der
  CA, gleich ob die Erweiterung als kritisch markiert ist) und Listen, die mit einem anderen
  Schlüssel als dem der CA signiert sind (indirekte CRLs), werden nicht unterstützt und gelten als
  fehlend. Signaturen: RSA (PKCS#1 v1.5) und ECDSA mit SHA-256/384/512.
- Gepinnte Zertifikate (`TrustedPeerCertificates`) werden nicht auf Sperrung geprüft; stattdessen
  wird das Zertifikat aus der Sammlung entfernt.

### Was ein Zertifikat enthalten muss

- **Server-Zertifikat:** ein Subject Alternative Name mit dem Hostnamen oder der IP-Adresse, zu der
  die Clients verbinden. Hat es eine erweiterte Schlüsselverwendung, muss sie *Serverauthentifizierung*
  enthalten.
- **Client-Zertifikat:** Hat es eine erweiterte Schlüsselverwendung, muss sie *Clientauthentifizierung*
  enthalten. Die Rollen-Erweiterung muss ein einzelner, nicht leerer `UTF8String` sein; ein Zertifikat
  mit fehlerhafter Rollen-Erweiterung wird abgelehnt. Die Erweiterung darf als kritisch markiert sein.
- Zertifikate einer Zwischen-CA: `IntermediateCertificates` auf der Seite setzen, der das Zertifikat
  gehört, damit die Gegenseite die Kette bis zu ihrer vertrauten Root bilden kann.
- Andere Implementierungen können strenger sein. Python 3.13 verlangt zum Beispiel die Erweiterungen
  Subject Key Identifier und Authority Key Identifier auf jedem Zertifikat unterhalb der Root.
- Es lassen sich nur TLS 1.2 und TLS 1.3 aktivieren.

### Linux und Windows

Die Bibliothek verhält sich auf beiden gleich. Zwei Dinge erledigt die Plattform, und sie
unterscheiden sich:

- **Linux** (TLS durch OpenSSL): Während eines Handshakes ruft keine Seite etwas aus dem Netz ab,
  außer bei `RevocationMode = Online`.
- **Windows** (TLS durch Schannel):
  - Windows vervollständigt die Kette des Zertifikats, das eine Seite **vorzeigt**, selbst.
    Gelingt das aus den Zertifikatsspeichern nicht, ruft es die Adresse ab, die dieses Zertifikat
    für seinen Aussteller nennt. Die Bibliothek kann das nicht abschalten. Wer es vermeiden will,
    stellt Zertifikate ohne eine solche Adresse aus (Authority Information Access) oder
    installiert die CA-Zertifikate im Windows-Speicher. Zertifikate der **Gegenstelle** führen
    auf keiner Plattform dazu, dass eine Seite etwas abruft.
  - .NET kopiert die Zertifikate aus `IntermediateCertificates` in den Windows-Speicher
    „Zwischenzertifizierungsstellen" (des Rechners, oder des Benutzers, wenn der Prozess dort
    nicht schreiben darf). Sie bleiben dort, auch nach dem Ende des Prozesses.
  - `EnforceSpecCipherSuites` hat keine Wirkung; über die Cipher-Suites entscheidet Windows.

Die CI führt die Tests unter Ubuntu 24.04 und Windows Server 2022 aus. macOS ist nicht getestet.

### Vollständiges Beispiel

Siehe `sample/SampleServerClientTcpSecure` – ein Server und zwei Clients (ein "operator" und ein
"reader"), die über TLS miteinander kommunizieren.
