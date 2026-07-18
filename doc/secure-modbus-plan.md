# Implementierungsplan: Modbus/TCP Security (Secure Modbus, „mbaps")

Fork von FluentModbus – Nachrüstung von TLS-gesicherter Kommunikation für **Modbus TCP**.

Status: Entwurf · Basis: Branch `dev` · Erstellt: 2026-07-18

---

## 1. Ziel & Scope

Nachrüsten von **Modbus/TCP Security** gemäß Modbus-Organization-Spezifikation
(„MODBUS/TCP Security Protocol Specification", v21 2018 / v36 2021) für die bestehenden
Klassen 0/1/2-Funktionen – **ohne** die vorhandene unverschlüsselte Modbus-TCP-/RTU-Funktionalität zu brechen.

**In Scope**
- TLS-gesicherter Modbus-TCP-**Client** (Erweiterung von `ModbusTcpClient`, opt-in)
- TLS-gesicherter Modbus-TCP-**Server** (Erweiterung von `ModbusTcpServer`, opt-in)
- Mutual TLS (X.509v3, beidseitige Zertifikatsauthentifizierung)
- Rollenbasierte Autorisierung über die Role-OID-Zertifikatserweiterung
- Port 802 als Default für den Secure-Modus

**Out of Scope (vorerst)**
- Modbus RTU / RTU-over-TCP mit TLS (die Spec deckt nur Modbus TCP ab)
- TLS-Session-Ticket-Verwaltung (optional, spätere Phase)

---

## 2. Normative Grundlagen (recherchiert & verifiziert)

Quellen: modbus.org „MODBUS/TCP Security Protocol Specification" (v21 2018-07-24 / v36 2021),
SunSpec „Secure SunSpec Modbus", Microsoft `SslStream`-Best-Practices.

| Thema | Anforderung |
|---|---|
| **Transport** | TLS über TCP. Der Modbus-**ADU (MBAP-Header + PDU) bleibt unverändert** und wird 1:1 als TLS-Record-Layer-Application-Data (ContentType 23) transportiert. Kein CRC, kein neuer Header. **Nur der Transport wird gekapselt.** |
| **Port** | **802** (IANA-registriert `mbaps`), statt 502 für Standard-Modbus-TCP. |
| **TLS-Version** | **TLS 1.2 Minimum** (RFC 5246). TLS 1.3 optional/empfohlen. Basis ist RFC 5246, **nicht** RFC 8446. Downgrade auf TLS 1.1/1.0/SSLv3/v2 **MUSS** abgelehnt werden. |
| **Cipher (v21)** | Mandatory minimum: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. SHOULD-Default: `TLS_RSA_WITH_AES_128_CBC_SHA256`. Optional auth-only: `TLS_RSA_WITH_NULL_SHA256`. HMAC-MD5/SHA-1 verboten; HMAC-SHA-256 Pflicht; TLS-Kompression = NULL. |
| **Auth** | **Mutual TLS Pflicht.** Server **MUSS** `CertificateRequest` senden; fehlt das Client-Zertifikat → Handshake mit Fatal Alert abbrechen. Beide Seiten präsentieren X.509v3-Zertifikate. |
| **Autorisierung** | Client-Zertifikat trägt **genau eine Rolle** in einer X.509v3-Extension mit OID **`1.3.6.1.4.1.50316.802.1`** (PEN 50316), kodiert als **ASN.1 `UTF8String`**. Server extrahiert Rolle + Function Code → vendor-spezifischer „roles-to-rights"-Algorithmus. Fehlende/unzureichende Rechte → Modbus-Exception **`0x01` (Illegal Function)**. Role-Extension ist auf dem **Client**-Zertifikat erforderlich, auf dem Server-Zertifikat nicht. |
| **Erweiterungen** | Max Fragment Length Negotiation (RFC 6066) und Renegotiation Indication (RFC 5746) sollen unterstützt werden. |

> Hinweis: Ein in der Recherche kursierender OID `1.3.6.1.4.50316.802.1` (ohne das `.1` nach `4`) ist **falsch** – korrekt ist `1.3.6.1.4.1.50316.802.1`.

---

## 3. Ausgangslage im Code (Ist-Analyse)

Zielframeworks laut `src/FluentModbus/FluentModbus.csproj`: **`netstandard2.0;netstandard2.1`**
(die `net8.0`-Angabe in `Directory.Build.props` wird überschrieben).

Die relevanten Stellen, die heute hart auf `NetworkStream` sitzen:

| Datei | Stelle |
|---|---|
| `Client/ModbusTcpClient.cs` | Feld `NetworkStream _networkStream`; `tcpClient.GetStream()` in `Initialize`; sync `TransceiveFrame` |
| `Client/ModbusTcpClientAsync.cs` | async `TransceiveFrameAsync` — **generiert aus `ModbusTcpClientAsync.tt`** (T4) |
| `Server/ModbusTcpServer.cs` | `Start(...)`, Accept-Loop, erzeugt `ModbusTcpRequestHandler` |
| `Server/ModbusTcpRequestHandler.cs` | Feld `NetworkStream _networkStream`; nutzt **`_networkStream.DataAvailable`** (nur auf `NetworkStream`!) |
| `Server/ITcpClientProvider.cs` / `DefaultTcpClientProvider.cs` | Accept-Abstraktion |

**Kernhürden:**
1. `NetworkStream` → auf `Stream` verallgemeinern, damit `SslStream` einsetzbar ist.
2. `_networkStream.DataAvailable` (Zeile ~128 im RequestHandler) existiert nicht auf `SslStream` → Empfangs-Loop umbauen (immer `ReadAsync`).
3. netstandard2.0 hat **keine** options-basierte `SslStream`-API (`SslServerAuthenticationOptions`/`SslClientAuthenticationOptions`), die für mTLS-Cert-Callback + Role-Parsing nötig ist.
4. Close-on-timeout-Muster (`timeoutCts.Register(_networkStream.Close)`) muss auf den `SslStream` zeigen.
5. `TransceiveFrameAsync` ist T4-generiert → Änderungen am async-Pfad im `.tt`.

---

## 4. Architektur-Entscheidungen

### 4.1 Ziel-Framework
**Empfehlung:** `net8.0` als zusätzliches Target aufnehmen (`netstandard2.0;netstandard2.1;net8.0`) und
die Secure-Funktionalität nur für `netstandard2.1`/`net8.0` freigeben (options-basierte `SslStream`-API, moderne X.509-Parser wie `X509AuthorityKeyIdentifierExtension`/`AsnReader`). Unter `netstandard2.0` bleibt Secure ausgeschlossen (`#if`), die bestehende API bleibt unverändert.

### 4.2 Stream-Abstraktion
`NetworkStream _networkStream` → `Stream _stream` in `ModbusTcpClient`, `ModbusRtuOverTcpClient` und `ModbusTcpRequestHandler`.
- Unverschlüsselt: `_stream = tcpClient.GetStream()` (wie bisher).
- Secure: `_stream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false)` + Handshake.
- `DataAvailable`-Fast-Path im RequestHandler entfernen; ausschließlich `ReadAsync` verwenden.

### 4.3 Konfigurationsobjekte (neue Public API)
```csharp
public sealed class ModbusTcpSecurityOptions        // gemeinsame Basis
{
    public X509Certificate2 Certificate { get; set; }          // eigenes Zertifikat inkl. PrivateKey
    public SslProtocols SslProtocols { get; set; }             // Default: Tls12 | Tls13
    public X509Certificate2Collection? TrustedRootCertificates { get; set; } // CustomRootTrust
    public bool CheckCertificateRevocation { get; set; } = false; // DoS-Risiko beachten
}

public sealed class ModbusTcpServerSecurityOptions : ModbusTcpSecurityOptions
{
    public bool RequireClientCertificate { get; set; } = true;  // mTLS Pflicht
    // Autorisierungs-Callback erhält vollständigen Kontext; true => erlaubt, false => IllegalFunction
    public Func<ModbusAuthorizationContext, bool>? Authorize { get; set; }
}

// Vollständiger Kontext für die Autorisierungsentscheidung
public sealed class ModbusAuthorizationContext
{
    public string? Role { get; init; }                        // aus Role-OID; null = NULL-Rolle
    public ModbusFunctionCode FunctionCode { get; init; }
    public byte UnitIdentifier { get; init; }
    public string ConnectionName { get; init; }               // DisplayName der Verbindung
    public X509Certificate2? ClientCertificate { get; init; } // volles Client-Zertifikat (CN/Thumbprint …)
}

public sealed class ModbusTcpClientSecurityOptions : ModbusTcpSecurityOptions
{
    public string? TargetHost { get; set; }                     // SNI / Servernamensprüfung
}
```

### 4.4 Rollen-/OID-Parsing
Neue Hilfsklasse `ModbusRoleCertificate`:
- Konstante `RoleOid = "1.3.6.1.4.1.50316.802.1"`.
- `static string? ExtractRole(X509Certificate2 cert)` → sucht die Extension, dekodiert den ASN.1-`UTF8String` (über `System.Formats.Asn1.AsnReader` bzw. `AsnDecoder`).
- Genau eine Rolle; fehlt sie → `null` (NULL-Rolle).

---

## 5. Umsetzung in Phasen

### Phase 0 – Vorbereitung
- `net8.0`-TFM ergänzen, Build grün halten. `#if`-Gerüst (`NET8_0_OR_GREATER || NETSTANDARD2_1`) für Secure-Pfad.
- `ErrorMessage.resx`: neue Meldungen (TLS-Handshake fehlgeschlagen, Client-Zertifikat fehlt, Autorisierung verweigert).

### Phase 1 – Stream-Refactoring (nicht funktional sichtbar)
- `NetworkStream` → `Stream` in `ModbusTcpClient` (+ `.tt`), `ModbusTcpRequestHandler`, `ModbusRtuOverTcpClient`.
- `DataAvailable`-Zweig im RequestHandler entfernen; `ReadAsync`-only.
- Close-on-timeout auf `_stream` umstellen.
- **Alle bestehenden Tests müssen unverändert grün bleiben** (Regressions-Gate).

### Phase 2 – Secure Client
- `ModbusTcpClient`: neue `Connect(...)`-Überladungen mit `ModbusTcpClientSecurityOptions`.
- Nach TCP-Connect: `SslStream.AuthenticateAsClient(SslClientAuthenticationOptions)` mit
  Client-Zertifikat, `RemoteCertificateValidationCallback` (CustomRootTrust via `X509ChainPolicy` +
  `TrustMode = CustomRootTrust`), `EnabledSslProtocols`.
- Default-Port 802 für Secure-Overloads.
- async-Variante im `.tt` spiegeln, dann T4 regenerieren.

### Phase 3 – Secure Server
- `ModbusTcpServer`: `StartSecure(IPEndPoint, ModbusTcpServerSecurityOptions)` (Default-Port 802).
- Neuer `SecureTcpClientProvider : ITcpClientProvider`, der nach `AcceptTcpClientAsync` den
  `SslStream`-Handshake ausführt (`AuthenticateAsServer` mit `ClientCertificateRequired = true`,
  `ServerCertificateContext`), das Client-Zertifikat/​die Rolle liest und in einen erweiterten
  RequestHandler injiziert. Handshake-Fehler → Verbindung verwerfen (keine Server-Blockade).
- `ModbusTcpRequestHandler` bekommt optional `Stream` + `ClientRole` per Konstruktor.

### Phase 4 – Autorisierung
- Rolle beim Handshake aus dem Client-Zertifikat extrahieren (`ModbusRoleCertificate.ExtractRole`).
- In `ModbusRequestHandler.WriteResponse` / `CheckRegisterBounds` vor der Verarbeitung:
  `Authorize(role, functionCode)` prüfen; bei `false` → `WriteExceptionResponse(fc, IllegalFunction)`.
  Integriert sich sauber neben dem bestehenden `RequestValidator`.
- NULL-Rolle (kein Extension-Eintrag) standardmäßig ablehnen.

### Phase 5 – Tests, Samples, Doku
- Selbstsignierte Test-CA + Client/Server-Zertifikate (mit/ohne Role-OID) zur Laufzeit generieren
  (`CertificateRequest`-API) → keine Secrets im Repo.
- Tests: erfolgreicher mTLS-Roundtrip; Ablehnung ohne Client-Zert; Ablehnung bei falscher CA;
  Rollen-Autorisierung (erlaubt/`IllegalFunction`); TLS-Version-Downgrade wird abgelehnt.
- Neues Sample `sample/SampleServerClientTcpSecure`.
- README/doc: Abschnitt „Secure Modbus (mbaps)".

---

## 6. Neue/geänderte Dateien (Übersicht)

**Neu**
- `src/FluentModbus/Security/ModbusTcpSecurityOptions.cs` (+ Client-/Server-Varianten)
- `src/FluentModbus/Security/ModbusRoleCertificate.cs`
- `src/FluentModbus/Server/SecureTcpClientProvider.cs`
- `tests/FluentModbus.Tests/SecureModbusTests.cs` + Cert-Helper
- `sample/SampleServerClientTcpSecure/`

**Geändert**
- `Client/ModbusTcpClient.cs` (+ `ModbusTcpClientAsync.tt`)
- `Server/ModbusTcpServer.cs`, `Server/ModbusTcpRequestHandler.cs`, `Server/ModbusRequestHandler.cs`
- `Client/ModbusRtuOverTcpClient.cs` (nur Stream-Abstraktion)
- `FluentModbus.csproj` (TFM), `Resources/ErrorMessage.resx`

---

## 7. Getroffene Entscheidungen & Restrisiken

**Festgelegt:**
- **API-Form:** Secure-Funktionalität wird **an den bestehenden Klassen** (`ModbusTcpClient`/`ModbusTcpServer`) ergänzt und ist **einfach aktivier-/deaktivierbar** — die Standard-`Connect()`/`Start()`-Aufrufe bleiben unverschlüsselt und unverändert; Secure wird allein durch Übergeben eines `…SecurityOptions`-Objekts an dedizierte Overloads eingeschaltet (Options `null`/nicht gesetzt ⇒ klassisches Modbus TCP). Kein separater `Secure…`-Typ.
- **Ziel-Framework für Secure:** **nur `netstandard2.1` + `net8.0`**. Unter `netstandard2.0` ist der Secure-Pfad per `#if` ausgeschlossen; die bestehende API bleibt dort vollständig erhalten.
- **Autorisierung:** **`Func<string?, ModbusFunctionCode, bool>`-Callback** (Rolle+FC ⇒ erlaubt/verweigert). Kein eingebautes Rollenmodell.

**Restrisiken / Defaults (kein Blocker, dokumentieren):**
| Thema | Umgang |
|---|---|
| **Cipher-Suite-Enforcement** | MS empfiehlt, dem OS die Cipher-Wahl zu überlassen (`CipherSuitesPolicy` wirft auf Windows). Wir setzen `SslProtocols` (min. TLS 1.2) und dokumentieren die Cipher-Anforderung, statt sie hart zu erzwingen. |
| **Revocation/AIA** | Default `CheckCertificateRevocation = false` (DoS-Risiko in OT-Netzen ohne Internetzugang); per Option aktivierbar. |
| **Aktivierungs-Schalter** | Ein `SslStream`-Handshake wird ausschließlich in den Secure-Overloads angestoßen. Bestandscode-Pfade (`GetStream()`) sind unberührt ⇒ Feature ist per Konstruktion zu-/abschaltbar, ohne Verhalten der klassischen Pfade zu ändern. |

---

## 8a. Umsetzungsstatus (implementiert)

Die Umsetzung ist erfolgt. Überblick über die tatsächlichen Änderungen:

**Kern (nicht gated):**
- `FluentModbus.csproj`: TFM `net8.0` ergänzt; `IsExternalInit` per `#if !NET5_0_OR_GREATER` geguardet; `#if NETSTANDARD2_1_OR_GREATER`-Weichen auf `#if !NETSTANDARD2_0` umgestellt (net8-tauglich).
- `ModbusTcpClient`: Feldtyp `NetworkStream`→`Stream` (Name `_networkStream` beibehalten → T4 unverändert); `Initialize` erhält Seam `Func<NetworkStream, Stream>? secureUpgrade`.
- `ModbusTcpRequestHandler`: Feldtyp `Stream`, neuer Ctor mit `Stream` + `object? session`; `DataAvailable`-Fast-Path entfernt (immer `ReadAsync`); Stream-Dispose ergänzt.
- `ModbusRequestHandler`: `protected virtual bool IsRequestAuthorized(byte)`-Hook, in `WriteResponse` vor Dispatch geprüft.
- `ModbusTcpServer`: `partial`; Accept-Loop → `HandleAcceptedClientAsync` (Handshake off-loop); privater `Start(...)`-Overload mit `secureUpgrade`.
- `ModbusUtils.TryParseEndpoint`: optionaler `defaultPort`-Parameter (Secure nutzt 802).

**Secure-Oberfläche (gated `#if !NETSTANDARD2_0`):**
- `Security/ModbusSecurityOptions.cs` (Options + `ModbusAuthorizationContext`)
- `Security/ModbusRoleCertificate.cs` (OID `1.3.6.1.4.1.50316.802.1`, ASN.1-UTF8String parse/encode)
- `Security/ModbusSecureSession.cs` (internal)
- `Security/ModbusTls.cs` (Validierungs-Callback via Custom-Root-Trust; Client/Server-Upgrade)
- `Client/ModbusTcpClient.Security.cs` (secure `Connect`-Overloads, Port 802)
- `Server/ModbusTcpServer.Security.cs` (`StartSecure`-Overloads)

**Verifikation:** Sample `SampleServerClientTcpSecure` läuft end-to-end (mTLS-Handshake, Rolle „operator", Write+Read = 42). Tests unter `tests/.../SecureModbusTests.cs` + `Support/TestCertificates.cs`.

**Bewusste Abweichungen vom Ursprungsplan:**
- Cross-TFM: statt options-basierter `SslStream`-API die Ctor-Callback- + Legacy-`Authenticate`-Overloads (funktionieren auf ns2.1 und net8 identisch, kein `.NET5+`-only `TrustMode`).
- `SslProtocols`-Default: net8 = TLS1.2|1.3, ns2.1 = TLS1.2 (Tls13-Konstante dort nicht vorhanden).
- `ModbusRtuOverTcpClient` bewusst unangetastet (Secure nur für Standard-Modbus-TCP).

## 8b. Lückenanalyse – vollständige Modbus-Security-Abdeckung

**Vollständig umgesetzt:**
- TLS 1.2+ (Downgrade unter 1.2 abgelehnt), Port 802, MBAP/PDU unverändert im TLS-Tunnel
- Mutual TLS (X.509v3), Client-Zertifikat-Pflicht, Custom-Root-Trust für private CAs
- Rollen-Extension (OID `1.3.6.1.4.1.50316.802.1`, ASN.1 UTF8String) lesen + erzeugen
- Rollenbasierte Autorisierung → `IllegalFunction (0x01)`, inkl. NULL-Rolle
- Per-Verbindung-Zertifikat-Disposal (kein Leak)

**Teilweise / bewusste Abweichung:**
- **Cipher-Suite-Enforcement:** Wir setzen die TLS-Version, erzwingen aber nicht programmatisch die Spec-Mindest-Suites (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` …) bzw. das Verbot schwacher (HMAC-MD5/SHA-1). Grund: MS empfiehlt, die Cipher-Wahl dem OS zu überlassen; `CipherSuitesPolicy` wirft auf Windows. Moderne OS-Defaults erfüllen die Anforderung. → Optional: `CipherSuitesPolicy` nur unter Linux/macOS anbieten.
- **Server-Identitätsprüfung (Hostname/SAN):** Bei gesetzten `TrustedRootCertificates` prüft der Client die Kette bis zur Trusted-CA, aber **nicht** den Hostnamen. In geschlossenen PKIs üblich; für strikte Prüfung eigenen `RemoteCertificateValidationCallback` setzen oder ohne `TrustedRootCertificates` (dann System-Trust inkl. Hostname).
- **Autorisierungs-Default:** Ohne gesetztes `Authorize` dürfen alle authentifizierten Clients alles. Spec-Intention ist Pflicht-Autorisierung → in Doku betont; optional strikter Default denkbar.

**Nicht abgedeckt (Framework-Limit oder optional laut Spec):**
- **Max Fragment Length Negotiation (RFC 6066):** von .NET `SslStream` nicht exponiert → nicht umsetzbar ohne eigene TLS-Impl. (Renegotiation Indication RFC 5746 erledigt das OS.)
- **TLS-Session-Tickets / Resumption:** optional, nicht implementiert.
- **Auth-only NULL-Encryption-Suite (`TLS_RSA_WITH_NULL_SHA256`):** optional, bewusst nicht (keine Klartext-Option).
- **Secure für `netstandard2.0` und `ModbusRtuOverTcpClient`:** bewusst ausgeschlossen (Entscheidung / Spec-Scope Modbus TCP).
- **Async-Secure-Connect mit CancellationToken:** Client-`Connect` ist synchron (wie Bestands-API); Handshake ohne Cancellation.

**Empfohlene nächste Schritte für „100 %":**
1. Test: TLS-1.1-Downgrade wird abgelehnt (aktuell nur implizit).
2. Optionaler `CipherSuitesPolicy`-Pfad (Linux/macOS) für strikte Cipher-Compliance.
3. Optionaler strikter Hostname-Check + strikter Autorisierungs-Default (opt-in).

## 8. Empfohlene Reihenfolge (PRs)

1. **PR 1:** Phase 0 + 1 (Stream-Refactoring, keine Verhaltensänderung, alle Tests grün).
2. **PR 2:** Phase 2 (Secure Client) + Cert-Test-Helper.
3. **PR 3:** Phase 3 (Secure Server, mTLS-Handshake).
4. **PR 4:** Phase 4 (Rollen-Autorisierung).
5. **PR 5:** Phase 5 (Sample, Doku, Test-Matrix vervollständigen).
