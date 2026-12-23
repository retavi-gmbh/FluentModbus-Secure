# Umsetzungsplan: Sicherheit und Produktionsreife

Stand: 2026-12-23 · Grundlage: [security-review.md](security-review.md)

Jeder Schritt ist ein eigener Feature-Branch. Die Branches bauen aufeinander auf, weil sie
dieselben Dateien ändern; jeder wird auf den vorigen gesetzt und einzeln nach `dev` gemergt.

Für jeden Schritt gilt:

1. Erst ein Test, der den Befund zeigt, dann die Korrektur.
2. Unit-Tests und E2E-Tests laufen vollständig durch.
3. Änderungen an Standardwerten stehen im `CHANGELOG.md` unter „Breaking".

## Schritte

| Nr. | Branch | Inhalt | Befunde |
|---|---|---|---|
| 0 | `docs/security-review` | Review und dieser Plan | – |
| 1 | `test/e2e-harness` | E2E-Projekt mit fremden Gegenstellen | – |
| 2 | `fix/protocol-hardening` | Frame- und Längenprüfung im Server | S-01, S-02, S-08, S-20, S-21 |
| 3 | `fix/certificate-validation` | Zertifikats- und Rollenprüfung, sichere Standardwerte | S-03, S-04, S-06, S-07, S-14, S-15, S-16 |
| 4 | `fix/server-lifecycle` | Stop, Handshake-Grenzen, Sitzungsdauer | S-05, S-09, S-10, S-11, S-17 |
| 5 | `feature/authorization-context` | Rolle im Validator, Adresse in der Autorisierung, Audit-Log | S-13, S-19 |
| 6 | `feature/offline-revocation` | Lokale Sperrlisten | S-12 |
| 7 | `chore/build-hygiene` | Paketquellen, CI mit E2E, Versionsschema | S-18 |

### 1 E2E-Tests

Eigenes Projekt `tests/FluentModbus.E2E`, getrennt von den Unit-Tests, weil es externe Programme
braucht. Fehlt ein Programm, werden die betroffenen Tests übersprungen und nicht als bestanden gezählt.

- **pymodbus** (fremde Modbus-Implementierung mit TLS) als Client gegen unseren Server und als
  Server gegen unseren Client.
- **openssl s_client** gegen unseren Server: ausgehandelte TLS-Version und Cipher-Suite, Ablehnung
  von TLS 1.1, Ablehnung ohne Client-Zertifikat.
- Unser Server läuft dabei als eigener Prozess (`tests/FluentModbus.E2E.Host`), damit die Tests die
  Bibliothek so benutzen wie eine Anwendung.
- Zertifikate werden je Testlauf erzeugt und als PEM-Dateien abgelegt; nichts davon liegt im Repo.

Jeder folgende Schritt ergänzt hier seine Fälle.

### 2 Protokoll-Härtung

- FC 16 und FC 23: `byteCount` muss `2 × Anzahl` entsprechen, sonst `IllegalDataValue`.
- Vor der Verarbeitung prüfen, dass die empfangene PDU für den Function Code vollständig ist;
  der MBAP-Längenwert muss zur empfangenen Länge passen und in den Puffer passen.
- Teil-Frames an der richtigen Stelle im Puffer ablegen.
- Exceptions aus `Authorize` und `RequestValidator` abfangen: Anfrage ablehnen, Fehler protokollieren.
- FC 15 und FC 5 korrigieren.
- Im Betrieb mit nur Unit 0 Anfragen an jede Unit bedienen.

### 3 Zertifikatsprüfung und Standardwerte

- EKU prüfen: Server verlangt `clientAuth`, Client verlangt `serverAuth`.
- `ValidateServerName` standardmäßig an.
- Vom Gegenüber gesendete Zwischenzertifikate in die Kettenprüfung übernehmen; eigene Kette mitsenden.
- Rolle streng parsen (exakter DER-`UTF8String`, gültiges UTF-8, nicht leer). Eine fehlerhafte
  Erweiterung bricht den Handshake ab.
- Server verlangt eine ausdrückliche Vertrauensentscheidung: `TrustedRootCertificates`, eigener
  Callback oder ein ausdrückliches `UseSystemTrustStore`.
- `DenyByDefault` standardmäßig an.
- `SslProtocols` unter TLS 1.2 ablehnen; Neuverhandlung abschalten.
- Privaten Schlüssel beim Start prüfen.

### 4 Lebenszyklus und Belastbarkeit

- Handshake an das Abbruch-Token des Servers binden; nach `Stop()` entsteht kein Handler mehr.
- Eigene Grenze für gleichzeitig laufende Handshakes.
- Accept-Schleife übersteht Fehler und protokolliert sie.
- Verbindung endet spätestens mit dem Ablauf des Client-Zertifikats; optionale maximale Sitzungsdauer.
- Client schließt den `SslStream`.

### 5 Autorisierungskontext und Audit-Log

- `RequestValidatorArgs` erhält Rolle, Client-Zertifikat und ein Kennzeichen für Lesen oder Schreiben
  (unterscheidet die beiden Aufrufe bei FC 23).
- Log-Einträge: Handshake abgelehnt (Warnung, mit Adresse und Grund), Verbindung angenommen
  (Information, mit Betreff, Fingerabdruck, Rolle), Anfrage abgelehnt (Warnung).

### 6 Lokale Sperrlisten

- Option für Sperrlisten, die die Anwendung bereitstellt, und für die Betriebsart
  (keine Prüfung, online, nur lokal).

### 7 Build und Veröffentlichung

- Fremden Paket-Feed entfernen.
- CI führt Unit- und E2E-Tests aus; Actions auf Commit-Hashes festlegen.
- Eigenes Versionsschema, das sich vom Upstream unterscheidet.

Umgesetzt sind der Feed, die CI und die festgelegten Actions. Das Versionsschema ist offen: Es
ist eine Entscheidung über die Veröffentlichung und wurde nicht geändert (`version.json` steht
auf `5.2.0-preview`). Die Schritte 2 und 3 ändern Standardwerte und sind damit nicht
abwärtskompatibel; das spricht für eine neue Hauptversion.

## Danach, außerhalb dieses Repos

- Lasttests und ein unabhängiges Audit.
- Integration in `retavi.modbus-server` als dritter Transport.
- Umstellung des Client-Moduls `retavi.modbus` auf dieselbe Bibliothek.
