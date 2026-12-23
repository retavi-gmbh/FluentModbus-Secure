# Security-Review: Modbus/TCP Security im Fork

Stand: 2026-12-23 · Basis: `dev` @ `2ee1bc9` · Geprüft: `src/FluentModbus/Security/*`,
`Server/ModbusTcpServer*.cs`, `Server/Modbus*RequestHandler.cs`, `Client/ModbusTcpClient*.cs`,
Build- und CI-Konfiguration.

Methode: vollständiges Lesen des Server- und Client-Pfads, danach Nachweis-Tests gegen einen
laufenden Server (roher TLS-Client, selbst ausgestellte Zertifikate). Die Spalte „Beleg" sagt, ob
ein Befund im Test **beobachtet** oder nur aus dem Code **abgeleitet** wurde.

Die Befunde S-01, S-02, S-08, S-20 und S-21 liegen im geerbten Upstream-Code und sind auch im
veröffentlichten `FluentModbus` 5.3.2 enthalten (`v5` @ `5e44710`, gleiche Codezeilen).

## Befunde

| ID | Schwere | Befund | Beleg |
|---|---|---|---|
| S-01 | hoch | FC 16 und FC 23 umgehen den `RequestValidator` | beobachtet |
| S-02 | hoch | Verkürzter Frame führt alte Pufferinhalte erneut aus | beobachtet |
| S-03 | hoch | Client akzeptiert jedes Zertifikat der CA als Server | beobachtet |
| S-04 | mittel | Server akzeptiert Zertifikate ohne `clientAuth` als Client | beobachtet |
| S-05 | hoch | Verbindung überlebt `Stop()` | beobachtet |
| S-06 | mittel | Offene Standardwerte (Trust-Store des Systems, keine Autorisierung) | abgeleitet |
| S-07 | mittel | Rolle wird zu locker geparst | beobachtet |
| S-08 | mittel | Exception im Callback hält den synchronen Server dauerhaft an | beobachtet |
| S-09 | mittel | Verbindungsplätze vor der Authentifizierung erschöpfbar | abgeleitet |
| S-10 | mittel | Accept-Schleife endet still bei einer Exception | abgeleitet |
| S-11 | mittel | Zertifikat wird nur beim Handshake geprüft | abgeleitet |
| S-12 | mittel | Sperrprüfung nur online | abgeleitet |
| S-13 | mittel | Kein Audit-Log für Ablehnungen | abgeleitet |
| S-14 | niedrig | `SslProtocols` wird nicht auf TLS 1.2+ geprüft | abgeleitet |
| S-15 | niedrig | Fehlender privater Schlüssel wird nicht gemeldet | abgeleitet |
| S-16 | mittel | Zwischen-CAs werden nicht unterstützt | abgeleitet |
| S-17 | niedrig | Client schließt den `SslStream` nicht | abgeleitet |
| S-18 | mittel | Fremder Paket-Feed in `Directory.Build.props` | abgeleitet |
| S-19 | Lücke | Autorisierung kennt keine Adresse, Validator keine Rolle | abgeleitet |
| S-20 | niedrig | Fehlerhafte Antworten bei FC 15 und FC 5 | abgeleitet |
| S-21 | mittel | Anfragen an eine andere Unit als 0 beenden die Verbindung | beobachtet |

### S-01 FC 16 und FC 23 umgehen den `RequestValidator`

`ProcessWriteMultipleRegisters` und `ProcessReadWriteMultipleRegisters` prüfen `quantityOfRegisters`
(Validator und Grenzen), schreiben aber `byteCount` Bytes aus dem Frame. Beide Felder kommen vom
Client und werden nicht gegeneinander geprüft.

Beobachtet: Validator erlaubt nur „Adresse 0, Anzahl 1". Ein FC-16-Frame mit Anzahl 1 und
Byte-Count 20 überschreibt die Register 0 bis 9; die Antwort ist eine normale Erfolgsmeldung.
FC 23 verhält sich gleich. Jeder Schreibschutz, der auf dem Validator beruht, ist damit wirkungslos.

### S-02 Verkürzter Frame führt alte Pufferinhalte erneut aus

Der TCP-Handler prüft nur, ob mindestens so viele Bytes angekommen sind, wie der MBAP-Header
ankündigt. Er prüft nicht, ob die PDU für den Function Code lang genug ist. Die Verarbeitung liest
dann Felder hinter dem Ende des Frames, also Reste der vorigen Anfrage oder Antwort aus demselben
Puffer.

Beobachtet: Nach einem gültigen FC 6 (Register 5 = 0x1234) setzt die Anwendung das Register zurück.
Ein Frame, der nur aus dem 7-Byte-Header besteht, schreibt das Register erneut.

Zusätzlich liest `ReadAsync` immer an Offset 0. Kommt ein Frame in mehreren Teilen an, überschreibt
der zweite Teil den ersten. Der Puffer stammt aus `ArrayPool.Shared` und wird nicht gelöscht, kann
also auch Reste anderer Verbindungen enthalten.

### S-03 Client akzeptiert jedes Zertifikat der CA als Server

Mit `TrustedRootCertificates` prüft der Client nur die Kette. `ValidateServerName` ist
standardmäßig aus, und die erweiterte Schlüsselverwendung (EKU) wird nicht geprüft.

Beobachtet: Der Client verbindet sich mit Standardoptionen und `TargetHost = "plc-17.example"` zu
einem Server, der ein reines `clientAuth`-Zertifikat mit anderem Namen vorlegt. Wer irgendein
Zertifikat derselben CA besitzt (etwa ein kompromittiertes Lesegerät), kann sich als Server ausgeben.

### S-04 Server akzeptiert Zertifikate ohne `clientAuth` als Client

Beobachtet: Ein Zertifikat, das nur `serverAuth` trägt, wird als Client-Zertifikat angenommen und
bedient. Ursache wie bei S-03: Die eigene Kettenprüfung in `ModbusTls.BuildValidationCallback`
ersetzt die Standardprüfung vollständig und enthält keine EKU-Prüfung.

### S-05 Verbindung überlebt `Stop()`

`HandleAcceptedClientAsync` ist nicht an das Abbruch-Token des Servers gebunden. Ein Handshake, der
nach `Stop()` fertig wird, erzeugt einen Handler, der sich in die bereits abgeräumte Liste einträgt.

Beobachtet: Nach abgeschlossenem `Stop()` wird ein FC 6 dieser Verbindung noch ausgeführt und
beantwortet. Die Aufräum-Schleife läuft dann nicht mehr, die Verbindung hat also auch keinen Timeout.

### S-06 Offene Standardwerte

- Ohne `TrustedRootCertificates` und ohne Callback gilt der Trust-Store des Betriebssystems, auch
  für Client-Zertifikate. Jedes Zertifikat einer öffentlichen CA wäre damit ein gültiger Client.
- `DenyByDefault` ist aus. Ohne `Authorize` darf jeder authentifizierte Client alles.
- `RequireClientCertificate = false` ergibt zusammen mit den beiden Punkten einen anonymen Vollzugriff.

Die Spezifikation verlangt gegenseitige Authentifizierung und eine Autorisierung.

### S-07 Rolle wird zu locker geparst

Beobachtet mit präparierten Erweiterungen:

- Anhängende Bytes hinter dem String werden ignoriert (`0C 02 41 42 FF FF` ergibt „AB").
- Ungültiges UTF-8 wird durch Ersatzzeichen ersetzt statt abgelehnt.
- Eine leere Rolle wird als Rolle `""` geliefert, nicht als fehlende Rolle; `DenyByDefault` greift dann nicht.
- Ein falscher ASN.1-Typ ergibt die NULL-Rolle. Mit Standardoptionen durfte dieser Client schreiben.

Eine fehlerhafte Rollen-Erweiterung sollte den Verbindungsaufbau abbrechen.

### S-08 Exception im Callback hält den synchronen Server dauerhaft an

`IsRequestAuthorized` und der `RequestValidator` laufen ohne `try`. Im synchronen Modus
(`isAsynchronous: false`) beendet eine Exception die Verarbeitungs-Task. Beobachtet: Danach wird
keine Verbindung mehr bedient, und `Dispose()` wirft die alte Exception erneut. Im asynchronen
Modus wird nur die betroffene Verbindung geschlossen.

### S-09 Verbindungsplätze vor der Authentifizierung erschöpfbar

`MaxConnections` ist standardmäßig unbegrenzt. Ist es gesetzt, zählen laufende Handshakes mit. Ein
Angreifer ohne Zertifikat kann alle Plätze mit hängenden Handshakes belegen und nach jeweils
10 Sekunden erneuern. Es gibt keine eigene Grenze für laufende Handshakes und keine Grenze je Adresse.

### S-10 Accept-Schleife endet still bei einer Exception

Wirft `AcceptTcpClientAsync` (Socket-Fehler, Fehler in einem eigenen `ITcpClientProvider`), endet
die Schleife ohne Log. Der Server nimmt dann keine Verbindungen mehr an.

### S-11 Zertifikat wird nur beim Handshake geprüft

Läuft ein Client-Zertifikat während einer bestehenden Verbindung ab oder wird es gesperrt, bleibt
die Verbindung offen, solange Anfragen kommen. Es gibt keine maximale Sitzungsdauer.

### S-12 Sperrprüfung nur online

`CheckCertificateRevocation` kennt nur die Online-Abfrage. In Netzen ohne Erreichbarkeit der
Sperrliste schlägt jede Verbindung fehl; eine lokal bereitgestellte Sperrliste ist nicht möglich.

### S-13 Kein Audit-Log für Ablehnungen

Fehlgeschlagene Handshakes werden auf Debug-Level protokolliert, abgelehnte Anfragen gar nicht.
Erfolgreiche Anmeldungen nennen weder Zertifikat noch Rolle.

### S-14 `SslProtocols` wird nicht auf TLS 1.2+ geprüft

Der Wert ist frei setzbar, auch auf TLS 1.0/1.1 oder `None` (Systemvorgabe). Die Spezifikation
verlangt, ältere Versionen abzulehnen. Neuverhandlung wird nicht ausdrücklich abgeschaltet.

### S-15 Fehlender privater Schlüssel wird nicht gemeldet

`StartSecure` prüft nur auf `null`. Ein Client-Zertifikat ohne privaten Schlüssel wird stillschweigend
nicht gesendet; der Fehler zeigt sich erst als abgelehnter Handshake.

### S-16 Zwischen-CAs werden nicht unterstützt

Die eigene Kettenprüfung übernimmt die vom Gegenüber gesendeten Zwischenzertifikate nicht. Der
Server sendet seine eigene Kette nur, wenn sie im Systemspeicher liegt. Ketten mit Zwischen-CA
schlagen daher vermutlich fehl (schließt sicher, verhindert aber übliche PKI-Aufbauten).

### S-17 Client schließt den `SslStream` nicht

`Disconnect()` schließt nur den `TcpClient`. Es wird kein `close_notify` gesendet, und das
TLS-Handle wird erst vom Finalizer freigegeben.

### S-18 Fremder Paket-Feed

`Directory.Build.props` trägt `https://www.myget.org/F/apollo3zehn-dev/api/v3/index.json` als
zusätzliche Paketquelle ein. Jede Wiederherstellung fragt diesen Feed für alle Pakete an. Die
GitHub-Actions sind über Tags statt Commit-Hashes eingebunden.

### S-19 Autorisierung kennt keine Adresse, Validator keine Rolle

`ModbusAuthorizationContext` enthält Rolle und Function Code, aber keine Adresse.
`RequestValidatorArgs` enthält Adresse und Anzahl, aber weder Rolle noch Zertifikat. „Rolle X darf
diese Register schreiben" lässt sich nicht in einem Schritt entscheiden. Bei FC 23 wird der
Validator zweimal mit demselben Function Code aufgerufen; Lese- und Schreibteil sind nicht
unterscheidbar.

### S-20 Fehlerhafte Antworten bei FC 15 und FC 5

- FC 15: Lehnt die Grenzprüfung ab, wird nach der Fehlerantwort zusätzlich die Erfolgsantwort in
  denselben Frame geschrieben.
- FC 5: Die Fehlerantwort bei ungültigem Wert trägt den Function Code von FC 3.

### S-21 Anfragen an eine andere Unit als 0 beenden die Verbindung

Gefunden beim Aufbau der E2E-Tests. Im Standardbetrieb (nur Unit 0 angelegt) nimmt der TCP-Handler
Frames für jede Unit an, die Verarbeitung sucht dann aber den Puffer der angefragten Unit und wirft
`KeyNotFoundException`. Die Verbindung wird geschlossen.

Beobachtet: `pymodbus` und `openssl s_client` mit Unit 1 erhalten keine Antwort. Fremde Clients
verwenden bei Modbus TCP üblicherweise Unit 1 oder 255. Der Befund liegt im Upstream-Code.

## Stand der Behebung

Jeder Befund ist auf einem eigenen Branch behoben; die Branches bauen aufeinander auf.

| Branch | Befunde | Nachweis |
|---|---|---|
| `fix/protocol-hardening` | S-01, S-02, S-08, S-20, S-21 | `ProtocolHardeningTests`, `OpenSslTests`, `ForeignClientTests` |
| `fix/certificate-validation` | S-03, S-04, S-06, S-07, S-14, S-15, S-16 | `SecureCertificateTests`, `HostToHostTests`, `ForeignServerTests` |
| `fix/server-lifecycle` | S-05, S-09, S-10, S-11, S-17 | `SecureLifecycleTests`, `HostToHostTests` |
| `feature/authorization-context` | S-13, S-19 | `SecureAuthorizationContextTests`, `ForeignClientTests` |
| `feature/offline-revocation` | S-12 | `SecureRevocationTests`, `RevocationTests` (Listen von OpenSSL) |
| `chore/build-hygiene` | S-18 | Wiederherstellung nur von nuget.org, CI mit E2E-Tests |

Weiterhin offen:

- S-11 teilweise: Eine neue Sperrliste gilt für neue Verbindungen. Bestehende Verbindungen enden
  erst mit `MaxSessionLifetime` oder dem Ablauf des Zertifikats.
- S-19 teilweise: `Authorize` entscheidet weiter nur je Function Code; Rechte je Register laufen
  über den `RequestValidator`, der jetzt Rolle und Zertifikat kennt.
- Die Sperrprüfung kennt keine Delta-, partitionierten oder indirekten Sperrlisten und kein OCSP;
  ECDSA-signierte Listen sind implementiert, aber nicht getestet.
- Alles unter „Nicht geprüft" außer dem letzten Punkt.

## Was in Ordnung ist

- Abgelaufene Client-Zertifikate werden abgelehnt (beobachtet).
- Zertifikate einer fremden CA werden abgelehnt (bestehender Test).
- Standard ist TLS 1.2 und 1.3; ein Client mit zu niedriger Version scheitert (bestehender Test).
- Der Handshake hat ein Zeitlimit und läuft außerhalb der Accept-Schleife.
- Zertifikatskopien je Verbindung werden freigegeben.
- Die Längenprüfung im Rollen-Parser ist gegen Überlauf abgesichert.
- `dotnet list package --vulnerable` meldet keine verwundbaren Pakete.

## Nicht geprüft

- Verhalten auf Windows (Schannel) und auf `netstandard2.1`-Laufzeiten.
- TLS-Sitzungswiederaufnahme zusammen mit Client-Zertifikaten.
- Verhalten unter Last.
- Zusammenspiel mit fremden mbaps-Implementierungen: inzwischen durch die E2E-Tests gegen
  `pymodbus` und `openssl` abgedeckt, nicht aber gegen ein echtes mbaps-Gerät.
