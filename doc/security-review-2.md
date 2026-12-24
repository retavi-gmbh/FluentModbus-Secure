# Security-Review, zweite Runde

Stand: 2026-12-23 · Basis: `dev` @ `cd9c120` (nach Umsetzung von S-01 bis S-21 aus
`security-review.md`).

Methode: Der Server-Protokollpfad, der TLS-/PKI-Code und der Bereich
Lebenszyklus/Nebenläufigkeit/CI wurden je von einem unabhängigen Leser geprüft, der die
Schlussfolgerungen der ersten Runde nicht kannte. Der Client-Pfad wurde gegen einen böswilligen
oder fehlerhaften Server geprüft; er kam in der ersten Runde kaum vor. Jeder gemeldete Punkt wurde
danach mit einem Test gegen einen laufenden Server oder Client nachgemessen, soweit das möglich
war. Die Spalte „Beleg" sagt, ob ein Befund **beobachtet** oder nur aus dem Code **abgeleitet**
ist. Gemessen wurde unter Linux mit der .NET-10-Laufzeit (net8.0-Build).

## Ergebnis in Kürze

- Es wurde kein Weg gefunden, an `Authorize` oder `RequestValidator` vorbei Register zu lesen oder
  zu schreiben, und kein Zugriff außerhalb der Registerpuffer aus dem Netz. Die Korrekturen der
  ersten Runde halten.
- Die schweren Befunde betreffen die Verfügbarkeit im synchronen Betrieb (R2-01, R2-04), die
  Zuordnung von Antworten im Client (R2-02) und die Veröffentlichung des Pakets (R2-03).
- R2-02, R2-04, R2-14, R2-15, R2-16 und R2-17 liegen im geerbten Upstream-Code.
- Was davon behoben ist, steht unter „Stand der Behebung" am Ende. Der Text der Befunde
  beschreibt den Stand der Basis und ist unverändert.

## Befunde

| ID | Schwere | Befund | Beleg |
|---|---|---|---|
| R2-01 | hoch | Synchroner TCP-/TLS-Server: ein Client, der nicht liest, hält den Server dauerhaft an | beobachtet |
| R2-02 | hoch | Synchroner Client ordnet verspätete Antworten der falschen Anfrage zu | beobachtet |
| R2-03 | hoch | Jeder mit Schreibrecht im Repo kann ein Paket auf nuget.org veröffentlichen | abgeleitet, Einstellungen geprüft |
| R2-04 | hoch | Synchroner RTU-Server antwortet nach einem Frame für eine andere Unit nie wieder | beobachtet |
| R2-05 | mittel | `Dispose()` ohne `Stop()` beendet den TCP-Server nicht | beobachtet |
| R2-06 | mittel | Ein vertrautes Zertifikat mit CA-Eigenschaft kann Zertifikate mit beliebiger Rolle ausstellen | beobachtet |
| R2-07 | mittel | Server ruft vor der Authentifizierung eine Adresse aus dem Client-Zertifikat ab | beobachtet |
| R2-08 | mittel | `RevocationMode.Online` funktioniert mit `TrustedRootCertificates` nicht | beobachtet |
| R2-09 | mittel | Asynchroner Server: Clients, die nicht lesen, belegen je einen Pool-Thread | beobachtet |
| R2-10 | mittel | Log: Steuerzeichen aus fremden Zertifikaten, keine Mengenbegrenzung, Schreiben unter dem Lock | teils beobachtet |
| R2-11 | mittel | Zähler laufender Handshakes wird nach einem Neustart negativ, Grenzen verdoppeln sich | beobachtet |
| R2-12 | mittel | Handshake-Grenzen lassen sich umgehen oder als Aussperrung nutzen | abgeleitet |
| R2-13 | mittel | CI: Die Bedingung „nur bei Tag veröffentlichen" ist eine vom Build überschreibbare Variable | abgeleitet |
| R2-14 | niedrig | Synchroner Server führt Restbytes einer abgelehnten Anfrage aus, wenn die Antwort nicht gesendet werden kann | beobachtet |
| R2-15 | niedrig | Fehlerantwort auf Function Codes ab 0x80 verliert das Fehlerbit | beobachtet |
| R2-16 | niedrig | `SpanExtensions` liest und schreibt über das Ende des Spans hinaus | beobachtet |
| R2-17 | niedrig | Client prüft Antworten kaum und hat keine Zeitgrenzen | beobachtet |
| R2-18 | niedrig | Sperrlisten: vier Randfälle | teils beobachtet |
| R2-19 | niedrig | Optionen werden je Verbindung neu gelesen, aber nur beim Start geprüft | abgeleitet |
| R2-20 | niedrig | Einstellungen, die nicht tun, was sie sagen | beobachtet |
| R2-21 | niedrig | Ungesicherter Server ohne Verbindungsgrenze als Standard | abgeleitet |
| R2-22 | niedrig | Ein Logger, der eine Exception wirft, verliert Handshake-Plätze oder beendet die Schleifen | abgeleitet |
| R2-23 | niedrig | Weitere abgeleitete Punkte im Lebenszyklus | abgeleitet |
| R2-24 | niedrig | Abhängigkeiten und Release-Werkzeuge | geprüft |

### R2-01 Synchroner Server: ein Client, der nicht liest, hält den Server an

`ModbusTcpRequestHandler.OnResponseReady` schreibt die Antwort blockierend und ohne Zeitgrenze.
Im synchronen Betrieb (`isAsynchronous: false`) geschieht das in `ProcessRequests` unter `Lock`.

Beobachtet: Ein Client mit kleinem Empfangspuffer schickt fortlaufend FC 3 für 125 Register und
liest nie. Danach bekam ein zweiter, normaler Client keine Antwort mehr (Zeitüberschreitung), und
`Stop()` kehrte erst zurück, nachdem der erste Client seine Verbindung geschlossen hatte.
Aufräumschleife und Annahme neuer Verbindungen warten auf denselben Lock.

Bei mbaps braucht der Client ein gültiges Zertifikat, aber keine Rechte: Auch abgelehnte
Anfragen werden beantwortet.

### R2-02 Synchroner Client ordnet verspätete Antworten falsch zu

`ModbusTcpClient.TransceiveFrame` liest Transaction Identifier und Unit der Antwort und verwirft
beide. Nach einer Zeitüberschreitung bleibt die Verbindung offen.

Beobachtet (mit und ohne TLS, `ReadTimeout` 300 ms, erste Antwort nach 800 ms):

| Anfrage | erwartet | erhalten |
|---|---|---|
| Register 1 | 0x1001 | `IOException` (Zeitüberschreitung) |
| Register 2 | 0x1002 | 0x1001 |
| Register 3 | 0x1003 | 0x1002 |

Der Aufrufer erhält ohne Fehler den Wert eines anderen Registers. Der asynchrone Client ist nicht
betroffen: Er schließt die Verbindung bei Zeitüberschreitung und Abbruch.

### R2-03 Veröffentlichung auf nuget.org ohne zweite Schranke

`.github/workflows/build-and-publish.yml` veröffentlicht bei jedem Tag (`tags: '*'`). Der Job
`publish_release` hat kein `environment`, und es wird nicht geprüft, ob der getaggte Commit auf
`dev` liegt. Die Einstellungen des Repos wurden über die API gelesen: kein Ruleset, `dev` ist
nicht geschützt, keine Environments.

Folge: Wer in das Repo pushen darf, kann einen beliebigen Commit taggen (auch mit geänderter
Workflow-Datei gleichen Namens) und damit ein Paket veröffentlichen. Eine Version auf nuget.org
lässt sich nicht ersetzen. Welche Bedingungen die Trusted-Publishing-Regel auf nuget.org stellt,
ist von hier aus nicht einsehbar.

Außerdem: Ein Tag bei unveränderter `version.json` erzeugt ein GitHub-Release mit neu gebautem
Paket, während `--skip-duplicate` das ältere Paket auf nuget.org behält – zwei verschiedene
Binärdateien mit derselben Version.

### R2-04 Synchroner RTU-Server wird taub

`ModbusRtuRequestHandler.ReceiveRequestAsync` setzt `IsReady` nur dann wieder auf `true`, wenn
ein Frame für die eigene Unit ankam. `ModbusRtuServer.ProcessRequests` startet den nächsten
Empfang nur bei `IsReady`.

Beobachtet: Server für Unit 1; nach einem gültigen Frame für Unit 2 blieb jede weitere Anfrage
an Unit 1 unbeantwortet. Laut Code tritt dasselbe nach der ersten Zeitüberschreitung beim Lesen
ein (eine Sekunde Ruhe auf dem Bus); das wurde nicht gemessen.

### R2-05 `Dispose()` ohne `Stop()` beendet den TCP-Server nicht

`ModbusServer.Dispose` ruft nur `StopProcessing()`. Listener und Verbindungen schließt allein
`ModbusTcpServer.Stop()`. README und `doc/index.md` zeigen `using var server` bzw.
`server.Dispose()` als Abschluss.

Beobachtet (mbaps, asynchroner Betrieb): Nach `Dispose()` wurde ein Schreibbefehl beantwortet und
ausgeführt, auch 4,5 Sekunden später; der Port blieb belegt. Da die Aufräumschleife beendet ist,
gilt für diese Verbindungen keine Zeitgrenze mehr. Gleiche Klasse wie S-05.

### R2-06 Vertrautes Zertifikat mit CA-Eigenschaft stellt Rollen aus

`BuildValidationCallback` akzeptiert ein vertrautes Zertifikat an jeder Stelle der Kette. Steht
in `TrustedRootCertificates` ein einzelnes Gegenstellen-Zertifikat, das selbst ausstellen darf
(`openssl req -x509` setzt `CA:TRUE`), kann sein Inhaber Zertifikate mit beliebiger Rolle
ausstellen.

Beobachtet: Der Server vertraut nur einem selbstsignierten Client-Zertifikat ohne Rolle. Ein
damit ausgestelltes Zertifikat mit der Rolle `operator` wurde angenommen und durfte schreiben.
Nicht betroffen sind vertraute Zertifikate mit `CA:FALSE` oder ohne `keyCertSign`.

### R2-07 Abruf einer Adresse aus dem Zertifikat vor der Authentifizierung

Die eigene `X509Chain` lässt das Nachladen fehlender Aussteller-Zertifikate (AIA) eingeschaltet.

Beobachtet: Ein Client mit einem Zertifikat einer unbekannten CA, das eine „CA Issuers"-Adresse
nennt, löste zwei HTTP-Anfragen des Servers an diese Adresse aus. Der Client muss dafür nichts
nachweisen. Der Abruf läuft im Validierungs-Callback und wird von `HandshakeTimeout` nicht
unterbrochen (abgeleitet).

### R2-08 `RevocationMode.Online` funktioniert nicht

Beobachtet: Mit `TrustedRootCertificates` und `RevocationMode.Online` wurde jedes Client-
Zertifikat abgelehnt (`RevocationStatusUnknown, OfflineRevocation`), auch eines ohne
Sperrlisten-Adresse; die Sperrlisten-Adresse wurde nie abgerufen (0 HTTP-Anfragen). Dasselbe
Zertifikat wurde ohne Sperrprüfung angenommen.

Der unabhängige Leser kommt aus dem Quelltext von .NET 8 zum umgekehrten Ergebnis: Die Prüfung
werde dort übersprungen und ein gesperrtes Zertifikat angenommen. Das ließ sich hier nicht
messen (nur die .NET-10-Laufzeit ist installiert). In beiden Fällen tut die Einstellung nicht,
was die Anleitung beschreibt. Ursache ist, dass die private CA nur im `ExtraStore` liegt statt
in einem `CustomTrustStore`.

### R2-09 Asynchroner Server: Clients, die nicht lesen

Dieselbe blockierende Schreiboperation läuft im asynchronen Betrieb auf einem Pool-Thread je
Verbindung, bis die Aufräumschleife die Verbindung nach `ConnectionTimeout` schließt.

Beobachtet (ungesicherter Server, 16 Kerne): 40 solche Verbindungen; nach 2,5 Sekunden waren
erst 20 angenommen, und ein normaler Client bekam innerhalb von 5 Sekunden keine Antwort. Sechs
Sekunden nach Ablauf von `ConnectionTimeout` (4 s) waren noch 4 Verbindungen offen. `Stop()`
kehrte zurück.

### R2-10 Log

- Beobachtet: Der Betreff eines nicht vertrauten Zertifikats gelangt in den Eintrag 8020.
  Zeilenumbrüche werden aus dem Text entfernt, ESC und andere Steuerzeichen nicht. Die
  mitgegebene Exception enthält den Betreff unverändert, mit Zeilenumbruch; Senken, die
  `ex.ToString()` schreiben, geben damit eine gefälschte Zeile aus.
- Abgeleitet: 8020 und 8023 werden je Verbindung ohne Drosselung geschrieben; ein Host ohne
  Zertifikat kann sie in beliebiger Menge erzeugen.
- Abgeleitet: 8023 und die Einträge der Aufräumschleife werden unter `Lock` geschrieben. Eine
  langsame Senke verzögert dann die Bearbeitung aller Anfragen.

### R2-11 Zähler laufender Handshakes nach Neustart

`Start` setzt `_pendingConnectionCount` auf 0, während Handshakes des vorigen Starts ihren Platz
noch halten; deren Freigabe zählt danach weiter herunter.

Beobachtet: Grenze 3, drei hängende Handshakes, Neustart (mit und ohne `Stop()`): Zähler danach
−3, und der Server hielt 6 statt 3 hängende Handshakes offen. Der Fehler summiert sich über
Neustarts und gilt auch für `MaxConnections`.

### R2-12 Handshake-Grenzen

Abgeleitet: Der Schlüssel der Grenze je Adresse ist die vollständige Adresse. Ein Host mit einem
IPv6-/64-Netz oder acht IPv4-Adressen kann alle 32 Plätze belegen; neue Clients werden dann vor
dem Handshake abgewiesen. Hinter einer gemeinsamen NAT-Adresse kann ein Host die vier Plätze
aller anderen belegen. Laufende Handshakes zählen gegen `MaxConnections`.

### R2-13 CI: überschreibbare Bedingung

`IS_RELEASE` wird im Build-Job nach `$GITHUB_ENV` geschrieben und am Ende als Job-Ausgabe
gelesen. Alles, was danach im Build-Job läuft (MSBuild-Ziele, der Quellgenerator PolySharp,
`build/*.py`), kann den Wert überschreiben und so die Veröffentlichung ohne Tag auslösen.

### R2-14 Restbytes nach fehlgeschlagener Antwort

Schlägt im synchronen Betrieb das Senden einer Antwort fehl, bleibt der Handler bereit, und der
nächste Durchlauf liest ab der alten Leseposition weiter.

Beobachtet: FC 16 mit Menge 0 und den Nutzdaten `06 00 05 12 34`, danach Verbindungsabbruch.
Register 5 wurde anschließend geschrieben. `RequestValidator` wurde dafür aufgerufen; es wird
keine Prüfung umgangen.

### R2-15 Fehlerbit

Beobachtet: Auf FC 0x83 antwortet der Server mit `03 01`, auf 0x80 mit `00 01`. Die Addition von
0x80 läuft über.

### R2-16 `SpanExtensions`

Beobachtet: `SetBigEndian<long>(3, …)` auf einem Span mit 4 Registern überschrieb 3 Register
dahinter; `GetBigEndian<long>(3)` las sie. Geprüft wird nur die Adresse, nicht die Größe des
Typs. Die Bibliothek ruft diese Methoden nicht mit Adressen eines Clients auf; betroffen ist
Anwendungscode, der es tut.

### R2-17 Client

Beobachtet:

- Antwort mit drei statt einem Register: alle drei werden zurückgegeben.
- Falsches Byte-Count-Feld, falscher Transaction Identifier, falsche Unit: angenommen.
- Fehlerantwort ohne Fehlercode: Der Client liest ein Byte der eigenen Anfrage als Code.
- `ReadTimeout` und `WriteTimeout` stehen als Standard auf unendlich.
- Nach einem abgelehnten TLS-Handshake wirft der nächste Aufruf eine `NullReferenceException`.

### R2-18 Sperrlisten

- Beobachtet: Eine partitionierte Liste wird nur erkannt, wenn ihr Issuing Distribution Point als
  kritisch markiert ist; sonst gilt sie als vollständige Liste der CA.
- Beobachtet: Eine Liste mit „Next Update" 9999-12-31 lässt sich laden, danach scheitert jeder
  Handshake mit einer `ArgumentOutOfRangeException` (Überlauf bei der Uhren-Toleranz).
- Beobachtet: Aus einer PEM-Datei mit mehreren Listen wird nur die erste geladen, ohne Hinweis.
- Abgeleitet: Es gibt keinen Schutz davor, dass eine ältere, gültig signierte Liste
  zurückgespielt wird (kein Vergleich von CRL-Nummer oder „This Update").

### R2-19 Optionen zur Laufzeit

Das Optionsobjekt wird je Verbindung neu gelesen. Leert eine Anwendung
`TrustedRootCertificates` zur Laufzeit (etwa beim Wechsel der CA), prüft `SslStream` für
Handshakes in diesem Moment gegen den Speicher des Betriebssystems, obwohl
`UseSystemTrustStore` aus ist. Ein nachträglich gesetzter Callback schaltet die Offline-
Sperrprüfung ohne Meldung ab.

### R2-20 Einstellungen, die nicht tun, was sie sagen

Beobachtet, beide schlagen zur sicheren Seite fehl:

- `RequireClientCertificate = false` zusammen mit `TrustedRootCertificates`: Ein Client ohne
  Zertifikat wird abgelehnt.
- `CreateRoleExtension(role, critical: true)`: Ein solches Zertifikat wird von der eigenen
  Prüfung abgelehnt (`HasNotSupportedCriticalExtension`).

Abgeleitet: Das Client-Zertifikat der Sitzung wird beim Schließen der Verbindung freigegeben,
bevor auf eine laufende Anfrage gewartet wird; ein Callback kann ein freigegebenes Objekt
erhalten.

### R2-21 Ungesicherter Server

`MaxConnections` ist als Standard 0 (unbegrenzt), und für ungesicherte Verbindungen gibt es
keine Grenze je Adresse. Frames für eine nicht bediente Unit halten eine Verbindung ohne Antwort
offen.

### R2-22 Logger, der wirft

In `HandleAcceptedClientAsync` wird vor dem Schließen und vor der Freigabe des Handshake-Platzes
protokolliert. Wirft der Logger, bleibt der Platz belegt. Die Log-Aufrufe in der Annahme- und
der Aufräumschleife sind nicht abgesichert.

### R2-23 Weitere abgeleitete Punkte

- `Start` ohne `Stop` oder mit `leaveOpen`: Der alte Listener bleibt gebunden, und die alte
  Annahmeschleife nimmt noch eine Verbindung an und schließt sie.
- Synchroner Betrieb mit mehreren Units: Eine Flut von Frames für eine unbekannte Unit kann die
  Bearbeitung unter `Lock` festhalten.
- Synchroner Betrieb: Der Frame-Puffer geht an den Pool zurück, während ein Empfang noch laufen
  kann.
- `MaxSessionLifetime` hängt an der Systemuhr; ein Zurückstellen verlängert die Sitzung. Der
  Ablauf einer Zwischen-CA wird nicht verfolgt.
- Eine fehlgeschlagene Annahme kostet eine Sekunde Pause.

### R2-24 Abhängigkeiten und Release-Werkzeuge

- Bibliothek: keine Pakete mit bekannten Schwachstellen. Für netstandard2.0/2.1 sind
  `Microsoft.Extensions.Logging.Abstractions`, `System.IO.Ports` und
  `System.Runtime.CompilerServices.Unsafe` 5.0.0 als veraltet markiert.
- Nur Testprojekt `FluentModbus.Tests`: über `Microsoft.NET.Test.Sdk` 16.9.4 kommen
  `Newtonsoft.Json` 9.0.1, `System.Net.Http` 4.3.0 und `System.Text.RegularExpressions` 4.3.0 mit
  Meldungen der Stufe „hoch". Sie gelangen nicht ins Paket.
- Keine Sperrdatei für NuGet-Pakete; `ubuntu-latest`, `8.0.x` und Python `3.13` sind nicht
  festgelegt.
- `build/release.py` nimmt das GitHub-Token als Kommandozeilenargument;
  `doc/publishing.md` beschreibt noch einen dauerhaften `NUGET_API_KEY`.

## Was in Ordnung ist

- Geprüfter Bereich und tatsächlich gelesener oder geschriebener Bereich stimmen bei allen
  Function Codes überein; die Rechnung läuft in `int`.
- TCP-Rahmung: Längenfeld, Teil-Lesevorgänge, mehrere Anfragen in einem Segment.
- Exceptions in `Authorize`, `RequestValidator` und den Ereignissen werden abgefangen.
- Kettenprüfung: Signaturen, CA-Eigenschaft, Pfadlänge, Gültigkeit und Verwendungszweck werden
  geprüft; mitgeschickte Zwischenzertifikate werden nicht vertraut.
- Rollen-Parser und Sperrlisten-Parser: nur `CryptographicException` nach außen; Signatur über
  die exakten Bytes; mehrere Listen einer CA werden vereinigt.
- Nur TLS 1.2 und 1.3, keine Neuverhandlung.
- Client: Nach einem abgelehnten Handshake geht nichts im Klartext hinaus (0 Bytes beobachtet).
- `Stop()` gegen späte Handshakes; Anfragen nach Sitzungsende werden abgelehnt.
- CI: `pull_request` statt `pull_request_target`, keine Einschleusung über `${{ }}`, Pakete nur
  von nuget.org, `pymodbus` mit Prüfsumme.

## Stand der Behebung

Stand: 2026-12-23. Die Befunde wurden auf sechs Branches behoben, die aufeinander aufbauen.
Für jeden beobachteten Befund gibt es Regressionstests; sie wurden zuerst gegen den
unkorrigierten Stand ausgeführt („vorher") und dann gegen die Korrektur. Endstand: 429
Unit-Tests bestanden, 1 übersprungen; 52 End-to-End-Tests bestanden (pymodbus 3.13.0,
openssl 3.5); gemessen unter Linux mit der .NET-10-Laufzeit (Debug- und Release-Build) und mit
der .NET-8-Laufzeit 8.0.34 (Release-Build, wie in der CI).

| Branch | Befunde | Tests, die vor der Korrektur fehlschlugen |
|---|---|---|
| `fix/server-response-path` | R2-01, R2-04, R2-09, R2-14, R2-15, Teile von R2-21 und R2-23 | 11 von 16 |
| `fix/connection-accounting` | R2-05, R2-10, R2-11, R2-12, R2-22, Teile von R2-21 und R2-23 | 12 von 13 lauffähigen |
| `fix/pki-hardening` | R2-06, R2-07, R2-08, R2-18, R2-19, R2-20, Sitzungsende aus R2-23 | 13 (von 39 lauffähigen der beiden betroffenen Testklassen, alte Tests eingeschlossen) |
| `fix/span-extensions-bounds` | R2-16 | 7 von 11 |
| `fix/client-response-validation` | R2-02, R2-17, dazu die RTU-Clients | 115 von 151 |
| `chore/release-gate` | R2-03 (Anteil im Workflow), R2-13, R2-24 | – |

„Lauffähig" heißt: Tests, die eine erst mit der Korrektur eingeführte Methode oder Eigenschaft
brauchen, lassen sich gegen den alten Stand nicht übersetzen und zählen nicht mit. Tests, die
vorher schon bestanden, sind Gegenproben (das erlaubte Verhalten bleibt erlaubt) oder die unten
genannten nicht nachvollzogenen Punkte.

### Was sich je Befund geändert hat

| ID | Stand | Änderung |
|---|---|---|
| R2-01, R2-09 | behoben | Antworten werden außerhalb des Server-Locks und mit Zeitgrenze gesendet (`SendTimeout`, Standard 5 s); danach wird die Verbindung geschlossen. |
| R2-02, R2-17 | behoben | TCP-Client vergleicht Transaction Identifier und Unit; alle Clients prüfen Länge, Byte-Count und das Echo bei Schreibantworten. Nach jeder gescheiterten Anfrage wird die Verbindung geschlossen. Zeitgrenzen stehen als Standard auf 5 s und gelten für die ganze Antwort. |
| R2-03 | teilweise | Im Workflow: nur Tags `v*`, getaggter Commit muss auf `dev` liegen, Tag muss der Version entsprechen, Job läuft im Environment `nuget`, nuget.org vor dem GitHub-Release und ohne `--skip-duplicate`. **Offen:** die Einstellungen im Repo und auf nuget.org (siehe unten). |
| R2-04 | behoben | Der synchrone RTU-Server empfängt nach einem Frame für eine andere Unit weiter. |
| R2-05 | behoben | `Dispose()` beendet den Server wie `Stop()`. |
| R2-06 | behoben | Neue Option `TrustedPeerCertificates` für einzeln vertraute Zertifikate; sie stellen nie etwas aus. Ein Zertifikat aus `TrustedRootCertificates` gilt nur noch als Aussteller. |
| R2-07 | behoben | Kein Abruf von Aussteller-Zertifikaten, weder in der eigenen Kette noch in der von `SslStream`. |
| R2-08 | behoben | `Online` arbeitet mit `TrustedRootCertificates` (net8.0, selbstsignierte Roots); andere Kombinationen werden beim Start abgelehnt. |
| R2-10 | behoben | Fremde Texte werden für das Log maskiert und gekürzt, 8020/8023 sind in der Menge begrenzt, die Exception steht in einem eigenen Debug-Eintrag, geschrieben wird außerhalb des Locks. |
| R2-11 | behoben | Laufende Handshakes werden als Liste geführt und überleben einen Neustart; die Freigabe ist idempotent. |
| R2-12 | behoben | Schlüssel je Adresse ist bei IPv6 das /64-Netz. Ist eine Grenze erreicht, weicht der älteste laufende Handshake statt der neuen Verbindung. Neu: `MaxConnectionsPerAddress`. |
| R2-13 | behoben | Die Bedingung der Veröffentlichung liest das Ereignis selbst. |
| R2-14, R2-15 | behoben | Nach einer nicht gesendeten Antwort wird die Verbindung geschlossen; die Fehlerantwort setzt das Fehlerbit auf den rohen Function Code. |
| R2-16 | behoben | Die Zugriffsmethoden prüfen die Größe des Werts. |
| R2-18 | behoben | Issuing Distribution Point gilt unabhängig von der Markierung als nicht unterstützt; kein Überlauf; `Load` lehnt mehrere Listen ab, `LoadAll` lädt sie; `UpdateRevocationLists` lehnt ältere Listen ab (CRL-Nummer, sonst „This Update"). |
| R2-19 | behoben | Der Server arbeitet mit einer Kopie der Optionen vom Start. |
| R2-20 | behoben | `RequireClientCertificate = false` nimmt Clients ohne Zertifikat an (ohne Rolle); eine kritische Rollen-Erweiterung wird angenommen; die Sitzung wird erst nach dem Ende der laufenden Anfrage freigegeben. |
| R2-21 | behoben | `MaxConnections` steht als Standard auf 100; nur beantwortete Anfragen setzen die Leerlaufzeit zurück. |
| R2-22 | behoben | Der Logger ist gekapselt; eine Exception aus dem Logger bleibt folgenlos. |
| R2-23 | behoben | `Start` beendet den vorigen Start; der Puffer geht erst nach dem Ende des Empfangs an den Pool zurück; die Sitzungsdauer läuft über eine monotone Uhr und endet auch mit dem Ablauf einer Zwischen-CA; die Pause nach einer fehlgeschlagenen Annahme wächst erst bei Wiederholung. |
| R2-24 | teilweise | Test- und Beispielprojekte ohne Pakete mit bekannten Schwachstellen; Runner-Image festgelegt; `release.py` liest das Token aus der Umgebung; `doc/publishing.md` beschreibt Trusted Publishing. **Offen:** siehe unten. |

### Nicht nachvollzogen

Zwei abgeleitete Punkte aus R2-23 ließen sich mit einem Test nicht herbeiführen. Der Code wurde
an diesen Stellen trotzdem umgebaut, ein Nachweis des Fehlers fehlt aber:

- Flut von Frames für eine unbekannte Unit im synchronen Betrieb: Der Test bestand schon vor der
  Korrektur.
- Die alte Annahmeschleife nimmt nach einem Neustart auf demselben Listener noch eine Verbindung
  an und schließt sie: Der Test bestand schon vor der Korrektur.

### Offen

- **R2-03, Einstellungen außerhalb der Dateien:** Das Environment `nuget` hat noch keine
  Freigaberegel, es gibt kein Ruleset für Tags `v*` und keines für `dev`, und die Regel auf
  nuget.org ist nicht an das Environment gebunden. Ohne diese Einstellungen hält der Workflow
  nur Versehen auf: Ein Tag kann auf einen Commit mit geänderter Workflow-Datei zeigen. Die
  Schritte stehen in `publishing.md`. Ob die bestehende Regel auf nuget.org einen Job annimmt,
  der in einem Environment läuft, ist nicht dokumentiert und nicht geprüft.
- **R2-24:** keine Sperrdatei für NuGet-Pakete; das .NET SDK (`8.0.x`) und Python (`3.13`) sind
  nicht auf eine Patch-Version festgelegt. Die als veraltet markierten Pakete der
  netstandard-Ziele (Version 5.0.0, ohne bekannte Schwachstelle) sind unverändert: Ein Anheben
  ändert die Mindestversionen für Anwendungen, die das Paket nutzen, und gehört zur
  Entscheidung über die nächste Version.
- **Clients, bewusst nicht geändert:**
  - Eigene Implementierungen von `IModbusRtuSerialPort` bekommen den Eingangspuffer nicht
    verworfen (dafür müsste die öffentliche Schnittstelle wachsen). RTU hat keinen Transaction
    Identifier: Eine verspätete Antwort gleicher Form, die nach dem Verwerfen eintrifft, ist
    nicht von der richtigen zu unterscheiden.
  - Der serielle Client hat keine Zeitgrenze für die ganze Antwort; sie ergibt sich aus 256
    Bytes mal dem Lese-Timeout des Ports.
  - Auf einen von außen übergebenen `TcpClient` werden die Zeitgrenzen des Clients weiterhin
    nicht angewendet.
- **Verhaltensänderungen**, die bestehende Anwendungen betreffen, stehen im `CHANGELOG.md` unter
  „Changed behaviour". Die wichtigsten: selbstsignierte Zertifikate gehören nach
  `TrustedPeerCertificates`; Gegenstellen müssen Zwischenzertifikate mitsenden; ein Client
  schließt nach einer gescheiterten Anfrage die Verbindung; `MaxConnections` ist 100.

## Nachtrag: netstandard-Builds und Windows

Stand: 2026-12-24. Windows (Schannel) und die netstandard-Builds standen unter „Nicht geprüft".
Beides wurde nachgeholt: Zwei Testprojekte laufen gegen den netstandard2.0- und den
netstandard2.1-Build, und die CI führt die Unit-Tests zusätzlich unter Windows Server 2022 aus.
Der erste Windows-Lauf endete mit 9 fehlgeschlagenen von 433 Tests. Daraus ergaben sich vier
weitere Befunde, ein fünfter aus einem Test, der in der CI gelegentlich fehlschlug, und zwei
aus einer unabhängigen Durchsicht der Korrekturen; alle sind behoben.

| ID | Schwere | Befund | Beleg |
|---|---|---|---|
| R2-25 | hoch | Windows, Client: Ein Server kann sich als anderes Gerät ausgeben, die Prüfung des Servernamens greift nicht | beobachtet |
| R2-26 | mittel | Ein Mangel oberhalb des vertrauten Zertifikats macht gültige Zertifikate ungültig | beobachtet |
| R2-27 | niedrig | netstandard2.1: Beide Seiten rufen den Aussteller des eigenen Zertifikats aus dem Netz ab | beobachtet |
| R2-28 | niedrig | Windows: Eine als kritisch markierte Rollen-Erweiterung wird abgelehnt | beobachtet |
| R2-29 | niedrig | Synchroner Betrieb: Nach jedem Start verarbeitet der Server einmal Anfragen ohne `Update()` | beobachtet |

### R2-25 Windows: Prüfung des Servernamens

Der Client entnahm die Namensabweichung der Meldung von `SslStream`
(`SslPolicyErrors.RemoteCertificateNameMismatch`). `SslStream` bildet dafür eine eigene Kette,
ohne die vertrauten Zertifikate der Anwendung, aber mit allem, was die Gegenstelle mitsendet.
Unter Windows nennt die Meldung zu dieser Kette nur den schwersten Mangel: Ist eine Signatur in
der Kette ungültig, fehlt die Namensabweichung.

Beobachtet (Windows Server 2022, .NET 8): Ein `openssl s_server` zeigt ein gültiges
Server-Zertifikat der vertrauten CA für `localhost` vor und sendet ein Zertifikat mit, das nur
den Namen der CA trägt und einen anderen Schlüssel hat. Der Client verbindet mit
`TargetHost = "plc-17.example"`. `SslStream` meldet `RemoteCertificateChainErrors`, die
Namensabweichung nicht. Die Kette, die die Bibliothek selbst bildet, ist gültig, weil sie die
echte CA kennt und Windows dann diese wählt. In der Testsuite selbst nahm der Client deshalb in
drei Tests ein Zertifikat für den falschen Namen an; dort stammte das gleichnamige Zertifikat
aus einem früheren Test.

Voraussetzung für einen Angreifer: irgendein gültiges Server-Zertifikat der vertrauten CA mit
Schlüssel, zum Beispiel das eines anderen Geräts, und eine Position im Netz. Die Wirkung
entspricht `ValidateServerName = false`. Derselbe Effekt tritt ohne Angreifer ein, wenn im
Windows-Speicher ein CA-Zertifikat gleichen Namens mit anderem Schlüssel liegt, etwa nach einem
Schlüsselwechsel der CA. Unter Linux wird die Abweichung in jedem dieser Fälle gemeldet.

Behoben: Die Bibliothek vergleicht den Namen zusätzlich selbst (`X509Certificate2.MatchesHostname`;
im netstandard2.1-Build über Reflection, auf Laufzeiten vor .NET 7 bleibt es bei der Meldung der
Plattform). Tests: `Client_ComparesTheServerNameItself`, `Client_ComparesTheServerAddressItself`,
`Client_NameComparison_HandlesWildcardsAndUnusualNames`, `Client_AcceptsTheSameNamesInAHandshake`,
`Client_RejectsAnotherName_AlsoWhenTheServerSendsACertificateWithTheNameOfTheCa`. Ohne die
Korrektur schlagen sieben der Fälle auch unter Linux fehl, weil sie die Meldung von Windows
nachstellen.

### R2-26 Bewertung der Kette oberhalb des Vertrauensankers

Die Kette wurde als Ganzes bewertet. Vertraut die Anwendung einer Zwischen-CA direkt oder ist ein
Zertifikat gepinnt, setzt die Plattform die Kette darüber mit dem fort, was sie an Zertifikaten
passenden Namens kennt. Unter Windows genügt dafür der Name; der Schlüssel muss nicht passen.
Ein solches Zertifikat machte die Signatur der vertrauten Zwischen-CA „ungültig" und damit jedes
Zertifikat darunter.

Beobachtet: Unter Linux, wenn der Client ein Zertifikat mit Namen und Key Identifier der Root
mitsendet (er schadet damit nur sich selbst). Unter Windows auch, wenn ein gleichnamiges
Zertifikat im Zertifikatsspeicher liegt; der Test `TrustedIntermediate_NeedsOnlyItsOwnList`
schlug so fehl.

Behoben: Bewertet wird vom Zertifikat der Gegenstelle bis zum vertrauten Zertifikat. Was darüber
liegt, und von wem das vertraute Zertifikat selbst ausgestellt ist, zählt nicht. Darunter muss
weiterhin jede Signatur stimmen. Tests: `TrustedIntermediate_IsNotAffectedByACertificateThatPosesAsItsIssuer`,
`PinnedCertificate_IsNotAffectedByACertificateThatPosesAsItsIssuer`,
`CertificateOfACaThatOnlyLooksLikeTheTrustedOne_IsRejected`.

### R2-27 netstandard2.1: Abruf für das eigene Zertifikat

Der netstandard2.1-Build übergab das eigene Zertifikat als einfaches Zertifikat. `SslStream`
sucht dann dessen Aussteller und ruft die im Zertifikat genannte Adresse ab, bei jedem Handshake
(beobachtet: vier Verbindungen je Handshake). Die Adresse stammt aus dem eigenen Zertifikat,
nicht von der Gegenstelle. Behoben: Das Zertifikat wird wie im net8.0-Build als
Offline-Zertifikatskontext übergeben, wo die Laufzeit ihn kennt (.NET 5 und neuer).

### R2-28 Windows: kritische Rollen-Erweiterung

Windows meldet eine unbekannte kritische Erweiterung zusätzlich als „ungültige Erweiterung".
Die Ausnahme für die Rollen-Erweiterung aus R2-20 ließ nur die erste Meldung zu. Behoben; damit
die zweite Meldung keinen echten Fehler verdeckt, müssen sich Schlüsselverwendung, erweiterte
Schlüsselverwendung und Basic Constraints des Zertifikats lesen lassen.

### R2-29 Synchroner Betrieb: Verarbeitung ohne `Update()`

Im synchronen Betrieb (`isAsynchronous: false`) soll der Server Anfragen nur verarbeiten, wenn
die Anwendung `Update()` aufruft; dazwischen greift sie selbst ohne Sperre auf die Register zu.
Jeder Start beginnt mit einem Stopp, und der Stopp ließ das Signal gesetzt, auf das die
Verarbeitung wartet. Die neue Verarbeitung lief deshalb sofort einmal durch. Meist war noch keine
Anfrage da; traf eine in diesem Fenster ein, wurde sie zu einem Zeitpunkt verarbeitet, den die
Anwendung nicht gewählt hat. Betroffen: TCP- und RTU-Server, schon im ursprünglichen Projekt.

Gefunden über den Test `SynchronousServer_DoesNotProcessTheRestOfARequest_WhenItsResponseCannotBeSent`,
der auf zwei Kernen in 4 von 33 Läufen fehlschlug: Die Anfrage war schon beantwortet, bevor der
Test `Update()` aufrief. Eine erste Vermutung (zu wenige Threads im Thread-Pool) wurde geprüft
und verworfen: Mit 64 Mindest-Threads trat der Fehler weiter auf. Behoben: Das Signal wird beim
Start zurückgesetzt. Tests: `SynchronousTcpServer_ProcessesRequestsOnlyWhenUpdateIsCalled`,
`SynchronousRtuServer_ProcessesRequestsOnlyWhenUpdateIsCalled`; ohne die Korrektur schlagen
beide immer fehl.

### Unabhängige Durchsicht der geänderten Zertifikatsprüfung

Die Änderungen aus R2-25 bis R2-28 hat ein zweiter Prüfer ohne Kenntnis der Begründungen gelesen
(Quelltext der Bibliothek, dazu die Quellen von .NET 8 und OpenSSL 1.1.1f, 1.1.1w und 3.0;
nichts ausgeführt). Ergebnis:

| ID | Schwere | Befund | Beleg |
|---|---|---|---|
| R2-30 | niedrig bis mittel | OpenSSL 1.1.1g und älter: Ein gefälschtes Zertifikat wird angenommen, wenn OpenSSL den Schlüssel der vertrauten CA nicht lesen kann | aus den Quellen abgeleitet, nicht nachgestellt |
| R2-31 | niedrig | Bei einer IP-Adresse als Ziel genügt ein Zertifikat, das die Adresse nur im Common Name trägt | beobachtet |

**R2-30.** Die Bewertung bis zum Vertrauensanker (R2-26) lässt am Anker die Meldung „Signatur
ungültig" außer Acht, weil sie dort sagt, dass der Anker nicht von dem stammt, was die Plattform
für seinen Aussteller hält. OpenSSL bis 1.1.1g meldet dasselbe aber auch am Aussteller, wenn es
dessen öffentlichen Schlüssel nicht lesen kann, und prüft dann die Signatur des Zertifikats
darunter nicht. Hat die Anwendung einer CA mit einem solchen Schlüssel vertraut (zum Beispiel
einer Kurve, die diese OpenSSL-Version nicht kennt), wäre ein Zertifikat mit dem Namen dieser CA
und beliebiger Signatur angenommen worden. Der Stand vor R2-26 hätte es abgelehnt. Die
Voraussetzung ist eng (Ubuntu 20.04 liefert 1.1.1f), die Wirkung wäre die Umgehung der
Authentifizierung. Behoben: Die Meldung wird am Anker nur noch übergangen, wenn sich dessen
öffentlicher Schlüssel lesen lässt. Nachgestellt ist der Fall nicht; auf dem Prüfrechner läuft
OpenSSL 3.5, das einen solchen Aussteller schon beim Aufbau der Kette verwirft.

**R2-31.** `X509Certificate2.MatchesHostname` nimmt eine Adresse auch aus dem Common Name, wenn
das Zertifikat keine Adressen aufführt. Unter Linux lehnt OpenSSL das ohnehin ab; unter Windows
ist das nicht gesichert. Behoben im net8.0-Build: Eine Adresse muss als Adresse im Subject
Alternative Name stehen. Test: `Client_DoesNotTakeAnAddressFromTheCommonName`.

Zusätzlich vergleicht die Bibliothek die Gültigkeitszeiträume jetzt selbst. Anlass: OpenSSL bis
1.1.1h prüft sie bei einer Kette aus einem einzelnen Zertifikat, dessen Aussteller fehlt, nicht
(ein gepinntes, abgelaufenes Zertifikat wäre dort angenommen worden; ebenfalls aus den Quellen
abgeleitet).

Als sauber nachvollzogen meldet die Durchsicht: Signatur, Gültigkeit, CA-Eigenschaft, Pfadlänge,
Schlüsselverwendung und Namensbeschränkungen zwischen Gegenstelle und Anker; die Bestimmung des
Ankers (Vergleich der vollständigen Zertifikate, nie an Position 0); alle Wege ohne Anker enden
in einer Ablehnung; Sperrprüfung und Sitzungsende decken dieselben Zertifikate ab wie zuvor.

Bewusst so belassen:

- Oberhalb des Ankers zählt nichts mehr, auch kein abgelaufenes oder vom Betriebssystem
  gesperrtes Zertifikat. Das ist der Sinn von R2-26: Die Anwendung vertraut dem Anker selbst.
- Windows, Zertifikat mit kritischer Rollen-Erweiterung: Die Meldung „ungültige Erweiterung"
  wird übergangen, wenn sich Schlüsselverwendung, erweiterte Schlüsselverwendung und Basic
  Constraints lesen lassen. Eine andere fehlerhaft kodierte Erweiterung (etwa der Subject
  Alternative Name) fiele dann nicht auf. Dafür müsste die vertraute CA ein solches Zertifikat
  signiert haben.
- netstandard2.1-Build auf Laufzeiten vor .NET 7: Der eigene Namensvergleich fehlt dort, R2-25
  ist auf Windows mit solchen Laufzeiten nicht behoben.

### Verhalten von Windows, das die Bibliothek nicht ändert

- **Eigenes Zertifikat:** Windows vervollständigt die Kette des Zertifikats, das eine Seite
  vorzeigt, selbst und ruft dafür bei Bedarf die im Zertifikat genannte Adresse ab. Mit
  `IntermediateCertificates` unterbleibt das meist, aber nicht, wenn im Zertifikatsspeicher ein
  gleichnamiges CA-Zertifikat mit anderem Schlüssel liegt (beobachtet). Die Adresse bestimmt die
  eigene CA, nicht die Gegenstelle.
- **Zertifikat der Gegenstelle:** Weder die Bibliothek noch Windows rufen dafür etwas ab.
  Geprüft mit `openssl` als Gegenstelle in beiden Richtungen, mit und ohne mitgesendete
  Zwischen-CA, mit und ohne gleichnamige Zertifikate im Speicher: jeweils kein Abruf.
- **Zertifikatsspeicher:** .NET kopiert die Zertifikate aus `IntermediateCertificates` in den
  Speicher „Zwischenzertifizierungsstellen" des Rechners oder des Benutzers. Sie bleiben dort.
  Die Tests entfernen ihre Zertifikate am Ende wieder (nach dem Lauf geprüft: keine übrig).

Diese Punkte stehen im Leitfaden unter „Linux und Windows".

### Ergebnisse nach den Korrekturen

| Umgebung | Unit | netstandard2.0 | netstandard2.1 | Ende-zu-Ende |
|---|---|---|---|---|
| Linux, .NET 10 (lokal) | 465 bestanden, 1 übersprungen | 10 bestanden | 32 bestanden | 52 bestanden |
| Linux, .NET 8 (CI) | 465 bestanden, 1 übersprungen | 10 bestanden | 32 bestanden | 52 bestanden |
| Windows Server 2022, .NET 8 (CI) | 461 bestanden, 5 übersprungen | 10 bestanden | 29 bestanden, 3 übersprungen | nicht ausgeführt |

Unter Windows werden die Tests übersprungen, die in einem Handshake zählen, ob eine Seite einen
Aussteller abruft (vier in der Unit-Suite, drei in der netstandard2.1-Suite): Dort ruft das
Betriebssystem für das eigene Zertifikat selbst ab (siehe oben), und mit beiden Seiten auf einem
Rechner lässt sich nicht trennen, wer gefragt hat. Dass für das Zertifikat einer Gegenstelle
nichts abgerufen wird, prüft auf allen Plattformen `Validation_DoesNotFetchAnIssuerCertificate`.
Der fünfte übersprungene Test der Unit-Suite ist der Lasttest, der überall nur auf Anforderung
läuft.

Drei Tests hingen an festen Wartezeiten und schlugen in der CI je einmal fehl, ohne dass die
Bibliothek falsch gehandelt hätte (`HandshakeThatFinishesAfterStop_IsNotServed`,
`Log_ReportsExpiredSession`, `Restart_DoesNotChangeTheNumberOfHandshakePlaces`). Sie warten
jetzt auf das Ereignis statt auf die Uhr. Die Runner der CI haben 4 Kerne; lokal lassen sich
solche Abhängigkeiten mit `taskset -c 0,1` vor `dotnet test` sichtbar machen.

Der Docker-Harness `interop/` (Go-Implementierung `simonvetter/modbus` v1.6.4 mit Rollen,
`pymodbus` 3.7.4, je als Server und als Client) lief am 2026-12-23 gegen den aktuellen Stand:
alle vier Szenarien bestanden.

## Nachtrag: geerbter Code, Windows 10 und simulierte Geräte

Stand: 2026-12-24 · Basis: `dev` @ `e18cdaa` (veröffentlicht als 6.0.0-preview.1).

Die beiden Runden oben hatten den neuen Sicherheitscode und die Angriffsfläche des Servers im
Blick. Der aus FluentModbus 5.x übernommene Code war nur dort gelesen worden, wo ein Befund
hinführte. Er wurde jetzt als Ganzes geprüft: Clients, Server-Kern, RTU, Datenzugriff und die
übernommene Dokumentation, je von einem unabhängigen Leser, der jeden Punkt mit einem
Probeprogramm gegen die laufende Bibliothek nachmessen sollte. Dazu kamen ein Lauf aller Suiten
auf Windows 10 und ein Lauf gegen simulierte Geräte (`doc/testing.md`).

Keiner der Befunde öffnet einen Weg an `Authorize` oder `RequestValidator` vorbei. G-12 ist der
eine sicherheitsrelevante: Er steckt nicht im Code, sondern in den Beispielen, nach denen
Anwender ihren Validator schreiben.

| ID | Schwere | Befund | Stand |
|---|---|---|---|
| G-01 | hoch | Generische Schreibmethoden des Clients drehen bei `BigEndian` die Bytes im Array des Aufrufers um; das zweite Schreiben desselben Arrays sendet falsche Werte | behoben, Test |
| G-02 | hoch | RTU-Server verliert nach einem einzelnen Störbyte oder nach Verkehr anderer Geräte am Bus den Rahmenanfang und antwortet erst nach einer Pause wieder, an einem belebten Bus gar nicht | behoben (Suche nach Länge und CRC), Test, Feldlauf |
| G-03 | hoch | Synchroner Server: `Update()` kehrt zurück, bevor die Anfragen verarbeitet sind; die Anwendung greift danach ohne Lock auf Register zu, die gerade geschrieben werden | behoben (`Update()` verarbeitet selbst), Test |
| G-04 | mittel | Client prüft keine Mengen: zu große Anfragen gehen hinaus, bei den generischen Methoden mit abgeschnittener Menge, sodass weniger Register zurückkommen als verlangt | behoben, Test |
| G-05 | mittel | RTU-Client hält die Sendepause von 3,5 Zeichen nicht ein und wartet nach einem Broadcast nicht | behoben, Test gegen einen Schein-Port; an einer echten Leitung nicht gemessen |
| G-06 | mittel | RTU-Client dreht bei einem Port, der am Timeout 0 Bytes liefert, endlos bei voller Prozessorlast | behoben, Test |
| G-07 | mittel | `Stop()`/`Dispose()` aus einem Ereignis, dem Validator oder unter `Lock` blockiert 10 s oder dauerhaft | behoben, Test |
| G-08 | mittel | Letzte Adresse 65535 nicht erreichbar (Bereichsprüfung um eins daneben) | behoben, Test |
| G-09 | mittel | RTU-Server: erneutes `Start` lässt die alte Empfangsschleife laufen; ihr Wächter kann den neuen Start beenden | behoben, Test |
| G-10 | mittel | RTU-Server: Ausfall des seriellen Ports bleibt unsichtbar; ein Port, der 0 Bytes liefert, lastet einen Prozessor aus | behoben, Test |
| G-11 | mittel | RTU-Server ignoriert Broadcasts (Unit 0) | behoben, Test, Feldlauf |
| G-12 | mittel | Validator-Beispiele der Dokumentation prüfen nur die Startadresse; ein danach geschriebener Validator lässt bis zu 124 Register hinter dem erlaubten Bereich zu | Beispiele und Text berichtigt, Hinweis im Changelog |
| G-13 | niedrig | `Marshal.SizeOf` statt Größe im Speicher: `bool` und `char` falsch bemessen, Enums abgelehnt | behoben, Test |
| G-14 | niedrig | `Dispose()` wirkt bei Clients und Servern nur einmal | behoben, Test |
| G-15 | niedrig | Reihenfolge der Serverprüfungen: Validator vor den eigenen Prüfungen, Adresse vor Menge | behoben, Test |
| G-16 | niedrig | Änderungsereignisse mit leerer Liste; `Start(TcpClient)` ohne Leerlauf-Abbau; `ConnectionTimeout` unendlich schließt sofort; FC23 lässt 123 statt 121 Register zu; Port 65536 angenommen; Verbindungsfehler als `AggregateException` | behoben, Tests |
| G-17 | niedrig | Viele Beispiele der Einführung und der Beispielseiten übersetzen nicht; synchroner Betrieb mit falschem Konstruktorargument beschrieben | berichtigt |

Aus dem Windows-10-Lauf:

| ID | Befund | Stand |
|---|---|---|
| W-01 | `EnforceSpecCipherSuites` war unter Windows wirkungslos; ein Server mit dieser Einstellung beantwortete eine Anfrage über eine CBC-Suite | behoben: Prüfung der ausgehandelten Suite nach dem Handshake, E2E-Test läuft auf Windows |
| W-02 | Windows 10 hat kein TLS 1.3 | dokumentiert; Tests, die es brauchen, werden dort übersprungen |
| W-03 | Windows ergänzt eine unvollständige Kette der Gegenseite aus seinem Speicher für Zwischenzertifikate, in den .NET jedes gesendete Zwischenzertifikat kopiert. Ein Client ohne mitgesendete Kette wird dadurch angenommen, wenn das Zwischenzertifikat auf der Maschine schon einmal vorkam. Nachgemessen: Der Test besteht allein und scheitert nach einem Test, der die Kette gesendet hat. Die Kette muss weiterhin bei einer vertrauten Wurzel enden; an der Vertrauensentscheidung ändert das nichts | dokumentiert (Konfigurationsreferenz); die Tests räumen ihr Zwischenzertifikat vorher aus dem Speicher |
| W-04 | Synchroner Server antwortete auf der Maschine mit zwei Prozessoren verspätet oder gar nicht (drei Tests) | Ursache war G-03; mit dem neuen `Update()` bestehen alle |

Aus dem Lauf gegen simulierte Geräte: `pymodbus` beantwortet einen Broadcast mit einer
Ausnahmeantwort. Der RTU-Client leerte seinen Eingangspuffer vor der Wartezeit statt danach und
hielt diese Antwort für den Anfang der nächsten (Fehler in der Korrektur zu G-05, vor der
Veröffentlichung gefunden und behoben, Test).

Bekannt und offen:

- Der Client erkennt eine Antwort nur am Anfang dessen, was er empfängt. Müll, der zwischen dem
  Senden einer Anfrage und ihrer Antwort eintrifft, führt zu einem Timeout statt zu einer
  Neusynchronisation, wie sie der Server jetzt hat.
- RTU-Server an einem RS-485-Adapter, der das Gesendete zurückliefert (Echo): Die eigene Antwort
  auf FC 5, 6, 15 und 16 hat die Form einer Anfrage und würde erneut ausgeführt. Bestand schon
  vorher; solche Adapter müssen das Echo unterdrücken.
- `AddUnit`/`RemoveUnit` sind nicht gegen laufende Anfragen gesichert (so dokumentiert).
- Auf Big-Endian-Maschinen wird das Längenfeld des MBAP-Kopfs im TCP-Server falsch gelesen;
  `SwitchEndianness` für einzelne `short`-Werte ebenso. Nicht behoben, nicht testbar hier.
- Ein Verbund mit mehreren Feldern wird von den Byte-Reihenfolge-Methoden als Ganzes umgedreht
  (dokumentiert). Kein Client-Modus für „Bytes nach Norm, Register vertauscht" (dokumentiert).
- Unbekannte Funktionscodes in Stücken empfangen bekommen vom RTU-Server erst nach einer Pause
  auf der Leitung ihre Ausnahmeantwort.

## Nicht geprüft

- Die netstandard-Builds auf Laufzeiten vor .NET 8 und auf .NET Framework; macOS.
- Windows: Windows Server 2022 in der CI und Windows 10 von Hand, seit dem Nachtrag jeweils
  mit den Ende-zu-Ende-Tests. Windows 11 und eine serielle Schnittstelle unter Windows nicht.
- `ModbusRtuClient` und `ModbusRtuOverTcpClient` (im Review; bei der Behebung von R2-02 und
  R2-17 wurden sie mit geprüft, an einem echten seriellen Port nur über ein Pseudo-Terminal).
- Verhalten unter Last über die genannten Messungen hinaus.
- Die Trusted-Publishing-Regel auf nuget.org.
- Ein echtes mbaps-Gerät als Gegenstelle.
