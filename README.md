# OpenLedger Earth

Verifizierbare Lieferketten- und Klimadaten mit True-Cost-Governance.
Dieses Repository enthält das Rust-Backend in [`backend/`](backend/).

## Aufbau

| Crate | Aufgabe |
|---|---|
| `ledger-kernel` | Events, Batches, Hash-Kette, Signaturen, Schlüsselregister, True-Cost-Regel |
| `ai-guardian` | Deterministische Plausibilitätsregeln (kein ML-Modell) |
| `node-p2p` | State-Management, Demo-Daten und signierte Snapshots |
| `api-gateway` | REST-API |
| `openledger-cli` | Edge-Signer: Schlüssel erzeugen, Events signieren und einreichen |

## Start

Voraussetzung: Rust 1.89 oder neuer.

```bash
cd backend
```

```bash
cargo run -p api-gateway
```

Die API läuft auf `http://127.0.0.1:8080`. Eine andere Adresse setzt `BIND_ADDR`.

## Persistenz

Die Daten liegen in einer SQLite-Datei (`openledger.db`, änderbar über
`DATABASE_PATH`) im WAL-Modus. Trigger brechen `UPDATE`, `DELETE` und ersetzende
`INSERT` ab. `reset` löscht nichts, sondern beginnt eine neue Epoche. Beim Start
wird die aktuelle Epoche erneut vollständig verifiziert.

## Events einreichen (Edge-Signer)

Alle Befehle in `backend/`. Der private Schlüssel bleibt auf dem Gerät.

```bash
cargo run -q -p openledger-cli -- keygen --out edge.key
```

Den ausgegebenen öffentlichen Schlüssel beim Serverstart zulassen:

```bash
TRUSTED_ISSUERS=<pubkey> cargo run -p api-gateway
```

`step-index` ist die Anzahl der Events der Charge, `previous-hash` der
`event_hash` des letzten:

```bash
cargo run -q -p openledger-cli -- sign-event --key edge.key --batch AT-TIMBER-2026-01 --step-index 4 --step-name Montage --location Graz --previous-hash <hash> --co2-kg 20 --true-cost-cents 900 --sensor IOT:GRZ-1 > event.json
```

Optional belegen `--mass-kg` und `--distance-km` die Warenmasse und die
Transportstrecke. Beide Werte werden mitsigniert (Felder `mass_kg`,
`distance_km`); ohne sie bleiben Format und Hash wie bisher. Ebenso belegt
`--energy-kwh` den Stromverbrauch (`energy_kwh`).

```bash
cargo run -q -p openledger-cli -- submit --event event.json
```

### Selektive Offenlegung

Vertrauliche Werte gehen nicht ins Ledger. Beim Signieren kommt nur je ein
gesalzener SHA-256-Hash ins Event (`commitments`), die Salts bleiben beim
Aussteller:

```bash
echo '{"lieferant":"Muster AG","einkaufspreis_cent":"4200"}' > secrets.json
```

`sign-event` bekommt zusätzlich `--secrets secrets.json --disclosure-out
offen.json`. Ein Prüfer erhält das Event und aus `offen.json` nur die Einträge,
die er sehen soll:

```bash
cargo run -q -p openledger-cli -- verify-disclosure --event event.json --disclosure offen.json
```

Das prüft Signatur und Commitments, nicht ob der Aussteller zugelassen ist. Es
ist kein Zero-Knowledge-Beweis: Wer einen Grenzwert prüft, sieht den Wert.

### Mehrere Nodes synchronisieren

Jeder Node hat einen eigenen Schlüssel (`openledger keygen --out node.key`) und
liefert damit unter `GET /api/v1/snapshot` seinen signierten Stand. Die Peers
holt er selbst ab:

```bash
NODE_KEY_FILE=node-a.key BIND_ADDR=127.0.0.1:8081 DATABASE_PATH=a.db cargo run -p api-gateway
```

```bash
PEERS=http://127.0.0.1:8081=<pubkey-a> BIND_ADDR=127.0.0.1:8082 DATABASE_PATH=b.db cargo run -p api-gateway
```

- Abgeholt wird alle 10 Sekunden (`SYNC_INTERVAL_SECS`); mehrere Peers durch Komma
  getrennt. Für beide Richtungen braucht jeder Node den anderen in `PEERS`.
- Neue Events werden geprüft wie eingereichte. `TRUSTED_ISSUERS` muss deshalb auf
  allen Nodes gleich sein.
- Hat ein zugelassener Peer eine Charge angehalten, hält auch dieser Node sie an.
  Ein `reset` allein hebt das nicht auf, der nächste Abruf bringt den Halt zurück:
  alle Nodes ohne `PEERS` neu starten und zurücksetzen (braucht `ADMIN_TOKEN`)
  oder ihre Datenbanken löschen (im Testnetz `docker compose down -v`).
- Weichen zwei Ketten voneinander ab, bleibt jede unverändert; das Server-Log
  meldet den Konflikt.

### Testnetz mit drei Nodes (Docker)

```bash
./deploy/init.sh
```

```bash
docker compose up -d --wait
```

Wien, Linz und Graz laufen auf den Ports 8081, 8082 und 8083, nur auf localhost.
`init.sh` baut das Image, erzeugt je Node einen Schlüssel in dessen Volume und
schreibt die öffentlichen Schlüssel nach `.env`. Eigene Aussteller kommen als
`TRUSTED_ISSUERS=<pubkey>` in dieselbe Datei, danach erneut
`docker compose up -d --wait`.

Im Image ist der öffentliche Demo-Schlüssel abgeschaltet (`DEMO_ISSUER=off`): Die
Demo-Chargen sind vorhanden, neue Events damit werden abgelehnt. `reset` und
`simulate-anomaly` gibt es erst mit `ADMIN_TOKEN` in `.env`. Lesen ist ohne
Anmeldung möglich und es gibt kein TLS; die Ports deshalb nicht ins Netz freigeben.

Nach Code-Änderungen neu bauen: `docker compose build wien`

Neu beginnen (löscht Daten und Schlüssel): `docker compose down -v && rm .env`

### ERP-Export importieren (CSV/JSON)

```bash
openledger sign-batch --key issuer.key --file export.csv | openledger submit --event -
```

Die Datei braucht die Spalten `batch_id`, `step_name`, `location`, `timestamp_utc`,
`co2_emissions_kg`, `true_cost_cents`, `sensor_source` und optional `mass_kg`,
`distance_km`, `energy_kwh` (Trennzeichen Komma; `.json`: Array mit denselben
Feldern). `sensor_source` hat die Form `TYP:ID` mit `IOT`, `SCALE`, `GPS`,
`TELEMATICS` oder `METER`. Schrittnummer und Vorgänger-Hash holt die CLI vom Node.
Der Schlüssel bleibt beim Betrieb, der Server signiert nichts.

`POST /api/v1/events/import` nimmt signierte Events als JSON-Array oder als CSV
(`Content-Type: text/csv`, Spalten wie die Event-Felder, ohne `commitments`).
Antwort: `{"imported": n, "error": "..."}`. Eine fehlerhafte Datei importiert
nichts. Lehnt der Node ein Event ab, stoppt der Import dort; die vorherigen
bleiben, weil die Kette append-only ist. Höchstgrösse 2 MB und 1000 Events.

## Produktpass (Frontend)

Bei laufendem Server, mit Node ab Version 24:

```bash
npm --prefix frontend install
```

```bash
npm --prefix frontend run dev
```

Unter http://localhost:5173 stehen die Chargen. Jeder Produktpass lädt sich alle
fünf Sekunden neu und rechnet Hashes, Verkettung und Ed25519-Signaturen im Browser
nach. Der QR-Code enthält den Link zum Pass samt letztem Ketten-Hash: Wird die
Historie später ersetzt oder gekürzt, zeigt der Pass das an.

`API_URL` wählt den Node (Standard `http://127.0.0.1:8080`, im Testnetz z. B.
Port 8081). `VITE_PUBLIC_URL` setzt die Adresse im QR-Code; ohne sie zeigt der
Code auf `localhost` und ist mit dem Handy nicht erreichbar.

Grenzen: Ob ein Aussteller zugelassen ist, prüft der Browser nicht. Die Prüfung
braucht HTTPS oder localhost. Wer den Server kontrolliert, kontrolliert auch die
ausgelieferte Seite. Für einen Betrieb im Netz fehlt ein Webserver, der nur die
lesenden Endpunkte durchreicht.

## Schutz der API

- **Grenzen für neue Events:** `batch_id` und Commitment-Namen höchstens 64 Byte,
  `step_name`, `location`, `sensor_source` höchstens 200 Byte, keine Steuerzeichen,
  höchstens 16 Commitments, Zahlen höchstens 10^12, auch keine Richtungs- oder
  Zeilenumbruchzeichen. Sonst `400` ohne Wirkung.
  Gespeicherte Ketten werden beim Laden nicht daran gemessen; beim Sync gelten nur
  die Zeichen- und Zahlengrenzen, nicht die Längen. Alte Events, die gegen diese
  verstossen, werden nicht mehr synchronisiert.
- **Rate-Limit:** 200 Anfragen je Client-Adresse in 10 Sekunden (`RATE_LIMIT`, `0`
  schaltet ab), darüber `429`. Hinter einem Proxy teilen sich alle eine Adresse.
- **Host-Prüfung:** Gegen DNS-Rebinding muss `Host` eine IP-Adresse, ein Name ohne
  Punkt oder in `ALLOWED_HOSTS` (kommagetrennt) eingetragen sein, sonst `421`.
- **Admin-Token:** `reset` und `simulate-anomaly` existieren nur mit `ADMIN_TOKEN`
  und verlangen `Authorization: Bearer`. Events weisen sich durch ihre Signatur aus.
- **Keine CORS-Header:** Fremde Webseiten können weder lesen noch das Token senden.
- **Abhängigkeiten:** Die CI führt `cargo audit` und `npm audit` aus.

Lesende Zugriffe sind offen.

## Tests und Lints

```bash
cargo test --workspace
```

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

Kani-Beweise für die Kernregeln: [FORMAL_VERIFICATION.md](backend/specs/FORMAL_VERIFICATION.md).

## API

Vollständig in [docs/openapi.json](docs/openapi.json) (OpenAPI 3.1), Aufbau und
Entscheidungen in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Demo-Chargen:
`AT-TIMBER-2026-01`, `AT-STEEL-2026-02`.

`reset` und `simulate-anomaly` sind standardmässig abgeschaltet. Mit einem Token
(mindestens 16 Zeichen) starten und es mitschicken:

```bash
export ADMIN_TOKEN=$(openssl rand -hex 16)
cargo run -p api-gateway
```

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:8080/api/v1/batches/AT-STEEL-2026-02/simulate-anomaly
```

## Verifikationsregeln

Ein Event wird nur gespeichert, wenn alle Prüfungen bestehen:

1. `batch_id` und fortlaufender `step_index` (ab 0)
2. `previous_hash` = `event_hash` des Vorgängers (Schritt 0: 64 Nullen)
3. `event_hash` = SHA-256 über alle Felder ausser `event_hash` und `signature`
   (längenpräfigiert, mit Domain-Tag `openledger-earth/event/v1`)
4. Ed25519-Signatur über diesen Hash, geprüft gegen `issuer_pubkey`
5. `issuer_pubkey` steht im Schlüsselregister (`IssuerRegistry`); ein leeres
   Register lässt niemanden zu
6. `true_cost_cents >= co2_emissions_kg * 20` (passt das Produkt nicht in `u64`, wird abgelehnt)
7. Guardian: höchstens 2000 kg CO2 pro Schritt, Zeitstempel nicht rückläufig,
   Sensor-Quelle im Format `TYP:ID` (`IOT`, `SCALE`, `GPS`, `TELEMATICS`, `METER`)
8. Guardian je Branche: CO2 pro Tonne Ware, maximale Transportdistanz, minimales
   CO2 pro Tonnenkilometer
9. Oracle: Standort nicht in einem Schutzgebiet, CO2 nicht geringer als allein
   der angegebene Strom verursacht

Eine echte Datenquelle ist noch nicht angeschlossen. Der Server antwortet aus
einem festen Mock: vier österreichische Nationalparks (Textvergleich mit
`location`) und 100 g CO2 pro kWh.

Die Grenzwerte stehen in
[rules.toml](backend/crates/ai-guardian/rules.toml) und sind Beispielwerte.
Eine eigene Datei ersetzt sie: `GUARDIAN_RULES=<pfad> cargo run -p api-gateway`.

Schlägt eine Prüfung fehl, wird das Event verworfen und der Batch auf `Halted`
gesetzt. Er nimmt danach keine Events mehr an.

## Grenzen des aktuellen Stands

Vor einem produktiven Einsatz zu schliessen:

- **Register nur im Code.** Neben dem Demo-Schlüssel gelten die Schlüssel aus
  `TRUSTED_ISSUERS`. Widerruf heisst Entfernen und Neustart; es gibt keine
  Bindung an Charge oder Schritt.
- **Freiwillige Messwerte.** Ohne `mass_kg`, `distance_km` und `energy_kwh`
  entfallen die Regeln, die sie brauchen. Ob die Angaben stimmen, prüft niemand.
- **Oracle nur als Mock.** Schutzgebiete werden am Ortsnamen erkannt, nicht an
  Koordinaten. Ökostromverträge kennt die Strommix-Prüfung nicht.
- **Keine Zero-Knowledge-Beweise.** Die Regeln des Guardians prüfen Commitments
  nicht. Namen und Anzahl der Commitments sind öffentlich.
- **Vertrauen in Peers.** Ein zugelassener Peer kann jede Charge anhalten.
  Konflikte werden nicht aufgelöst, `reset` eines Nodes wird nicht weitergegeben,
  und ein Peer mit Alarm hält die Charge danach erneut an. Jeder Abruf überträgt
  den gesamten Stand (Obergrenze 64 MiB).
- **Öffentlicher Demo-Schlüssel.** Er steht im Quellcode und ist ausserhalb von
  Docker zugelassen. Sobald andere den Server erreichen, `DEMO_ISSUER=off` setzen.
- **Statisches `/health`.** Die Werte bleiben auch bei angehaltenem Batch gleich.
- **Lesen ohne Anmeldung.** Jeder mit Netzzugriff sieht Chargen und Log. Das Token
  geht ohne TLS im Klartext über die Leitung.
- **Kein Schutz gegen Dateizugriff.** Wer die Datenbank schreiben kann, kann die
  Trigger entfernen. Veränderte Events werden beim Start erkannt, abgeschnittene
  Ketten oder gelöschte Alarme nicht.

## Lizenz

Wahlweise unter

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT-Lizenz ([LICENSE-MIT](LICENSE-MIT))

Sofern nicht ausdrücklich anders angegeben, wird jeder Beitrag, den du bewusst
zur Aufnahme in dieses Projekt einreichst (im Sinne der Apache-2.0-Lizenz),
ohne zusätzliche Bedingungen unter beiden Lizenzen wie oben lizenziert.
