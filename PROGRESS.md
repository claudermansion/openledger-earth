# Fortschritt

Stand: 2026-12-28

## Erledigt
- Backend-Workspace (4 Crates), Schlüsselregister, Kani-Beweise, Lizenzen
- Regelwerk (`CLAUDE.md`), Roadmap (`ROADMAP.md`, Issues #1–#12)
- **#1 SQLite-Persistenz:** 39 Tests, Clippy ohne Warnungen
- **#2 Edge-Signer CLI und `POST /api/v1/events`:** 45 Tests, End-to-End geprüft
- **#3 Kani-Beweise für Append-Only und Zulassungsschranke:** 5 Harnesses, 45 Tests.
  Meilenstein 1 ist damit abgeschlossen.
- **#4 Branchen-Plausibilitätsregeln (TOML):** 50 Tests, 5/5 Kani-Beweise
- **#5 Oracle-Adapter mit Mock-Fallback:** 53 Tests, 5/5 Kani-Beweise
- **#6 Gesalzene Commitments:** 55 Tests, 5/5 Kani-Beweise. Meilenstein 2 ist damit
  abgeschlossen.
- **#7 Node-Synchronisation über signierte Snapshots:** 62 Tests, 5/5 Kani-Beweise,
  mit zwei Server-Prozessen geprüft
- **#8 Dockerfile und docker-compose mit 3 Nodes:** 63 Tests, 5/5 Kani-Beweise.
  Die Container laufen nur in der CI (`deploy/smoke.sh`); lokal gibt es kein Docker.
  Meilenstein 3 ist damit abgeschlossen.
- **#9 Produktpass und QR-Code (`frontend/`, React + Vite):** 63 Rust-Tests, 4
  Frontend-Tests, `npm run build` grün, im Browser gegen den Server geprüft.
- **#10 CSV/JSON-Import:** 66 Tests, 5/5 Kani-Beweise, CI grün, Import eines
  CSV-Exports gegen den Server geprüft.
- **#11 Härtung:** Grenzen für neue Events, Rate-Limit, CORS entfernt
  (`tower-http` entfällt), `cargo audit` in der CI. 71 Tests.
- **#12 OpenAPI (`docs/openapi.json`), `docs/ARCHITECTURE.md`, Version 1.0.0:** 72
  Tests, 5/5 Kani-Beweise. Das Release `v1.0.0` fehlt noch (Claude darf keine
  Releases anlegen); #12 bleibt bis dahin offen.
- **#14 Admin-Token:** `reset` und `simulate-anomaly` nur mit `ADMIN_TOKEN`. Regel 1:
  Demo-Schlüssel-Sperre (`demo_enabled`) und `Origin`-Filter entfallen.
- #13 CI (`.github/workflows/ci.yml`: fmt, Clippy, Tests, Kani), erster Lauf grün

## Nächste Schritte
1. Release `v1.0.0` auf Commit `7a36f7c` anlegen, #12 schliessen
2. #15 TLS, #16 sichere Voreinstellungen, dann Phasen 6–9 (`ROADMAP.md`)

## Architektur-Entscheidungen
- Persistenz nur in `node-p2p`; `ledger-kernel` bleibt ohne I/O.
- Tabellen sind append-only (Trigger gegen UPDATE, DELETE, ersetzendes INSERT).
  `reset` beginnt eine neue Epoche statt zu löschen.
- Guardian-Log und Halt-Grund werden mitgespeichert, sonst wäre eine angehaltene
  Charge nach einem Neustart wieder `Verified`.
- Erst speichern, dann anwenden. Beim Laden wird jedes Event neu verifiziert.
- Charge-Stammdaten und Schlüsselregister stehen weiterhin im Code.
- `rusqlite` (gebündeltes SQLite), deshalb MSRV 1.89.
- `POST /api/v1/events`: Unautorisierte oder nicht ans Kettenende passende Events
  werden ohne Wirkung abgelehnt (nur Server-Log). Nur authentische Regelverstösse
  halten die Charge an.
- Zusätzliche Aussteller über `TRUSTED_ISSUERS`. Je zugelassene Schlüssel werden
  gespeichert, damit alte Events nach dem Entfernen eines Schlüssels noch laden.
- Event-Listen ändern sich nur über `rules::apply`, die Prüfreihenfolge steht in
  `rules::admit`; beide sind mit Kani bewiesen.
- Guardian-Grenzwerte kommen aus `ai-guardian/rules.toml` (eingebettet, per
  `GUARDIAN_RULES` ersetzbar); sie gelten nur für neue Events, nicht beim Laden.
- `mass_kg` und `distance_km` sind optionale Event-Felder und nur dann Teil des
  Hashes, wenn sie gesetzt sind. Alte Events und Datenbanken bleiben gültig.
- Externe Daten kommen über das Trait `ai_guardian::Oracle`; ohne Adapter oder bei
  Fehler antwortet `mock_site`. Ein Befund nennt die Quelle.
- Vertrauliche Werte stehen nur als gesalzener Hash im Event (`commitments`);
  Offenlegung prüft `SupplyChainEvent::verify_disclosure`.
- Synchronisation ist Pull-basiert (`PEERS`), es gibt keinen Schreib-Endpunkt für
  Peers. Neue Events laufen durch `submit_event`; Halts zugelassener Peers werden
  übernommen (`CheckType::PeerReport`).
- Im Container-Image ist der Demo-Schlüssel abgeschaltet (`DEMO_ISSUER=off`); die
  Demo-Daten werden trotzdem damit erzeugt. Node-Schlüssel liegen je in einem Volume,
  nur die öffentlichen in `.env`. Ports nur auf localhost.
- `frontend/src/verify.ts` bildet `digest` aus `ledger-kernel/src/event.rs` nach.
  Wer den Hash ändert, muss beide Stellen und die Testvektoren in
  `frontend/src/testdata/` anpassen.
- Der QR-Code trägt Schrittzahl und Ketten-Hash. Das Frontend liest nur
  `/api/v1/batches` über den Vite-Proxy.
- Der Server signiert nie: `openledger sign-batch` signiert ERP-Exporte beim Betrieb,
  `POST /api/v1/events/import` nimmt nur signierte Events.

- Grenzen (`ledger-kernel/src/limits.rs`): beim Einreichen `check_limits`, beim Sync
  nur `check_content` (Zeichen, Zahlen), beim Laden keine.
- `reset` und `simulate-anomaly` verlangen `ADMIN_TOKEN`; Events weist ihre Signatur
  aus. Kein Web-Client schreibt, CORS bleibt aus.
- `api_gateway::protected` prüft `Host` (`ALLOWED_HOSTS`) und das Rate-Limit.

## Offen / bekannt
- Review (3 Runden) offen gelassen: Mit über 10'000 Client-Netzen je 10 s lässt sich
  die Rate-Tabelle füllen; neue Clients bekommen dann `429` (Schreiben von Events braucht kein Token).
  Import: über 2 MB antwortet `413` ohne `ImportReport` (dokumentiert).
- Sync: keine Konfliktauflösung (nur Server-Log), voller Stand je Abruf (64 MiB),
  `reset` wirkt nur lokal. Snapshots haben keinen Zeitstempel; ein alter Halt lässt
  sich nach einem `reset` erneut einspielen.
- Selektive Offenlegung ist kein Zero-Knowledge-Beweis; ein Grenzwert lässt sich nur
  belegen, indem man den Wert dem Prüfer zeigt. Die CLI prüft die Zulassung des
  Ausstellers nicht.
- Kein echter Oracle-Adapter; `node-p2p` bietet noch keinen Weg, einen zu setzen.
- Fällt ein Oracle aus, steht das nur in Befunden, nicht im Log geprüfter Events.
  Der Aufruf ist synchron und läuft unter der Ledger-Sperre.
- Branchenregeln greifen nur, wenn das Event die Messwerte angibt. Eine Pflicht zur
  Angabe je Branche gibt es nicht.
- Die Grenzwerte in `rules.toml` sind Beispielwerte ohne Quelle.
- Repo heisst `openledger-earth` (vorhanden), nicht `openledger-core`.
- Das Frontend läuft nur mit dem Vite-Server; kein Webserver im Container.
- Regel 1 (Zero-Bloat): #9 und #10 haben keine Komplexität abgebaut.
- Import ist nicht atomar (Abbruch beim ersten abgelehnten Event); ein erneuter
  Import derselben Datei wird nicht fortgesetzt. `sign-batch` kennt weder
  Semikolon-CSV noch Commitments.
- Abgeschnittene Ketten oder gelöschte Alarme erkennt das Laden nicht.
- Ausserhalb von Docker ist der Demo-Schlüssel zugelassen, bis `DEMO_ISSUER=off`
  gesetzt ist.
- Kein TLS, Lesen ohne Anmeldung: Das Compose-Netz ist ein lokales Testnetz.
- `/health` meldet weiterhin feste Werte (`active_nodes: 142`); für #9 beachten.
- Rate-Limit zählt je Verbindungsadresse; hinter einem Proxy teilen sich alle eine.
- Regel 1 (Zero-Bloat): #2 hat keine Komplexität abgebaut.
- Die Felder von `SupplyChainBatch` sind öffentlich; Append-only ist nicht durch das
  Typsystem erzwungen.
- Ed25519 und SHA-256 sind nicht formal bewiesen, nur getestet.
