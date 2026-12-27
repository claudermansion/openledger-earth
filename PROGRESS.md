# Fortschritt

Stand: 2026-12-27

## Erledigt
- Backend-Workspace (4 Crates), Schlüsselregister, Kani-Beweise, Lizenzen
- Regelwerk (`CLAUDE.md`), Roadmap (`ROADMAP.md`, Issues #1–#12)
- **#1 SQLite-Persistenz:** 39 Tests, Clippy ohne Warnungen
- #13 CI (`.github/workflows/ci.yml`: fmt, Clippy, Tests, Kani), erster Lauf grün

## Nächste Schritte
1. #2 Edge-Signer CLI und `POST /api/v1/events`

## Architektur-Entscheidungen
- Persistenz nur in `node-p2p`; `ledger-kernel` bleibt ohne I/O.
- Tabellen sind append-only (Trigger gegen UPDATE, DELETE, ersetzendes INSERT).
  `reset` beginnt eine neue Epoche statt zu löschen.
- Guardian-Log und Halt-Grund werden mitgespeichert, sonst wäre eine angehaltene
  Charge nach einem Neustart wieder `Verified`.
- Erst speichern, dann anwenden. Beim Laden wird jedes Event neu verifiziert.
- Charge-Stammdaten und Schlüsselregister stehen weiterhin im Code.
- `rusqlite` (gebündeltes SQLite), deshalb MSRV 1.89.
- Fehlgeschlagene Events halten die Charge an. **Vor #2 beachten:** Mit
  `POST /api/v1/events` könnte sonst jeder Aussenstehende Chargen blockieren;
  unbekannte Aussteller nur ablehnen und protokollieren.

## Offen / bekannt
- Repo heisst `openledger-earth` (vorhanden), nicht `openledger-core`.
- `npm run build` entfällt, bis `frontend/` existiert (#9).
- Abgeschnittene Ketten oder gelöschte Alarme erkennt das Laden nicht.
