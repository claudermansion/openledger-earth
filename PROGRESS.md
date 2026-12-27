# Fortschritt

Stand: 2026-12-28

## Erledigt
- Backend-Workspace (4 Crates), Schlüsselregister, Kani-Beweise, Lizenzen
- Regelwerk (`CLAUDE.md`), Roadmap (`ROADMAP.md`, Issues #1–#12)
- **#1 SQLite-Persistenz:** 39 Tests, Clippy ohne Warnungen
- **#2 Edge-Signer CLI und `POST /api/v1/events`:** 45 Tests, End-to-End geprüft
- #13 CI (`.github/workflows/ci.yml`: fmt, Clippy, Tests, Kani), erster Lauf grün

## Nächste Schritte
1. #3 Kani-Beweise für Append-Only und Signatur-Prüfung (schliesst Meilenstein 1)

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

## Offen / bekannt
- Repo heisst `openledger-earth` (vorhanden), nicht `openledger-core`.
- `npm run build` entfällt, bis `frontend/` existiert (#9).
- Abgeschnittene Ketten oder gelöschte Alarme erkennt das Laden nicht.
- Der öffentliche Demo-Schlüssel ist immer zugelassen. Vor einem Betrieb ausserhalb
  von localhost abschaltbar machen (spätestens #8).
- Keine Längenprüfung der Textfelder und kein Rate-Limit (#11).
- Regel 1 (Zero-Bloat): #2 hat keine Komplexität abgebaut.
