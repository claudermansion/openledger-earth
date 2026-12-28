# Changelog

## Unveröffentlicht

- **Bruch:** `reset` und `simulate-anomaly` brauchen `ADMIN_TOKEN` und
  `Authorization: Bearer`, sonst `404` bzw. `401`.
- Die Sperre über den Demo-Schlüssel und der `Origin`-Filter sind dadurch entfallen.

## 1.0.0

Erste Version. Gedacht für lokale Tests: keine Anmeldung, kein TLS.

- Signierte, hash-verkettete Events mit True-Cost-Regel; Kernregeln mit Kani bewiesen
- Append-only-Persistenz in SQLite
- Edge-Signer CLI, CSV/JSON-Import
- Plausibilitätsregeln je Branche, Oracle-Schnittstelle (nur Mock)
- Gesalzene Commitments zur selektiven Offenlegung
- Synchronisation über signierte Snapshots, Testnetz mit drei Nodes
- Produktpass mit QR-Code und Prüfung im Browser
- Eingabegrenzen, Rate-Limit, Host-Prüfung, keine Schreibzugriffe aus Webseiten
- `reset` und `simulate-anomaly` nur mit zugelassenem Demo-Schlüssel
- OpenAPI-Spezifikation

Bekannte Grenzen stehen in der [README](README.md#grenzen-des-aktuellen-stands).
