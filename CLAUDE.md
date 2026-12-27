# OpenLedger Earth – Regelwerk

Diese 8 Regeln sind unveränderlich.

1. **Zero-Bloat:** Kein neues Feature ohne Abbau von Komplexität.
2. **Sicherer Code:** `#![forbid(unsafe_code)]`, kein `.unwrap()` / `.expect()` im
   Produktionscode, CO2 und True Cost nur mit Integer-Arithmetik (`checked_*` /
   `saturating_*`).
3. **Schichtentrennung:** `ledger-kernel` bleibt vollständig netzwerk- und datenbankfrei.
4. **Kani:** Jede Logik-Änderung bleibt Kani-kompatibel (`#[cfg(kani)]`).
5. **Pflicht-Checks** vor jedem Abschluss: `cargo test --workspace`,
   `cargo clippy --workspace --all-targets -- -D warnings`, `npm run build`
   (sobald `frontend/` existiert bzw. geändert wurde).
6. **140.000-Token-Grenze:** Bei ca. 140.000 Tokens oder nach einem Meilenstein den
   Status in `PROGRESS.md` schreiben, committen und anhalten mit dem Hinweis:
   *„Kontext-Grenze (140k Tokens) / Meilenstein erreicht – bitte führe jetzt
   `/compact` aus, damit ich mit dem nächsten Issue fortfahren kann.“*
7. **Kontext schlank halten:** Nie grosse Logs oder Lock-Files (`Cargo.lock`,
   `package-lock.json`) einlesen. Nach jedem Issue Fortschritt, offene To-dos und
   Architektur-Entscheidungen in `PROGRESS.md` sichern, mit Issue-Bezug committen
   und zu `/compact` (oder einer frischen Session) auffordern.
8. **Roadmap-Disziplin:** Nie ohne GitHub-Issue arbeiten, immer nur ein Issue zur
   Zeit; schliessen erst nach grünen Pflicht-Checks (`gh issue close`).

Befehle für Rust laufen in `backend/`. Kani: `cargo kani -p ledger-kernel`.
