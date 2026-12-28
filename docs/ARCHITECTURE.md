# Architektur

```text
  CLI (Edge-Signer)          Produktpass (React, über Vite-Proxy)
        |  signierte Events        |  nur lesend
        v                          v
  +-------------------------------------------------+
  | api-gateway   Routen, Grenzen, Sync-Abruf       | <--- Snapshots --- andere Nodes
  +------------------------+------------------------+
                           v
  +-------------------------------------------------+
  | node-p2p      Zustand, SQLite, Snapshot-Prüfung |
  +-----------+--------------------------+----------+
              v                          v
  +----------------------+   +----------------------+
  | ai-guardian          |   | ledger-kernel        |
  | Plausibilität        |-->| Hash, Signatur,      |
  | (kein ML-Modell)     |   | Regeln; ohne I/O     |
  +----------------------+   +----------------------+
```

## Weg eines Events

1. **Signieren** beim Aussteller (`openledger-cli`). Der private Schlüssel verlässt
   das Gerät nicht, der Server signiert keine fremden Daten.
2. **Zulassen** in `node-p2p` (`submit_event`): Grenzen, Charge offen, Signatur,
   Aussteller, Anschluss an das Kettenende. Fällt hier etwas durch, hat es keine
   Wirkung. So können Fremde und Wiederholungen keine Charge anhalten.
3. **Prüfen:** Guardian (Plausibilität) und Kernel (Kette, Signatur, True Cost). Ein
   authentisches Event, das eine Regel verletzt, hält die Charge an.
4. **Speichern, dann anwenden:** Event und Log-Eintrag in einer Transaktion.

## Entscheidungen

| Entscheidung | Grund | Folge |
|---|---|---|
| Kernel ohne Netzwerk und Datenbank | Mit Kani beweisbar | Persistenz nur in `node-p2p` |
| Append-only mit Epochen | `reset` darf nichts löschen | Die Datenbank wächst |
| Beim Laden alles neu verifizieren | Veränderte Events fallen auf | Gekürzte Ketten noch nicht (#17) |
| Grenzen und Guardian-Regeln nur für neue Events | Strengere Regeln brechen keine alten Daten | Alt und neu können abweichen |
| Pull-Synchronisation | Kein Schreib-Endpunkt für Peers | Voller Stand je Abruf (#20) |
| Integer-Arithmetik | Keine Rundung bei CO2 und Kosten | Werte höchstens 10^12 |
| Hash im Browser nachgebildet | Pass vertraut dem Node nicht | `verify.ts` und `event.rs` gemeinsam ändern |

## Vertrauensmodell

- **Aussteller** sind über ihren Schlüssel zugelassen. Ob ihre Angaben wahr sind,
  prüft niemand.
- **Peers** sind über ihren Node-Schlüssel konfiguriert. Ihre Events werden geprüft,
  ihren Halt übernimmt ein Node ungeprüft.
- **Wer die API erreicht**, kann lesen und signierte Events einreichen; `reset` und
  `simulate-anomaly` nur, solange der Demo-Schlüssel zugelassen ist. Es gibt keine
  Anmeldung (#14) und kein TLS (#15).

Schnittstelle: [openapi.json](openapi.json). Beweise:
[FORMAL_VERIFICATION.md](../backend/specs/FORMAL_VERIFICATION.md).
