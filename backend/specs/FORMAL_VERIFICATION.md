# Formale Verifikation des `ledger-kernel`

Werkzeug: [Kani Rust Verifier](https://model-checking.github.io/kani/), ein
Bounded Model Checker. Er prüft jede Belegung der symbolischen Eingaben und
meldet dabei auch Panics und Integer-Überläufe.

> **Status (2026-12-28):** Alle fünf Harnesses wurden mit Kani 0.69.0
> (CBMC 6.11.0, macOS x86_64) erfolgreich verifiziert. Nach Änderungen an
> `src/rules.rs` oder `src/proofs.rs` sind die Beweise erneut auszuführen.

## Installation und Ausführung

```bash
cargo install --locked kani-verifier && cargo kani setup
```

Im Verzeichnis `backend/`:

```bash
cargo kani -p ledger-kernel
```

Einen einzelnen Beweis ausführen:

```bash
cargo kani -p ledger-kernel --harness proof_chain_hash_tamper_resistance
```

`src/proofs.rs` ist mit `#[cfg(kani)]` gekapselt. `cargo build` und `cargo test`
übersetzen die Datei nicht und brauchen Kani nicht. Sie prüfen die Harnesses
damit auch nicht auf Übersetzungsfehler.

## Gegenstand

Die Beweise laufen gegen die Funktionen in `src/rules.rs`, die
`SupplyChainBatch::append_event` selbst aufruft. Es gibt keine Kopie der Logik
nur für die Verifikation.

## Invarianten

Notation: `c` = CO2 in kg, `p` = True Cost in Cent, `m` = Mindestsatz pro kg,
alle aus `[0, 2^64 - 1]`.

### 1. True-Cost-Governance

Harness `proof_true_cost_governance_never_underprices`

- `check_true_cost(c, p, m) = Ok` ⇒ `p ≥ c · m` (exakt, in `u128` gerechnet)
- `p < c · m` ⇒ `check_true_cost(c, p, m) = Err`
- Die Prüfung löst für keine Eingabe eine Panic aus.

Die 64-Bit-Multiplikation ist der aufwendigste Teil; der Beweis lief mit dem
Standard-Solver in rund einer Minute. Wertebereiche werden nicht per
`kani::assume` eingeschränkt.

### 2. Ketten-Integrität

Harness `proof_chain_hash_tamper_resistance`

- `∀ e, a ∈ [u8; 32]`: `e ≠ a` ⇒ `check_chain_link(e, a) = Err(BrokenChainHash)`

Der Kernel vergleicht die Hashes als Hex-Strings. Bewiesen wird die generische
Vergleichsfunktion für 32-Byte-Arrays, nicht der Aufruf mit `str`.

### 3. Summenbildung

Harness `proof_batch_total_accumulation_safe`

Für 4 aufeinanderfolgende Events mit beliebigen Werten:

- keine Panic, kein Wraparound
- die Summen sinken nie
- Ergebnis = `min(exakte Summe, 2^64 - 1)`

Die Schranke von 4 Events ist Teil der Aussage. Für beliebig viele Events folgt
sie nur durch Induktion über die Eigenschaften eines einzelnen Schritts, die
Kani hier nicht selbst führt.

**Folge von `saturating_add`:** Ab `2^64 - 1` bleibt eine Summe stehen und ist
dann kleiner als die wahre Summe, ohne dass ein Fehler gemeldet wird.

### 4. Append-Only und endgültiger Halt

Harness `proof_log_is_append_only_and_halt_is_final`

Für 3 aufeinanderfolgende Versuche mit beliebigem Ausgang, ab einer leeren,
nicht angehaltenen Charge, gegen `apply` (die einzige Stelle, an der
`append_event` die Event-Liste verändert):

- frühere Einträge bleiben unverändert
- höchstens der angebotene Eintrag kommt hinzu, immer am Ende
- nach der ersten Ablehnung ist die Charge `Halted` und nichts ändert sich mehr

Bewiesen wird mit `u8` als Eintragstyp; `apply` ist generisch und kann den Inhalt
nicht lesen. Unter Kani ist der Text des Halt-Grunds leer (`halt_reason` in
`src/rules.rs`), weil Textformatierung nicht in vertretbarer Zeit prüfbar ist.
Die Felder von `SupplyChainBatch` sind öffentlich: Code ausserhalb
von `append_event` wird durch den Beweis nicht eingeschränkt.

### 5. Signaturprüfung als Zulassungsschranke

Harness `proof_only_authentic_events_are_admitted`

- `admit = Ok` ⇔ Kettenanschluss, Signatur, Aussteller und Preis sind in Ordnung
- der Aussteller wird erst nach gültiger Signatur geprüft, der Preis erst nach
  zugelassenem Aussteller

Das Ergebnis der Kryptografie ist hier symbolisch. Dass `verify_signature` eine
gefälschte Signatur erkennt, zeigen nur die Tests.

## Nicht abgedeckt

- SHA-256 und Ed25519 (Annahme: die Bibliotheken sind korrekt; symbolisch nicht
  praktikabel)
- `verify_signature` selbst, die Prüfung von Charge-ID und Schrittindex, das
  Schlüsselregister und der Guardian; diese sind nur durch Tests geprüft
