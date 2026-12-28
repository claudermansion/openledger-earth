use thiserror::Error;

/// Why an event was not accepted into a batch.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerificationError {
    #[error("Charge ist angehalten: {reason}")]
    BatchHalted { reason: String },
    #[error("Event gehört zu Charge {found}, erwartet {expected}")]
    BatchIdMismatch { expected: String, found: String },
    #[error("Schrittindex {found} ungültig, erwartet {expected}")]
    StepIndexMismatch { expected: u32, found: u32 },
    #[error("previous_hash passt nicht zum letzten Event der Kette")]
    BrokenChainHash,
    #[error("event_hash stimmt nicht mit dem Inhalt überein")]
    EventHashMismatch,
    #[error("issuer_pubkey ist kein gültiger Ed25519-Schlüssel")]
    InvalidPublicKey,
    #[error("Signatur ist nicht korrekt kodiert")]
    MalformedSignature,
    #[error("Ed25519-Signatur ungültig")]
    InvalidSignature,
    #[error("Aussteller-Schlüssel ist nicht zugelassen")]
    UntrustedIssuer,
    #[error("True-Cost-Deckung unzureichend: {actual_cents} Cent, benötigt {required_cents} Cent")]
    InsufficientTrueCost {
        required_cents: u64,
        actual_cents: u64,
    },
    #[error("Offenlegung passt zu keinem Commitment des Events")]
    CommitmentMismatch,
    #[error("Feld {field} ist zu lang, zu gross oder enthält Steuerzeichen")]
    OutOfLimits { field: &'static str },
    #[error("Arithmetischer Überlauf bei der Kosten- oder Emissionsberechnung")]
    ArithmeticOverflow,
}
