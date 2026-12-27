//! Salted commitments for selective disclosure. An event carries only the
//! hashes; the issuer keeps value and salt and hands them out one by one.
//!
//! This is not a zero-knowledge proof: whoever checks a limit sees the value.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{SupplyChainEvent, VerificationError};

const COMMITMENT_DOMAIN: &[u8] = b"openledger-earth/commitment/v1";

/// What the issuer reveals about one committed value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disclosure {
    pub name: String,
    pub value: String,
    /// 32 random bytes, hex. Without them a guessable value could be found by
    /// trying candidates against the commitment.
    pub salt: String,
}

impl Disclosure {
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>, salt: [u8; 32]) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            salt: hex::encode(salt),
        }
    }

    /// The hex hash that goes into the event.
    #[must_use]
    pub fn commitment(&self) -> String {
        let mut hasher = Sha256::new();
        for field in [
            COMMITMENT_DOMAIN,
            self.name.as_bytes(),
            self.value.as_bytes(),
            self.salt.as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hex::encode(hasher.finalize())
    }
}

impl SupplyChainEvent {
    /// Checks that the signed event committed to exactly this name and value.
    /// Whether the issuer is trusted is a separate question.
    pub fn verify_disclosure(&self, disclosure: &Disclosure) -> Result<(), VerificationError> {
        self.verify_signature()?;
        match self.commitments.get(&disclosure.name) {
            Some(commitment) if *commitment == disclosure.commitment() => Ok(()),
            _ => Err(VerificationError::CommitmentMismatch),
        }
    }
}
