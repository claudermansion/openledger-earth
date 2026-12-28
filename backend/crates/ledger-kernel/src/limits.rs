//! Limits for events from outside. Stored chains are never measured against them
//! when they are replayed. Events taken over from a peer only have to pass
//! `check_content`: its chain may hold longer fields from before the limits.

use crate::{SupplyChainEvent, VerificationError};

/// Longest batch ID and commitment name, in bytes.
pub const MAX_ID_BYTES: usize = 64;
/// Longest free text field, in bytes. The guardian is stricter about sensors.
pub const MAX_TEXT_BYTES: usize = 200;
pub const MAX_COMMITMENTS: usize = 16;
/// Largest number an event may state. It leaves the browser room to add up 9,000
/// steps without losing precision in JSON.
pub const MAX_VALUE: u64 = 1_000_000_000_000;

/// Hashes and keys are 32 bytes, signatures 64, both as hex.
const HASH_CHARS: usize = 64;
const SIGNATURE_CHARS: usize = 128;

fn check(ok: bool, field: &'static str) -> Result<(), VerificationError> {
    if ok {
        Ok(())
    } else {
        Err(VerificationError::OutOfLimits { field })
    }
}

/// Control characters, line separators and bidirectional formatting: they can
/// break or visually reorder text in the passport and in logs.
#[must_use]
pub fn is_unsafe_in_text(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

impl SupplyChainEvent {
    /// Refuses characters that disguise text and numbers the browser cannot add
    /// up exactly.
    pub fn check_content(&self) -> Result<(), VerificationError> {
        for (field, value) in
            [
                ("batch_id", &self.batch_id),
                ("step_name", &self.step_name),
                ("location", &self.location),
                ("sensor_source", &self.sensor_source),
            ]
            .into_iter()
            .chain(self.commitments.iter().flat_map(|(name, commitment)| {
                [("commitments", name), ("commitments", commitment)]
            }))
        {
            check(!value.chars().any(is_unsafe_in_text), field)?;
        }
        for (field, value) in [
            ("timestamp_utc", Some(self.timestamp_utc)),
            ("co2_emissions_kg", Some(self.co2_emissions_kg)),
            ("true_cost_cents", Some(self.true_cost_cents)),
            ("mass_kg", self.mass_kg),
            ("distance_km", self.distance_km),
            ("energy_kwh", self.energy_kwh),
        ] {
            check(value.is_none_or(|value| value <= MAX_VALUE), field)?;
        }
        Ok(())
    }

    /// `check_content` plus the size of every field. Cheap, so it can run before
    /// any hashing.
    pub fn check_limits(&self) -> Result<(), VerificationError> {
        for (field, value, max) in [
            ("batch_id", &self.batch_id, MAX_ID_BYTES),
            ("step_name", &self.step_name, MAX_TEXT_BYTES),
            ("location", &self.location, MAX_TEXT_BYTES),
            ("sensor_source", &self.sensor_source, MAX_TEXT_BYTES),
            ("previous_hash", &self.previous_hash, HASH_CHARS),
            ("event_hash", &self.event_hash, HASH_CHARS),
            ("issuer_pubkey", &self.issuer_pubkey, HASH_CHARS),
            ("signature", &self.signature, SIGNATURE_CHARS),
        ] {
            check(value.len() <= max, field)?;
        }
        check(self.commitments.len() <= MAX_COMMITMENTS, "commitments")?;
        for (name, commitment) in &self.commitments {
            check(
                name.len() <= MAX_ID_BYTES && commitment.len() <= HASH_CHARS,
                "commitments",
            )?;
        }
        self.check_content()
    }
}
