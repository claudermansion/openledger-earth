use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::VerificationError;

/// `previous_hash` of the first event of every batch (64 zeros).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Domain separation tag; bump it whenever the hash encoding changes.
const HASH_DOMAIN: &[u8] = b"openledger-earth/event/v1";

/// A signed step in a supply chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainEvent {
    pub batch_id: String,
    pub step_index: u32,
    pub step_name: String,
    pub location: String,
    pub previous_hash: String,
    pub event_hash: String,
    pub timestamp_utc: u64,
    pub co2_emissions_kg: u64,
    pub true_cost_cents: u64,
    pub sensor_source: String,
    /// Mass of the goods. Signed if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mass_kg: Option<u64>,
    /// Length of a transport leg. Signed if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_km: Option<u64>,
    /// Electricity used by the step. Signed if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub energy_kwh: Option<u64>,
    /// Name and salted hash of values the issuer keeps to itself, see
    /// `Disclosure`. Signed if present.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub commitments: BTreeMap<String, String>,
    pub issuer_pubkey: String,
    pub signature: String,
}

/// The content of an event before it is hashed and signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDraft {
    pub batch_id: String,
    pub step_index: u32,
    pub step_name: String,
    pub location: String,
    pub previous_hash: String,
    pub timestamp_utc: u64,
    pub co2_emissions_kg: u64,
    pub true_cost_cents: u64,
    pub sensor_source: String,
    pub mass_kg: Option<u64>,
    pub distance_km: Option<u64>,
    pub energy_kwh: Option<u64>,
    pub commitments: BTreeMap<String, String>,
}

impl EventDraft {
    /// Hashes the draft and signs the hash with `key`.
    #[must_use]
    pub fn sign(self, key: &SigningKey) -> SupplyChainEvent {
        let mut event = SupplyChainEvent {
            batch_id: self.batch_id,
            step_index: self.step_index,
            step_name: self.step_name,
            location: self.location,
            previous_hash: self.previous_hash,
            event_hash: String::new(),
            timestamp_utc: self.timestamp_utc,
            co2_emissions_kg: self.co2_emissions_kg,
            true_cost_cents: self.true_cost_cents,
            sensor_source: self.sensor_source,
            mass_kg: self.mass_kg,
            distance_km: self.distance_km,
            energy_kwh: self.energy_kwh,
            commitments: self.commitments,
            issuer_pubkey: hex::encode(key.verifying_key().to_bytes()),
            signature: String::new(),
        };
        let digest = event.digest();
        event.event_hash = hex::encode(digest);
        event.signature = hex::encode(key.sign(&digest).to_bytes());
        event
    }
}

impl SupplyChainEvent {
    /// SHA-256 over all fields except `event_hash` and `signature`.
    #[must_use]
    pub fn compute_hash(&self) -> String {
        hex::encode(self.digest())
    }

    fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        // Strings are length-prefixed so that field boundaries are unambiguous.
        let mut field = |bytes: &[u8]| {
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        };
        field(HASH_DOMAIN);
        field(self.batch_id.as_bytes());
        field(&self.step_index.to_be_bytes());
        field(self.step_name.as_bytes());
        field(self.location.as_bytes());
        field(self.previous_hash.as_bytes());
        field(&self.timestamp_utc.to_be_bytes());
        field(&self.co2_emissions_kg.to_be_bytes());
        field(&self.true_cost_cents.to_be_bytes());
        field(self.sensor_source.as_bytes());
        field(self.issuer_pubkey.as_bytes());
        // Absent values are not hashed, so older events keep their hash. The
        // name in front keeps the two apart.
        for (name, value) in [
            ("mass_kg", self.mass_kg),
            ("distance_km", self.distance_km),
            ("energy_kwh", self.energy_kwh),
        ] {
            if let Some(value) = value {
                field(name.as_bytes());
                field(&value.to_be_bytes());
            }
        }
        // The tag per entry keeps names apart from the fields above.
        for (name, commitment) in &self.commitments {
            field(b"commitment");
            field(name.as_bytes());
            field(commitment.as_bytes());
        }
        hasher.finalize().into()
    }

    /// Checks that `event_hash` matches the content and that `signature`
    /// is a valid Ed25519 signature of that hash by `issuer_pubkey`.
    ///
    /// This proves integrity and authorship by the key named in the event,
    /// not that the key belongs to a trusted issuer (see `IssuerRegistry`).
    pub fn verify_signature(&self) -> Result<(), VerificationError> {
        let digest = self.digest();
        if self.event_hash != hex::encode(digest) {
            return Err(VerificationError::EventHashMismatch);
        }

        let mut key_bytes = [0_u8; 32];
        hex::decode_to_slice(&self.issuer_pubkey, &mut key_bytes)
            .map_err(|_| VerificationError::InvalidPublicKey)?;
        let key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| VerificationError::InvalidPublicKey)?;

        let mut signature_bytes = [0_u8; 64];
        hex::decode_to_slice(&self.signature, &mut signature_bytes)
            .map_err(|_| VerificationError::MalformedSignature)?;

        key.verify_strict(&digest, &Signature::from_bytes(&signature_bytes))
            .map_err(|_| VerificationError::InvalidSignature)
    }
}
