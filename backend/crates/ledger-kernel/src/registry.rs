use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;

/// The issuer keys whose events a batch accepts.
///
/// An empty registry trusts nobody.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssuerRegistry {
    keys: BTreeSet<[u8; 32]>,
}

impl IssuerRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Admits `key` as an issuer.
    pub fn trust(&mut self, key: &VerifyingKey) {
        self.keys.insert(key.to_bytes());
    }

    /// Withdraws the admission of `key`.
    pub fn revoke(&mut self, key: &VerifyingKey) {
        self.keys.remove(&key.to_bytes());
    }

    /// Whether the hex encoded public key belongs to an admitted issuer.
    #[must_use]
    pub fn is_trusted(&self, pubkey_hex: &str) -> bool {
        let mut bytes = [0_u8; 32];
        hex::decode_to_slice(pubkey_hex, &mut bytes).is_ok() && self.keys.contains(&bytes)
    }
}
