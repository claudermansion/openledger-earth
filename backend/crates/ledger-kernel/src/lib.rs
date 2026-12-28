//! Pure domain logic of the `OpenLedger` Earth ledger. No I/O, no network.
#![forbid(unsafe_code)]

mod batch;
mod commitment;
mod error;
mod event;
mod limits;
#[cfg(kani)]
mod proofs;
mod registry;
mod rules;

pub use batch::{BatchStatus, SupplyChainBatch};
pub use commitment::Disclosure;
pub use error::VerificationError;
pub use event::{EventDraft, GENESIS_HASH, SupplyChainEvent};
pub use limits::{MAX_COMMITMENTS, MAX_ID_BYTES, MAX_TEXT_BYTES, MAX_VALUE, is_unsafe_in_text};
pub use registry::IssuerRegistry;

#[cfg(test)]
mod tests;
