//! Pure domain logic of the `OpenLedger` Earth ledger. No I/O, no network.
#![forbid(unsafe_code)]

mod batch;
mod error;
mod event;
#[cfg(kani)]
mod proofs;
mod registry;
mod rules;

pub use batch::{BatchStatus, SupplyChainBatch};
pub use error::VerificationError;
pub use event::{EventDraft, GENESIS_HASH, SupplyChainEvent};

pub use registry::IssuerRegistry;

#[cfg(test)]
mod tests;
