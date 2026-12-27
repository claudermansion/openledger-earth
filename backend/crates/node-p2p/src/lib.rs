//! In-memory node state and signed demo data.
//! No peer-to-peer networking is implemented yet.
#![forbid(unsafe_code)]

mod demo;
mod state;

pub use state::{LedgerState, MIN_COST_PER_KG_CENTS, SharedLedger, StateError};
