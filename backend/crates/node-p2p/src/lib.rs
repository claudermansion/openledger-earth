//! Persistent node state and signed demo data.
//! Nodes exchange signed snapshots; the transport lives in the API gateway.
#![forbid(unsafe_code)]

mod demo;
mod state;
mod store;

pub use state::{
    BatchSnapshot, LedgerState, MIN_COST_PER_KG_CENTS, SharedLedger, Snapshot, StateError,
    SyncReport,
};
