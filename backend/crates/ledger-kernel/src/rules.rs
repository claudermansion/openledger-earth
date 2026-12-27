//! The pure governance rules. `SupplyChainBatch` uses exactly these functions,
//! and `proofs.rs` verifies them with Kani.

use crate::{BatchStatus, VerificationError};

/// An event has to carry the hash of the current chain head.
pub(crate) fn check_chain_link<T: PartialEq + ?Sized>(
    expected_prev_hash: &T,
    actual_prev_hash: &T,
) -> Result<(), VerificationError> {
    if expected_prev_hash == actual_prev_hash {
        Ok(())
    } else {
        Err(VerificationError::BrokenChainHash)
    }
}

/// True Cost has to cover `co2_emissions_kg * min_cost_per_kg_cents`.
/// A requirement that does not fit into `u64` is rejected.
pub(crate) fn check_true_cost(
    co2_emissions_kg: u64,
    true_cost_cents: u64,
    min_cost_per_kg_cents: u64,
) -> Result<(), VerificationError> {
    let required_cents = co2_emissions_kg
        .checked_mul(min_cost_per_kg_cents)
        .ok_or(VerificationError::ArithmeticOverflow)?;
    if true_cost_cents < required_cents {
        return Err(VerificationError::InsufficientTrueCost {
            required_cents,
            actual_cents: true_cost_cents,
        });
    }
    Ok(())
}

/// The order in which an event has to earn its place: chain link, hash and
/// signature, issuer trust, price. Later checks run only if the earlier ones pass.
pub(crate) fn admit(
    link: Result<(), VerificationError>,
    signature: impl FnOnce() -> Result<(), VerificationError>,
    issuer_trusted: impl FnOnce() -> bool,
    price: impl FnOnce() -> Result<(), VerificationError>,
) -> Result<(), VerificationError> {
    link?;
    signature()?;
    if !issuer_trusted() {
        return Err(VerificationError::UntrustedIssuer);
    }
    price()
}

/// The only way an entry reaches a batch log. Entries are appended at the end
/// or not at all, a rejection halts, and a halted log never changes again.
pub(crate) fn apply<T>(
    status: &mut BatchStatus,
    log: &mut Vec<T>,
    verdict: Result<T, VerificationError>,
) -> Result<(), VerificationError> {
    if let BatchStatus::Halted { reason } = status {
        return Err(VerificationError::BatchHalted {
            reason: reason.clone(),
        });
    }
    match verdict {
        Ok(entry) => {
            log.push(entry);
            Ok(())
        }
        Err(error) => {
            *status = BatchStatus::Halted {
                reason: halt_reason(&error),
            };
            Err(error)
        }
    }
}

#[cfg(not(kani))]
fn halt_reason(error: &VerificationError) -> String {
    error.to_string()
}

/// Text formatting is intractable for Kani; no proof depends on the wording.
#[cfg(kani)]
fn halt_reason(_: &VerificationError) -> String {
    String::new()
}

/// Adds one event to a batch total. Stops at `u64::MAX` instead of wrapping.
pub(crate) fn accumulate(total: u64, value: u64) -> u64 {
    total.saturating_add(value)
}
