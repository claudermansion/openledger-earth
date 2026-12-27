//! The pure governance rules. `SupplyChainBatch` uses exactly these functions,
//! and `proofs.rs` verifies them with Kani.

use crate::VerificationError;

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

/// Adds one event to a batch total. Stops at `u64::MAX` instead of wrapping.
pub(crate) fn accumulate(total: u64, value: u64) -> u64 {
    total.saturating_add(value)
}
