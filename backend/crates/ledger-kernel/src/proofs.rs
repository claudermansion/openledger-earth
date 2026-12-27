//! Kani proof harnesses. Only compiled by `cargo kani`.
//! See `backend/specs/FORMAL_VERIFICATION.md`.

use crate::VerificationError;
use crate::rules::{accumulate, check_chain_link, check_true_cost};

/// Number of events in the accumulation proof.
const EVENTS: usize = 4;

/// Accepted events are never underpriced, measured in exact `u128` arithmetic,
/// and the check never panics.
#[kani::proof]
fn proof_true_cost_governance_never_underprices() {
    let co2_emissions_kg = kani::any::<u64>();
    let true_cost_cents = kani::any::<u64>();
    let min_cost_per_kg_cents = kani::any::<u64>();

    let result = check_true_cost(co2_emissions_kg, true_cost_cents, min_cost_per_kg_cents);

    // Cannot overflow: (2^64 - 1)^2 < 2^128.
    let required = u128::from(co2_emissions_kg) * u128::from(min_cost_per_kg_cents);
    if result.is_ok() {
        assert!(u128::from(true_cost_cents) >= required);
    }
    if u128::from(true_cost_cents) < required {
        assert!(result.is_err());
    }
}

/// Any two different 32 byte hashes break the chain.
#[kani::proof]
#[kani::unwind(33)]
fn proof_chain_hash_tamper_resistance() {
    let expected_prev_hash = kani::any::<[u8; 32]>();
    let actual_prev_hash = kani::any::<[u8; 32]>();
    kani::assume(expected_prev_hash != actual_prev_hash);

    assert!(matches!(
        check_chain_link(&expected_prev_hash, &actual_prev_hash),
        Err(VerificationError::BrokenChainHash)
    ));
}

/// Totals over several events never panic or wrap: they equal the exact sum,
/// capped at `u64::MAX`, and never decrease.
#[kani::proof]
#[kani::unwind(5)]
fn proof_batch_total_accumulation_safe() {
    let mut total_co2_kg = 0_u64;
    let mut total_true_cost_cents = 0_u64;
    let mut exact_co2 = 0_u128;
    let mut exact_cost = 0_u128;

    for _ in 0..EVENTS {
        let co2 = kani::any::<u64>();
        let cost = kani::any::<u64>();
        let previous = (total_co2_kg, total_true_cost_cents);

        total_co2_kg = accumulate(total_co2_kg, co2);
        total_true_cost_cents = accumulate(total_true_cost_cents, cost);
        exact_co2 += u128::from(co2);
        exact_cost += u128::from(cost);

        assert!(total_co2_kg >= previous.0);
        assert!(total_true_cost_cents >= previous.1);
    }

    let cap = u128::from(u64::MAX);
    assert!(u128::from(total_co2_kg) == exact_co2.min(cap));
    assert!(u128::from(total_true_cost_cents) == exact_cost.min(cap));
}
