//! Kani proof harnesses. Only compiled by `cargo kani`.
//! See `backend/specs/FORMAL_VERIFICATION.md`.

use crate::rules::{accumulate, admit, apply, check_chain_link, check_true_cost};
use crate::{BatchStatus, VerificationError};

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

/// Number of attempts in the append-only proof.
const ATTEMPTS: usize = 3;

/// Whatever is offered: earlier entries stay, at most the offered entry is added
/// at the end, and after the first rejection nothing changes any more.
#[kani::proof]
#[kani::unwind(8)]
fn proof_log_is_append_only_and_halt_is_final() {
    let mut status = BatchStatus::Verified;
    let mut log: Vec<u8> = Vec::with_capacity(ATTEMPTS);
    let mut expected = [0_u8; ATTEMPTS];
    let mut accepted = 0;
    let mut rejected = false;

    for _ in 0..ATTEMPTS {
        let entry = kani::any::<u8>();
        let valid = kani::any::<bool>();
        let verdict = if valid {
            Ok(entry)
        } else {
            Err(VerificationError::InvalidSignature)
        };

        let result = apply(&mut status, &mut log, verdict);

        if valid && !rejected {
            assert!(result.is_ok());
            expected[accepted] = entry;
            accepted += 1;
        } else {
            assert!(result.is_err());
            rejected = true;
        }

        assert!(log.len() == accepted);
        let mut index = 0;
        while index < accepted {
            assert!(log[index] == expected[index]);
            index += 1;
        }
        assert!(matches!(status, BatchStatus::Verified) != rejected);
    }
}

/// An event is admitted only with an intact chain link, a valid signature, a
/// trusted issuer and a covering price. The outcome of the cryptography is
/// symbolic: this proves the gate, not Ed25519.
#[kani::proof]
fn proof_only_authentic_events_are_admitted() {
    let link_ok = kani::any::<bool>();
    let signature_ok = kani::any::<bool>();
    let trusted = kani::any::<bool>();
    let price_ok = kani::any::<bool>();
    let mut trust_asked = false;
    let mut price_asked = false;

    let result = admit(
        if link_ok {
            Ok(())
        } else {
            Err(VerificationError::BrokenChainHash)
        },
        || {
            if signature_ok {
                Ok(())
            } else {
                Err(VerificationError::InvalidSignature)
            }
        },
        || {
            trust_asked = true;
            trusted
        },
        || {
            price_asked = true;
            if price_ok {
                Ok(())
            } else {
                Err(VerificationError::ArithmeticOverflow)
            }
        },
    );

    assert!(result.is_ok() == (link_ok && signature_ok && trusted && price_ok));
    // Nothing an unauthentic event claims about itself is evaluated.
    assert!(trust_asked == (link_ok && signature_ok));
    assert!(price_asked == (link_ok && signature_ok && trusted));
}
