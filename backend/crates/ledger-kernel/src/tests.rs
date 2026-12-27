use ed25519_dalek::SigningKey;

use crate::{
    BatchStatus, Disclosure, EventDraft, GENESIS_HASH, IssuerRegistry, SupplyChainBatch,
    SupplyChainEvent, VerificationError,
};

const MIN: u64 = 20;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn issuers() -> IssuerRegistry {
    let mut issuers = IssuerRegistry::new();
    issuers.trust(&key().verifying_key());
    issuers
}

fn batch() -> SupplyChainBatch {
    SupplyChainBatch::new("B-1", "Testprodukt", "Test", 10_000)
}

fn draft(batch: &SupplyChainBatch) -> EventDraft {
    EventDraft {
        batch_id: batch.id.clone(),
        step_index: u32::try_from(batch.events.len()).unwrap(),
        step_name: "Transport".into(),
        location: "Linz".into(),
        previous_hash: batch.head_hash().into(),
        timestamp_utc: 1_000,
        co2_emissions_kg: 100,
        true_cost_cents: 2_000,
        sensor_source: "IOT:T-1".into(),
        mass_kg: None,
        distance_km: None,
        energy_kwh: None,
        commitments: std::collections::BTreeMap::new(),
    }
}

/// Appends and asserts that the batch rejected, halted and stored nothing.
fn assert_rejected(
    batch: &mut SupplyChainBatch,
    event: SupplyChainEvent,
    expected: &VerificationError,
) {
    let before = batch.clone();
    assert_eq!(
        batch.append_event(event, MIN, &issuers()).as_ref(),
        Err(expected)
    );
    assert_eq!(
        batch.status,
        BatchStatus::Halted {
            reason: expected.to_string()
        }
    );
    assert_eq!(batch.events, before.events);
    assert_eq!(batch.total_co2_kg, before.total_co2_kg);
    assert_eq!(batch.total_true_cost_cents, before.total_true_cost_cents);
}

#[test]
fn genesis_hash_is_64_zeros() {
    assert_eq!(GENESIS_HASH, "0".repeat(64));
}

#[test]
fn appends_chain_and_sums_totals() {
    let mut batch = batch();
    for _ in 0..3 {
        let event = draft(&batch).sign(&key());
        batch.append_event(event, MIN, &issuers()).unwrap();
    }
    assert_eq!(batch.status, BatchStatus::Verified);
    assert_eq!(batch.events.len(), 3);
    assert_eq!(batch.events[1].previous_hash, batch.events[0].event_hash);
    assert_eq!(batch.total_co2_kg, 300);
    assert_eq!(batch.total_true_cost_cents, 6_000);
}

#[test]
fn hashing_and_signing_are_deterministic() {
    let first = draft(&batch()).sign(&key());
    let second = draft(&batch()).sign(&key());
    assert_eq!(first, second);
    assert_eq!(first.compute_hash(), first.event_hash);
}

#[test]
fn every_hashed_field_changes_the_hash() {
    let original = draft(&batch()).sign(&key());
    let mutations: [fn(&mut SupplyChainEvent); 14] = [
        |e| e.batch_id.push('x'),
        |e| e.step_index += 1,
        |e| e.step_name.push('x'),
        |e| e.location.push('x'),
        |e| e.previous_hash.push('x'),
        |e| e.timestamp_utc += 1,
        |e| e.co2_emissions_kg += 1,
        |e| e.true_cost_cents += 1,
        |e| e.sensor_source.push('x'),
        |e| e.mass_kg = Some(0),
        |e| e.distance_km = Some(0),
        |e| e.energy_kwh = Some(0),
        |e| {
            e.commitments.insert("x".into(), "y".into());
        },
        |e| e.issuer_pubkey.push('x'),
    ];
    for mutate in mutations {
        let mut event = original.clone();
        mutate(&mut event);
        assert_ne!(event.compute_hash(), original.event_hash);
    }
}

#[test]
fn field_boundaries_are_unambiguous() {
    let mut left = draft(&batch()).sign(&key());
    let mut right = left.clone();
    left.step_name = "ab".into();
    left.location = "c".into();
    right.step_name = "a".into();
    right.location = "bc".into();
    assert_ne!(left.compute_hash(), right.compute_hash());
}

#[test]
fn rejects_wrong_previous_hash() {
    let mut batch = batch();
    let mut bad = draft(&batch);
    bad.previous_hash = "1".repeat(64);
    assert_rejected(
        &mut batch,
        bad.sign(&key()),
        &VerificationError::BrokenChainHash,
    );
}

#[test]
fn rejects_foreign_batch_and_wrong_step_index() {
    let mut first = batch();
    let mut foreign = draft(&first);
    foreign.batch_id = "B-2".into();
    assert_rejected(
        &mut first,
        foreign.sign(&key()),
        &VerificationError::BatchIdMismatch {
            expected: "B-1".into(),
            found: "B-2".into(),
        },
    );

    let mut second = batch();
    let mut skipped = draft(&second);
    skipped.step_index = 3;
    assert_rejected(
        &mut second,
        skipped.sign(&key()),
        &VerificationError::StepIndexMismatch {
            expected: 0,
            found: 3,
        },
    );
}

#[test]
fn rejects_tampered_content() {
    let mut batch = batch();
    let mut event = draft(&batch).sign(&key());
    event.co2_emissions_kg = 1;
    assert_rejected(&mut batch, event, &VerificationError::EventHashMismatch);
}

#[test]
fn rejects_rehashed_content_with_old_signature() {
    let mut batch = batch();
    let mut event = draft(&batch).sign(&key());
    event.co2_emissions_kg = 1;
    event.event_hash = event.compute_hash();
    assert_rejected(&mut batch, event, &VerificationError::InvalidSignature);
}

#[test]
fn rejects_malformed_key_and_signature() {
    let mut first = batch();
    let mut bad_key = draft(&first).sign(&key());
    bad_key.issuer_pubkey = "zz".into();
    bad_key.event_hash = bad_key.compute_hash();
    assert_rejected(&mut first, bad_key, &VerificationError::InvalidPublicKey);

    let mut second = batch();
    let mut bad_signature = draft(&second).sign(&key());
    bad_signature.signature = "ab".into();
    assert_rejected(
        &mut second,
        bad_signature,
        &VerificationError::MalformedSignature,
    );
}

#[test]
fn true_cost_boundary() {
    let mut exact = batch();
    let event = draft(&exact).sign(&key());
    exact.append_event(event, MIN, &issuers()).unwrap();

    let mut short = batch();
    let mut low = draft(&short);
    low.true_cost_cents = 1_999;
    assert_rejected(
        &mut short,
        low.sign(&key()),
        &VerificationError::InsufficientTrueCost {
            required_cents: 2_000,
            actual_cents: 1_999,
        },
    );
}

#[test]
fn overflow_is_rejected_not_wrapped() {
    let mut batch = batch();
    let mut huge = draft(&batch);
    huge.co2_emissions_kg = u64::MAX;
    huge.true_cost_cents = u64::MAX;
    assert_rejected(
        &mut batch,
        huge.sign(&key()),
        &VerificationError::ArithmeticOverflow,
    );
}

#[test]
fn halted_batch_accepts_nothing_and_keeps_first_reason() {
    let mut batch = batch();
    batch.halt("erster Grund");
    batch.halt("zweiter Grund");
    let event = draft(&batch).sign(&key());
    assert_eq!(
        batch.append_event(event, MIN, &issuers()),
        Err(VerificationError::BatchHalted {
            reason: "erster Grund".into()
        })
    );
    assert_eq!(batch.events, []);
}

#[test]
fn status_serializes_with_state_tag() {
    assert_eq!(
        serde_json::to_value(BatchStatus::Verified).unwrap(),
        serde_json::json!({ "state": "Verified" })
    );
    assert_eq!(
        serde_json::to_value(BatchStatus::Halted { reason: "x".into() }).unwrap(),
        serde_json::json!({ "state": "Halted", "reason": "x" })
    );
}

#[test]
fn rejects_validly_signed_event_of_unknown_issuer() {
    let mut batch = batch();
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let event = draft(&batch).sign(&stranger);
    event.verify_signature().unwrap();
    assert_rejected(&mut batch, event, &VerificationError::UntrustedIssuer);
}

#[test]
fn empty_registry_trusts_nobody() {
    let mut batch = batch();
    let event = draft(&batch).sign(&key());
    assert_eq!(
        batch.append_event(event, MIN, &IssuerRegistry::new()),
        Err(VerificationError::UntrustedIssuer)
    );
    assert_eq!(batch.events, []);
}

#[test]
fn several_issuers_can_share_a_chain() {
    let second = SigningKey::from_bytes(&[9; 32]);
    let mut issuers = issuers();
    issuers.trust(&second.verifying_key());

    let mut batch = batch();
    for signer in [key(), second] {
        let event = draft(&batch).sign(&signer);
        batch.append_event(event, MIN, &issuers).unwrap();
    }
    assert_eq!(batch.events.len(), 2);
}

/// The True-Cost rule at the edges of the value range.
#[test]
fn true_cost_rule_at_the_extremes() {
    use crate::rules::check_true_cost;

    assert_eq!(check_true_cost(u64::MAX, u64::MAX, 1), Ok(()));
    assert_eq!(check_true_cost(u64::MAX, 0, 0), Ok(()));
    assert_eq!(
        check_true_cost(u64::MAX, u64::MAX, 2),
        Err(VerificationError::ArithmeticOverflow)
    );
}

#[test]
fn totals_saturate_instead_of_wrapping() {
    let mut batch = batch();
    batch.total_co2_kg = u64::MAX - 1;
    batch.total_true_cost_cents = u64::MAX;
    let event = draft(&batch).sign(&key());
    batch.append_event(event, MIN, &issuers()).unwrap();
    assert_eq!(batch.total_co2_kg, u64::MAX);
    assert_eq!(batch.total_true_cost_cents, u64::MAX);
}

#[test]
fn optional_measurements_are_signed_and_cannot_be_swapped() {
    let batch = batch();
    let mut with_mass = draft(&batch);
    with_mass.mass_kg = Some(7);
    let event = with_mass.sign(&key());
    event.verify_signature().unwrap();

    let mut moved = event.clone();
    moved.distance_km = moved.mass_kg.take();
    assert_eq!(
        moved.verify_signature(),
        Err(VerificationError::EventHashMismatch)
    );

    // Without the values the wire format is unchanged.
    let json = serde_json::to_value(draft(&batch).sign(&key())).unwrap();
    assert!(json.get("mass_kg").is_none() && json.get("distance_km").is_none());
}

#[test]
fn disclosure_proves_one_committed_value_and_nothing_else() {
    let price = Disclosure::new("supplier_price", "4200", [1; 32]);
    let supplier = Disclosure::new("supplier", "Muster AG", [2; 32]);
    let mut committed = draft(&batch());
    for secret in [&price, &supplier] {
        committed
            .commitments
            .insert(secret.name.clone(), secret.commitment());
    }
    let event = committed.sign(&key());

    event.verify_disclosure(&price).unwrap();
    // The event itself does not contain the values.
    let json = serde_json::to_string(&event).unwrap();
    assert!(!json.contains("4200") && !json.contains("Muster AG"));

    for wrong in [
        Disclosure::new("supplier_price", "4201", [1; 32]),
        Disclosure::new("supplier_price", "4200", [3; 32]),
        Disclosure::new("supplier", "4200", [1; 32]),
        Disclosure::new("unknown", "4200", [1; 32]),
    ] {
        assert_eq!(
            event.verify_disclosure(&wrong),
            Err(VerificationError::CommitmentMismatch)
        );
    }

    // A swapped commitment breaks the signature.
    let mut forged = event.clone();
    let other = Disclosure::new("supplier_price", "1", [1; 32]);
    forged
        .commitments
        .insert(other.name.clone(), other.commitment());
    assert_eq!(
        forged.verify_disclosure(&other),
        Err(VerificationError::EventHashMismatch)
    );
}
