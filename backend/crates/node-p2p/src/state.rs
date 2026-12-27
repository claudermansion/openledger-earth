use std::sync::Arc;

use ai_guardian::{CheckType, GuardianLogEntry, GuardianVerifier, LogStatus};
use ed25519_dalek::SigningKey;
use ledger_kernel::{BatchStatus, EventDraft, IssuerRegistry, SupplyChainBatch, SupplyChainEvent};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::demo;

/// Every kilogram of CO2 has to be covered by at least this much True Cost.
pub const MIN_COST_PER_KG_CENTS: u64 = 20;

pub type SharedLedger = Arc<RwLock<LedgerState>>;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StateError {
    #[error("Charge {0} nicht gefunden")]
    BatchNotFound(String),
    #[error("Charge {0} ist bereits angehalten")]
    BatchAlreadyHalted(String),
}

#[derive(Debug)]
pub struct LedgerState {
    batches: Vec<SupplyChainBatch>,
    /// Oldest first.
    logs: Vec<GuardianLogEntry>,
    guardian: GuardianVerifier,
    issuers: IssuerRegistry,
    key: SigningKey,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}

impl LedgerState {
    /// The signed initial state. Deterministic: every call yields the same data.
    #[must_use]
    pub fn new() -> Self {
        let key = demo::signing_key();
        // The demo key is the only admitted issuer.
        let mut issuers = IssuerRegistry::new();
        issuers.trust(&key.verifying_key());
        let mut state = Self {
            batches: Vec::new(),
            logs: Vec::new(),
            guardian: GuardianVerifier::default(),
            issuers,
            key,
        };
        demo::seed(&mut state);
        state
    }

    #[must_use]
    pub fn shared() -> SharedLedger {
        Arc::new(RwLock::new(Self::new()))
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    #[must_use]
    pub fn batches(&self) -> &[SupplyChainBatch] {
        &self.batches
    }

    #[must_use]
    pub fn batch(&self, id: &str) -> Option<&SupplyChainBatch> {
        self.batches.iter().find(|batch| batch.id == id)
    }

    #[must_use]
    pub fn logs_newest_first(&self) -> Vec<GuardianLogEntry> {
        self.logs.iter().rev().cloned().collect()
    }

    /// Submits a validly signed but implausible transport step: 4,500 kg CO2
    /// with far too little True-Cost coverage. Returns the rejected event.
    pub fn simulate_anomaly(
        &mut self,
        batch_id: &str,
        now_utc: u64,
    ) -> Result<SupplyChainEvent, StateError> {
        let index = self.index_of(batch_id)?;
        let batch = &self.batches[index];
        if batch.status != BatchStatus::Verified {
            return Err(StateError::BatchAlreadyHalted(batch_id.to_owned()));
        }
        let last_timestamp = batch.events.last().map_or(0, |event| event.timestamp_utc);
        let event = EventDraft {
            batch_id: batch.id.clone(),
            step_index: u32::try_from(batch.events.len()).unwrap_or(u32::MAX),
            step_name: "Manipulierter LKW-Transport".into(),
            location: "A1 Westautobahn (nicht deklarierte Route)".into(),
            previous_hash: batch.head_hash().to_owned(),
            timestamp_utc: now_utc.max(last_timestamp),
            co2_emissions_kg: 4_500,
            true_cost_cents: 1_500,
            sensor_source: "TELEMATICS:UNKNOWN-TRUCK".into(),
        }
        .sign(&self.key);

        self.submit(index, event.clone());
        Ok(event)
    }

    fn index_of(&self, batch_id: &str) -> Result<usize, StateError> {
        self.batches
            .iter()
            .position(|batch| batch.id == batch_id)
            .ok_or_else(|| StateError::BatchNotFound(batch_id.to_owned()))
    }

    pub(crate) fn add_batch(&mut self, batch: SupplyChainBatch) -> usize {
        self.batches.push(batch);
        self.batches.len() - 1
    }

    pub(crate) fn batch_at(&self, index: usize) -> &SupplyChainBatch {
        &self.batches[index]
    }

    pub(crate) fn key(&self) -> &SigningKey {
        &self.key
    }

    /// Runs guardian and kernel checks. The event is only stored if both pass,
    /// otherwise the batch is halted. Writes exactly one log entry.
    pub(crate) fn submit(&mut self, index: usize, event: SupplyChainEvent) {
        let batch = &mut self.batches[index];
        let findings = self.guardian.inspect(batch.events.last(), &event);
        let timestamp_utc = event.timestamp_utc;
        let step_name = event.step_name.clone();

        // Dry run on a copy, so that the log can name every violation.
        let mut candidate = batch.clone();
        let kernel_error = candidate
            .append_event(event, MIN_COST_PER_KG_CENTS, &self.issuers)
            .err();

        let (check_type, status, confidence_percent, message) = if findings.is_empty()
            && kernel_error.is_none()
        {
            *batch = candidate;
            (
                CheckType::StepVerification,
                LogStatus::Verified,
                100,
                format!("{step_name}: Signatur, Hash-Kette, True Cost und Plausibilität geprüft"),
            )
        } else {
            let check_type = findings
                .first()
                .map_or(CheckType::LedgerIntegrity, |finding| finding.check_type);
            // A kernel rejection is certain; otherwise the weakest heuristic counts.
            let confidence = match (
                &kernel_error,
                findings.iter().map(|f| f.confidence_percent).max(),
            ) {
                (None, Some(highest)) => highest,
                _ => 100,
            };
            let reasons: Vec<String> = findings
                .into_iter()
                .map(|finding| finding.message)
                .chain(kernel_error.map(|error| error.to_string()))
                .collect();
            let reasons = reasons.join("; ");
            batch.halt(reasons.clone());
            (
                check_type,
                LogStatus::Alert,
                confidence,
                format!("{step_name}: {reasons}"),
            )
        };

        self.logs.push(GuardianLogEntry {
            id: self.logs.len() as u64 + 1,
            timestamp_utc,
            batch_id: self.batches[index].id.clone(),
            check_type,
            message,
            confidence_percent,
            status,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMBER: &str = "AT-TIMBER-2026-01";
    const STEEL: &str = "AT-STEEL-2026-02";

    #[test]
    fn seed_has_two_verified_batches_with_four_signed_steps() {
        let state = LedgerState::new();
        let ids: Vec<&str> = state.batches().iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids, [TIMBER, STEEL]);
        for batch in state.batches() {
            assert_eq!(batch.status, BatchStatus::Verified);
            assert_eq!(batch.events.len(), 4);
            // Replaying into an empty batch re-verifies the whole chain.
            let mut replay = SupplyChainBatch::new(&batch.id, "", "", 0);
            for event in &batch.events {
                replay
                    .append_event(event.clone(), MIN_COST_PER_KG_CENTS, &state.issuers)
                    .unwrap();
            }
        }
        assert_eq!(state.logs_newest_first().len(), 8);
        assert!(
            state
                .logs_newest_first()
                .iter()
                .all(|log| log.status == LogStatus::Verified)
        );
    }

    #[test]
    fn seed_is_deterministic() {
        assert_eq!(LedgerState::new().batches(), LedgerState::new().batches());
    }

    #[test]
    fn anomaly_halts_only_the_target_and_logs_one_alert() {
        let mut state = LedgerState::new();
        let before = state.batch(STEEL).unwrap().clone();
        let rejected = state.simulate_anomaly(STEEL, 1_800_000_000).unwrap();

        rejected.verify_signature().unwrap();
        let after = state.batch(STEEL).unwrap();
        assert!(matches!(after.status, BatchStatus::Halted { .. }));
        assert_eq!(after.events, before.events);
        assert_eq!(after.total_co2_kg, before.total_co2_kg);
        assert_eq!(state.batch(TIMBER).unwrap().status, BatchStatus::Verified);

        let logs = state.logs_newest_first();
        assert_eq!(logs.len(), 9);
        assert_eq!(logs[0].id, 9);
        assert_eq!(logs[0].status, LogStatus::Alert);
        assert_eq!(logs[0].check_type, CheckType::Co2Limit);
        assert!(logs[0].message.contains("True-Cost"));
    }

    #[test]
    fn repeated_or_unknown_anomaly_is_an_error_without_log() {
        let mut state = LedgerState::new();
        state.simulate_anomaly(TIMBER, 0).unwrap();
        assert_eq!(
            state.simulate_anomaly(TIMBER, 0),
            Err(StateError::BatchAlreadyHalted(TIMBER.into()))
        );
        assert_eq!(
            state.simulate_anomaly("NOPE", 0),
            Err(StateError::BatchNotFound("NOPE".into()))
        );
        assert_eq!(state.logs_newest_first().len(), 9);
    }

    #[test]
    fn reset_restores_the_initial_state() {
        let mut state = LedgerState::new();
        state.simulate_anomaly(TIMBER, 0).unwrap();
        state.reset();
        let fresh = LedgerState::new();
        assert_eq!(state.batches(), fresh.batches());
        assert_eq!(state.logs_newest_first(), fresh.logs_newest_first());
    }

    #[test]
    fn unknown_issuer_halts_the_batch_and_is_logged() {
        let mut state = LedgerState::new();
        let batch = state.batch(TIMBER).unwrap().clone();
        let event = EventDraft {
            batch_id: batch.id.clone(),
            step_index: 4,
            step_name: "Fremdeintrag".into(),
            location: "Wien".into(),
            previous_hash: batch.head_hash().to_owned(),
            timestamp_utc: 1_800_000_000,
            co2_emissions_kg: 10,
            true_cost_cents: 1_000,
            sensor_source: "IOT:X-1".into(),
        }
        .sign(&SigningKey::from_bytes(&[9; 32]));

        state.submit(0, event);

        let after = state.batch(TIMBER).unwrap();
        assert!(matches!(after.status, BatchStatus::Halted { .. }));
        assert_eq!(after.events, batch.events);
        let log = &state.logs_newest_first()[0];
        assert_eq!(log.status, LogStatus::Alert);
        assert_eq!(log.check_type, CheckType::LedgerIntegrity);
        assert!(log.message.contains("nicht zugelassen"));
    }
}
