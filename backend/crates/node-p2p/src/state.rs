use std::path::Path;
use std::sync::Arc;

use ai_guardian::{CheckType, GuardianLogEntry, GuardianVerifier, LogStatus};
use ed25519_dalek::SigningKey;
use ledger_kernel::{BatchStatus, EventDraft, IssuerRegistry, SupplyChainBatch, SupplyChainEvent};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::demo;
use crate::store::{Store, StoredLog};

/// Every kilogram of CO2 has to be covered by at least this much True Cost.
pub const MIN_COST_PER_KG_CENTS: u64 = 20;

pub type SharedLedger = Arc<RwLock<LedgerState>>;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StateError {
    #[error("Charge {0} nicht gefunden")]
    BatchNotFound(String),
    #[error("Charge {0} ist bereits angehalten")]
    BatchAlreadyHalted(String),
    #[error("Speicherfehler: {0}")]
    Storage(String),
    #[error("Gespeicherte Daten sind ungültig: {0}")]
    Corrupted(String),
}

impl From<rusqlite::Error> for StateError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<serde_json::Error> for StateError {
    fn from(error: serde_json::Error) -> Self {
        Self::Corrupted(error.to_string())
    }
}

/// What a submission changes. Computed first, persisted, then applied.
struct Outcome {
    batch: SupplyChainBatch,
    accepted: Option<SupplyChainEvent>,
    log: StoredLog,
}

#[derive(Debug)]
pub struct LedgerState {
    batches: Vec<SupplyChainBatch>,
    /// Oldest first.
    logs: Vec<StoredLog>,
    guardian: GuardianVerifier,
    issuers: IssuerRegistry,
    key: SigningKey,
    store: Store,
    epoch: i64,
}

impl LedgerState {
    /// Loads the database at `path`, or seeds it with the signed demo data.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateError> {
        Self::load(Store::open(path.as_ref())?)
    }

    /// A state that is lost when dropped, for tests and demos.
    pub fn in_memory() -> Result<Self, StateError> {
        Self::load(Store::in_memory()?)
    }

    #[must_use]
    pub fn into_shared(self) -> SharedLedger {
        Arc::new(RwLock::new(self))
    }

    fn load(store: Store) -> Result<Self, StateError> {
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
            store,
            epoch: 1,
        };
        match state.store.current_epoch()? {
            Some(epoch) => state.replay(epoch)?,
            None => state.seed_epoch(1)?,
        }
        Ok(state)
    }

    /// Rebuilds an epoch, re-verifying every stored event.
    fn replay(&mut self, epoch: i64) -> Result<(), StateError> {
        let mut batches = demo::batches();
        for event in self.store.events(epoch)? {
            let batch = batches
                .iter_mut()
                .find(|batch| batch.id == event.batch_id)
                .ok_or_else(|| StateError::Corrupted(format!("Charge {}", event.batch_id)))?;
            batch
                .append_event(event, MIN_COST_PER_KG_CENTS, &self.issuers)
                .map_err(|error| StateError::Corrupted(error.to_string()))?;
        }
        let logs = self.store.logs(epoch)?;
        for (entry, halt_reason) in &logs {
            if let Some(reason) = halt_reason
                && let Some(batch) = batches.iter_mut().find(|b| b.id == entry.batch_id)
            {
                batch.halt(reason.clone());
            }
        }
        self.batches = batches;
        self.logs = logs;
        self.epoch = epoch;
        Ok(())
    }

    /// Builds the demo data and stores it as a new epoch in one transaction.
    fn seed_epoch(&mut self, epoch: i64) -> Result<(), StateError> {
        let mut batches = demo::batches();
        let mut logs = Vec::new();
        for (index, mut draft) in demo::drafts(&batches) {
            batches[index]
                .head_hash()
                .clone_into(&mut draft.previous_hash);
            let outcome = self.evaluate(&batches[index], logs.len(), draft.sign(&self.key));
            logs.push(outcome.log);
            batches[index] = outcome.batch;
        }
        let events = batches.iter().flat_map(|batch| &batch.events);
        self.store.start_epoch(epoch, events, &logs)?;
        self.batches = batches;
        self.logs = logs;
        self.epoch = epoch;
        Ok(())
    }

    /// Starts a new epoch with the initial data. Older epochs are kept.
    pub fn reset(&mut self) -> Result<(), StateError> {
        let next = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| StateError::Corrupted("Epoche".into()))?;
        self.seed_epoch(next)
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
        self.logs
            .iter()
            .rev()
            .map(|(entry, _)| entry.clone())
            .collect()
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

        self.submit(index, event.clone())?;
        Ok(event)
    }

    fn index_of(&self, batch_id: &str) -> Result<usize, StateError> {
        self.batches
            .iter()
            .position(|batch| batch.id == batch_id)
            .ok_or_else(|| StateError::BatchNotFound(batch_id.to_owned()))
    }

    /// Persists the outcome of a submission before applying it, so a failed
    /// write leaves the state unchanged.
    fn submit(&mut self, index: usize, event: SupplyChainEvent) -> Result<(), StateError> {
        let outcome = self.evaluate(&self.batches[index], self.logs.len(), event);
        self.store
            .append(self.epoch, outcome.accepted.as_ref(), &outcome.log)?;
        self.batches[index] = outcome.batch;
        self.logs.push(outcome.log);
        Ok(())
    }

    /// Runs guardian and kernel checks. The event is only accepted if both pass,
    /// otherwise the batch is halted. Yields exactly one log entry.
    fn evaluate(
        &self,
        batch: &SupplyChainBatch,
        log_count: usize,
        event: SupplyChainEvent,
    ) -> Outcome {
        let findings = self.guardian.inspect(batch.events.last(), &event);
        let timestamp_utc = event.timestamp_utc;
        let step_name = event.step_name.clone();

        // Dry run on a copy, so that the log can name every violation.
        let mut candidate = batch.clone();
        let kernel_error = candidate
            .append_event(event.clone(), MIN_COST_PER_KG_CENTS, &self.issuers)
            .err();
        let mut next = batch.clone();
        let mut accepted = None;
        let mut halt_reason = None;
        let (check_type, status, confidence_percent, message) = if findings.is_empty()
            && kernel_error.is_none()
        {
            next = candidate;
            accepted = Some(event);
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
            next.halt(reasons.clone());
            halt_reason = Some(reasons.clone());
            (
                check_type,
                LogStatus::Alert,
                confidence,
                format!("{step_name}: {reasons}"),
            )
        };

        let entry = GuardianLogEntry {
            id: log_count as u64 + 1,
            timestamp_utc,
            batch_id: batch.id.clone(),
            check_type,
            message,
            confidence_percent,
            status,
        };
        Outcome {
            batch: next,
            accepted,
            log: (entry, halt_reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMBER: &str = "AT-TIMBER-2026-01";
    const STEEL: &str = "AT-STEEL-2026-02";

    fn state() -> LedgerState {
        LedgerState::in_memory().unwrap()
    }

    /// A database file that is removed again after the test.
    struct TempDb(std::path::PathBuf);

    impl TempDb {
        fn new(name: &str) -> Self {
            let file = format!("openledger-{}-{name}.db", std::process::id());
            Self(std::env::temp_dir().join(file))
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let mut path = self.0.clone().into_os_string();
                path.push(suffix);
                let _ = std::fs::remove_file(path);
            }
        }
    }

    #[test]
    fn seed_has_two_verified_batches_with_four_signed_steps() {
        let state = state();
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
        assert_eq!(state().batches(), state().batches());
    }

    #[test]
    fn anomaly_halts_only_the_target_and_logs_one_alert() {
        let mut state = state();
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
        let mut state = state();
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
        let mut state = state();
        state.simulate_anomaly(TIMBER, 0).unwrap();
        state.reset().unwrap();
        let fresh = LedgerState::in_memory().unwrap();
        assert_eq!(state.batches(), fresh.batches());
        assert_eq!(state.logs_newest_first(), fresh.logs_newest_first());
    }

    #[test]
    fn unknown_issuer_halts_the_batch_and_is_logged() {
        let mut state = state();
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

        state.submit(0, event).unwrap();

        let after = state.batch(TIMBER).unwrap();
        assert!(matches!(after.status, BatchStatus::Halted { .. }));
        assert_eq!(after.events, batch.events);
        let log = &state.logs_newest_first()[0];
        assert_eq!(log.status, LogStatus::Alert);
        assert_eq!(log.check_type, CheckType::LedgerIntegrity);
        assert!(log.message.contains("nicht zugelassen"));
    }

    #[test]
    fn update_delete_and_replace_are_aborted() {
        let state = state();
        for table in ["ledger_epochs", "supply_chain_events", "guardian_log"] {
            for sql in [
                format!("UPDATE {table} SET epoch = 9"),
                format!("DELETE FROM {table}"),
                format!("INSERT OR REPLACE INTO {table} SELECT * FROM {table}"),
            ] {
                let error = state.store.execute(&sql).unwrap_err().to_string();
                assert!(error.contains("append-only"), "{sql}: {error}");
            }
        }
    }

    #[test]
    fn events_halt_and_log_survive_a_restart() {
        let db = TempDb::new("restart");
        let (batches, logs) = {
            let mut state = LedgerState::open(&db.0).unwrap();
            state.simulate_anomaly(STEEL, 1_800_000_000).unwrap();
            (state.batches().to_vec(), state.logs_newest_first())
        };
        let reopened = LedgerState::open(&db.0).unwrap();
        assert_eq!(reopened.batches(), batches);
        assert_eq!(reopened.logs_newest_first(), logs);
        let mode: String = rusqlite::Connection::open(&db.0)
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }

    #[test]
    fn reset_keeps_the_history() {
        let mut state = state();
        state.simulate_anomaly(TIMBER, 0).unwrap();
        state.reset().unwrap();
        assert_eq!(state.store.logs(1).unwrap().len(), 9);
        assert_eq!(state.store.events(1).unwrap().len(), 8);
        assert_eq!(state.store.logs(2).unwrap().len(), 8);
    }

    #[test]
    fn tampered_database_is_rejected_on_load() {
        let db = TempDb::new("tamper");
        drop(LedgerState::open(&db.0).unwrap());
        rusqlite::Connection::open(&db.0)
            .unwrap()
            .execute_batch(
                "DROP TRIGGER supply_chain_events_no_update;
                 UPDATE supply_chain_events
                 SET event_json = replace(event_json, 'Linz', 'Graz');",
            )
            .unwrap();
        assert!(matches!(
            LedgerState::open(&db.0),
            Err(StateError::Corrupted(_))
        ));
    }
}
