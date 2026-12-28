mod sync;

use std::path::Path;
use std::sync::Arc;

use ai_guardian::{
    CheckType, DEFAULT_RULES, GuardianLogEntry, GuardianRules, GuardianVerifier, LogStatus,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use ledger_kernel::{
    BatchStatus, EventDraft, IssuerRegistry, SupplyChainBatch, SupplyChainEvent, VerificationError,
};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::demo;
use crate::store::{Store, StoredLog};
pub use sync::{BatchSnapshot, Snapshot, SyncReport};

/// Every kilogram of CO2 has to be covered by at least this much True Cost.
pub const MIN_COST_PER_KG_CENTS: u64 = 20;

pub type SharedLedger = Arc<RwLock<LedgerState>>;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StateError {
    #[error("Event ungültig: {0}")]
    Invalid(VerificationError),
    #[error("Charge {0} nicht gefunden")]
    BatchNotFound(String),
    #[error("Charge {0} ist bereits angehalten")]
    BatchAlreadyHalted(String),
    #[error("Event nicht autorisiert: {0}")]
    Unauthorized(VerificationError),
    #[error("Event passt nicht an das Ende der Kette: {0}")]
    Stale(VerificationError),
    #[error("Event abgelehnt, Charge angehalten: {0}")]
    Rejected(String),
    #[error("Ungültiger Aussteller-Schlüssel")]
    InvalidIssuerKey,
    #[error("Ungültige Guardian-Regeln: {0}")]
    InvalidRules(String),
    #[error("Snapshot abgelehnt: {0}")]
    InvalidSnapshot(String),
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

fn parse_guardian(rules: &str) -> Result<GuardianVerifier, StateError> {
    GuardianRules::from_toml(rules)
        .map(GuardianVerifier::new)
        .map_err(|error| StateError::InvalidRules(error.to_string()))
}

fn parse_issuer(pubkey_hex: &str) -> Result<VerifyingKey, StateError> {
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(pubkey_hex, &mut bytes).map_err(|_| StateError::InvalidIssuerKey)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| StateError::InvalidIssuerKey)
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

    /// Accepts new events signed by this hex encoded Ed25519 public key, until
    /// the state is dropped.
    pub fn admit_issuer(&mut self, pubkey_hex: &str) -> Result<(), StateError> {
        let key = parse_issuer(pubkey_hex)?;
        self.store.record_issuer(&hex::encode(key.to_bytes()))?;
        self.issuers.trust(&key);
        Ok(())
    }

    /// Refuses further events signed with the public demo key, until the state
    /// is dropped. Seeding and stored events are not affected.
    pub fn revoke_demo_issuer(&mut self) {
        self.issuers.revoke(&self.key.verifying_key());
    }

    /// Whether the public demo key is still admitted, which the demo functions
    /// (anomaly, reset) require.
    #[must_use]
    pub fn demo_enabled(&self) -> bool {
        self.issuers
            .is_trusted(&hex::encode(self.key.verifying_key().to_bytes()))
    }

    /// Replaces the built-in plausibility rules for all further events.
    pub fn set_guardian_rules(&mut self, toml: &str) -> Result<(), StateError> {
        self.guardian = parse_guardian(toml)?;
        Ok(())
    }

    /// Takes an event from outside and returns the updated batch.
    ///
    /// Events that are unauthenticated or do not link to the chain head are
    /// refused without any effect, so that neither strangers nor replayed
    /// events can halt a batch. An authentic event that breaks a rule halts it.
    pub fn submit_event(
        &mut self,
        event: SupplyChainEvent,
    ) -> Result<SupplyChainBatch, StateError> {
        // First, so that oversized input is neither hashed nor echoed back.
        event.check_limits().map_err(StateError::Invalid)?;
        self.admit_event(event)
    }

    /// `submit_event` without the size limits, for events a peer already holds:
    /// it may have accepted them before the limits existed.
    fn admit_event(&mut self, event: SupplyChainEvent) -> Result<SupplyChainBatch, StateError> {
        let index = self.index_of(&event.batch_id)?;
        let batch = &self.batches[index];
        if batch.status != BatchStatus::Verified {
            return Err(StateError::BatchAlreadyHalted(batch.id.clone()));
        }
        event.verify_signature().map_err(StateError::Unauthorized)?;
        if !self.issuers.is_trusted(&event.issuer_pubkey) {
            return Err(StateError::Unauthorized(VerificationError::UntrustedIssuer));
        }
        let expected = u32::try_from(batch.events.len()).unwrap_or(u32::MAX);
        if event.step_index != expected {
            return Err(StateError::Stale(VerificationError::StepIndexMismatch {
                expected,
                found: event.step_index,
            }));
        }
        if event.previous_hash != batch.head_hash() {
            return Err(StateError::Stale(VerificationError::BrokenChainHash));
        }

        self.submit(index, event)?;
        let batch = &self.batches[index];
        match &batch.status {
            BatchStatus::Verified => Ok(batch.clone()),
            BatchStatus::Halted { reason } => Err(StateError::Rejected(reason.clone())),
        }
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
            guardian: parse_guardian(DEFAULT_RULES)?,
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
        // Events accepted earlier stay valid after their issuer was removed.
        let mut issuers = self.issuers.clone();
        for pubkey in self.store.recorded_issuers()? {
            issuers.trust(&parse_issuer(&pubkey)?);
        }
        for event in self.store.events(epoch)? {
            let batch = batches
                .iter_mut()
                .find(|batch| batch.id == event.batch_id)
                .ok_or_else(|| StateError::Corrupted(format!("Charge {}", event.batch_id)))?;
            batch
                .append_event(event, MIN_COST_PER_KG_CENTS, &issuers)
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
        // The demo data needs its own key, also where that key is revoked.
        let admitted = self.issuers.clone();
        self.issuers.trust(&self.key.verifying_key());
        // Nor may replaced rules halt the demo data.
        let rules = std::mem::replace(&mut self.guardian, parse_guardian(DEFAULT_RULES)?);
        for (index, mut draft) in demo::drafts(&batches) {
            batches[index]
                .head_hash()
                .clone_into(&mut draft.previous_hash);
            let outcome = self.evaluate(&batches[index], logs.len(), draft.sign(&self.key));
            logs.push(outcome.log);
            batches[index] = outcome.batch;
        }
        self.issuers = admitted;
        self.guardian = rules;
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
            mass_kg: None,
            distance_km: None,
            energy_kwh: None,
            commitments: std::collections::BTreeMap::new(),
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
        let findings = self
            .guardian
            .inspect(&batch.industry, batch.events.last(), &event);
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
pub(crate) mod tests {
    use super::*;

    pub(super) const TIMBER: &str = "AT-TIMBER-2026-01";
    const STEEL: &str = "AT-STEEL-2026-02";

    pub(super) fn state() -> LedgerState {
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
            mass_kg: None,
            distance_km: None,
            energy_kwh: None,
            commitments: std::collections::BTreeMap::new(),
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
        let mut state = state;
        let stranger = SigningKey::from_bytes(&[9; 32]).verifying_key();
        state
            .admit_issuer(&hex::encode(stranger.to_bytes()))
            .unwrap();
        for table in [
            "ledger_epochs",
            "admitted_issuers",
            "supply_chain_events",
            "guardian_log",
        ] {
            for sql in [
                format!("UPDATE {table} SET rowid = 99"),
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
    fn a_revoked_demo_key_is_refused_but_still_seeds() {
        let mut state = LedgerState::in_memory().unwrap();
        state.revoke_demo_issuer();
        state.reset().unwrap();
        for batch in &state.batches {
            assert_eq!(batch.status, BatchStatus::Verified);
            assert_eq!(batch.events.len(), 4);
        }
        let demo = hex::encode(state.key.verifying_key().to_bytes());
        assert!(!state.issuers.is_trusted(&demo));
    }

    #[test]
    fn reset_is_independent_of_replaced_rules() {
        let mut state = state();
        state.set_guardian_rules("max_step_co2_kg = 1").unwrap();
        state.reset().unwrap();
        assert_eq!(state.batches(), self::state().batches());
        // The replaced rules still apply to new events.
        state.admit_issuer(&pubkey(9)).unwrap();
        let event = next_event(&state, 9, 1_000);
        assert!(matches!(
            state.submit_event(event),
            Err(StateError::Rejected(_))
        ));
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

    pub(super) fn next_event(state: &LedgerState, seed: u8, cost: u64) -> SupplyChainEvent {
        next_draft(state, cost).sign(&SigningKey::from_bytes(&[seed; 32]))
    }

    fn next_draft(state: &LedgerState, cost: u64) -> EventDraft {
        let batch = state.batch(TIMBER).unwrap();
        EventDraft {
            batch_id: batch.id.clone(),
            step_index: u32::try_from(batch.events.len()).unwrap(),
            step_name: "Montage".into(),
            location: "Graz".into(),
            previous_hash: batch.head_hash().to_owned(),
            timestamp_utc: 1_800_000_000,
            co2_emissions_kg: 10,
            true_cost_cents: cost,
            sensor_source: "IOT:X-1".into(),
            mass_kg: None,
            distance_km: None,
            energy_kwh: None,
            commitments: std::collections::BTreeMap::new(),
        }
    }

    pub(super) fn pubkey(seed: u8) -> String {
        hex::encode(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    #[test]
    fn industry_rules_halt_the_batch_and_can_be_replaced() {
        // 10 kg CO2 for 1 kg of timber.
        let heavy = |state: &LedgerState| {
            let mut draft = next_draft(state, 1_000);
            draft.mass_kg = Some(1);
            draft.sign(&SigningKey::from_bytes(&[9; 32]))
        };
        let mut strict = state();
        strict.admit_issuer(&pubkey(9)).unwrap();
        let event = heavy(&strict);
        assert!(matches!(
            strict.submit_event(event),
            Err(StateError::Rejected(_))
        ));
        assert_eq!(
            strict.logs_newest_first()[0].check_type,
            CheckType::MassRatio
        );

        let mut relaxed = state();
        relaxed.admit_issuer(&pubkey(9)).unwrap();
        assert!(matches!(
            relaxed.set_guardian_rules("max_step_co2 = 1"),
            Err(StateError::InvalidRules(_))
        ));
        relaxed
            .set_guardian_rules("max_step_co2_kg = 2000")
            .unwrap();
        let event = heavy(&relaxed);
        assert_eq!(relaxed.submit_event(event).unwrap().events.len(), 5);
    }

    #[test]
    fn oversized_events_are_refused_without_effect() {
        let mut state = state();
        state.admit_issuer(&pubkey(9)).unwrap();
        let too_long = "x".repeat(ledger_kernel::MAX_TEXT_BYTES + 1);
        for change in [
            |d: &mut EventDraft, long: &str| d.step_name = long.into(),
            |d: &mut EventDraft, long: &str| d.batch_id = long.into(),
            |d: &mut EventDraft, _: &str| d.location = "Graz\nWien".into(),
            |d: &mut EventDraft, _: &str| d.true_cost_cents = ledger_kernel::MAX_VALUE + 1,
            |d: &mut EventDraft, _: &str| {
                d.commitments = (0..=ledger_kernel::MAX_COMMITMENTS)
                    .map(|i| (i.to_string(), String::new()))
                    .collect();
            },
        ] {
            let mut draft = next_draft(&state, 1_000);
            change(&mut draft, &too_long);
            let event = draft.sign(&SigningKey::from_bytes(&[9; 32]));
            assert!(matches!(
                state.submit_event(event),
                Err(StateError::Invalid(VerificationError::OutOfLimits { .. }))
            ));
        }
        assert_eq!(state.batches(), self::state().batches());
        assert_eq!(state.logs_newest_first().len(), 8);
    }

    #[test]
    fn strangers_and_replays_cannot_halt_a_batch() {
        let mut state = state();
        let replayed = state.batch(TIMBER).unwrap().events[0].clone();
        let stranger = next_event(&state, 9, 1_000);
        let mut forged = stranger.clone();
        forged.co2_emissions_kg = 9_999;
        assert!(matches!(
            state.submit_event(replayed),
            Err(StateError::Stale(_))
        ));
        for event in [stranger, forged] {
            assert!(matches!(
                state.submit_event(event),
                Err(StateError::Unauthorized(_))
            ));
        }
        assert_eq!(state.batches(), self::state().batches());
        assert_eq!(state.logs_newest_first().len(), 8);
    }

    #[test]
    fn admitted_issuer_can_append_and_rule_violations_halt() {
        let mut state = state();
        state.admit_issuer(&pubkey(9)).unwrap();
        let event = next_event(&state, 9, 1_000);
        assert_eq!(state.submit_event(event).unwrap().events.len(), 5);

        let underpriced = next_event(&state, 9, 1);
        assert!(matches!(
            state.submit_event(underpriced),
            Err(StateError::Rejected(_))
        ));
        assert_eq!(state.logs_newest_first()[0].status, LogStatus::Alert);
        assert!(matches!(
            state.batch(TIMBER).unwrap().status,
            BatchStatus::Halted { .. }
        ));
    }

    #[test]
    fn removed_issuer_keeps_history_but_cannot_append() {
        let db = TempDb::new("issuer");
        {
            let mut state = LedgerState::open(&db.0).unwrap();
            state.admit_issuer(&pubkey(9)).unwrap();
            let event = next_event(&state, 9, 1_000);
            state.submit_event(event).unwrap();
        }
        let mut reopened = LedgerState::open(&db.0).unwrap();
        assert_eq!(reopened.batch(TIMBER).unwrap().events.len(), 5);
        let event = next_event(&reopened, 9, 1_000);
        assert!(matches!(
            reopened.submit_event(event),
            Err(StateError::Unauthorized(_))
        ));
        assert_eq!(
            reopened.admit_issuer("zz"),
            Err(StateError::InvalidIssuerKey)
        );
    }
}
