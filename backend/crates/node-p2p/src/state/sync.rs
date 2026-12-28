//! Pull synchronisation between nodes through signed snapshots.
//!
//! The node signature says who sent a snapshot. It gives the events no
//! authority: each one passes the same checks as a submitted event.

use ai_guardian::{CheckType, GuardianLogEntry, LogStatus};
use ed25519_dalek::{Signature, Signer, SigningKey};
use ledger_kernel::{BatchStatus, SupplyChainEvent, is_unsafe_in_text};
use serde::{Deserialize, Serialize};

use super::{LedgerState, StateError, parse_issuer};

/// Prefix of the signed bytes; bump it whenever the format changes.
const SNAPSHOT_DOMAIN: &[u8] = b"openledger-earth/snapshot/v1";
/// A peer's halt reason is shown and stored, so it is cut to this length.
const MAX_REASON_CHARS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSnapshot {
    pub id: String,
    pub events: Vec<SupplyChainEvent>,
    /// Why the sending node halted the batch.
    pub halted: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub node_pubkey: String,
    pub batches: Vec<BatchSnapshot>,
    pub signature: String,
}

impl Snapshot {
    fn sign(batches: Vec<BatchSnapshot>, key: &SigningKey) -> Result<Self, StateError> {
        let mut snapshot = Self {
            node_pubkey: hex::encode(key.verifying_key().to_bytes()),
            batches,
            signature: String::new(),
        };
        snapshot.signature = hex::encode(key.sign(&snapshot.signed_bytes()?).to_bytes());
        Ok(snapshot)
    }

    fn signed_bytes(&self) -> Result<Vec<u8>, StateError> {
        let mut bytes = SNAPSHOT_DOMAIN.to_vec();
        bytes.extend(serde_json::to_vec(&(&self.node_pubkey, &self.batches))?);
        Ok(bytes)
    }

    fn verify(&self, peer_pubkey: &str) -> Result<(), StateError> {
        let invalid = |reason: &str| StateError::InvalidSnapshot(reason.to_owned());
        if self.node_pubkey != peer_pubkey {
            return Err(invalid("unerwarteter Node-Schlüssel"));
        }
        let mut bytes = [0_u8; 64];
        hex::decode_to_slice(&self.signature, &mut bytes)
            .map_err(|_| invalid("Signatur nicht lesbar"))?;
        parse_issuer(peer_pubkey)?
            .verify_strict(&self.signed_bytes()?, &Signature::from_bytes(&bytes))
            .map_err(|_| invalid("Signatur ungültig"))
    }
}

/// What applying a snapshot did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Events taken over.
    pub added: usize,
    /// Batches halted, by a rule or because the peer halted them.
    pub halted: Vec<String>,
    /// Batches whose chain differs from ours. They stay as they are.
    pub conflicts: Vec<String>,
    /// Batches with an event we do not accept, or that we do not have.
    pub refused: Vec<String>,
}

impl LedgerState {
    /// Signs all batches with the key of this node.
    pub fn snapshot(&self, node_key: &SigningKey) -> Result<Snapshot, StateError> {
        let batches = self
            .batches
            .iter()
            .map(|batch| BatchSnapshot {
                id: batch.id.clone(),
                events: batch.events.clone(),
                halted: match &batch.status {
                    BatchStatus::Verified => None,
                    BatchStatus::Halted { reason } => Some(reason.clone()),
                },
            })
            .collect();
        Snapshot::sign(batches, node_key)
    }

    /// Takes over what a trusted peer has beyond our chains. `peer_pubkey` is
    /// the key configured for that peer.
    pub fn apply_snapshot(
        &mut self,
        snapshot: Snapshot,
        peer_pubkey: &str,
        now_utc: u64,
    ) -> Result<SyncReport, StateError> {
        snapshot.verify(peer_pubkey)?;
        let mut report = SyncReport::default();
        for remote in snapshot.batches {
            self.apply_batch(remote, peer_pubkey, now_utc, &mut report)?;
        }
        Ok(report)
    }

    fn apply_batch(
        &mut self,
        remote: BatchSnapshot,
        peer_pubkey: &str,
        now_utc: u64,
        report: &mut SyncReport,
    ) -> Result<(), StateError> {
        let Ok(index) = self.index_of(&remote.id) else {
            report.refused.push(remote.id);
            return Ok(());
        };
        let local = &self.batches[index].events;
        if local.iter().zip(&remote.events).any(|(a, b)| a != b) {
            report.conflicts.push(remote.id);
            return Ok(());
        }
        let known = local.len();
        for event in remote.events.into_iter().skip(known) {
            if self.batches[index].status != BatchStatus::Verified {
                break;
            }
            // An event must not reach another batch than the one it came with.
            if event.batch_id != remote.id || event.check_content().is_err() {
                report.refused.push(remote.id.clone());
                break;
            }
            match self.admit_event(event) {
                Ok(_) => report.added = report.added.saturating_add(1),
                Err(StateError::Rejected(_)) => report.halted.push(remote.id.clone()),
                Err(
                    StateError::Unauthorized(_)
                    | StateError::Stale(_)
                    | StateError::BatchNotFound(_),
                ) => {
                    report.refused.push(remote.id.clone());
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(reason) = remote.halted
            && self.batches[index].status == BatchStatus::Verified
        {
            self.halt_for_peer(index, peer_pubkey, &reason, now_utc)?;
            report.halted.push(remote.id);
        }
        Ok(())
    }

    /// A trusted peer can stop a batch: the rejected event is not part of its
    /// chain, so there is nothing for us to re-check.
    fn halt_for_peer(
        &mut self,
        index: usize,
        peer_pubkey: &str,
        reason: &str,
        now_utc: u64,
    ) -> Result<(), StateError> {
        let reason: String = reason
            .chars()
            .filter(|c| !is_unsafe_in_text(*c))
            .take(MAX_REASON_CHARS)
            .collect();
        let reason = format!("Gemeldet von Node {peer_pubkey:.8}: {reason}");
        let entry = GuardianLogEntry {
            id: self.logs.len() as u64 + 1,
            timestamp_utc: now_utc,
            batch_id: self.batches[index].id.clone(),
            check_type: CheckType::PeerReport,
            message: reason.clone(),
            confidence_percent: 100,
            status: LogStatus::Alert,
        };
        let log = (entry, Some(reason.clone()));
        self.store.append(self.epoch, None, &log)?;
        self.batches[index].halt(reason);
        self.logs.push(log);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::{TIMBER, next_event, pubkey, state};

    fn node_key() -> SigningKey {
        SigningKey::from_bytes(&[3; 32])
    }

    fn node() -> String {
        hex::encode(node_key().verifying_key().to_bytes())
    }

    /// A node that admitted issuer 9 and has one more event.
    fn ahead() -> LedgerState {
        let mut peer = state();
        peer.admit_issuer(&pubkey(9)).unwrap();
        let event = next_event(&peer, 9, 1_000);
        peer.submit_event(event).unwrap();
        peer
    }

    fn pull(into: &mut LedgerState, from: &LedgerState) -> SyncReport {
        let snapshot = from.snapshot(&node_key()).unwrap();
        into.apply_snapshot(snapshot, &node(), 7).unwrap()
    }

    #[test]
    fn takes_over_new_events_once() {
        let peer = ahead();
        let mut local = state();
        local.admit_issuer(&pubkey(9)).unwrap();
        assert_eq!(pull(&mut local, &peer).added, 1);
        assert_eq!(local.batches(), peer.batches());
        assert_eq!(pull(&mut local, &peer), SyncReport::default());
        // An older snapshot changes nothing either.
        assert_eq!(pull(&mut local, &state()), SyncReport::default());
    }

    #[test]
    fn peer_cannot_introduce_issuers() {
        let mut local = state();
        let report = pull(&mut local, &ahead());
        assert_eq!(report.refused, [TIMBER]);
        assert_eq!(local.batches(), state().batches());
    }

    #[test]
    fn diverging_chains_are_reported_not_merged() {
        let mut local = ahead();
        let mut peer = state();
        peer.admit_issuer(&pubkey(9)).unwrap();
        let event = next_event(&peer, 9, 2_000);
        peer.submit_event(event).unwrap();
        let before = local.batches().to_vec();
        assert_eq!(pull(&mut local, &peer).conflicts, [TIMBER]);
        assert_eq!(local.batches(), before);
    }

    #[test]
    fn halt_of_a_peer_is_taken_over_and_logged() {
        let mut peer = state();
        peer.simulate_anomaly(TIMBER, 0).unwrap();
        let mut local = state();
        assert_eq!(pull(&mut local, &peer).halted, [TIMBER]);
        let log = &local.logs_newest_first()[0];
        assert_eq!(
            (log.check_type, log.timestamp_utc),
            (CheckType::PeerReport, 7)
        );
        assert!(log.message.starts_with("Gemeldet von Node "));
        assert_eq!(pull(&mut local, &peer), SyncReport::default());
    }

    #[test]
    fn events_from_before_the_limits_still_sync() {
        let mut peer = state();
        peer.admit_issuer(&pubkey(9)).unwrap();
        let mut event = next_event(&peer, 9, 1_000);
        event.location = "x".repeat(250);
        let event = resign(event, 9);
        peer.admit_event(event).unwrap();
        let mut local = state();
        local.admit_issuer(&pubkey(9)).unwrap();
        assert_eq!(pull(&mut local, &peer).added, 1);
    }

    fn resign(event: SupplyChainEvent, seed: u8) -> SupplyChainEvent {
        ledger_kernel::EventDraft {
            batch_id: event.batch_id,
            step_index: event.step_index,
            step_name: event.step_name,
            location: event.location,
            previous_hash: event.previous_hash,
            timestamp_utc: event.timestamp_utc,
            co2_emissions_kg: event.co2_emissions_kg,
            true_cost_cents: event.true_cost_cents,
            sensor_source: event.sensor_source,
            mass_kg: event.mass_kg,
            distance_km: event.distance_km,
            energy_kwh: event.energy_kwh,
            commitments: event.commitments,
        }
        .sign(&SigningKey::from_bytes(&[seed; 32]))
    }

    #[test]
    fn disguised_or_misfiled_events_are_refused() {
        let mut peer = state();
        peer.admit_issuer(&pubkey(9)).unwrap();
        let mut disguised = next_event(&peer, 9, 1_000);
        disguised.location = "Graz\u{202e}".into();
        let misfiled = next_event(&peer, 9, 1_000);
        for (batch, event) in [(0, resign(disguised, 9)), (1, misfiled)] {
            let mut snapshot = state().snapshot(&node_key()).unwrap();
            snapshot.batches[batch].events.push(event);
            let snapshot = Snapshot::sign(snapshot.batches, &node_key()).unwrap();
            let mut local = state();
            local.admit_issuer(&pubkey(9)).unwrap();
            let report = local.apply_snapshot(snapshot, &node(), 0).unwrap();
            assert_eq!(report.refused.len(), 1);
            assert_eq!(local.batches(), state().batches());
        }
    }

    #[test]
    fn a_long_halt_reason_is_cut() {
        let mut peer = state();
        peer.batches[0].halt("x\n".repeat(10_000));
        let mut local = state();
        pull(&mut local, &peer);
        let message = &local.logs_newest_first()[0].message;
        assert!(message.len() < 600 && !message.contains('\n'));
    }

    #[test]
    fn forged_or_foreign_snapshots_are_rejected() {
        let mut peer = state();
        peer.simulate_anomaly(TIMBER, 0).unwrap();
        let good = peer.snapshot(&node_key()).unwrap();
        let mut forged = good.clone();
        forged.batches[1].halted = Some("erfunden".into());
        let foreign = peer.snapshot(&SigningKey::from_bytes(&[4; 32])).unwrap();
        let mut local = state();
        for snapshot in [forged, foreign] {
            assert!(matches!(
                local.apply_snapshot(snapshot, &node(), 0),
                Err(StateError::InvalidSnapshot(_))
            ));
        }
        assert_eq!(local.batches(), state().batches());
    }
}
