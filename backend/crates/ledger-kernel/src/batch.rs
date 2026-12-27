use serde::{Deserialize, Serialize};

use crate::rules::{accumulate, check_chain_link, check_true_cost};
use crate::{GENESIS_HASH, IssuerRegistry, SupplyChainEvent, VerificationError};

/// Governance state of a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state")]
pub enum BatchStatus {
    Verified,
    Halted { reason: String },
}

/// A product batch and its hash-chained events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainBatch {
    pub id: String,
    pub product_name: String,
    pub industry: String,
    pub market_price_cents: u64,
    pub status: BatchStatus,
    pub events: Vec<SupplyChainEvent>,
    pub total_co2_kg: u64,
    pub total_true_cost_cents: u64,
}

impl SupplyChainBatch {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        product_name: impl Into<String>,
        industry: impl Into<String>,
        market_price_cents: u64,
    ) -> Self {
        Self {
            id: id.into(),
            product_name: product_name.into(),
            industry: industry.into(),
            market_price_cents,
            status: BatchStatus::Verified,
            events: Vec::new(),
            total_co2_kg: 0,
            total_true_cost_cents: 0,
        }
    }

    /// The `previous_hash` the next event has to carry.
    #[must_use]
    pub fn head_hash(&self) -> &str {
        self.events
            .last()
            .map_or(GENESIS_HASH, |event| event.event_hash.as_str())
    }

    /// Stops the batch. The first reason is kept.
    pub fn halt(&mut self, reason: impl Into<String>) {
        if self.status == BatchStatus::Verified {
            self.status = BatchStatus::Halted {
                reason: reason.into(),
            };
        }
    }

    /// Verifies `event` and appends it. Its issuer must be listed in `issuers`.
    ///
    /// A rejected event is not stored and leaves the totals untouched, but it
    /// halts the batch. A halted batch accepts no further events.
    pub fn append_event(
        &mut self,
        event: SupplyChainEvent,
        min_cost_per_kg_cents: u64,
        issuers: &IssuerRegistry,
    ) -> Result<(), VerificationError> {
        if let BatchStatus::Halted { reason } = &self.status {
            return Err(VerificationError::BatchHalted {
                reason: reason.clone(),
            });
        }
        match self.check(&event, min_cost_per_kg_cents, issuers) {
            Ok((total_co2_kg, total_true_cost_cents)) => {
                self.total_co2_kg = total_co2_kg;
                self.total_true_cost_cents = total_true_cost_cents;
                self.events.push(event);
                Ok(())
            }
            Err(error) => {
                self.halt(error.to_string());
                Err(error)
            }
        }
    }

    /// Returns the new totals if the event is acceptable.
    fn check(
        &self,
        event: &SupplyChainEvent,
        min_cost_per_kg_cents: u64,
        issuers: &IssuerRegistry,
    ) -> Result<(u64, u64), VerificationError> {
        if event.batch_id != self.id {
            return Err(VerificationError::BatchIdMismatch {
                expected: self.id.clone(),
                found: event.batch_id.clone(),
            });
        }
        let expected =
            u32::try_from(self.events.len()).map_err(|_| VerificationError::ArithmeticOverflow)?;
        if event.step_index != expected {
            return Err(VerificationError::StepIndexMismatch {
                expected,
                found: event.step_index,
            });
        }
        check_chain_link(self.head_hash(), event.previous_hash.as_str())?;
        event.verify_signature()?;
        if !issuers.is_trusted(&event.issuer_pubkey) {
            return Err(VerificationError::UntrustedIssuer);
        }
        check_true_cost(
            event.co2_emissions_kg,
            event.true_cost_cents,
            min_cost_per_kg_cents,
        )?;

        Ok((
            accumulate(self.total_co2_kg, event.co2_emissions_kg),
            accumulate(self.total_true_cost_cents, event.true_cost_cents),
        ))
    }
}
