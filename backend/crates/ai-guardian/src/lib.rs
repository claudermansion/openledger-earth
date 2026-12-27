//! Deterministic, rule-based anomaly checks for supply chain events.
//! Despite the name there is no model involved: same input, same verdict.
#![forbid(unsafe_code)]

use ledger_kernel::SupplyChainEvent;
use serde::{Deserialize, Serialize};

/// Sensor sources are `<TYPE>:<ID>` with one of these types.
const SENSOR_TYPES: [&str; 5] = ["IOT", "SCALE", "GPS", "TELEMATICS", "METER"];
const MAX_SENSOR_SOURCE_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardianConfig {
    /// Highest plausible CO2 emission of a single step.
    pub max_step_co2_kg: u64,
}

impl Default for GuardianConfig {
    fn default() -> Self {
        Self {
            max_step_co2_kg: 2_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckType {
    Co2Limit,
    TimestampMonotonicity,
    SensorSource,
    /// Cryptographic and True-Cost checks of the ledger kernel.
    LedgerIntegrity,
    /// All checks of a step together.
    StepVerification,
}

/// A rule the event violated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub check_type: CheckType,
    pub message: String,
    pub confidence_percent: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogStatus {
    Verified,
    Alert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianLogEntry {
    pub id: u64,
    pub timestamp_utc: u64,
    pub batch_id: String,
    pub check_type: CheckType,
    pub message: String,
    pub confidence_percent: u8,
    pub status: LogStatus,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GuardianVerifier {
    config: GuardianConfig,
}

impl GuardianVerifier {
    #[must_use]
    pub fn new(config: GuardianConfig) -> Self {
        Self { config }
    }

    /// Returns all violated rules; an empty list means the event is plausible.
    /// `previous` is the last accepted event of the same batch.
    #[must_use]
    pub fn inspect(
        &self,
        previous: Option<&SupplyChainEvent>,
        event: &SupplyChainEvent,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        if event.co2_emissions_kg > self.config.max_step_co2_kg {
            findings.push(Finding {
                check_type: CheckType::Co2Limit,
                message: format!(
                    "CO2-Ausstoss {} kg überschreitet Grenzwert von {} kg pro Schritt",
                    event.co2_emissions_kg, self.config.max_step_co2_kg
                ),
                confidence_percent: 100,
            });
        }

        if let Some(previous) = previous
            && event.timestamp_utc < previous.timestamp_utc
        {
            findings.push(Finding {
                check_type: CheckType::TimestampMonotonicity,
                message: format!(
                    "Zeitstempel {} liegt vor dem Vorgänger {}",
                    event.timestamp_utc, previous.timestamp_utc
                ),
                confidence_percent: 100,
            });
        }

        if !is_plausible_sensor(&event.sensor_source) {
            findings.push(Finding {
                check_type: CheckType::SensorSource,
                message: format!("Unplausible Sensor-Quelle: {:?}", event.sensor_source),
                // A format heuristic, not proof that the sensor is fake.
                confidence_percent: 90,
            });
        }

        findings
    }
}

fn is_plausible_sensor(source: &str) -> bool {
    if source.len() > MAX_SENSOR_SOURCE_LEN {
        return false;
    }
    source.split_once(':').is_some_and(|(kind, id)| {
        SENSOR_TYPES.contains(&kind)
            && !id.is_empty()
            && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(co2: u64, timestamp: u64, sensor: &str) -> SupplyChainEvent {
        SupplyChainEvent {
            batch_id: "B-1".into(),
            step_index: 0,
            step_name: "Transport".into(),
            location: "Linz".into(),
            previous_hash: String::new(),
            event_hash: String::new(),
            timestamp_utc: timestamp,
            co2_emissions_kg: co2,
            true_cost_cents: 0,
            sensor_source: sensor.into(),
            issuer_pubkey: String::new(),
            signature: String::new(),
        }
    }

    fn violated(previous: Option<&SupplyChainEvent>, next: &SupplyChainEvent) -> Vec<CheckType> {
        GuardianVerifier::default()
            .inspect(previous, next)
            .iter()
            .map(|finding| finding.check_type)
            .collect()
    }

    #[test]
    fn accepts_values_on_the_limits() {
        let previous = event(1, 100, "IOT:A-1");
        assert_eq!(violated(Some(&previous), &event(2_000, 100, "GPS:B-2")), []);
    }

    #[test]
    fn flags_co2_above_limit() {
        assert_eq!(
            violated(None, &event(2_001, 100, "IOT:A-1")),
            [CheckType::Co2Limit]
        );
    }

    #[test]
    fn co2_limit_is_configurable() {
        let guardian = GuardianVerifier::new(GuardianConfig { max_step_co2_kg: 5 });
        assert_eq!(guardian.inspect(None, &event(6, 1, "IOT:A-1")).len(), 1);
    }

    #[test]
    fn flags_time_going_backwards() {
        let previous = event(1, 100, "IOT:A-1");
        assert_eq!(
            violated(Some(&previous), &event(1, 99, "IOT:A-1")),
            [CheckType::TimestampMonotonicity]
        );
    }

    #[test]
    fn flags_implausible_sensor_sources() {
        let long = format!("IOT:{}", "A".repeat(64));
        for source in ["", "IOT", "IOT:", "MANUAL:1", "IOT:a b", long.as_str()] {
            assert_eq!(
                violated(None, &event(1, 1, source)),
                [CheckType::SensorSource],
                "{source:?}"
            );
        }
    }

    #[test]
    fn log_status_uses_uppercase_wire_format() {
        assert_eq!(serde_json::to_value(LogStatus::Alert).unwrap(), "ALERT");
        assert_eq!(
            serde_json::to_value(LogStatus::Verified).unwrap(),
            "VERIFIED"
        );
    }
}
