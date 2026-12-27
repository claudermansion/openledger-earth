//! Deterministic, rule-based anomaly checks for supply chain events.
//! Despite the name there is no model involved: same input, same verdict.
#![forbid(unsafe_code)]

mod oracle;

use std::collections::BTreeMap;
use std::sync::Arc;

use ledger_kernel::SupplyChainEvent;
use serde::{Deserialize, Serialize};

pub use oracle::{Oracle, OracleError, SiteData, mock_site};

/// The rules shipped with the crate, see `rules.toml`.
pub const DEFAULT_RULES: &str = include_str!("../rules.toml");

/// Sensor sources are `<TYPE>:<ID>` with one of these types.
const SENSOR_TYPES: [&str; 5] = ["IOT", "SCALE", "GPS", "TELEMATICS", "METER"];
const MAX_SENSOR_SOURCE_LEN: usize = 64;

/// Limits of one industry. An absent value means the default applies, and
/// without a default the rule is off.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    max_step_co2_kg: Option<u64>,
    max_co2_kg_per_tonne: Option<u64>,
    max_distance_km: Option<u64>,
    min_co2_g_per_tonne_km: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardianRules {
    max_step_co2_kg: u64,
    #[serde(default)]
    industry: BTreeMap<String, Limits>,
}

impl GuardianRules {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckType {
    Co2Limit,
    TimestampMonotonicity,
    SensorSource,
    /// CO2 in relation to the mass of the goods.
    MassRatio,
    /// Length of a transport and its CO2 per tonne-kilometre.
    TransportDistance,
    /// The site lies in a protected area.
    ProtectedArea,
    /// Less CO2 than the used electricity alone would cause.
    GridMix,
    /// Another node halted the batch.
    PeerReport,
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

#[derive(Debug, Clone)]
pub struct GuardianVerifier {
    rules: GuardianRules,
    oracle: Option<Arc<dyn Oracle>>,
}

impl GuardianVerifier {
    #[must_use]
    pub fn new(rules: GuardianRules) -> Self {
        Self {
            rules,
            oracle: None,
        }
    }

    /// Asks `oracle` about sites instead of the mock.
    #[must_use]
    pub fn with_oracle(mut self, oracle: Arc<dyn Oracle>) -> Self {
        self.oracle = Some(oracle);
        self
    }

    /// Returns all violated rules; an empty list means the event is plausible.
    /// `previous` is the last accepted event of the same batch.
    #[must_use]
    pub fn inspect(
        &self,
        industry: &str,
        previous: Option<&SupplyChainEvent>,
        event: &SupplyChainEvent,
    ) -> Vec<Finding> {
        let limits = self
            .rules
            .industry
            .get(industry)
            .copied()
            .unwrap_or_default();
        let max_step_co2_kg = limits.max_step_co2_kg.unwrap_or(self.rules.max_step_co2_kg);
        let mut findings = Vec::new();

        if event.co2_emissions_kg > max_step_co2_kg {
            findings.push(Finding {
                check_type: CheckType::Co2Limit,
                message: format!(
                    "CO2-Ausstoss {} kg überschreitet Grenzwert von {max_step_co2_kg} kg pro Schritt",
                    event.co2_emissions_kg
                ),
                confidence_percent: 100,
            });
        }

        inspect_measurements(limits, event, &mut findings);
        self.inspect_site(event, &mut findings);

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

    fn inspect_site(&self, event: &SupplyChainEvent, findings: &mut Vec<Finding>) {
        // A failing source must not block the ledger; the finding names who
        // answered.
        let answer = self
            .oracle
            .as_ref()
            .and_then(|oracle| oracle.site(&event.location).ok());
        let source = if answer.is_some() { "Oracle" } else { "Mock" };
        let site = answer.unwrap_or_else(|| mock_site(&event.location));
        let mut flag = |check_type, message: String| {
            findings.push(Finding {
                check_type,
                message: format!("{message} (Quelle: {source})"),
                // External data can be outdated or imprecise.
                confidence_percent: 80,
            });
        };

        if let Some(area) = site.protected_area {
            flag(
                CheckType::ProtectedArea,
                format!("Standort liegt im Schutzgebiet {area}"),
            );
        }
        if let (Some(energy_kwh), Some(grid)) = (event.energy_kwh, site.grid_g_co2_per_kwh)
            && u128::from(event.co2_emissions_kg).saturating_mul(1_000)
                < u128::from(energy_kwh).saturating_mul(grid.into())
        {
            flag(
                CheckType::GridMix,
                format!(
                    "{} kg CO2 sind zu wenig für {energy_kwh} kWh bei {grid} g CO2 pro kWh",
                    event.co2_emissions_kg
                ),
            );
        }
    }
}

/// The rules that need `mass_kg` or `distance_km`. All comparisons are cross
/// multiplied in `u128`, so nothing is rounded.
fn inspect_measurements(limits: Limits, event: &SupplyChainEvent, findings: &mut Vec<Finding>) {
    let co2_kg = u128::from(event.co2_emissions_kg);
    let mut flag = |check_type, message| {
        findings.push(Finding {
            check_type,
            message,
            // Limits are industry averages, not physical laws.
            confidence_percent: 80,
        });
    };

    if let (Some(max), Some(mass_kg)) = (limits.max_co2_kg_per_tonne, event.mass_kg)
        && co2_kg.saturating_mul(1_000) > u128::from(max).saturating_mul(mass_kg.into())
    {
        flag(
            CheckType::MassRatio,
            format!("{co2_kg} kg CO2 für {mass_kg} kg Ware überschreiten {max} kg CO2 pro Tonne"),
        );
    }

    let Some(distance_km) = event.distance_km else {
        return;
    };
    if let Some(max) = limits.max_distance_km
        && distance_km > max
    {
        flag(
            CheckType::TransportDistance,
            format!("Transportdistanz {distance_km} km überschreitet {max} km"),
        );
    }
    if let (Some(min), Some(mass_kg)) = (limits.min_co2_g_per_tonne_km, event.mass_kg) {
        // kg CO2 = g/tkm * (mass_kg / 1000) * km / 1000
        let required = u128::from(min)
            .saturating_mul(mass_kg.into())
            .saturating_mul(distance_km.into());
        if co2_kg.saturating_mul(1_000_000) < required {
            flag(
                CheckType::TransportDistance,
                format!(
                    "{co2_kg} kg CO2 sind zu wenig für {mass_kg} kg über {distance_km} km \
                     (mindestens {min} g pro Tonnenkilometer)"
                ),
            );
        }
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
            mass_kg: None,
            distance_km: None,
            energy_kwh: None,
            commitments: std::collections::BTreeMap::new(),
            issuer_pubkey: String::new(),
            signature: String::new(),
        }
    }

    fn verifier(rules: &str) -> GuardianVerifier {
        GuardianVerifier::new(GuardianRules::from_toml(rules).unwrap())
    }

    fn measured(co2: u64, mass_kg: u64, distance_km: Option<u64>) -> SupplyChainEvent {
        SupplyChainEvent {
            mass_kg: Some(mass_kg),
            distance_km,
            ..event(co2, 1, "IOT:A-1")
        }
    }

    fn violated(previous: Option<&SupplyChainEvent>, next: &SupplyChainEvent) -> Vec<CheckType> {
        verifier(DEFAULT_RULES)
            .inspect("Holzbau", previous, next)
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
    fn industry_overrides_the_default_limit() {
        let guardian = verifier("max_step_co2_kg = 5\n[industry.Stahl]\nmax_step_co2_kg = 9");
        let six = event(6, 1, "IOT:A-1");
        assert_eq!(guardian.inspect("Unbekannt", None, &six).len(), 1);
        assert_eq!(guardian.inspect("Stahl", None, &six), []);
    }

    #[test]
    fn rejects_unknown_keys_and_missing_default() {
        for rules in [
            "",
            "max_step_co2_kg = -1",
            "max_step_co2_kg = 1\nmax_distance = 2",
            "max_step_co2_kg = 1\n[industry.X]\nmax_distance = 2",
        ] {
            assert!(GuardianRules::from_toml(rules).is_err(), "{rules:?}");
        }
    }

    #[test]
    fn mass_ratio_and_transport_limits() {
        // Holzbau: 500 kg CO2 per tonne, 1500 km, at least 3 g per tonne-km.
        for (next, expected) in [
            (measured(500, 1_000, None), None),
            (measured(501, 1_000, None), Some(CheckType::MassRatio)),
            (measured(5, 1_000, Some(1_500)), None),
            (
                measured(5, 1_000, Some(1_501)),
                Some(CheckType::TransportDistance),
            ),
            // 20 t over 100 km need at least 6 kg.
            (measured(6, 20_000, Some(100)), None),
            (
                measured(5, 20_000, Some(100)),
                Some(CheckType::TransportDistance),
            ),
        ] {
            assert_eq!(violated(None, &next), Vec::from_iter(expected), "{next:?}");
        }
    }

    #[test]
    fn huge_values_do_not_overflow() {
        let next = measured(1, u64::MAX, Some(u64::MAX));
        assert_eq!(
            violated(None, &next),
            [CheckType::TransportDistance, CheckType::TransportDistance]
        );
    }

    #[derive(Debug)]
    struct Fixed(Result<SiteData, OracleError>);

    impl Oracle for Fixed {
        fn site(&self, _: &str) -> Result<SiteData, OracleError> {
            self.0.clone()
        }
    }

    fn at(location: &str, co2: u64, energy_kwh: Option<u64>) -> SupplyChainEvent {
        SupplyChainEvent {
            location: location.into(),
            energy_kwh,
            ..event(co2, 1, "IOT:A-1")
        }
    }

    #[test]
    fn mock_flags_protected_areas_and_too_little_co2_for_the_power() {
        let park = at("Forststrasse, Nationalpark Kalkalpen", 1, None);
        assert_eq!(violated(None, &park), [CheckType::ProtectedArea]);
        // The mock grid has 100 g per kWh, so 1000 kWh need 100 kg.
        assert_eq!(violated(None, &at("Linz", 100, Some(1_000))), []);
        assert_eq!(
            violated(None, &at("Linz", 99, Some(1_000))),
            [CheckType::GridMix]
        );
    }

    #[test]
    fn oracle_answer_replaces_the_mock() {
        let green = SiteData {
            protected_area: None,
            grid_g_co2_per_kwh: Some(0),
        };
        let guardian = verifier(DEFAULT_RULES).with_oracle(Arc::new(Fixed(Ok(green))));
        let next = at("Nationalpark Kalkalpen", 1, Some(1_000));
        assert_eq!(guardian.inspect("Holzbau", None, &next), []);
    }

    #[test]
    fn failing_oracle_falls_back_to_the_mock() {
        let broken = Fixed(Err(OracleError("offline".into())));
        let guardian = verifier(DEFAULT_RULES).with_oracle(Arc::new(broken));
        let findings = guardian.inspect("Holzbau", None, &at("Nationalpark Gesäuse", 1, None));
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.ends_with("(Quelle: Mock)"));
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
