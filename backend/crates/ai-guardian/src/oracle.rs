//! External facts about a site. No real data source is connected yet: without
//! one, or when it fails, [`mock_site`] answers.

use std::fmt::Debug;

/// Protected areas the mock knows, matched as part of the location text.
const MOCK_PROTECTED_AREAS: [&str; 4] = [
    "Nationalpark Donau-Auen",
    "Nationalpark Gesäuse",
    "Nationalpark Hohe Tauern",
    "Nationalpark Kalkalpen",
];
/// Illustrative value, not a measured grid mix.
const MOCK_GRID_G_CO2_PER_KWH: u64 = 100;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteData {
    /// Name of the protected area the site lies in.
    pub protected_area: Option<String>,
    /// CO2 of one kWh from the local grid.
    pub grid_g_co2_per_kwh: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleError(pub String);

/// Adapter to an external data source. The call is synchronous and runs while
/// the ledger is locked, so an implementation needs a short timeout.
pub trait Oracle: Debug + Send + Sync {
    fn site(&self, location: &str) -> Result<SiteData, OracleError>;
}

/// Offline stand-in: the same location always gives the same answer.
#[must_use]
pub fn mock_site(location: &str) -> SiteData {
    SiteData {
        protected_area: MOCK_PROTECTED_AREAS
            .into_iter()
            .find(|area| location.contains(area))
            .map(str::to_owned),
        grid_g_co2_per_kwh: Some(MOCK_GRID_G_CO2_PER_KWH),
    }
}
