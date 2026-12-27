//! Deterministic demo data. The signing key is public: never use it for real data.

use ed25519_dalek::SigningKey;
use ledger_kernel::{EventDraft, SupplyChainBatch};

use crate::LedgerState;

const DEMO_KEY_SEED: [u8; 32] = *b"openledger-earth-demo-key-v1!!!!";
const HOUR: u64 = 3_600;

pub(crate) fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&DEMO_KEY_SEED)
}

/// (step name, location, hours after start, CO2 kg, true cost cents, sensor)
type Step = (&'static str, &'static str, u64, u64, u64, &'static str);

const TIMBER: [Step; 4] = [
    (
        "Holzernte (PEFC)",
        "Forstbetrieb Steiermark",
        0,
        180,
        9_400,
        "GPS:FOREST-STM-01",
    ),
    (
        "Einschnitt und Verleimung",
        "Sägewerk Oberösterreich",
        72,
        420,
        18_600,
        "METER:SAW-OOE-07",
    ),
    (
        "Bahntransport",
        "Rail Cargo Austria",
        120,
        65,
        4_200,
        "TELEMATICS:RCA-4711",
    ),
    (
        "Umschlag und Lagerung",
        "Wien-Süd Logistics Hub",
        144,
        30,
        2_100,
        "SCALE:WIEN-SUED-02",
    ),
];

const STEEL: [Step; 4] = [
    (
        "Eisenerzabbau",
        "Erzberg, Steiermark",
        0,
        640,
        31_000,
        "SCALE:ERZBERG-03",
    ),
    (
        "H2-Direktreduktion",
        "Wasserstoff-Hochofen Linz",
        96,
        1_150,
        68_000,
        "METER:H2-LINZ-01",
    ),
    (
        "Bahntransport",
        "ÖBB Bahnlogistik",
        150,
        95,
        6_300,
        "TELEMATICS:OEBB-2290",
    ),
    (
        "Wareneingang und Prüfung",
        "Magna Werk Graz",
        174,
        25,
        1_800,
        "IOT:MAGNA-GRZ-11",
    ),
];

pub(crate) fn seed(state: &mut LedgerState) {
    add(
        state,
        SupplyChainBatch::new(
            "AT-TIMBER-2026-01",
            "Brettschichtholz-Träger",
            "Holzbau",
            245_000,
        ),
        1_772_434_800, // 2026-03-02 07:00 UTC
        &TIMBER,
    );
    add(
        state,
        SupplyChainBatch::new(
            "AT-STEEL-2026-02",
            "Grüner Spezialstahl",
            "Stahlindustrie",
            890_000,
        ),
        1_773_039_600, // 2026-03-09 07:00 UTC
        &STEEL,
    );
}

fn add(state: &mut LedgerState, batch: SupplyChainBatch, start: u64, steps: &[Step]) {
    let index = state.add_batch(batch);
    for (step_index, &(name, location, hours, co2, cost, sensor)) in (0..).zip(steps) {
        let batch = state.batch_at(index);
        let event = EventDraft {
            batch_id: batch.id.clone(),
            step_index,
            step_name: name.into(),
            location: location.into(),
            previous_hash: batch.head_hash().to_owned(),
            timestamp_utc: start + hours * HOUR,
            co2_emissions_kg: co2,
            true_cost_cents: cost,
            sensor_source: sensor.into(),
        }
        .sign(state.key());
        state.submit(index, event);
    }
}
