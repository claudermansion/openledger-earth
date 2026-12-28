//! Edge signer: the private key stays on this machine, only signed events leave.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use ledger_kernel::{Disclosure, EventDraft, SupplyChainBatch, SupplyChainEvent};
use serde::Deserialize;

const USAGE: &str = "\
openledger keygen --out <key-file>
openledger sign-event --key <key-file> --batch <id> --step-index <n>
    --step-name <text> --location <text> --previous-hash <hex>
    --co2-kg <n> --true-cost-cents <n> --sensor <TYPE:ID> [--timestamp <unix>] [--mass-kg <n>] [--distance-km <n>] [--energy-kwh <n>]
    [--secrets <json-object-file> --disclosure-out <file>]
openledger verify-disclosure --event <json-file> --disclosure <json-file>
openledger sign-batch --key <key-file> --file <erp-export.csv|.json> [--url http://127.0.0.1:8080]
openledger submit --event <json-file|-> [--url http://127.0.0.1:8080]";

/// The most events a node takes in one import.
const MAX_IMPORT_ROWS: usize = 1_000;
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Fehler: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    let mut options = Options::parse(rest)?;
    let output = match command.as_str() {
        "keygen" => {
            let out = options.take("out")?;
            options.finish()?;
            keygen(Path::new(&out))?
        }
        "sign-event" => sign_event(options)?,
        "sign-batch" => {
            let key = options.take("key")?;
            let file = options.take("file")?;
            let url = options
                .take("url")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into());
            options.finish()?;
            let rows = read_rows(Path::new(&file))?;
            let events = sign_rows(&read_key(Path::new(&key))?, rows, |batch| head(&url, batch))?;
            serde_json::to_string_pretty(&events)?
        }
        "verify-disclosure" => {
            let event = options.take("event")?;
            let disclosure = options.take("disclosure")?;
            options.finish()?;
            verify_disclosure(Path::new(&event), Path::new(&disclosure))?
        }
        "submit" => {
            let event = options.take("event")?;
            let url = options
                .take("url")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into());
            options.finish()?;
            submit(&event, &url)?
        }
        _ => return Err(USAGE.into()),
    };
    Ok(output)
}

/// `--name value` pairs. Unknown and repeated names are errors.
struct Options(BTreeMap<String, String>);

impl Options {
    fn parse(args: &[String]) -> Result<Self> {
        let mut options = BTreeMap::new();
        for pair in args.chunks(2) {
            let [name, value] = pair else {
                return Err(format!("Wert fehlt für {}", pair.join(" ")).into());
            };
            let name = name
                .strip_prefix("--")
                .ok_or_else(|| format!("Unbekanntes Argument {name}"))?;
            if options.insert(name.to_owned(), value.clone()).is_some() {
                return Err(format!("--{name} ist doppelt angegeben").into());
            }
        }
        Ok(Self(options))
    }

    fn take(&mut self, name: &str) -> Result<String> {
        self.0
            .remove(name)
            .ok_or_else(|| format!("--{name} fehlt").into())
    }

    fn number<T: std::str::FromStr>(&mut self, name: &str) -> Result<T> {
        let value = self.take(name)?;
        value
            .parse()
            .map_err(|_| format!("--{name} ist keine gültige Zahl: {value}").into())
    }

    fn optional_number<T: std::str::FromStr>(&mut self, name: &str) -> Result<Option<T>> {
        if self.0.contains_key(name) {
            self.number(name).map(Some)
        } else {
            Ok(None)
        }
    }

    fn finish(&self) -> Result<()> {
        match self.0.keys().next() {
            Some(name) => Err(format!("Unbekannte Option --{name}").into()),
            None => Ok(()),
        }
    }
}

/// Writes a new private key and returns the public key.
fn keygen(path: &Path) -> Result<String> {
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).map_err(|error| error.to_string())?;

    write_private(path, &hex::encode(seed))?;

    Ok(hex::encode(
        SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
    ))
}

/// Creates a file readable only by its owner. Never overwrites.
fn write_private(path: &Path, content: &str) -> Result<()> {
    let mut file = OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    writeln!(file.open(path)?, "{content}")?;
    Ok(())
}

/// Salts every entry of a `{"name": "value"}` file. Returns what is needed to
/// disclose it later.
fn commit(secrets: &Path) -> Result<Vec<Disclosure>> {
    let secrets: BTreeMap<String, String> = serde_json::from_str(&read_text(secrets)?)?;
    let mut disclosures = Vec::new();
    for (name, value) in secrets {
        let mut salt = [0_u8; 32];
        getrandom::fill(&mut salt).map_err(|error| error.to_string())?;
        disclosures.push(Disclosure::new(name, value, salt));
    }
    Ok(disclosures)
}

/// Checks a list of disclosures against a signed event.
fn verify_disclosure(event: &Path, disclosure: &Path) -> Result<String> {
    let event: SupplyChainEvent = serde_json::from_str(&read_text(event)?)?;
    let disclosures: Vec<Disclosure> = serde_json::from_str(&read_text(disclosure)?)?;
    if disclosures.is_empty() {
        return Err("Keine Offenlegung in der Datei".into());
    }
    let mut lines = vec![format!(
        "Signiert von {} (Zulassung des Ausstellers separat prüfen)",
        event.issuer_pubkey
    )];
    for disclosure in disclosures {
        event.verify_disclosure(&disclosure)?;
        lines.push(format!(
            "bestätigt: {} = {}",
            disclosure.name, disclosure.value
        ));
    }
    Ok(lines.join("\n"))
}

fn read_key(path: &Path) -> Result<SigningKey> {
    let mut seed = [0_u8; 32];
    hex::decode_to_slice(read_text(path)?.trim(), &mut seed)
        .map_err(|_| "Schlüsseldatei enthält keinen 32-Byte-Hex-Schlüssel")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn sign_event(mut options: Options) -> Result<String> {
    let key = read_key(Path::new(&options.take("key")?))?;
    let timestamp_utc = match options.optional_number("timestamp")? {
        Some(timestamp) => timestamp,
        None => SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    };
    let mut draft = EventDraft {
        batch_id: options.take("batch")?,
        step_index: options.number("step-index")?,
        step_name: options.take("step-name")?,
        location: options.take("location")?,
        previous_hash: options.take("previous-hash")?,
        timestamp_utc,
        co2_emissions_kg: options.number("co2-kg")?,
        true_cost_cents: options.number("true-cost-cents")?,
        sensor_source: options.take("sensor")?,
        mass_kg: options.optional_number("mass-kg")?,
        distance_km: options.optional_number("distance-km")?,
        energy_kwh: options.optional_number("energy-kwh")?,
        commitments: BTreeMap::new(),
    };
    let secrets = if options.0.contains_key("secrets") {
        Some((options.take("secrets")?, options.take("disclosure-out")?))
    } else {
        None
    };
    // Before anything is written, so a typo leaves no file behind.
    options.finish()?;
    let mut disclosure_file = None;
    if let Some((secrets, out)) = secrets {
        let disclosures = commit(Path::new(&secrets))?;
        draft.commitments = disclosures
            .iter()
            .map(|d| (d.name.clone(), d.commitment()))
            .collect();
        disclosure_file = Some((out, serde_json::to_string_pretty(&disclosures)?));
    }
    let event = draft.sign(&key);
    event.check_limits()?;
    if let Some((out, content)) = disclosure_file {
        write_private(Path::new(&out), &content)?;
    }
    Ok(serde_json::to_string_pretty(&event)?)
}

/// One line of an ERP export: an event before it has a place in a chain.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    batch_id: String,
    step_name: String,
    location: String,
    timestamp_utc: u64,
    co2_emissions_kg: u64,
    true_cost_cents: u64,
    sensor_source: String,
    mass_kg: Option<u64>,
    distance_km: Option<u64>,
    energy_kwh: Option<u64>,
}

/// Excel and other Windows tools put a byte order mark in front.
fn without_bom(text: &str) -> &str {
    text.trim_start_matches('\u{feff}')
}

fn read_text(path: impl AsRef<Path>) -> Result<String> {
    Ok(without_bom(&std::fs::read_to_string(path)?).to_owned())
}

/// A JSON array for `.json` files, otherwise CSV with a header line.
fn read_rows(path: &Path) -> Result<Vec<Row>> {
    let content = read_text(path)?;
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        Ok(serde_json::from_str(&content)?)
    } else {
        Ok(csv::Reader::from_reader(content.as_bytes())
            .deserialize()
            .collect::<std::result::Result<_, _>>()?)
    }
}

/// Next step index and previous hash of a batch.
type Head = (u32, String);

/// Signs the rows in order. `head` is asked once per batch.
fn sign_rows(
    key: &SigningKey,
    rows: Vec<Row>,
    head: impl Fn(&str) -> Result<Head>,
) -> Result<Vec<SupplyChainEvent>> {
    if rows.len() > MAX_IMPORT_ROWS {
        return Err(format!("Höchstens {MAX_IMPORT_ROWS} Zeilen je Datei, bitte aufteilen").into());
    }
    let mut heads = BTreeMap::<String, Head>::new();
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        let (step_index, previous_hash) = match heads.remove(&row.batch_id) {
            Some(known) => known,
            None => head(&row.batch_id)?,
        };
        let event = EventDraft {
            batch_id: row.batch_id,
            step_index,
            step_name: row.step_name,
            location: row.location,
            previous_hash,
            timestamp_utc: row.timestamp_utc,
            co2_emissions_kg: row.co2_emissions_kg,
            true_cost_cents: row.true_cost_cents,
            sensor_source: row.sensor_source,
            mass_kg: row.mass_kg,
            distance_km: row.distance_km,
            energy_kwh: row.energy_kwh,
            commitments: BTreeMap::new(),
        }
        .sign(key);
        event
            .check_limits()
            .map_err(|error| format!("Zeile {}: {error}", events.len() + 1))?;
        let next = step_index.checked_add(1).ok_or("Kette ist voll")?;
        heads.insert(event.batch_id.clone(), (next, event.event_hash.clone()));
        events.push(event);
    }
    Ok(events)
}

/// Asks the node where a batch currently ends.
fn head(url: &str, batch: &str) -> Result<Head> {
    if !batch
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    {
        return Err(format!("Ungültige Chargen-ID: {batch}").into());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .into();
    let body = agent
        .get(format!(
            "{}/api/v1/batches/{batch}",
            url.trim_end_matches('/')
        ))
        .call()
        .map_err(|error| format!("Charge {batch}: {error}"))?
        .body_mut()
        .with_config()
        .limit(64 * 1024 * 1024)
        .read_to_string()?;
    let found: SupplyChainBatch = serde_json::from_str(&body)?;
    Ok((
        u32::try_from(found.events.len())?,
        found.head_hash().to_owned(),
    ))
}

fn submit(event: &str, url: &str) -> Result<String> {
    let body = if event == "-" {
        let mut body = String::new();
        std::io::stdin().read_to_string(&mut body)?;
        without_bom(&body).to_owned()
    } else {
        read_text(event)?
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .into();
    let mut response = agent
        .post(format!(
            "{}/api/v1/events{}",
            url.trim_end_matches('/'),
            // A list, as written by `sign-batch`, goes to the import.
            if body.trim_start().starts_with('[') {
                "/import"
            } else {
                ""
            }
        ))
        .content_type("application/json")
        .send(body)?;
    let status = response.status();
    let text = response.body_mut().read_to_string()?;
    if status.is_success() {
        Ok(text)
    } else {
        Err(format!("{status}: {text}").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn generated_key_signs_verifiable_events() {
        let path = std::env::temp_dir().join(format!("openledger-{}.key", std::process::id()));
        let file = path.display();
        let pubkey = run(&args(&format!("keygen --out {file}"))).unwrap();
        assert!(run(&args(&format!("keygen --out {file}"))).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let json = run(&args(&format!(
            "sign-event --key {file} --batch B-1 --step-index 0 --step-name Ernte \
             --location Graz --previous-hash 00 --co2-kg 5 --true-cost-cents 100 \
             --sensor IOT:1 --timestamp 42 --mass-kg 9"
        )))
        .unwrap();
        std::fs::remove_file(&path).unwrap();

        let event: SupplyChainEvent = serde_json::from_str(&json).unwrap();
        event.verify_signature().unwrap();
        assert_eq!(event.issuer_pubkey, pubkey);
        assert_eq!(event.timestamp_utc, 42);
        assert_eq!((event.mass_kg, event.distance_km), (Some(9), None));
    }

    #[test]
    fn secrets_stay_out_of_the_event_and_can_be_disclosed() {
        let file = |name: &str| {
            std::env::temp_dir().join(format!("openledger-{}-{name}", std::process::id()))
        };
        let [key, secrets, out, event] = ["d.key", "secrets", "disclosure", "event"].map(file);
        run(&args(&format!("keygen --out {}", key.display()))).unwrap();
        std::fs::write(&secrets, r#"{"supplier":"Muster AG"}"#).unwrap();
        let sign = format!(
            "sign-event --key {} --batch B-1 --step-index 0 --step-name Ernte \
             --location Graz --previous-hash 00 --co2-kg 5 --true-cost-cents 100 \
             --sensor IOT:1 --secrets {} --disclosure-out {}",
            key.display(),
            secrets.display(),
            out.display()
        );
        let json = run(&args(&sign)).unwrap();
        assert!(!json.contains("Muster AG"));
        // The salts are never overwritten.
        assert!(run(&args(&sign)).is_err());

        std::fs::write(&event, json).unwrap();
        let verify = format!(
            "verify-disclosure --event {} --disclosure {}",
            event.display(),
            out.display()
        );
        assert!(
            run(&args(&verify))
                .unwrap()
                .ends_with("bestätigt: supplier = Muster AG")
        );
        let changed = std::fs::read_to_string(&out)
            .unwrap()
            .replace("Muster AG", "Andere AG");
        std::fs::write(&out, changed).unwrap();
        assert!(run(&args(&verify)).is_err());
        for path in [key, secrets, out, event] {
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn a_byte_order_mark_is_ignored() {
        assert_eq!(without_bom("\u{feff}[1]"), "[1]");
    }

    #[test]
    fn rows_the_node_would_refuse_are_not_signed() {
        let row = |location: &str| Row {
            batch_id: "B-1".into(),
            step_name: "Ernte".into(),
            location: location.into(),
            timestamp_utc: 1,
            co2_emissions_kg: 5,
            true_cost_cents: 100,
            sensor_source: "IOT:1".into(),
            mass_kg: None,
            distance_km: None,
            energy_kwh: None,
        };
        let key = SigningKey::from_bytes(&[7; 32]);
        let head = |_: &str| Ok((0, "00".to_owned()));
        assert!(sign_rows(&key, vec![row("Graz\nWerk 2")], head).is_err());
        let many = (0..=MAX_IMPORT_ROWS).map(|_| row("Graz")).collect();
        assert!(sign_rows(&key, many, head).is_err());
    }

    #[test]
    fn rejects_bad_arguments() {
        for line in [
            "",
            "nope",
            "keygen",
            "keygen --out",
            "keygen out x",
            "submit --event a --event b",
            "submit --event a --colour red",
        ] {
            assert!(run(&args(line)).is_err(), "{line:?}");
        }
    }

    #[test]
    fn an_erp_export_is_signed_as_a_chain() {
        let path = std::env::temp_dir().join(format!("openledger-{}.csv", std::process::id()));
        std::fs::write(
            &path,
            "\u{feff}batch_id,step_name,location,timestamp_utc,co2_emissions_kg,\
             true_cost_cents,sensor_source,mass_kg\n\
             B-1,Ernte,Graz,1,5,100,ERP:1,9\n\
             B-2,Ernte,Linz,1,5,100,ERP:1,\n\
             B-1,\"Sägen, grob\",Graz,2,5,100,ERP:1,\n",
        )
        .unwrap();
        let rows = read_rows(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let key = SigningKey::from_bytes(&[7; 32]);
        let events = sign_rows(&key, rows, |batch| Ok((4, format!("head-{batch}")))).unwrap();

        assert_eq!(events.len(), 3);
        for event in &events {
            event.verify_signature().unwrap();
        }
        assert_eq!((events[0].step_index, events[0].mass_kg), (4, Some(9)));
        assert_eq!(events[1].previous_hash, "head-B-2");
        assert_eq!(events[2].step_index, 5);
        assert_eq!(events[2].previous_hash, events[0].event_hash);
    }
}
