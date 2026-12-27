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
use ledger_kernel::{Disclosure, EventDraft, SupplyChainEvent};

const USAGE: &str = "\
openledger keygen --out <key-file>
openledger sign-event --key <key-file> --batch <id> --step-index <n>
    --step-name <text> --location <text> --previous-hash <hex>
    --co2-kg <n> --true-cost-cents <n> --sensor <TYPE:ID> [--timestamp <unix>] [--mass-kg <n>] [--distance-km <n>] [--energy-kwh <n>]
    [--secrets <json-object-file> --disclosure-out <file>]
openledger verify-disclosure --event <json-file> --disclosure <json-file>
openledger submit --event <json-file|-> [--url http://127.0.0.1:8080]";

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

/// Salts every entry of a `{"name": "value"}` file and stores what is needed to
/// disclose it later. Returns name and commitment for the event.
fn commit(secrets: &Path, out: &Path) -> Result<BTreeMap<String, String>> {
    let secrets: BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(secrets)?)?;
    let mut disclosures = Vec::new();
    for (name, value) in secrets {
        let mut salt = [0_u8; 32];
        getrandom::fill(&mut salt).map_err(|error| error.to_string())?;
        disclosures.push(Disclosure::new(name, value, salt));
    }
    write_private(out, &serde_json::to_string_pretty(&disclosures)?)?;
    Ok(disclosures
        .iter()
        .map(|d| (d.name.clone(), d.commitment()))
        .collect())
}

/// Checks a list of disclosures against a signed event.
fn verify_disclosure(event: &Path, disclosure: &Path) -> Result<String> {
    let event: SupplyChainEvent = serde_json::from_str(&std::fs::read_to_string(event)?)?;
    let disclosures: Vec<Disclosure> = serde_json::from_str(&std::fs::read_to_string(disclosure)?)?;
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
    hex::decode_to_slice(std::fs::read_to_string(path)?.trim(), &mut seed)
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
    if let Some((secrets, out)) = secrets {
        draft.commitments = commit(Path::new(&secrets), Path::new(&out))?;
    }
    Ok(serde_json::to_string_pretty(&draft.sign(&key))?)
}

fn submit(event: &str, url: &str) -> Result<String> {
    let body = if event == "-" {
        let mut body = String::new();
        std::io::stdin().read_to_string(&mut body)?;
        body
    } else {
        std::fs::read_to_string(event)?
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    let mut response = agent
        .post(format!("{}/api/v1/events", url.trim_end_matches('/')))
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
}
