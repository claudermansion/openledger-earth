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
use ledger_kernel::EventDraft;

const USAGE: &str = "\
openledger keygen --out <key-file>
openledger sign-event --key <key-file> --batch <id> --step-index <n>
    --step-name <text> --location <text> --previous-hash <hex>
    --co2-kg <n> --true-cost-cents <n> --sensor <TYPE:ID> [--timestamp <unix>] [--mass-kg <n>] [--distance-km <n>] [--energy-kwh <n>]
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

/// Writes a new private key, readable only by its owner, and returns the
/// public key. An existing file is never overwritten.
fn keygen(path: &Path) -> Result<String> {
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).map_err(|error| error.to_string())?;

    let mut file = OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    writeln!(file.open(path)?, "{}", hex::encode(seed))?;

    Ok(hex::encode(
        SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
    ))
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
    let draft = EventDraft {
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
    };
    options.finish()?;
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
    use ledger_kernel::SupplyChainEvent;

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
