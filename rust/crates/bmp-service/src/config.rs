//! `config.json`, read with the leniency of the Python code (`cfg.get(...) or default`, `int(...)`).

use std::collections::HashSet;
use std::fs;

use serde_json::{Map, Value};

use crate::py;
use crate::Error;

pub const DEFAULT_PATH: &str = "/etc/belfroi-mail-protect/config.json";
pub const FROM_NAME: &str = "Belfroi Mail Protect";

#[derive(Clone, Debug)]
pub struct Config {
    pub database: String,
    pub log_file: String,
    /// `https://<public_host>`, without trailing slash.
    pub site: String,
    /// Sender of the digests (challenges leave from the protected mailbox itself).
    pub from_address: String,
    pub sendmail: String,
    pub quarantine: String,
    pub sent: String,
    pub challenges_per_hour: i64,
    pub challenge_days: i64,
    pub digest_hour: i64,
    pub promo_url: String,
    pub skip_folders: HashSet<String>,
    pub protected: Vec<String>,
}

impl Default for Config {
    /// Values in force before the first successful load (they only matter for `or` fallbacks).
    fn default() -> Self {
        Config {
            database: "/var/lib/belfroi-mail-protect/bmp.db".into(),
            log_file: "/var/log/belfroi-mailprotect.log".into(),
            site: "https://protect.example.org".into(),
            from_address: "no-reply@example.org".into(),
            sendmail: "/usr/sbin/sendmail".into(),
            quarantine: "Quarantaine".into(),
            sent: "Sent".into(),
            challenges_per_hour: 20,
            challenge_days: 14,
            digest_hour: 9,
            promo_url: String::new(),
            skip_folders: ["Junk", "Trash", "Quarantaine"].iter().map(|s| s.to_string()).collect(),
            protected: Vec::new(),
        }
    }
}

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `m.get(key) or default`, for a value used as a string.
fn string_or(m: &Map<String, Value>, key: &str, default: &str) -> Result<String, Error> {
    match m.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(v) if truthy(v) => Err(format!("{key} : chaîne attendue").into()),
        _ => Ok(default.to_string()),
    }
}

/// `int(m.get(key, default))`.
fn int_or(m: &Map<String, Value>, key: &str, default: i64) -> Result<i64, Error> {
    let bad = || -> Error { format!("{key} : entier attendu").into() };
    let n: i128 = match m.get(key) {
        None => return Ok(default),
        Some(Value::Bool(b)) => i128::from(*b),
        Some(Value::Number(n)) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => i128::from(i),
            (_, Some(f)) if f.is_finite() => f.trunc() as i128,
            _ => return Err(bad()),
        },
        Some(Value::String(s)) => py::parse_int(s).ok_or_else(bad)?,
        Some(_) => return Err(bad()),
    };
    i64::try_from(n).map_err(|_| bad())
}

/// `str(value)` for the scalars a configuration may hold.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

/// `[x.strip().lower() for x in cfg.get(key, []) if x and x.strip()]`.
fn mailbox_list(cfg: &Map<String, Value>, key: &str) -> Result<Vec<String>, Error> {
    let items: Vec<Value> = match cfg.get(key) {
        None => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(Value::String(s)) => s.chars().map(|c| Value::String(c.to_string())).collect(),
        Some(Value::Object(o)) => o.keys().map(|k| Value::String(k.clone())).collect(),
        Some(_) => return Err(format!("{key} : liste attendue").into()),
    };
    let mut out = Vec::new();
    for item in items.iter().filter(|v| truthy(v)) {
        let Value::String(s) = item else {
            return Err(format!("{key} : entrée non textuelle").into());
        };
        let s = py::strip(s);
        if !s.is_empty() {
            out.push(s.to_lowercase());
        }
    }
    Ok(out)
}

impl Config {
    /// Parses `config.json`; `previous` supplies the values that Python keeps with `or <global>`.
    pub fn parse(data: &[u8], previous: &Config) -> Result<Config, Error> {
        let cfg = match serde_json::from_slice::<Value>(data)? {
            Value::Object(m) => m,
            _ => return Err("la configuration n'est pas un objet JSON".into()),
        };
        let required = |k: &str| cfg.get(k).is_some_and(truthy);
        if !required("public_host") || !required("from_address") {
            return Err("public_host et from_address sont obligatoires".into());
        }
        let empty = Map::new();
        let folders = match cfg.get("folders") {
            Some(Value::Object(m)) => m,
            Some(v) if truthy(v) => return Err("folders : objet attendu".into()),
            _ => &empty,
        };
        let public_host = py_str(&cfg["public_host"]);
        let site = format!("https://{}", py::strip(&public_host).trim_matches('/'));
        let from_address = match &cfg["from_address"] {
            Value::String(s) => s.clone(),
            _ => return Err("from_address : chaîne attendue".into()),
        };
        let quarantine = string_or(folders, "quarantine", "Quarantaine")?;
        let promo_url = match cfg.get("promo_url") {
            Some(v) if truthy(v) => py_str(v),
            _ if cfg.get("landing_page").is_some_and(truthy) => format!("{site}/?ref=defi"),
            _ => String::new(),
        };
        let skip_folders = [
            string_or(folders, "junk", "Junk")?,
            string_or(folders, "trash", "Trash")?,
            quarantine.clone(),
        ]
        .into_iter()
        .collect();
        Ok(Config {
            database: string_or(&cfg, "database", &previous.database)?,
            log_file: string_or(&cfg, "log_file", &previous.log_file)?,
            site,
            from_address,
            sendmail: string_or(&cfg, "sendmail", &previous.sendmail)?,
            sent: string_or(folders, "sent", "Sent")?,
            quarantine,
            challenges_per_hour: int_or(&cfg, "challenges_per_hour", 20)?,
            challenge_days: int_or(&cfg, "challenge_valid_days", 14)?,
            digest_hour: int_or(&cfg, "digest_hour", 9)?,
            promo_url,
            skip_folders,
            protected: mailbox_list(&cfg, "protected_mailboxes")?,
        })
    }

    pub fn read(path: &str, previous: &Config) -> Result<Config, Error> {
        Config::parse(&fs::read(path)?, previous)
    }

    pub fn is_protected(&self, mailbox: Option<&str>) -> bool {
        mailbox.is_some_and(|m| self.protected.iter().any(|p| p == m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<Config, Error> {
        Config::parse(json.as_bytes(), &Config::default())
    }

    #[test]
    fn defaults_and_normalisation() {
        let c = parse(
            r#"{"public_host": " protect.example.org/ ", "from_address": "no-reply@example.org",
                "protected_mailboxes": [" Alice@Example.org ", "", null, "bob@example.org"],
                "landing_page": true, "challenges_per_hour": "5", "digest_hour": 7.9}"#,
        )
        .unwrap();
        assert_eq!(c.site, "https://protect.example.org");
        assert_eq!(c.protected, vec!["alice@example.org", "bob@example.org"]);
        assert_eq!(c.promo_url, "https://protect.example.org/?ref=defi");
        assert_eq!((c.challenges_per_hour, c.challenge_days, c.digest_hour), (5, 14, 7));
        assert!(c.skip_folders.contains("Quarantaine") && c.skip_folders.contains("Junk"));
    }

    #[test]
    fn required_keys() {
        let e = parse(r#"{"public_host": "protect.example.org"}"#).unwrap_err();
        assert_eq!(e.to_string(), "public_host et from_address sont obligatoires");
        assert!(parse("[]").is_err());
        assert!(parse(r#"{"public_host": "h", "from_address": "a@example.org", "digest_hour": null}"#).is_err());
    }

    #[test]
    fn missing_paths_keep_previous_values() {
        let prev = Config { database: "/tmp/previous.db".into(), ..Config::default() };
        let c = Config::parse(br#"{"public_host": "h", "from_address": "a@example.org"}"#, &prev).unwrap();
        assert_eq!(c.database, "/tmp/previous.db");
    }
}
