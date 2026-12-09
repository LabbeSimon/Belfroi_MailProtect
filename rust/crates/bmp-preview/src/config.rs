//! Configuration : /etc/belfroi-mail-protect/config.json (ou BMP_CONFIG), puis BMP_DB, BMP_MAILDIR
//! et BMP_QUARANTINE qui ont priorité.

use serde_json::Value;

pub struct Config {
    pub db: String,
    pub maildir: String,
    pub quarantine: String,
    /// `None` : réglage « protected » de la base (anciennes installations).
    pub protected: Option<Vec<String>>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn non_empty(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
}

pub fn path() -> String {
    env("BMP_CONFIG").unwrap_or_else(|| "/etc/belfroi-mail-protect/config.json".to_string())
}

pub fn load() -> Config {
    let cfg: Value = std::fs::read(path())
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .filter(Value::is_object)
        .unwrap_or(Value::Null);
    let protected = cfg
        .get("protected_mailboxes")
        .and_then(Value::as_array)
        .filter(|list| !list.is_empty())
        .map(|list| {
            list.iter()
                .map(|x| match x {
                    Value::String(s) => s.trim().to_lowercase(),
                    other => other.to_string().trim().to_lowercase(),
                })
                .filter(|s| !s.is_empty())
                .collect()
        });
    Config {
        db: env("BMP_DB")
            .or_else(|| non_empty(cfg.get("database")))
            .unwrap_or_else(|| "/var/lib/belfroi-mail-protect/bmp.db".to_string()),
        maildir: env("BMP_MAILDIR")
            .or_else(|| non_empty(cfg.get("maildir")))
            .unwrap_or_else(|| "/var/vmail/%d/%n".to_string()),
        quarantine: env("BMP_QUARANTINE")
            .or_else(|| non_empty(cfg.get("folders").and_then(|f| f.get("quarantine"))))
            .unwrap_or_else(|| "Quarantaine".to_string()),
        protected,
    }
}
