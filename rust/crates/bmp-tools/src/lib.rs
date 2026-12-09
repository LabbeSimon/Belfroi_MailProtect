//! Admin tools of Belfroi Mail Protect, ported from `tools/bmp-gen-sieve` and `tools/bmp-init-db`.

pub mod args;
pub mod py;
pub mod sieve;

use serde_json::{Map, Value};
use std::fs;

pub const DEFAULT_CONFIG: &str = "/etc/belfroi-mail-protect/config.json";

/// Reads the JSON configuration; like the Python tools, the top level must be an object.
pub fn load_config(path: &str) -> Result<Map<String, Value>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{path} : {e}"))?;
    match serde_json::from_str(&text).map_err(|e| format!("{path} : {e}"))? {
        Value::Object(map) => Ok(map),
        _ => Err(format!("{path} : la configuration doit être un objet JSON")),
    }
}

/// `cfg.get(key) or default` for a value used as a path.
pub fn path_setting(cfg: &Map<String, Value>, key: &str, default: &str) -> Result<String, String> {
    match py::get_truthy(cfg, key) {
        None => Ok(default.to_string()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("{key} doit être une chaîne")),
    }
}
