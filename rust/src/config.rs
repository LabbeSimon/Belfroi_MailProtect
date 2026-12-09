//! Reading `config.json` with the leniency of the Python code (`cfg.get(...)`, `int(...)`, `str(...)`).

use std::env;
use std::fs;

use serde_json::{Map, Value};

use crate::py;
use crate::Error;

pub const DEFAULT_PATH: &str = "/etc/belfroi-mail-protect/config.json";

pub fn path() -> String {
    env::var("BMP_CONFIG").unwrap_or_else(|_| DEFAULT_PATH.to_string())
}

pub fn load() -> Result<Map<String, Value>, Error> {
    let data = fs::read(path())?;
    match serde_json::from_slice(&data)? {
        Value::Object(map) => Ok(map),
        _ => Err("configuration is not a JSON object".into()),
    }
}

/// Python truthiness of a JSON value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `{x.strip().lower() for x in cfg.get(key, []) if x and x.strip()}` (order kept).
pub fn string_set(cfg: &Map<String, Value>, key: &str) -> Result<Vec<String>, Error> {
    let items: Vec<Value> = match cfg.get(key) {
        None => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(Value::String(s)) => s.chars().map(|c| Value::String(c.to_string())).collect(),
        Some(Value::Object(o)) => o.keys().map(|k| Value::String(k.clone())).collect(),
        Some(_) => return Err(format!("{key} is not iterable").into()),
    };
    let mut out: Vec<String> = Vec::new();
    for item in items.iter().filter(|v| truthy(v)) {
        let Value::String(s) = item else { return Err(format!("{key}: non-string entry").into()) };
        let s = py::strip(s);
        if !s.is_empty() {
            let s = s.to_lowercase();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    Ok(out)
}

/// `cfg.get(key) or default` for a value that must then be a string.
pub fn string_or(cfg: &Map<String, Value>, key: &str, default: &str) -> Result<String, Error> {
    match cfg.get(key) {
        Some(v) if truthy(v) => match v {
            Value::String(s) => Ok(s.clone()),
            _ => Err(format!("{key} is not a string").into()),
        },
        _ => Ok(default.to_string()),
    }
}

/// `int(cfg.get(key, default))`.
pub fn int_or(cfg: &Map<String, Value>, key: &str, default: i128) -> Result<i128, Error> {
    let bad = || -> Error { format!("{key} is not an integer").into() };
    match cfg.get(key) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(i128::from(*b)),
        Some(Value::Number(n)) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => Ok(i128::from(i)),
            (_, Some(u), _) => Ok(i128::from(u)),
            (_, _, Some(f)) if f.is_finite() => Ok(f.trunc() as i128),
            _ => Err(bad()),
        },
        Some(Value::String(s)) => py::parse_int(s).ok_or_else(bad),
        Some(_) => Err(bad()),
    }
}

/// `str(cfg.get(key) or default)`.
pub fn display_or(cfg: &Map<String, Value>, key: &str, default: &str) -> String {
    match cfg.get(key) {
        Some(v) if truthy(v) => match v {
            Value::String(s) => s.clone(),
            Value::Bool(_) => "True".to_string(),
            other => other.to_string(),
        },
        _ => default.to_string(),
    }
}
