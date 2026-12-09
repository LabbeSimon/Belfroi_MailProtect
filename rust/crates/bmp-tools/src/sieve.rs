//! Generation of the two global Sieve scripts; output must match `tools/bmp-gen-sieve` byte for byte.

use crate::py;
use serde_json::{Map, Value};

pub const PROTECT: &str = "belfroi-protect.sieve";
pub const SPAM: &str = "spam-to-folder.sieve";

type Config = Map<String, Value>;

/// Sieve quoted string.
fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn str_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| q(s)).collect();
    format!("[{}]", quoted.join(", "))
}

/// `^[^\s"\\@]+@[^\s"\\@]+\.[^\s"\\@]+$`
fn is_address(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    let forbidden = |c: char| py::is_space(c) || matches!(c, '"' | '\\');
    !local.is_empty()
        && !s.chars().any(forbidden)
        && !domain.contains('@')
        && domain.char_indices().any(|(i, c)| c == '.' && i > 0 && i + 1 < domain.len())
}

/// Protected mailboxes, lowercased and deduplicated in configuration order.
pub fn mailboxes(cfg: &Config) -> Result<Vec<String>, String> {
    let raw: Vec<String> = match cfg.get("protected_mailboxes") {
        None => Vec::new(),
        Some(Value::Array(items)) => items.iter().map(py::to_str).collect(),
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(Value::String(s)) => s.chars().map(String::from).collect(),
        Some(_) => return Err("protected_mailboxes doit être une liste".into()),
    };
    let mut boxes: Vec<String> = Vec::new();
    for b in raw {
        let b = b.trim_matches(py::is_space).to_lowercase();
        if b.is_empty() {
            continue;
        }
        if !is_address(&b) {
            return Err(format!(
                "adresse invalide dans protected_mailboxes : {}",
                py::str_repr(&b)
            ));
        }
        if !boxes.contains(&b) {
            boxes.push(b);
        }
    }
    Ok(boxes)
}

/// `(cfg.get("folders") or {}).get(key) or default`
fn folder(cfg: &Config, key: &str, default: &str) -> Result<String, String> {
    match py::get_truthy(cfg, "folders") {
        None => Ok(default.into()),
        Some(Value::Object(folders)) => {
            Ok(py::get_truthy(folders, key).map_or_else(|| default.into(), py::to_str))
        }
        Some(_) => Err("folders doit être un objet".into()),
    }
}

const HEAD_PROTECT: &str = "\
# Belfroi Mail Protect — généré par tools/bmp-gen-sieve, ne pas modifier à la main.
# sieve_before2 : verdict de bmp-check pour les boîtes protégées.
# Règle d'or : si bmp-check échoue, « execute » est faux et le message suit le circuit normal.
";

const HEAD_SPAM: &str = "\
# Belfroi Mail Protect — généré par tools/bmp-gen-sieve, ne pas modifier à la main.
# sieve_before : spam (X-Spam: Yes) rangé dans Junk, sauf pour les boîtes protégées
# (pour elles, belfroi-protect.sieve décide).
";

pub fn gen_protect(cfg: &Config) -> Result<String, String> {
    let boxes = mailboxes(cfg)?;
    let quarantine = folder(cfg, "quarantine", "Quarantaine")?;
    let junk = folder(cfg, "junk", "Junk")?;
    let banner = cfg.get("banner").is_none_or(py::truthy);
    if boxes.is_empty() {
        return Ok(format!("{HEAD_PROTECT}# Aucune boîte protégée dans la configuration.\n"));
    }
    let (filter_ext, filter) = if banner {
        (
            "\"vnd.dovecot.filter\", ",
            "    if string :matches \"${bmp_verdict}\" \"allow|*\" {\n      filter \"bmp-banner\" [\"${1}\"];\n    }\n",
        )
    } else {
        ("", "")
    };
    Ok(format!(
        r#"{HEAD_PROTECT}require ["fileinto", "mailbox", "variables", "envelope", "vnd.dovecot.execute", {filter_ext}"vnd.dovecot.environment", "environment"];

if environment :is "vnd.dovecot.username" {boxes} {{
  set "bmp_box" "";
  if environment :matches "vnd.dovecot.username" "*" {{ set :lower "bmp_box" "${{1}}"; }}
  set "bmp_from" "";
  if envelope :all :matches "from" "*" {{ set "bmp_from" "${{1}}"; }}
  if execute :pipe :output "bmp_verdict" "bmp-check" ["${{bmp_box}}", "${{bmp_from}}"] {{
    if string :matches "${{bmp_verdict}}" "quarantine*" {{
      fileinto :create {quarantine};
      stop;
    }}
{filter}  }}
  if header :is "X-Spam" "Yes" {{
    fileinto {junk};
    stop;
  }}
}}
"#,
        boxes = str_list(&boxes),
        quarantine = q(&quarantine),
        junk = q(&junk),
    ))
}

pub fn gen_spam(cfg: &Config) -> Result<String, String> {
    let boxes = mailboxes(cfg)?;
    let junk = q(&folder(cfg, "junk", "Junk")?);
    if boxes.is_empty() {
        return Ok(format!(
            "{HEAD_SPAM}require [\"fileinto\"];\nif header :is \"X-Spam\" \"Yes\" {{\n        fileinto {junk};\n}}\n"
        ));
    }
    Ok(format!(
        r#"{HEAD_SPAM}require ["fileinto", "environment", "vnd.dovecot.environment", "variables"];

if allof (header :is "X-Spam" "Yes",
          not environment :is "vnd.dovecot.username" {boxes}) {{
        fileinto {junk};
}}
"#,
        boxes = str_list(&boxes),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_pattern() {
        for ok in ["a@example.org", "a.b@x.y.z", "a@b..c", "a@b.c."] {
            assert!(is_address(ok), "{ok}");
        }
        for bad in ["", "a", "@example.org", "a@", "a@example", "a@.org", "a@org.", "a@b@c.d", "x\"@example.org", "a b@c.d", "a\\@c.d"] {
            assert!(!is_address(bad), "{bad}");
        }
    }
}
