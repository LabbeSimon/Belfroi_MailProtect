//! bmp-init-db: creates (or completes) the SQLite database. Idempotent; a new database
//! starts in "observe" mode.

use bmp_tools::args::{Opt, Spec};
use bmp_tools::{load_config, path_setting, DEFAULT_CONFIG};
use rusqlite::{Connection, OptionalExtension};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

/// Schema used when --schema is not given (same file as the Python tool's default).
const SCHEMA: &str = include_str!("../../../../../service/schema.sql");

const SPEC: Spec = Spec {
    prog: "bmp-init-db",
    usage: "usage: bmp-init-db [-h] [--config CONFIG] [--schema SCHEMA]",
    help: "Crée la base de Belfroi Mail Protect.

options:
  -h, --help       show this help message and exit
  --config CONFIG
  --schema SCHEMA",
    options: &[
        Opt { name: "config", takes_value: true },
        Opt { name: "schema", takes_value: true },
    ],
};

fn run() -> Result<(), String> {
    let args = SPEC.parse(std::env::args().skip(1));
    let config = match args.get("config") {
        Some(Some(c)) => c.clone(),
        _ => std::env::var("BMP_CONFIG").unwrap_or_else(|_| DEFAULT_CONFIG.into()),
    };
    let cfg = load_config(&config)?;
    let path = path_setting(&cfg, "database", "/var/lib/belfroi-mail-protect/bmp.db")?;
    if let Some(dir) = Path::new(&path).parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| format!("{} : {e}", dir.display()))?;
    }
    let schema = match args.get("schema") {
        Some(Some(file)) => fs::read_to_string(file).map_err(|e| format!("{file} : {e}"))?,
        _ => SCHEMA.to_string(),
    };
    let db_err = |e: rusqlite::Error| format!("{path} : {e}");
    let db = Connection::open(&path).map_err(db_err)?;
    db.execute_batch(&schema).map_err(db_err)?;
    db.execute("INSERT OR IGNORE INTO settings(k, v) VALUES ('mode', 'observe')", [])
        .map_err(db_err)?;
    let legacy = db
        .query_row("SELECT v FROM settings WHERE k='protected'", [], |_| Ok(()))
        .optional()
        .map_err(db_err)?;
    drop(db);
    println!("Base prête : {path}");
    if legacy.is_some() {
        eprintln!(
            "Note : le réglage « protected » de la base n'est plus lu ; la liste des boîtes \
             vient de protected_mailboxes dans la configuration."
        );
    }
    println!("Droits attendus : dossier <utilisateur web>:<groupe du livreur Dovecot> 2770, base 660.");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("bmp-init-db : {msg}");
            ExitCode::FAILURE
        }
    }
}
