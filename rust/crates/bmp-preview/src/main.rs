//! bmp-preview — aperçu sûr des messages en quarantaine (Belfroi Mail Protect).
//!
//! Le tableau de bord ne lit jamais les boîtes. Quand le titulaire ouvre un message retenu, le site
//! dépose une demande dans la table `previews` ; ce service retrouve le fichier dans le dossier
//! Maildir de quarantaine (lecture seule), le décode et écrit un aperçu NETTOYÉ (JSON) : texte brut,
//! HTML reconstruit à partir d'une liste blanche, liens désarmés et analysés, pièces jointes décrites
//! sans jamais être servies, en-têtes et résultats SPF / DKIM / DMARC / rspamd.
//!
//! Même interface et même format que la version Python (service/bmp-preview).

mod attach;
mod charref;
mod codec;
mod config;
mod entities;
mod links;
mod maildir;
mod preview;
mod sanitize;
mod service;
mod text;
mod tokenizer;

use std::collections::HashMap;
use std::io::Write;
use std::process::ExitCode;

use serde::Serialize;

const USAGE: &str = "Usage :
  bmp-preview                       service (boucle)
  bmp-preview --once                traite les demandes en attente puis s'arrête
  bmp-preview --file F              affiche l'aperçu JSON d'un fichier .eml (essais, tests)
Outils d'essai :
  bmp-preview --html F              HTML nettoyé d'un fichier (JSON : html, text, links, stats, truncated)
  bmp-preview --registrable HÔTE    domaine « réel » d'un nom d'hôte
  bmp-preview --quarantine-dirs B   dossiers de quarantaine lus pour la boîte B (JSON)
Configuration : /etc/belfroi-mail-protect/config.json (ou BMP_CONFIG) ; BMP_DB, BMP_MAILDIR et
BMP_QUARANTINE ont priorité.";

/// Journal sur la sortie d'erreur, horodaté à l'heure locale.
pub fn log(msg: &str) {
    // SAFETY: `tm` est une structure C sans invariant (des zéros sont valides) ; time() accepte un
    // pointeur nul et localtime_r n'écrit que dans `tm`.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&libc::time(std::ptr::null_mut()), &mut tm);
        tm
    };
    eprintln!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {msg}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    );
}

/// JSON indenté d'une espace, comme `json.dumps(…, ensure_ascii=False, indent=1)`.
fn print_json<T: Serialize>(value: &T) -> ExitCode {
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    if value.serialize(&mut ser).is_err() {
        return ExitCode::FAILURE;
    }
    buf.push(b'\n');
    match std::io::stdout().lock().write_all(&buf) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn read_input(path: &str) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(raw) => Some(raw),
        Err(e) => {
            eprintln!("bmp-preview : {path} : {e}");
            None
        }
    }
}

#[derive(Serialize)]
struct SanitizedJson {
    html: String,
    text: String,
    links: Vec<links::Link>,
    stats: sanitize::Stats,
    truncated: bool,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => ExitCode::from(service::serve(false) as u8),
        ["--once"] => ExitCode::from(service::serve(true) as u8),
        ["--file", path] => {
            let Some(raw) = read_input(path) else { return ExitCode::FAILURE };
            let raw = &raw[..raw.len().min(preview::MAX_RAW)];
            print_json(&preview::build_preview(raw, false))
        }
        ["--html", path] => {
            let Some(raw) = read_input(path) else { return ExitCode::FAILURE };
            let res = sanitize::sanitize_html(&String::from_utf8_lossy(&raw), &HashMap::new());
            print_json(&SanitizedJson {
                html: res.html,
                text: res.text,
                links: res.links,
                stats: res.stats,
                truncated: res.truncated,
            })
        }
        ["--registrable", host] => {
            println!("{}", links::registrable(host));
            ExitCode::SUCCESS
        }
        ["--quarantine-dirs", mailbox] => {
            let dirs: Vec<String> = maildir::quarantine_dirs(&config::load(), mailbox)
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            print_json(&dirs)
        }
        ["-h" | "--help"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
