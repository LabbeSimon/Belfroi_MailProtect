//! bmp-gen-sieve: writes belfroi-protect.sieve (sieve_before2) and spam-to-folder.sieve
//! (sieve_before) from protected_mailboxes in the configuration.

use bmp_tools::args::{Opt, Spec};
use bmp_tools::{load_config, path_setting, sieve, DEFAULT_CONFIG};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::ExitCode;

const SPEC: Spec = Spec {
    prog: "bmp-gen-sieve",
    usage: "usage: bmp-gen-sieve [-h] [--config CONFIG] [--output-dir OUTPUT_DIR] [--stdout]",
    help: "Génère les scripts sieve de Belfroi Mail Protect.

options:
  -h, --help            show this help message and exit
  --config CONFIG
  --output-dir OUTPUT_DIR
                        dossier de sortie (défaut : sieve_dir de la configuration)
  --stdout              affiche les scripts au lieu de les écrire",
    options: &[
        Opt { name: "config", takes_value: true },
        Opt { name: "output-dir", takes_value: true },
        Opt { name: "stdout", takes_value: false },
    ],
};

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    fs::write(&tmp, text)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, path)
}

fn run() -> Result<(), String> {
    let args = SPEC.parse(std::env::args().skip(1));
    let config = match args.get("config") {
        Some(Some(c)) => c.clone(),
        _ => std::env::var("BMP_CONFIG").unwrap_or_else(|_| DEFAULT_CONFIG.into()),
    };
    let cfg = load_config(&config)?;
    let out = [
        (sieve::PROTECT, sieve::gen_protect(&cfg)?),
        (sieve::SPAM, sieve::gen_spam(&cfg)?),
    ];
    if args.contains_key("stdout") {
        for (name, text) in &out {
            println!("### {name}\n{text}");
        }
        return Ok(());
    }
    let outdir = match args.get("output-dir") {
        Some(Some(d)) if !d.is_empty() => d.clone(),
        _ => path_setting(&cfg, "sieve_dir", "/usr/lib/dovecot/sieve")?,
    };
    let outdir = Path::new(&outdir);
    for (name, text) in &out {
        let path = outdir.join(name);
        write_atomic(&path, text).map_err(|e| format!("{} : {e}", path.display()))?;
        println!("écrit : {}", path.display());
    }
    eprintln!("\nÀ faire maintenant (sinon Dovecot garde l'ancienne version compilée) :");
    for (name, _) in &out {
        eprintln!("  sievec {}", outdir.join(name).display());
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("bmp-gen-sieve : {msg}");
            ExitCode::FAILURE
        }
    }
}
