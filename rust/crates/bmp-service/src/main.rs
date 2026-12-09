//! belfroi-mailprotect — background service of Belfroi Mail Protect (root, systemd).
//!
//! The web site (www) and the delivery checker (vmail) only write to the database; this service
//! does everything that touches the mailboxes or goes out to the Internet: site check,
//! challenges, dashboard jobs, release of messages whose sender solved a challenge, learning of
//! correspondents from the Sent folder, daily digest. Nothing is ever deleted: "release" is a
//! `doveadm move` from the quarantine to INBOX, targeted by Message-ID.
//!
//! Configuration: `BMP_CONFIG` (default /etc/belfroi-mail-protect/config.json), reread when it
//! changes. Log: `log_file` of the configuration.

mod addr;
mod config;
mod db;
mod mail;
mod proc;
mod py;
mod service;
mod templates;

use std::env;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use service::Service;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "usage: belfroi-mailprotect-rs              run the service
       belfroi-mailprotect-rs once         one pass of the loop, then exit
       belfroi-mailprotect-rs step <task>  check-site | jobs | solved | challenges
                                           | learn <mailbox> [--first] | digest <mailbox>";

/// Timestamps of the last site check and learning pass.
#[derive(Default)]
struct Timers {
    site: Option<Instant>,
    learn: Option<Instant>,
}

fn due(last: Option<Instant>, period: u64) -> bool {
    last.is_none_or(|t| t.elapsed() > Duration::from_secs(period))
}

fn iteration(s: &mut Service, timers: &mut Timers) -> Result<(), Error> {
    s.load_config(false)?;
    let c = s.db()?;
    let now = Instant::now();
    if due(timers.site, 60) {
        s.check_site(&c)?;
        timers.site = Some(now);
    }
    s.run_jobs(&c)?;
    s.finish_solved(&c)?;
    s.send_challenges(&c)?;
    if due(timers.learn, 300) {
        for mailbox in s.cfg.protected.clone() {
            let first_run = c.setting(&format!("learned_at:{mailbox}"))?.is_empty();
            s.learn(&c, &mailbox, first_run)?;
            s.digest(&c, &mailbox)?;
        }
        timers.learn = Some(now);
    }
    Ok(())
}

fn step(s: &mut Service, args: &[String]) -> Result<(), Error> {
    let c = s.db()?;
    let mailbox = || args.get(1).map(String::as_str).ok_or_else(|| Error::from(USAGE));
    match args.first().map(String::as_str) {
        Some("check-site") => s.check_site(&c),
        Some("jobs") => s.run_jobs(&c),
        Some("solved") => s.finish_solved(&c),
        Some("challenges") => s.send_challenges(&c),
        Some("learn") => s.learn(&c, mailbox()?, args.iter().any(|a| a == "--first")),
        Some("digest") => s.digest(&c, mailbox()?),
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let config_path = env::var("BMP_CONFIG").unwrap_or_else(|_| config::DEFAULT_PATH.to_string());
    let mut s = match Service::new(config_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("belfroi-mailprotect: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = match args.first().map(String::as_str) {
        None => {
            s.log("démarrage");
            let mut timers = Timers::default();
            loop {
                if let Err(e) = iteration(&mut s, &mut timers) {
                    s.log(&format!("boucle : {e}"));
                }
                thread::sleep(Duration::from_secs(3));
            }
        }
        Some("once") => iteration(&mut s, &mut Timers::default()),
        Some("step") => step(&mut s, &args[1..]),
        Some(_) => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
