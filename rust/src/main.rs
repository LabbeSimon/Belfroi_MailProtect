//! Belfroi Mail Protect delivery helpers, run by Dovecot for every incoming message.
//!
//! `bmp check <mailbox> <envelope sender>` gives the verdict, `bmp banner <reason|auth|seen|domain>`
//! adds the banner. Installed under the names `bmp-check` / `bmp-banner` (symlinks), the binary
//! behaves like the corresponding Python script.

mod addr;
mod banner;
mod charset;
mod check;
mod codec;
mod config;
mod header;
mod mime;
mod py;

use std::env;
use std::path::Path;
use std::process::ExitCode;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "usage: bmp check <mailbox> <envelope-sender>\n       bmp banner <reason|auth|seen|domain>";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let invoked = args
        .first()
        .and_then(|a| Path::new(a).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("bmp");
    let (command, rest) = match invoked {
        "bmp-check" => ("check", &args[1..]),
        "bmp-banner" => ("banner", &args[1..]),
        _ => match args.get(1) {
            Some(c) => (c.as_str(), &args[2..]),
            None => ("", &args[1..]),
        },
    };
    match command {
        "check" => check::run(rest),
        "banner" => banner::run(rest),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
