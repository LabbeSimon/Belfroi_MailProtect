//! Minimal long-option parser with the behaviour of `argparse` the tools rely on:
//! `--opt value`, `--opt=value`, unambiguous prefixes, `-h/--help`, exit status 2 on error.

use std::collections::HashMap;
use std::process;

pub struct Opt {
    pub name: &'static str,
    pub takes_value: bool,
}

pub struct Spec {
    pub prog: &'static str,
    pub usage: &'static str,
    pub help: &'static str,
    pub options: &'static [Opt],
}

/// Parsed options, keyed by name without the leading dashes; flags map to `None`.
pub type Parsed = HashMap<&'static str, Option<String>>;

impl Spec {
    pub fn parse(&self, args: impl IntoIterator<Item = String>) -> Parsed {
        match self.try_parse(args) {
            Ok(parsed) => parsed,
            Err(msg) => {
                eprintln!("{}\n{}: error: {msg}", self.usage, self.prog);
                process::exit(2);
            }
        }
    }

    fn try_parse(&self, args: impl IntoIterator<Item = String>) -> Result<Parsed, String> {
        let mut parsed = Parsed::new();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if arg == "-h" || arg == "--help" {
                println!("{}\n\n{}", self.usage, self.help);
                process::exit(0);
            }
            let Some(body) = arg.strip_prefix("--").filter(|b| !b.is_empty()) else {
                return Err(format!("unrecognized arguments: {arg}"));
            };
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let opt = self.lookup(name, &arg)?;
            let value = match (opt.takes_value, inline) {
                (true, Some(v)) => Some(v),
                (true, None) => match args.next() {
                    Some(v) if !v.starts_with('-') || v == "-" => Some(v),
                    _ => return Err(format!("argument --{}: expected one argument", opt.name)),
                },
                (false, Some(v)) => {
                    return Err(format!("argument --{}: ignored explicit argument '{v}'", opt.name))
                }
                (false, None) => None,
            };
            parsed.insert(opt.name, value);
        }
        Ok(parsed)
    }

    fn lookup(&self, name: &str, arg: &str) -> Result<&Opt, String> {
        if let Some(opt) = self.options.iter().find(|o| o.name == name) {
            return Ok(opt);
        }
        let matches: Vec<&Opt> = self.options.iter().filter(|o| o.name.starts_with(name)).collect();
        match matches.as_slice() {
            [opt] => Ok(opt),
            [] => Err(format!("unrecognized arguments: {arg}")),
            many => {
                let names: Vec<String> = many.iter().map(|o| format!("--{}", o.name)).collect();
                Err(format!("ambiguous option: --{name} could match {}", names.join(", ")))
            }
        }
    }
}
