//! `bmp check`: verdict for one incoming message, called by Dovecot's Sieve during delivery
//! (`execute :pipe :output`). Message on stdin, one line on stdout:
//!
//! ```text
//! verdict|reason|auth|seen|domain
//! ```
//!
//! An unprotected mailbox, or any error, gives just `allow`: a message delivered by mistake
//! is better than a lost one.
//!
//! Arguments: `<protected mailbox> <envelope sender>`.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use regex::{Regex, RegexBuilder};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

use crate::addr::parseaddr;
use crate::codec;
use crate::config;
use crate::header::dec;
use crate::mime::{self, Field};
use crate::py;
use crate::Error;

const DEFAULT_DB: &str = "/var/lib/belfroi-mail-protect/bmp.db";
const MAX_HEADER: usize = 512 * 1024;

static AUTO_LOCALPART: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(concat!(
        r"^(no-?reply|do-?not-?reply|ne-?pas-?repondre|noreply\w*|notifications?|notify|alerts?|",
        r"mailer-daemon|postmaster|bounces?|bounce[-+].*|newsletters?|news|marketing|",
        r"automated|daemon|root|calendar-notification|invitations?)$"
    ))
    .case_insensitive(true)
    .build()
    .expect("static regex")
});

/// Subjects of automated messages let through without a challenge (codes, orders, invoices…).
/// Replaced by `transactional_regex` in the configuration.
const TRANSACTIONAL_DEFAULT: &str = concat!(
    r"(code|v[ée]rif|confirm|password|mot de passe|passcode|r[ée]initialis|reset|connexion|connect[ée]|log.?in|sign.?in|",
    r"s[ée]curit|security|alerte|alert|commande|order|facture|invoice|re[çc]u|receipt|paiement|payment|pr[ée]l[èe]vement|",
    r"rembours|refund|livraison|delivery|colis|parcel|exp[ée]di|shipped|rendez-vous|appointment|r[ée]servation|booking|",
    r"\botp\b|2fa|activation|activate|bienvenue|welcome|abonnement|subscription|ticket|billet|convocation|",
    r"rappel|reminder|[ée]ch[ée]ance|relev[ée]|statement|contrat|contract|sign)"
);

static SPAMD_SCORE: LazyLock<Regex> = LazyLock::new(|| {
    let s = py::SPACE_CLASS;
    Regex::new(&format!(r"\[{s}*(-?[\d.]+){s}*/")).expect("static regex")
});
static SPAMD_SYMBOL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Z][A-Z0-9_]{2,})\(").expect("static regex"));

/// Internal mail: authenticated submission, localhost or local sendmail on our own MTA.
fn internal_patterns(hosts: &[String]) -> Result<Vec<Regex>, Error> {
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    let h = format!("(?:{})", hosts.iter().map(|x| regex::escape(x)).collect::<Vec<_>>().join("|"));
    let s = py::SPACE_CLASS;
    Ok(vec![
        Regex::new(&format!(r"by {h} \(Postfix\) with ESMTPS?A"))?,
        Regex::new(&format!(r"\(localhost \[127\.0\.0\.1\]\){s}+by {h} \(Postfix\)"))?,
        Regex::new(&format!(r"by {h} \(Postfix, from userid"))?,
    ])
}

/// Reads the header block, then drains stdin without keeping the body.
fn read_headers() -> io::Result<Vec<u8>> {
    let mut input = io::stdin().lock();
    let mut head = Vec::new();
    loop {
        let start = head.len();
        if input.read_until(b'\n', &mut head)? == 0 {
            break;
        }
        let line = &head[start..];
        if line == b"\r\n" || line == b"\n" || head.len() > MAX_HEADER {
            break;
        }
    }
    io::copy(&mut input.by_ref(), &mut io::sink())?;
    Ok(head)
}

/// Score and symbols of the FIRST X-Spamd-Result (ours: the milter adds it on top).
fn spamd(fields: &[Field]) -> Result<(f64, HashSet<String>), Error> {
    let Some(first) = fields.iter().find(|f| f.name.eq_ignore_ascii_case("X-Spamd-Result")) else {
        return Ok((0.0, HashSet::new()));
    };
    let score = match SPAMD_SCORE.captures(&first.text) {
        Some(c) => c[1].parse::<f64>().map_err(|_| format!("bad score {:?}", &c[1]))?,
        None => 0.0,
    };
    let symbols = SPAMD_SYMBOL.captures_iter(&first.text).map(|c| c[1].to_string()).collect();
    Ok((score, symbols))
}

fn text(v: Option<&SqlValue>) -> Option<&str> {
    match v {
        Some(SqlValue::Text(s)) => Some(s),
        _ => None,
    }
}

fn verdict(mailbox: &str, env_from: &str, head: &[u8]) -> Result<String, Error> {
    let fields = mime::parse_headers(head, 0, head.len()).fields;
    let get = |name: &str| fields.iter().find(|f| f.name.eq_ignore_ascii_case(name));
    let get_text = |name: &str, default: &str| get(name).map_or(default.to_string(), |f| f.text.clone());
    let has_value = |name: &str| get(name).is_some_and(|f| f.eight_bit || !f.text.is_empty());

    let cfg = config::load()?;
    let protected = config::string_set(&cfg, "protected_mailboxes")?;
    let allow_domains = config::string_set(&cfg, "trusted_domains")?;
    let transactional = RegexBuilder::new(&config::string_or(&cfg, "transactional_regex", TRANSACTIONAL_DEFAULT)?)
        .case_insensitive(true)
        .build()?;
    let internal_re = internal_patterns(&config::string_set(&cfg, "mta_hostnames")?)?;
    let dedup_days = config::int_or(&cfg, "challenge_dedup_days", 7)?;

    let (name, addr) = parseaddr(&dec(&get_text("From", "")));
    let sender = py::strip(if addr.is_empty() { env_from } else { &addr }).to_lowercase();
    let subject = py::head(&dec(&get_text("Subject", "")), 300).to_string();
    let msgid = py::head(py::strip(&get_text("Message-ID", "")), 300).to_string();
    let name = py::head(&name, 120).to_string();
    let (score, syms) = spamd(&fields)?;
    let last_label = |s: &str| s.rsplit('@').next().unwrap_or("").to_string();
    let mut auth_pass = syms.contains("DMARC_POLICY_ALLOW")
        || syms.contains("R_DKIM_ALLOW")
        || (syms.contains("R_SPF_ALLOW") && last_label(env_from) == last_label(&sender));
    let mut auth_fail = syms.contains("DMARC_POLICY_REJECT") || syms.contains("DMARC_POLICY_QUARANTINE");
    // Internal mail: the topmost Received headers (added by OUR servers, so not forgeable
    // from outside) show an authenticated submission (ESMTPSA), localhost or local sendmail.
    let internal = fields
        .iter()
        .filter(|f| f.name.eq_ignore_ascii_case("Received"))
        .take(2)
        .any(|r| internal_re.iter().any(|p| p.is_match(&r.text)));
    if internal {
        auth_pass = true;
        auth_fail = false;
    }
    let auth = if auth_fail { "fail" } else if auth_pass { "pass" } else { "none" };

    let db_path = config::string_or(&cfg, "database", DEFAULT_DB)?;
    let flags =
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut db = Connection::open_with_flags(Path::new(&db_path), flags)?;
    db.busy_timeout(Duration::from_secs(4))?;
    let settings: HashMap<String, SqlValue> = db
        .prepare("SELECT k, v FROM settings")?
        .query_map([], |r| Ok((r.get::<_, SqlValue>(0)?, r.get::<_, SqlValue>(1)?)))?
        .filter_map(|row| match row {
            Ok((SqlValue::Text(k), v)) => Some(Ok((k, v))),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
        })
        .collect::<Result<_, _>>()?;
    if !protected.contains(&mailbox.to_string()) {
        return Ok("allow".into());
    }
    // Real protection only when the public site answers (otherwise challenge links would be dead).
    let setting = |k: &str| match settings.get(k) {
        Some(SqlValue::Text(v)) => Some(v.as_str()),
        _ => None,
    };
    let active = setting("mode") == Some("protect") && setting("https_ok") == Some("1");

    let (domain, local) = match sender.split_once('@') {
        Some((l, _)) => (last_label(&sender), l.to_string()),
        None => (String::new(), sender.clone()),
    };

    let kind_of = |table: &str, col: &str, val: &str| -> Result<Option<SqlValue>, Error> {
        let sql = format!("SELECT kind FROM {table} WHERE mailbox=? AND {col}=?");
        Ok(db.query_row(&sql, params![mailbox, val], |r| r.get::<_, SqlValue>(0)).optional()?)
    };
    let s_kind = kind_of("senders", "addr", &sender)?;
    let mut d_kind = None;
    let labels: Vec<&str> = domain.split('.').collect();
    for i in 0..labels.len().saturating_sub(1) {
        d_kind = kind_of("domains", "domain", &labels[i..].join("."))?;
        if d_kind.as_ref().is_some_and(truthy_sql) {
            break;
        }
    }
    let s_kind = text(s_kind.as_ref()).map(str::to_string);
    let d_kind = text(d_kind.as_ref()).map(str::to_string);
    let is = |k: &Option<String>, v: &str| k.as_deref() == Some(v);

    let automated = has_value("List-Id")
        || has_value("List-Unsubscribe")
        || matches!(py::strip(&get_text("Precedence", "")).to_lowercase().as_str(), "bulk" | "list" | "junk")
        || !matches!(py::strip(&get_text("Auto-Submitted", "no")).to_lowercase().as_str(), "" | "no")
        || AUTO_LOCALPART.is_match(&local);

    let (mut verdict, reason) = if env_from.is_empty() || env_from == "<>" {
        ("allow", "bounce")
    } else if is(&s_kind, "block") || is(&d_kind, "block") {
        ("quarantine", "blocked")
    } else if py::strip(&get_text("X-Spam", "")).to_lowercase() == "yes"
        && !((is(&s_kind, "allow") || is(&d_kind, "allow")) && auth_pass)
    {
        // Spam according to rspamd: held, unless from an allowed AND authenticated correspondent.
        ("quarantine", "spam")
    } else if is(&s_kind, "allow")
        || is(&d_kind, "allow")
        || allow_domains.contains(&domain)
        || sender == mailbox
    {
        if auth_fail {
            ("quarantine", "spoof")
        } else {
            ("allow", "known")
        }
    } else if automated {
        // Unknown automated sender: transactional messages pass, the rest (newsletters…) is held.
        // Never a challenge to a robot.
        if transactional.is_match(&subject) {
            ("allow", "automated")
        } else {
            ("quarantine", "automated")
        }
    } else if auth_fail {
        ("quarantine", "spoof")
    } else {
        ("quarantine", "unknown")
    };

    // Detailed reason passed on to the banner.
    let why = match reason {
        "known" if sender == mailbox => "self",
        "known" if internal => "internal",
        "known" if is(&s_kind, "allow") => "sender",
        "known" if is(&d_kind, "allow") => "domain",
        "known" => "ecosystem",
        "automated" => "transactional",
        other => other,
    };
    let seen: i64 = db.query_row(
        "SELECT COUNT(*) FROM messages WHERE mailbox=? AND sender=? AND status IN ('delivered','released')",
        params![mailbox, sender],
        |r| r.get(0),
    )?;

    let mut status = if verdict == "allow" { "delivered" } else { "quarantined" };
    if verdict == "quarantine" && !active {
        verdict = "allow";
        status = "observed";
    }

    // Challenge: only for an AUTHENTICATED unknown sender (never to a spoofed address),
    // one pending challenge per sender over challenge_dedup_days.
    let mut challenge_id: Option<i64> = None;
    if status == "quarantined" && reason == "unknown" && auth_pass {
        challenge_id = db
            .query_row(
                "SELECT id FROM challenges WHERE mailbox=? AND sender=? AND status IN ('pending','sent') \
                 AND created_at > datetime('now', ?) ORDER BY id DESC LIMIT 1",
                params![mailbox, sender, format!("-{dedup_days} days")],
                |r| r.get(0),
            )
            .optional()?;
    }
    let tx = db.transaction()?;
    if status == "quarantined" && reason == "unknown" && auth_pass && challenge_id.is_none() {
        tx.execute(
            "INSERT INTO challenges(token, mailbox, sender, sender_name, subject, msgid) VALUES (?,?,?,?,?,?)",
            params![codec::token_urlsafe(24)?, mailbox, sender, name, subject, msgid],
        )?;
        challenge_id = Some(tx.last_insert_rowid());
    }
    tx.execute(
        "INSERT INTO messages(mailbox, sender, sender_name, subject, msgid, verdict, reason, score, auth, challenge_id, status) \
         VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        params![mailbox, sender, name, subject, msgid, verdict, reason, score, auth, challenge_id, status],
    )?;
    tx.commit()?;
    Ok(format!("{verdict}|{why}|{auth}|{seen}|{domain}"))
}

/// Python truthiness of a column value.
fn truthy_sql(v: &SqlValue) -> bool {
    match v {
        SqlValue::Null => false,
        SqlValue::Integer(i) => *i != 0,
        SqlValue::Real(f) => *f != 0.0,
        SqlValue::Text(s) => !s.is_empty(),
        SqlValue::Blob(b) => !b.is_empty(),
    }
}

pub fn run(args: &[String]) {
    let arg = |i: usize| args.get(i).map(|s| py::strip(s).to_lowercase()).unwrap_or_default();
    let (mailbox, env_from) = (arg(0), arg(1));
    let result = std::panic::catch_unwind(|| -> Result<String, Error> {
        let head = read_headers()?;
        verdict(&mailbox, &env_from, &head)
    });
    let line = match result {
        Ok(Ok(line)) => line,
        Ok(Err(e)) => {
            eprintln!("bmp-check: {e}");
            "allow".into()
        }
        Err(_) => "allow".into(),
    };
    let mut out = io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}
