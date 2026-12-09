//! The background tasks: site check, challenges, dashboard jobs, solved challenges, learning of
//! correspondents and daily digests.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{Local, Timelike};
use serde_json::Value;

use crate::addr::getaddresses;
use crate::config::{Config, FROM_NAME};
use crate::db::{text, Db};
use crate::mail::{is_msgid, Mail};
use crate::templates::{challenge_mail, digest_mail, Challenge, Quarantined};
use crate::{proc, py, Error};

pub struct Service {
    pub config_path: String,
    pub cfg: Config,
    cfg_mtime: Option<SystemTime>,
}

struct Message {
    mailbox: Option<String>,
    msgid: Option<String>,
}

fn message(r: &rusqlite::Row) -> rusqlite::Result<Message> {
    Ok(Message { mailbox: text(r, "mailbox")?, msgid: text(r, "msgid")? })
}

fn norm(addr: &str) -> String {
    py::strip(addr).trim_matches(['<', '>']).to_lowercase()
}

fn today() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

/// `doveadm <args>` with Python's `text=True` decoding: (exit code, stdout, stderr).
fn doveadm(args: &[&str], timeout: u64) -> Result<(i32, String, String), Error> {
    let out = proc::run("doveadm", args, None, Duration::from_secs(timeout))?;
    let decode = |b: Vec<u8>| -> Result<String, Error> {
        String::from_utf8(b).map(|s| py::universal_newlines(&s)).map_err(|e| e.to_string().into())
    };
    Ok((out.code, decode(out.stdout)?, decode(out.stderr)?))
}

/// `str(value)` of a JSON value, as Python would render the decoded object.
fn py_value_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) => format!("[{}]", a.iter().map(py_value_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter().map(|(k, v)| format!("{}: {}", py::repr(k), py_value_repr(v))).collect::<Vec<_>>().join(", ")
        ),
    }
}

fn py_value_repr(v: &Value) -> String {
    match v {
        Value::String(s) => py::repr(s),
        other => py_value_str(other),
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

impl Service {
    /// First load: an unreadable configuration is fatal.
    pub fn new(config_path: String) -> Result<Service, Error> {
        let mut s = Service { config_path, cfg: Config::default(), cfg_mtime: None };
        s.load_config(true)?;
        Ok(s)
    }

    /// Rereads the configuration when it changed; a broken one keeps the previous settings.
    pub fn load_config(&mut self, force: bool) -> Result<(), Error> {
        let mtime = fs::metadata(&self.config_path)?.modified()?;
        if !force && Some(mtime) == self.cfg_mtime {
            return Ok(());
        }
        match Config::read(&self.config_path, &self.cfg) {
            Ok(cfg) => {
                self.cfg = cfg;
                self.cfg_mtime = Some(mtime);
                self.log(&format!("configuration chargée : {} boîte(s) protégée(s)", self.cfg.protected.len()));
                Ok(())
            }
            Err(e) if self.cfg_mtime.is_none() => Err(e),
            Err(e) => {
                self.cfg_mtime = Some(mtime);
                self.log(&format!("configuration illisible, l'ancienne est gardée : {e}"));
                Ok(())
            }
        }
    }

    pub fn log(&self, msg: &str) {
        let line = format!("{} {msg}\n", Local::now().format("%Y-%m-%d %H:%M:%S"));
        let written = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.cfg.log_file)
            .and_then(|mut f| f.write_all(line.as_bytes()));
        if written.is_err() {
            eprint!("{line}");
        }
    }

    pub fn db(&self) -> Result<Db, Error> {
        Db::open(&self.cfg.database)
    }

    fn allow_sender(&self, c: &Db, mailbox: Option<&str>, addr: Option<&str>, source: &str) -> Result<(), Error> {
        let addr = norm(addr.unwrap_or_default());
        if !addr.contains('@') || Some(addr.as_str()) == mailbox {
            return Ok(());
        }
        c.write(
            "INSERT INTO senders(mailbox, addr, kind, source) VALUES (?,?,?,?) \
             ON CONFLICT(mailbox, addr) DO NOTHING",
            (mailbox, &addr, "allow", source),
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------ site

    fn site_answers(&self) -> bool {
        let roots = rustls_native_certs::load_native_certs();
        let certs: Vec<ureq::tls::Certificate<'static>> =
            roots.certs.iter().map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned()).collect();
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
            .build();
        let timeout = Some(Duration::from_secs(8));
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_connect(timeout)
            .timeout_per_read(timeout)
            .timeout_per_write(timeout)
            .build()
            .into();
        let Ok(mut resp) = agent.get(format!("{}/health", self.cfg.site)).call() else {
            return false;
        };
        if resp.status() != 200 {
            return false;
        }
        let mut head = Vec::with_capacity(64);
        if resp.body_mut().as_reader().take(64).read_to_end(&mut head).is_err() {
            return false;
        }
        head.windows(6).any(|w| w == b"bmp-ok")
    }

    pub fn check_site(&self, c: &Db) -> Result<(), Error> {
        let ok = if self.site_answers() { "1" } else { "0" };
        if c.setting("https_ok")? != ok {
            self.log(&format!("site joignable={ok}"));
        }
        c.set_setting("https_ok", ok)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        c.set_setting("https_checked_at", &now.to_string())
    }

    // ------------------------------------------------------------------ challenges

    fn send_challenge(&self, ch: &Challenge) -> Result<(), Error> {
        let (subject, text, html) =
            challenge_mail(ch, &self.cfg.site, &self.cfg.promo_url, self.cfg.challenge_days)
                .ok_or("'NoneType' object has no attribute 'replace'")?;
        let mailbox = ch.mailbox.as_deref().unwrap_or_default();
        let sender = if mailbox.is_empty() { self.cfg.from_address.as_str() } else { mailbox };
        let to = ch.sender.as_deref().ok_or("challenge without sender")?;
        // The challenge leaves from the contacted address itself, so the correspondent knows whom
        // they wrote to; its domain must be DKIM-signed by this server and allowed by its SPF.
        Mail {
            to,
            subject: &subject,
            text: &text,
            html: &html,
            in_reply_to: ch.msgid.as_deref(),
            sender,
            display: &format!("{mailbox} via Belfroi Mail Protect"),
        }
        .send(&self.cfg.sendmail)
    }

    pub fn send_challenges(&self, c: &Db) -> Result<(), Error> {
        if c.setting("https_ok")? != "1" {
            return Ok(());
        }
        let sent_last_hour =
            c.count("SELECT COUNT(*) FROM challenges WHERE sent_at > datetime('now','-1 hour')", [])?;
        let budget = (self.cfg.challenges_per_hour - sent_last_hour).max(0);
        let rows = c.query(
            "SELECT * FROM challenges WHERE status='pending' ORDER BY id LIMIT ?",
            [budget],
            |r| {
                Ok(Challenge {
                    id: r.get("id")?,
                    token: text(r, "token")?,
                    mailbox: text(r, "mailbox")?,
                    sender: text(r, "sender")?,
                    sender_name: text(r, "sender_name")?,
                    subject: text(r, "subject")?,
                    msgid: text(r, "msgid")?,
                })
            },
        )?;
        for ch in rows {
            match self.send_challenge(&ch) {
                Ok(()) => {
                    c.write("UPDATE challenges SET status='sent', sent_at=datetime('now') WHERE id=?", [ch.id])?;
                    self.log(&format!(
                        "défi #{} envoyé à {} ({})",
                        ch.id,
                        ch.sender.as_deref().unwrap_or("None"),
                        ch.mailbox.as_deref().unwrap_or("None")
                    ));
                }
                Err(e) => {
                    c.write("UPDATE challenges SET status='error' WHERE id=?", [ch.id])?;
                    self.log(&format!("défi #{} échec : {e}", ch.id));
                }
            }
            c.commit()?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------ jobs

    /// Quarantine -> INBOX for one message, targeted by Message-ID. Returns the job result.
    fn release_message(&self, c: &Db, row: &Message) -> Result<String, Error> {
        let msgid = py::strip(row.msgid.as_deref().unwrap_or(""));
        if !is_msgid(msgid) {
            return Ok("sans Message-ID : à déplacer depuis la messagerie".into());
        }
        let mailbox = row.mailbox.as_deref().ok_or("expected str, bytes or os.PathLike object, not NoneType")?;
        let (rc, _, err) = doveadm(
            &["move", "-u", mailbox, "INBOX", "mailbox", &self.cfg.quarantine, "header", "Message-ID", msgid],
            60,
        )?;
        if rc != 0 {
            return Ok(format!("doveadm {rc}: {}", py::head(py::strip(&err), 200)));
        }
        c.write(
            "UPDATE messages SET status='released' WHERE mailbox=? AND msgid=? AND status='quarantined'",
            [mailbox, msgid],
        )?;
        Ok("ok".into())
    }

    fn run_job(&self, c: &Db, mailbox: Option<&str>, action: Option<&str>, arg: &str) -> Result<String, Error> {
        if !self.cfg.is_protected(mailbox) {
            return Ok("boîte non protégée".into());
        }
        let mailbox = mailbox.unwrap_or_default();
        match action.unwrap_or_default() {
            "release" => {
                let id = py::parse_int(arg)
                    .ok_or_else(|| format!("invalid literal for int() with base 10: {}", py::repr(arg)))?;
                let id = i64::try_from(id).map_err(|_| "Python int too large to convert to SQLite INTEGER")?;
                let rows = c.query("SELECT * FROM messages WHERE id=? AND mailbox=?", (id, mailbox), message)?;
                match rows.first() {
                    Some(row) => self.release_message(c, row),
                    None => Ok("message introuvable".into()),
                }
            }
            kind @ ("allow" | "block") => {
                let addr = norm(arg);
                c.write(
                    "INSERT INTO senders(mailbox, addr, kind, source) VALUES (?,?,?, 'manuel') \
                     ON CONFLICT(mailbox, addr) DO UPDATE SET kind=excluded.kind, source='manuel'",
                    [mailbox, addr.as_str(), kind],
                )?;
                if kind == "allow" {
                    let rows = c.query(
                        "SELECT * FROM messages WHERE mailbox=? AND sender=? AND status='quarantined'",
                        [mailbox, addr.as_str()],
                        message,
                    )?;
                    for row in &rows {
                        self.release_message(c, row)?;
                    }
                }
                Ok("ok".into())
            }
            "forget" => {
                c.write("DELETE FROM senders WHERE mailbox=? AND addr=?", [mailbox, norm(arg).as_str()])?;
                Ok("ok".into())
            }
            action @ ("allow_domain" | "block_domain") => {
                let kind = action.split('_').next().unwrap_or_default();
                let domain = norm(arg);
                c.write(
                    "INSERT INTO domains(mailbox, domain, kind, source) VALUES (?,?,?, 'manuel') \
                     ON CONFLICT(mailbox, domain) DO UPDATE SET kind=excluded.kind",
                    [mailbox, domain.trim_start_matches('@'), kind],
                )?;
                Ok("ok".into())
            }
            "forget_domain" => {
                let domain = norm(arg);
                c.write("DELETE FROM domains WHERE mailbox=? AND domain=?", [mailbox, domain.trim_start_matches('@')])?;
                Ok("ok".into())
            }
            _ => Ok("action inconnue".into()),
        }
    }

    pub fn run_jobs(&self, c: &Db) -> Result<(), Error> {
        let jobs = c.query("SELECT * FROM jobs WHERE status='pending' ORDER BY id LIMIT 50", [], |r| {
            Ok((r.get::<_, i64>("id")?, text(r, "mailbox")?, text(r, "action")?, text(r, "arg")?))
        })?;
        for (id, mailbox, action, arg) in jobs {
            let arg = arg.unwrap_or_default();
            let action_str = action.as_deref().unwrap_or("None");
            let result = self.run_job(c, mailbox.as_deref(), action.as_deref(), &arg).unwrap_or_else(|e| {
                self.log(&format!("job #{id} {action_str} : {e}"));
                format!("erreur : {e}")
            });
            c.write("UPDATE jobs SET status='done', done_at=datetime('now'), result=? WHERE id=?", (&result, id))?;
            c.commit()?;
            self.log(&format!(
                "job #{id} {action_str} {arg} ({}) -> {result}",
                mailbox.as_deref().unwrap_or("None")
            ));
        }
        Ok(())
    }

    pub fn finish_solved(&self, c: &Db) -> Result<(), Error> {
        let solved = c.query("SELECT * FROM challenges WHERE status='solved'", [], |r| {
            Ok((r.get::<_, i64>("id")?, text(r, "mailbox")?, text(r, "sender")?))
        })?;
        for (id, mailbox, sender) in solved {
            self.allow_sender(c, mailbox.as_deref(), sender.as_deref(), "défi")?;
            let rows = c.query(
                "SELECT * FROM messages WHERE mailbox=? AND sender=? AND status='quarantined' AND reason='unknown'",
                (&mailbox, &sender),
                message,
            )?;
            let mut released = 0;
            for row in &rows {
                if self.release_message(c, row)? == "ok" {
                    released += 1;
                }
            }
            c.write("UPDATE challenges SET status='done' WHERE id=?", [id])?;
            c.commit()?;
            self.log(&format!(
                "défi #{id} réussi par {} : {released} message(s) délivré(s)",
                sender.as_deref().unwrap_or("None")
            ));
        }
        c.write(
            &format!(
                "UPDATE challenges SET status='expired' WHERE status IN ('pending','sent') \
                 AND created_at < datetime('now','-{} days')",
                self.cfg.challenge_days
            ),
            [],
        )?;
        c.commit()
    }

    // ------------------------------------------------------------------ learning

    fn fetch_addresses(&self, mailbox: &str, folder: &str, since: Option<&str>) -> Result<Vec<String>, Error> {
        let mut args = vec!["-f", "json", "fetch", "-u", mailbox, "hdr.from hdr.to hdr.cc", "mailbox", folder];
        match since {
            Some(since) => args.extend(["savedsince", since]),
            None => args.push("all"),
        }
        let (rc, out, _) = doveadm(&args, 300)?;
        if rc != 0 || py::strip(&out).is_empty() {
            return Ok(Vec::new());
        }
        let Ok(rows) = serde_json::from_str::<Value>(&out) else {
            return Ok(Vec::new());
        };
        let rows = match rows {
            Value::Array(rows) => rows,
            Value::Object(ref m) if m.is_empty() => Vec::new(),
            Value::String(ref s) if s.is_empty() => Vec::new(),
            _ => return Err("unexpected doveadm fetch output".into()),
        };
        let mut raw = Vec::new();
        for row in rows {
            let Value::Object(fields) = row else {
                return Err("unexpected doveadm fetch row".into());
            };
            raw.extend(fields.values().filter(|v| truthy(v)).map(py_value_str));
        }
        Ok(getaddresses(&raw).into_iter().filter(|(_, a)| a.contains('@')).map(|(_, a)| norm(&a)).collect())
    }

    pub fn learn(&self, c: &Db, mailbox: &str, first_run: bool) -> Result<(), Error> {
        let key = format!("learned_at:{mailbox}");
        let last = c.setting(&key)?;
        let since = if first_run || last.is_empty() { None } else { Some(last.as_str()) };
        let count = || c.count("SELECT COUNT(*) FROM senders WHERE mailbox=?", [mailbox]);
        let n0 = count()?;
        let source = if since.is_some() { "envoyés" } else { "import" };
        for addr in self.fetch_addresses(mailbox, &self.cfg.sent, since)? {
            self.allow_sender(c, Some(mailbox), Some(&addr), source)?;
        }
        if first_run {
            let (_, out, _) = doveadm(&["mailbox", "list", "-u", mailbox], 60)?;
            for folder in out.split('\n').map(py::strip) {
                if !folder.is_empty() && !self.cfg.skip_folders.contains(folder) && folder != self.cfg.sent {
                    for addr in self.fetch_addresses(mailbox, folder, None)? {
                        self.allow_sender(c, Some(mailbox), Some(&addr), "import")?;
                    }
                }
            }
        }
        c.commit()?;
        // doveadm savedsince takes a date only
        c.set_setting(&key, &today())?;
        let n1 = count()?;
        if n1 != n0 {
            let origin = if first_run { "import initial" } else { "Envoyés" };
            self.log(&format!("{mailbox} : {} correspondant(s) appris ({origin})", n1 - n0));
        }
        Ok(())
    }

    // ------------------------------------------------------------------ digest

    pub fn digest(&self, c: &Db, mailbox: &str) -> Result<(), Error> {
        let today = today();
        let key = format!("digest_at:{mailbox}");
        if i64::from(Local::now().hour()) < self.cfg.digest_hour || c.setting(&key)? == today {
            return Ok(());
        }
        c.set_setting(&key, &today)?;
        let rows = c.query(
            "SELECT * FROM messages WHERE mailbox=? AND status='quarantined' AND reason!='spam' \
             AND ts > datetime('now','-1 day') ORDER BY id DESC LIMIT 40",
            [mailbox],
            |r| {
                Ok(Quarantined {
                    sender: text(r, "sender")?,
                    sender_name: text(r, "sender_name")?,
                    subject: text(r, "subject")?,
                    reason: text(r, "reason")?,
                })
            },
        )?;
        // blocked spam is only counted, never listed
        let nspam = c.count(
            "SELECT COUNT(*) FROM messages WHERE mailbox=? AND reason='spam' AND ts > datetime('now','-1 day')",
            [mailbox],
        )?;
        let total: i64 = c
            .query(
                "SELECT status, COUNT(*) n FROM messages WHERE mailbox=? AND ts > datetime('now','-1 day') \
                 GROUP BY status",
                [mailbox],
                |r| r.get::<_, i64>("n"),
            )?
            .iter()
            .sum();
        if rows.is_empty() {
            return Ok(());
        }
        let (subject, text, html) = digest_mail(mailbox, &rows, total, nspam, &self.cfg.site)
            .ok_or("'NoneType' object has no attribute 'replace'")?;
        Mail {
            to: mailbox,
            subject: &subject,
            text: &text,
            html: &html,
            in_reply_to: None,
            sender: &self.cfg.from_address,
            display: FROM_NAME,
        }
        .send(&self.cfg.sendmail)?;
        self.log(&format!("récapitulatif envoyé à {mailbox} ({} messages)", rows.len()));
        Ok(())
    }
}
