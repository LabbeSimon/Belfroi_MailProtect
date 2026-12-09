//! Service : traite les demandes d'aperçu déposées par le site (table `previews`), remplit les
//! extraits des messages retenus récemment et efface les aperçus complets au bout de quelques heures.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, params};

use crate::config::{self, Config};
use crate::log;
use crate::maildir::{Finder, preview_file};

const PARSE_TIMEOUT: Duration = Duration::from_secs(20);
const KEEP_FULL_HOURS: u32 = 6;
const BACKFILL_DAYS: u32 = 30;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS previews(msg_id INTEGER PRIMARY KEY, mailbox TEXT, state TEXT,
requested_at TEXT, done_at TEXT, snippet TEXT, data TEXT, error TEXT)";

struct Outcome {
    state: &'static str,
    snippet: String,
    data: Option<String>,
    error: String,
}

impl Outcome {
    fn fail(state: &'static str, error: &str) -> Self {
        Outcome { state, snippet: String::new(), data: None, error: error.to_string() }
    }
}

struct Service {
    cfg: Config,
    finder: Finder,
    /// Une analyse a dépassé le délai : son fil tourne encore, le service doit redémarrer.
    runaway: bool,
}

fn open_db(path: &str) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(10))?;
    Ok(c)
}

impl Service {
    fn protected_boxes(&self, c: &Connection) -> rusqlite::Result<HashSet<String>> {
        if let Some(list) = &self.cfg.protected {
            return Ok(list.iter().cloned().collect());
        }
        let v: Option<String> =
            c.query_row("SELECT v FROM settings WHERE k='protected'", [], |r| r.get(0)).optional()?;
        Ok(v.unwrap_or_default()
            .split(',')
            .map(|x| x.trim().to_lowercase())
            .filter(|x| !x.is_empty())
            .collect())
    }

    fn analyse(&mut self, path: PathBuf) -> Outcome {
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("apercu".into())
            .spawn(move || {
                let _ = tx.send(preview_file(&path));
            });
        if spawned.is_err() {
            return Outcome::fail("error", "message illisible (ressources)");
        }
        match rx.recv_timeout(PARSE_TIMEOUT) {
            Ok(Ok(preview)) => match serde_json::to_string(&preview) {
                Ok(json) => {
                    Outcome { state: "ready", snippet: preview.snippet, data: Some(json), error: String::new() }
                }
                Err(_) => Outcome::fail("error", "message illisible (JSON)"),
            },
            Ok(Err(e)) => Outcome::fail("error", &format!("message illisible ({})", e.kind())),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.runaway = true;
                Outcome::fail("error", "analyse trop longue")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Outcome::fail("error", "message illisible (analyse interrompue)")
            }
        }
    }

    fn make_preview(&mut self, c: &Connection, msg_id: i64) -> rusqlite::Result<Outcome> {
        type Row = (Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);
        let row: Option<Row> = c
            .query_row(
                "SELECT status, mailbox, msgid, sender, subject FROM messages WHERE id=?",
                [msg_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((status, mailbox, msgid, sender, subject)) = row else {
            return Ok(Outcome::fail("gone", "message plus en quarantaine"));
        };
        if status.as_deref() != Some("quarantined") {
            return Ok(Outcome::fail("gone", "message plus en quarantaine"));
        }
        let mailbox = mailbox.unwrap_or_default();
        if !self.protected_boxes(c)?.contains(&mailbox) {
            return Ok(Outcome::fail("error", "boîte non protégée"));
        }
        let found = self.finder.find(
            &self.cfg,
            &mailbox,
            msgid.as_deref().unwrap_or(""),
            sender.as_deref().unwrap_or(""),
            subject.as_deref().unwrap_or(""),
        );
        let Some(path) = found else {
            return Ok(Outcome::fail("missing", "introuvable dans le dossier de quarantaine"));
        };
        let out = self.analyse(path);
        if out.state == "error" {
            log(&format!("aperçu #{msg_id} : {}", out.error));
        }
        Ok(out)
    }

    fn process_pending(&mut self, c: &Connection) -> rusqlite::Result<()> {
        let ids: Vec<i64> = c
            .prepare("SELECT msg_id FROM previews WHERE state='pending' ORDER BY requested_at LIMIT 5")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for id in ids {
            let out = self.make_preview(c, id)?;
            c.execute(
                "UPDATE previews SET state=?, snippet=COALESCE(NULLIF(?, ''), snippet), data=?, error=?, \
                 done_at=datetime('now') WHERE msg_id=?",
                params![out.state, out.snippet, out.data, out.error, id],
            )?;
            let err = if out.error.is_empty() { String::new() } else { format!(" ({})", out.error) };
            log(&format!("aperçu #{id} -> {}{err}", out.state));
            if self.runaway {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Extraits de la liste : messages retenus récents qui n'en ont pas encore.
    fn backfill(&mut self, c: &Connection) -> rusqlite::Result<()> {
        let rows: Vec<(i64, Option<String>)> = c
            .prepare(
                "SELECT m.id, m.mailbox FROM messages m LEFT JOIN previews p ON p.msg_id = m.id \
                 WHERE m.status='quarantined' AND p.msg_id IS NULL AND m.ts > datetime('now', ?) \
                 ORDER BY m.id DESC LIMIT ?",
            )?
            .query_map(params![format!("-{BACKFILL_DAYS} days"), 10], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, mailbox) in rows {
            let out = self.make_preview(c, id)?;
            let state = if out.state == "ready" { "snippet" } else { out.state };
            c.execute(
                "INSERT INTO previews(msg_id, mailbox, state, done_at, snippet, error) \
                 VALUES (?,?,?,datetime('now'),?,?) ON CONFLICT(msg_id) DO NOTHING",
                params![id, mailbox, state, out.snippet, out.error],
            )?;
            if self.runaway {
                return Ok(());
            }
        }
        Ok(())
    }

    fn purge(&self, c: &Connection) -> rusqlite::Result<()> {
        c.execute(
            &format!(
                "UPDATE previews SET data=NULL, state='snippet' WHERE state='ready' \
                 AND done_at < datetime('now','-{KEEP_FULL_HOURS} hours')"
            ),
            [],
        )?;
        c.execute("DELETE FROM previews WHERE msg_id NOT IN (SELECT id FROM messages WHERE status='quarantined')", [])?;
        Ok(())
    }

    fn round(&mut self, background: bool) -> rusqlite::Result<()> {
        let c = open_db(&self.cfg.db)?;
        self.process_pending(&c)?;
        if background && !self.runaway {
            self.backfill(&c)?;
            self.purge(&c)?;
        }
        Ok(())
    }
}

pub fn serve(once: bool) -> i32 {
    let cfg = config::load();
    let init = open_db(&cfg.db).and_then(|c| c.execute(SCHEMA, []));
    if let Err(e) = init {
        log(&format!("base {} inutilisable : {e}", cfg.db));
        return 1;
    }
    log(&format!("démarrage (base {}, Maildir {}, dossier {})", cfg.db, cfg.maildir, cfg.quarantine));
    let mut svc = Service { cfg, finder: Finder::default(), runaway: false };
    let mut last_bg: Option<Instant> = None;
    loop {
        let background = once || last_bg.is_none_or(|t| t.elapsed() > Duration::from_secs(15));
        if let Err(e) = svc.round(background) {
            log(&format!("boucle : {e}"));
        }
        if background {
            last_bg = Some(Instant::now());
        }
        if svc.runaway {
            log("analyse bloquée : arrêt pour redémarrage propre");
            return 1;
        }
        if once {
            return 0;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
