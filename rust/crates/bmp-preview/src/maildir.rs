//! Lecture seule du dossier Maildir de quarantaine : aucun fichier n'est renommé, déplacé ni
//! modifié (ni drapeau IMAP, ni date d'accès quand le système le permet).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use mail_parser::{HeaderForm, MessageParser};
use regex::Regex;

use crate::config::Config;
use crate::preview::{MAX_RAW, Preview, build_preview};

static BOX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9._+-]{1,64}@[a-z0-9.-]{1,253}$").unwrap());
const HEAD_LIMIT: u64 = 256 * 1024;

/// Ouvre un fichier ordinaire sans suivre de lien, sans bloquer sur une FIFO, sans toucher à atime.
fn open_regular(path: &Path) -> io::Result<File> {
    let base = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let open = |flags| OpenOptions::new().read(true).custom_flags(flags).open(path);
    let f = match open(base | libc::O_NOATIME) {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => open(base)?,
        other => other?,
    };
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "pas un fichier ordinaire"));
    }
    Ok(f)
}

/// `os.path.realpath` sans exiger que le chemin existe : liens résolus sur la partie existante.
fn realpath(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(p)
    };
    let comps: Vec<Component<'_>> = abs.components().collect();
    for k in (1..=comps.len()).rev() {
        let prefix: PathBuf = comps[..k].iter().collect();
        if let Ok(mut out) = std::fs::canonicalize(&prefix) {
            for c in &comps[k..] {
                match c {
                    Component::ParentDir => {
                        out.pop();
                    }
                    Component::Normal(n) => out.push(n),
                    _ => {}
                }
            }
            return out;
        }
    }
    abs
}

pub fn quarantine_dirs(cfg: &Config, mailbox: &str) -> Vec<PathBuf> {
    if !BOX_RE.is_match(mailbox) || mailbox.contains("..") {
        return Vec::new();
    }
    let Some((local, domain)) = mailbox.split_once('@') else { return Vec::new() };
    let root = cfg.maildir.replace("%d", domain).replace("%n", local).replace("%u", mailbox);
    let root_real = realpath(Path::new(&root));
    let base = realpath(&Path::new(&root).join(format!(".{}", cfg.quarantine)));
    if base == root_real || !base.starts_with(&root_real) {
        return Vec::new();
    }
    vec![base.join("cur"), base.join("new")]
}

/// En-têtes d'un fichier (jusqu'à la ligne vide), au plus ~256 Kio.
pub fn read_head(path: &Path) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(open_regular(path)?.take(HEAD_LIMIT + 64 * 1024));
    let mut head = Vec::new();
    let mut line = Vec::new();
    while (head.len() as u64) < HEAD_LIMIT {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 || line == b"\r\n" || line == b"\n" {
            break;
        }
        head.extend_from_slice(&line);
    }
    Ok(head)
}

#[derive(Clone, PartialEq, Debug)]
struct Ids {
    msgid: String,
    sender: String,
    subject: String,
}

fn parse_ids(head: &[u8]) -> Option<Ids> {
    let parser = MessageParser::new();
    let msg = parser.parse_headers(head)?;
    let headers = msg.headers();
    let first_text = |name: &str| {
        headers.all(name).next().map(|h| {
            let v = h.parse_as(HeaderForm::Text);
            v.value().as_text().map(str::to_string).unwrap_or_default()
        })
    };
    let msgid = headers
        .all("Message-ID")
        .next()
        .map(|h| String::from_utf8_lossy(h.raw_value()).split_whitespace().collect())
        .unwrap_or_default();
    let sender = headers
        .all("From")
        .next()
        .and_then(|h| {
            let v = h.parse_as(HeaderForm::Addresses);
            v.value().as_address().and_then(|l| l.first()).and_then(|m| m.address()).map(str::to_string)
        })
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let subject = first_text("Subject").unwrap_or_default();
    let subject = crate::text::truncate_chars(subject.trim(), 300).to_string();
    Some(Ids { msgid, sender, subject })
}

/// Recherche des messages dans la quarantaine, avec cache des en-têtes par (chemin, taille, date).
#[derive(Default)]
pub struct Finder {
    cache: HashMap<(PathBuf, u64, i64, i64), Option<Ids>>,
}

impl Finder {
    fn ids(&mut self, path: &Path) -> Option<Ids> {
        let st = std::fs::symlink_metadata(path).ok()?;
        let key = (path.to_path_buf(), st.size(), st.mtime(), st.mtime_nsec());
        if let Some(v) = self.cache.get(&key) {
            return v.clone();
        }
        let val = read_head(path).ok().and_then(|h| parse_ids(&h));
        if self.cache.len() > 5000 {
            self.cache.clear();
        }
        self.cache.insert(key, val.clone());
        val
    }

    /// Chemin du message : par Message-ID, à défaut par expéditeur + objet.
    pub fn find(&mut self, cfg: &Config, mailbox: &str, msgid: &str, sender: &str, subject: &str) -> Option<PathBuf> {
        let want: String = msgid.split_whitespace().collect();
        let mut fallback = None;
        for dir in quarantine_dirs(cfg, mailbox) {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.as_encoded_bytes().starts_with(b".") {
                    continue;
                }
                let path = dir.join(&name);
                let Some(ids) = self.ids(&path) else { continue };
                if !want.is_empty() && ids.msgid == want {
                    return Some(path);
                }
                if want.is_empty() && !sender.is_empty() && ids.sender == sender && ids.subject == subject {
                    fallback = Some(path);
                }
            }
        }
        fallback
    }
}

pub fn preview_file(path: &Path) -> io::Result<Preview> {
    let f = open_regular(path)?;
    let size = f.metadata()?.len();
    if size > MAX_RAW as u64 {
        let mut head = read_head(path)?;
        head.push(b'\n');
        return Ok(build_preview(&head, true));
    }
    let mut raw = Vec::with_capacity(size as usize);
    f.take(MAX_RAW as u64).read_to_end(&mut raw)?;
    Ok(build_preview(&raw, false))
}
