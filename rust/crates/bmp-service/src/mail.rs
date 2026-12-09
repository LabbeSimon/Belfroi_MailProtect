//! Outgoing mail, rendered like Python's `EmailMessage` (default policy) with a text and an HTML
//! alternative, then handed to sendmail.

use std::fs::File;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Local;

use crate::proc;
use crate::py;
use crate::Error;

const MAX_LINE: usize = 78;

pub struct Mail<'a> {
    pub to: &'a str,
    pub subject: &'a str,
    pub text: &'a str,
    pub html: &'a str,
    pub in_reply_to: Option<&'a str>,
    /// Envelope and header sender.
    pub sender: &'a str,
    pub display: &'a str,
}

fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    if File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).is_ok() {
        return u64::from_ne_bytes(buf);
    }
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    (t.as_nanos() as u64) ^ (u64::from(std::process::id()) << 32)
}

/// `^<[^<>\s]{3,250}>$` (Python's `$` also accepts one trailing newline).
pub fn is_msgid(s: &str) -> bool {
    let s = s.strip_suffix('\n').unwrap_or(s);
    let Some(inner) = s.strip_prefix('<').and_then(|r| r.strip_suffix('>')) else {
        return false;
    };
    let n = inner.chars().count();
    (3..=250).contains(&n) && !inner.chars().any(|c| c == '<' || c == '>' || py::is_space(c))
}

/// `email.utils.formataddr((name, address))` for an ASCII name.
fn formataddr(name: &str, address: &str) -> Result<String, Error> {
    if !address.is_ascii() || !name.is_ascii() {
        return Err(format!("'ascii' codec can't encode the address {}", py::repr(address)).into());
    }
    if name.is_empty() {
        return Ok(address.to_string());
    }
    let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
    let quotes = if name.chars().any(|c| "[]\\()<>@,:;\".".contains(c)) { "\"" } else { "" };
    Ok(format!("{quotes}{escaped}{quotes} <{address}>"))
}

/// `email.utils.make_msgid(domain=...)`.
fn make_msgid(domain: &str) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let centis = t.as_secs() * 100 + u64::from(t.subsec_millis() / 10);
    format!("<{centis}.{}.{}@{domain}>", std::process::id(), random_u64())
}

/// Folds a header line longer than 78 characters at spaces outside quoted strings.
fn fold(name: &str, value: &str) -> String {
    let line = format!("{name}: {value}");
    if line.chars().count() <= MAX_LINE {
        return line;
    }
    let mut words = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ' ' if !quoted => {
                if i > start {
                    words.push(&value[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < value.len() {
        words.push(&value[start..]);
    }
    let mut out = format!("{name}:");
    let mut width = out.chars().count();
    for (i, word) in words.iter().enumerate() {
        let w = word.chars().count();
        if i > 0 && width + 1 + w > MAX_LINE {
            out.push('\n');
            width = 0;
        }
        out.push(' ');
        out.push_str(word);
        width += 1 + w;
    }
    out
}

/// `quoprimime.body_encode(body, 78)` on a latin-1 view of the bytes.
fn quoted_printable(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    let safe = |b: u8| b == b'\t' || (b' '..=b'~').contains(&b) && b != b'=';
    let mut translated = String::with_capacity(body.len() * 2);
    for &b in body {
        if safe(b) || b == b'\r' || b == b'\n' {
            translated.push(b as char);
        } else {
            translated.push_str(&format!("={b:02X}"));
        }
    }
    let maxlen1 = MAX_LINE - 1;
    let mut lines: Vec<String> = Vec::new();
    for line in py::split_crlf(translated.as_bytes()) {
        let line: &[u8] = line;
        let len = line.len() as isize;
        let laststart = len - 1 - MAX_LINE as isize;
        let mut start: usize = 0;
        while start as isize <= laststart {
            let stop = start + maxlen1;
            if line[stop - 2] == b'=' {
                lines.push(String::from_utf8_lossy(&line[start..stop - 1]).into_owned());
                start = stop - 2;
            } else if line[stop - 1] == b'=' {
                lines.push(String::from_utf8_lossy(&line[start..stop]).into_owned());
                start = stop - 1;
            } else {
                lines.push(format!("{}=", String::from_utf8_lossy(&line[start..stop])));
                start = stop;
            }
        }
        match line.last() {
            Some(&last @ (b' ' | b'\t')) => {
                let room = start as isize - laststart;
                let quoted = format!("={last:02X}");
                let q = if room >= 3 {
                    quoted
                } else if room == 2 {
                    format!("{}=\n", last as char)
                } else {
                    format!("=\n{quoted}")
                };
                lines.push(format!("{}{q}", String::from_utf8_lossy(&line[start..line.len() - 1])));
            }
            _ => lines.push(String::from_utf8_lossy(&line[start..]).into_owned()),
        }
    }
    if matches!(translated.as_bytes().last(), Some(b'\r' | b'\n')) {
        lines.push(String::new());
    }
    lines.join("\n")
}

fn b2a_base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4 + 1);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out.push('\n');
    out
}

/// `contentmanager._encode_text` with its heuristic choice of transfer encoding.
fn encode_text(text: &str) -> (&'static str, String) {
    let lines = py::split_crlf(text.as_bytes());
    let body: Vec<u8> = lines.join(&b'\n').into_iter().chain(std::iter::once(b'\n')).collect();
    if lines.iter().all(|l| l.len() <= MAX_LINE) {
        let cte = if body.is_ascii() { "7bit" } else { "8bit" };
        return (cte, String::from_utf8_lossy(&body).into_owned());
    }
    let sniff: Vec<u8> = lines[..lines.len().min(10)].join(&b'\n').into_iter().chain(std::iter::once(b'\n')).collect();
    if quoted_printable(&sniff).len() > b2a_base64(&sniff).len() {
        let per_line = MAX_LINE / 4 * 3;
        ("base64", body.chunks(per_line).map(b2a_base64).collect())
    } else {
        ("quoted-printable", quoted_printable(&body))
    }
}

fn part(subtype: &str, content: &str, mime_version: bool) -> String {
    let (cte, payload) = encode_text(content);
    let version = if mime_version { "MIME-Version: 1.0\n" } else { "" };
    format!("Content-Type: text/{subtype}; charset=\"utf-8\"\nContent-Transfer-Encoding: {cte}\n{version}\n{payload}")
}

impl Mail<'_> {
    pub fn render(&self) -> Result<String, Error> {
        let domain = self
            .sender
            .split('@')
            .nth(1)
            .ok_or("list index out of range")?;
        let mut headers = vec![
            ("From", formataddr(self.display, self.sender)?),
            ("To", self.to.to_string()),
            ("Subject", self.subject.to_string()),
            ("Date", Local::now().format("%a, %d %b %Y %H:%M:%S %z").to_string()),
            ("Message-ID", make_msgid(domain)),
            ("Auto-Submitted", "auto-replied".into()),
            ("X-Auto-Response-Suppress", "All".into()),
        ];
        if let Some(id) = self.in_reply_to.filter(|id| is_msgid(id)) {
            // Python would encode the trailing newline accepted by its `$` into the header.
            let id = id.strip_suffix('\n').unwrap_or(id);
            headers.push(("In-Reply-To", id.to_string()));
            headers.push(("References", id.to_string()));
        }
        let mut out = String::new();
        for (name, value) in &headers {
            if value.contains(['\r', '\n']) {
                return Err("Header values may not contain linefeed or carriage return characters".into());
            }
            out.push_str(&fold(name, value));
            out.push('\n');
        }
        let boundary = format!("==============={:019}==", random_u64() % i64::MAX as u64);
        out.push_str(&format!(
            "MIME-Version: 1.0\nContent-Type: multipart/alternative;\n boundary=\"{boundary}\"\n\n"
        ));
        out.push_str(&format!("--{boundary}\n{}\n", part("plain", self.text, false)));
        out.push_str(&format!("--{boundary}\n{}\n", part("html", self.html, true)));
        out.push_str(&format!("--{boundary}--\n"));
        Ok(out)
    }

    /// `sendmail -i -f <sender> -- <to>`; a failure carries the start of sendmail's stderr.
    pub fn send(&self, sendmail: &str) -> Result<(), Error> {
        let message = self.render()?;
        let out = proc::run(
            sendmail,
            &["-i", "-f", self.sender, "--", self.to],
            Some(message.into_bytes()),
            Duration::from_secs(30),
        )?;
        if out.code != 0 {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(py::head(&err, 300).to_string().into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msgid_pattern() {
        assert!(is_msgid("<abc@example.org>"));
        assert!(!is_msgid("<ab>"));
        assert!(!is_msgid("<a b@example.org>"));
        assert!(!is_msgid("abc@example.org"));
    }

    #[test]
    fn display_names() {
        assert_eq!(formataddr("Belfroi Mail Protect", "a@example.org").unwrap(), "Belfroi Mail Protect <a@example.org>");
        assert_eq!(
            formataddr("a@example.org via X", "a@example.org").unwrap(),
            "\"a@example.org via X\" <a@example.org>"
        );
    }

    #[test]
    fn qp_like_python() {
        assert_eq!(quoted_printable("é=\n".as_bytes()), "=C3=A9=3D\n");
        let long = "a".repeat(100) + "\n";
        assert_eq!(quoted_printable(long.as_bytes()), format!("{}=\n{}\n", "a".repeat(77), "a".repeat(23)));
        assert_eq!(quoted_printable(b"x \n"), "x=20\n");
    }

    #[test]
    fn base64_lines() {
        assert_eq!(b2a_base64(b"Man"), "TWFu\n");
        assert_eq!(b2a_base64(b"Ma"), "TWE=\n");
        assert_eq!(b2a_base64(b"M"), "TQ==\n");
    }

    #[test]
    fn folding() {
        let long = "x".repeat(60) + "@example.org";
        let f = fold("From", &format!("\"{long} via B M P\" <{long}>"));
        assert_eq!(f, format!("From: \"{long} via B M P\"\n <{long}>"));
        assert_eq!(fold("To", "a@example.org"), "To: a@example.org");
    }
}
