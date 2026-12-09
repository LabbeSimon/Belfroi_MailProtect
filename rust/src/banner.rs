//! `bmp banner`: Sieve filter (vnd.dovecot.filter) adding the "why this message reached you"
//! banner. Message on stdin, modified message on stdout; on any doubt the message is
//! returned untouched.
//!
//! Argument: `reason|auth|seen|domain` (the output of `bmp check` without the verdict).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};

use crate::charset;
use crate::codec;
use crate::config;
use crate::header;
use crate::mime::{Message, Part};
use crate::py;

const MAX: usize = 15 * 1024 * 1024;
const NAVY: &str = "#07297E";
const GREEN: &str = "#1b7f4c";
const BLUE: &str = "#1d5fbf";
const ORANGE: &str = "#b86e00";

struct Texts {
    self_spoof: &'static str,
    self_: &'static str,
    internal: &'static str,
    internal_noorg: &'static str,
    sender: &'static str,
    domain: &'static str,
    ecosystem: &'static str,
    ecosystem_noorg: &'static str,
    transactional: &'static str,
    first: &'static str,
    check: &'static str,
    observed: &'static str,
    auth: &'static str,
    noauth: &'static str,
}

// {domain} = sender's domain, {org} = "organization" from the configuration.
const FR: Texts = Texts {
    self_spoof: "Se présente comme votre propre adresse, mais l’envoi n’est pas authentifié : usurpation possible, \
                 ne cliquez sur rien.",
    self_: "Envoyé depuis votre propre adresse (envoi authentifié).",
    internal: "Message interne : envoyé depuis le serveur {org} ou une boîte {org} authentifiée.",
    internal_noorg: "Message interne : envoyé depuis ce serveur ou une boîte authentifiée.",
    sender: "Correspondant connu : vous lui avez déjà écrit.",
    domain: "Domaine de confiance ({domain}).",
    ecosystem: "Écosystème {org} ({domain}).",
    ecosystem_noorg: "Domaine de confiance de l’organisation ({domain}).",
    transactional: "Message automatique (code, commande, facture…) d'un expéditeur que vous ne connaissez pas encore.",
    first: " Premier message reçu de sa part.",
    check: " Vérifiez avant de cliquer.",
    observed: "Nouvel expéditeur, laissé passer en mode observation.",
    auth: " Expéditeur authentifié.",
    noauth: " Expéditeur non authentifié : prudence avec les liens et les pièces jointes.",
};

const EN: Texts = Texts {
    self_spoof: "Claims to be your own address, but the message is not authenticated: possible spoofing, \
                 do not click anything.",
    self_: "Sent from your own address (authenticated).",
    internal: "Internal message: sent from the {org} server or an authenticated {org} mailbox.",
    internal_noorg: "Internal message: sent from this server or an authenticated mailbox.",
    sender: "Known correspondent: you have written to them before.",
    domain: "Trusted domain ({domain}).",
    ecosystem: "{org} ecosystem ({domain}).",
    ecosystem_noorg: "Organization trusted domain ({domain}).",
    transactional: "Automated message (code, order, invoice…) from a sender you do not know yet.",
    first: " First message received from them.",
    check: " Check before clicking.",
    observed: "New sender, let through in observation mode.",
    auth: " Sender authenticated.",
    noauth: " Sender not authenticated: be careful with links and attachments.",
};

static BODY_TAG: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"<body[^>]*>").case_insensitive(true).build().expect("static regex")
});
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(https?://[^\s\x1c-\x1f<>&]+)").expect("static regex"));

/// `str.format(org=..., domain=...)` on the templates above.
fn fill(template: &str, org: &str, domain: &str) -> String {
    let mut out = String::with_capacity(template.len() + org.len() + domain.len());
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if let Some(r) = tail.strip_prefix("{org}") {
            out.push_str(org);
            rest = r;
        } else if let Some(r) = tail.strip_prefix("{domain}") {
            out.push_str(domain);
            rest = r;
        } else {
            out.push('{');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Banner text and colour, `None` when the reason gets no banner.
fn banner_text(
    why: &str,
    auth: &str,
    seen_zero: bool,
    domain: &str,
    lang: &str,
    org: &str,
) -> Option<(String, &'static str)> {
    let t = if lang == "en" { &EN } else { &FR };
    let authenticated = auth == "pass";
    let (mut text, mut colour) = match why {
        "self" if !authenticated => return Some((t.self_spoof.to_string(), ORANGE)),
        "self" => return Some((t.self_.to_string(), GREEN)),
        "internal" => {
            let s = if org.is_empty() { t.internal_noorg.to_string() } else { fill(t.internal, org, domain) };
            return Some((s, GREEN));
        }
        "sender" => (t.sender.to_string(), GREEN),
        "domain" => (fill(t.domain, org, domain), BLUE),
        "ecosystem" if org.is_empty() => (fill(t.ecosystem_noorg, org, domain), BLUE),
        "ecosystem" => (fill(t.ecosystem, org, domain), BLUE),
        "transactional" => {
            let mut s = t.transactional.to_string();
            if seen_zero {
                s.push_str(t.first);
            }
            s.push_str(t.check);
            (s, ORANGE)
        }
        "unknown" | "spoof" | "spam" | "automated" | "blocked" => (t.observed.to_string(), ORANGE),
        _ => return None,
    };
    if authenticated {
        text.push_str(t.auth);
    } else {
        text.push_str(t.noauth);
        colour = ORANGE;
    }
    Some((text, colour))
}

fn banner_html(text: &str, colour: &str) -> String {
    format!(
        "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" \
         style=\"margin:0 0 14px 0;border-collapse:collapse\"><tr>\
         <td style=\"border-left:4px solid {colour};background:#f4f6fa;padding:9px 13px;\
         font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:1.45;color:#1a1a1a\">\
         <strong style=\"color:{NAVY}\">Belfroi Mail Protect</strong> · {}</td></tr></table>",
        py::html_escape(text)
    )
}

/// HTML version of a text-only message: banner, then the text as is with clickable links.
fn html_from_text(body: &str, text: &str, colour: &str) -> String {
    let escaped = py::html_escape(body);
    let linked = URL.replace_all(&escaped, "<a href=\"$1\">$1</a>");
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body style=\"margin:0;padding:12px\">{}\
         <div style=\"font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.5;color:#1a1a1a;\
         white-space:pre-wrap;word-wrap:break-word\">{linked}</div></body></html>",
        banner_html(text, colour)
    )
}

fn plain_with_banner(body: &str, text: &str) -> String {
    format!("[Belfroi Mail Protect] {text}\n\n{body}")
}

fn mime_text(subtype: &str, content: &str) -> String {
    format!(
        "Content-Type: text/{subtype}; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Transfer-Encoding: base64\n\n{}",
        codec::body_encode(content.as_bytes())
    )
}

fn alternative_ctype(boundary: &str) -> String {
    format!("multipart/alternative;\n boundary=\"{boundary}\"")
}

/// `email.generator._make_boundary`: a random boundary absent from the delimited content.
fn make_boundary(content: &str) -> Result<String, crate::Error> {
    let bytes: [u8; 8] = codec::random_bytes(8)?.try_into().map_err(|_| "random")?;
    let token = u64::from_le_bytes(bytes) % (i64::MAX as u64);
    let base = format!("==============={token:019}==");
    let mut boundary = base.clone();
    let mut counter = 0;
    let delimits = |b: &str| {
        content.lines().any(|l| l.strip_prefix("--").is_some_and(|r| r == b || r.strip_suffix("--") == Some(b)))
    };
    while delimits(&boundary) {
        boundary = format!("{base}.{counter}");
        counter += 1;
    }
    Ok(boundary)
}

/// Boundary and body of the multipart/alternative replacing a text-only part.
fn alternative(body: &str, text: &str, colour: &str) -> Result<(String, String), crate::Error> {
    let plain = mime_text("plain", &plain_with_banner(body, text));
    let html = mime_text("html", &html_from_text(body, text, colour));
    let b = make_boundary(&format!("{plain}\n{html}"))?;
    let alt = format!("--{b}\n{plain}\n--{b}\n{html}\n--{b}--\n");
    Ok((b, alt))
}

enum Hdr {
    Raw(usize),
    New(String, String),
}

/// Header list of one part being rewritten.
struct Headers<'p> {
    part: &'p Part,
    items: Vec<Hdr>,
}

impl<'p> Headers<'p> {
    fn of(part: &'p Part) -> Self {
        Headers { part, items: (0..part.fields.len()).map(Hdr::Raw).collect() }
    }

    fn name<'a>(part: &'a Part, h: &'a Hdr) -> &'a str {
        match h {
            Hdr::Raw(i) => &part.fields[*i].name,
            Hdr::New(n, _) => n,
        }
    }

    fn contains(&self, name: &str) -> bool {
        self.items.iter().any(|h| Self::name(self.part, h).eq_ignore_ascii_case(name))
    }

    /// Value of the first field with this name, and whether it holds 8-bit bytes.
    fn get(&self, name: &str) -> Option<(String, bool)> {
        self.items.iter().find(|h| Self::name(self.part, h).eq_ignore_ascii_case(name)).map(|h| match h {
            Hdr::Raw(i) => (self.part.fields[*i].text.clone(), self.part.fields[*i].eight_bit),
            Hdr::New(_, v) => (v.clone(), false),
        })
    }

    fn remove_all(&mut self, name: &str) {
        let part = self.part;
        self.items.retain(|h| !Self::name(part, h).eq_ignore_ascii_case(name));
    }

    fn push(&mut self, name: &str, value: impl Into<String>) {
        self.items.push(Hdr::New(name.to_string(), value.into()));
    }

    fn render(&self, raw: &[u8], out: &mut Vec<u8>) {
        for h in &self.items {
            match h {
                Hdr::Raw(i) => {
                    let line = &raw[self.part.fields[*i].span.clone()];
                    out.extend_from_slice(line);
                    if !line.ends_with(b"\n") && !line.ends_with(b"\r") {
                        out.push(b'\n');
                    }
                }
                Hdr::New(n, v) => {
                    out.extend_from_slice(n.as_bytes());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(v.as_bytes());
                    out.push(b'\n');
                }
            }
        }
        out.push(b'\n');
    }
}

enum Edit<'p> {
    Rewrite { headers: Headers<'p>, body: Option<Vec<u8>> },
    Replace(Vec<u8>),
}

fn emit(msg: &Message, edits: &HashMap<usize, Edit>, idx: usize, out: &mut Vec<u8>) {
    let raw = msg.raw;
    let part = &msg.parts[idx];
    let new_body = match edits.get(&idx) {
        Some(Edit::Replace(bytes)) => {
            out.extend_from_slice(bytes);
            return;
        }
        Some(Edit::Rewrite { headers, body }) => {
            headers.render(raw, out);
            body.as_ref()
        }
        None => {
            out.extend_from_slice(&raw[part.start..part.body_start]);
            if !part.separator {
                out.push(b'\n');
            }
            None
        }
    };
    if let Some(body) = new_body {
        out.extend_from_slice(body);
        return;
    }
    let mut cursor = part.body_start;
    for &child in &part.children {
        let c = &msg.parts[child];
        out.extend_from_slice(&raw[cursor..c.start]);
        emit(msg, edits, child, out);
        cursor = c.end;
    }
    out.extend_from_slice(&raw[cursor..part.end]);
}

/// Line ends become `\n`, as written by Python's generator.
fn to_lf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\r' => {
                out.push(b'\n');
                if data.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    out
}

fn is_attachment(part: &Part) -> Result<bool, crate::Error> {
    match part.get("content-disposition") {
        None => Ok(false),
        // Python calls .lower() on a Header object here and gives up on the message.
        Some(f) if f.eight_bit => Err("8-bit Content-Disposition".into()),
        Some(f) => Ok(f.text.to_lowercase().starts_with("attachment")),
    }
}

fn decode_text(part: &Part, raw: &[u8]) -> String {
    let data = part.decoded_payload(raw);
    let cs = part.content_charset().filter(|c| !c.is_empty()).unwrap_or_else(|| "utf-8".into());
    charset::decode_or_replace(&data, &cs)
}

/// `part.set_payload(text, "utf-8")` after removing Content-Transfer-Encoding.
fn set_utf8_payload<'p>(part: &'p Part, text: &str) -> Result<(Headers<'p>, Vec<u8>), crate::Error> {
    let mut h = Headers::of(part);
    h.remove_all("Content-Transfer-Encoding");
    if !h.contains("MIME-Version") {
        h.push("MIME-Version", "1.0");
    }
    match h.get("Content-Type") {
        None => h.push("Content-Type", "text/plain; charset=\"utf-8\""),
        Some((current, eight_bit)) => {
            let ctype = header::with_utf8_charset(&current, eight_bit).ok_or("8-bit Content-Type")?;
            if ctype != current {
                h.remove_all("Content-Type");
                h.push("Content-Type", ctype);
            }
        }
    }
    h.push("Content-Transfer-Encoding", "base64");
    Ok((h, codec::body_encode(text.as_bytes()).into_bytes()))
}

fn protect_value(why: &str, auth: &str) -> String {
    let auth = if auth.is_empty() { "none" } else { auth };
    format!("{why}; auth={auth}").replace(['\r', '\n'], " ")
}

/// The modified message, or `None` to deliver it untouched.
fn add_banner(arg: &str, raw: &[u8]) -> Result<Option<Vec<u8>>, crate::Error> {
    let mut fields: Vec<&str> = arg.split('|').collect();
    fields.extend(["", "", "0", ""]);
    let (why, auth, seen, domain) = (fields[0], fields[1], fields[2], fields[3]);
    let seen_zero = if seen.is_empty() { true } else { py::parse_int(seen).ok_or("bad count")? == 0 };

    let cfg = config::load().unwrap_or_default();
    let lang = config::display_or(&cfg, "banner_language", "fr");
    let org = config::display_or(&cfg, "organization", "");
    let Some((text, colour)) = banner_text(why, auth, seen_zero, domain, &lang, &org) else { return Ok(None) };
    if raw.len() > MAX {
        return Ok(None);
    }

    let msg = Message::parse(raw).map_err(|_| "message too deeply nested")?;
    let root = msg.root();
    if root.has_value("X-Belfroi-Protect") {
        return Ok(None);
    }
    let ctype = root.ctype.as_str();
    let signed = matches!(ctype, "multipart/signed" | "multipart/encrypted" | "application/pkcs7-mime");
    if signed || ctype.contains("pgp") {
        return Ok(None);
    }

    // Python cannot write back a multipart whose delimiter was never found when it holds
    // 8-bit bytes: the message stays untouched there.
    if msg.parts.iter().any(|p| p.undelimited_end.is_some_and(|e| !raw[p.body_start..e].is_ascii())) {
        return Ok(None);
    }

    let walk = msg.walk();
    let mut edits: HashMap<usize, Edit> = HashMap::new();
    let protect = protect_value(why, auth);
    let has_html = walk.iter().any(|&i| msg.parts[i].ctype == "text/html");

    // Text only, no HTML version: the text part becomes a multipart/alternative with a formatted HTML version.
    if !has_html {
        let mut target: Option<(usize, bool)> = None;
        if ctype == "text/plain" {
            target = Some((0, true));
        } else if root.container {
            'search: for &p in &walk {
                if !msg.parts[p].container {
                    continue;
                }
                for &child in &msg.parts[p].children {
                    let c = &msg.parts[child];
                    if c.ctype == "text/plain" && !is_attachment(c)? {
                        target = Some((child, false));
                        break 'search;
                    }
                }
            }
        }
        if let Some((idx, is_root)) = target {
            let body = decode_text(&msg.parts[idx], raw);
            let (boundary, alt) = alternative(&body, &text, colour)?;
            let mut root_headers = Headers::of(root);
            if is_root {
                for name in ["Content-Type", "Content-Transfer-Encoding", "MIME-Version"] {
                    root_headers.remove_all(name);
                }
                root_headers.push("MIME-Version", "1.0");
                root_headers.push("Content-Type", alternative_ctype(&boundary));
                root_headers.push("X-Belfroi-Protect", protect);
                edits.insert(0, Edit::Rewrite { headers: root_headers, body: Some(alt.into_bytes()) });
            } else {
                let part = format!("Content-Type: {}\nMIME-Version: 1.0\n\n{alt}", alternative_ctype(&boundary));
                edits.insert(idx, Edit::Replace(part.into_bytes()));
                root_headers.push("X-Belfroi-Protect", protect);
                edits.insert(0, Edit::Rewrite { headers: root_headers, body: None });
            }
            let mut out = Vec::with_capacity(raw.len() + 8192);
            emit(&msg, &edits, 0, &mut out);
            return Ok(Some(to_lf(&out)));
        }
    }

    let mut done: Vec<&str> = Vec::new();
    for &i in &walk {
        let part = &msg.parts[i];
        let pt = part.ctype.as_str();
        if !matches!(pt, "text/plain" | "text/html") || done.contains(&pt) || is_attachment(part)? {
            continue;
        }
        let body = decode_text(part, raw);
        let body = if pt == "text/html" {
            let banner = banner_html(&text, colour);
            match BODY_TAG.find(&body) {
                Some(m) => format!("{}{banner}{}", &body[..m.end()], &body[m.end()..]),
                None => banner + &body,
            }
        } else {
            plain_with_banner(&body, &text)
        };
        let (headers, encoded) = set_utf8_payload(part, &body)?;
        edits.insert(i, Edit::Rewrite { headers, body: Some(encoded) });
        done.push(pt);
    }
    if done.is_empty() {
        return Ok(None);
    }
    if let Some(Edit::Rewrite { headers, .. }) = edits.get_mut(&0) {
        headers.push("X-Belfroi-Protect", protect);
    } else {
        let mut headers = Headers::of(root);
        headers.push("X-Belfroi-Protect", protect);
        edits.insert(0, Edit::Rewrite { headers, body: None });
    }
    let mut out = Vec::with_capacity(raw.len() + 8192);
    emit(&msg, &edits, 0, &mut out);
    Ok(Some(to_lf(&out)))
}

pub fn run(args: &[String]) {
    let mut raw = Vec::new();
    if io::stdin().lock().read_to_end(&mut raw).is_err() {
        return;
    }
    let arg = args.first().map(String::as_str).unwrap_or("");
    let out = std::panic::catch_unwind(|| add_banner(arg, &raw)).ok().and_then(Result::ok).flatten();
    let mut stdout = io::stdout().lock();
    let _ = stdout.write_all(out.as_deref().unwrap_or(&raw));
    let _ = stdout.flush();
}
