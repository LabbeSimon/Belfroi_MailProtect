//! Aperçu complet d'un message brut. Ne suit aucun lien, ne charge rien, n'échoue jamais.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use mail_parser::{Address, AddressList, Charset, Header, HeaderForm, Headers, MessageParser, MessagePart};
use regex::Regex;
use serde::Serialize;

use crate::attach::{Attachment, attachment_info};
use crate::links::{Link, URL_IN_TEXT, analyse_url};
use crate::sanitize::{MAX_LINKS, Stats, image_data_uri, sanitize_html};
use crate::text::{MAX_TEXT, char_len, clean_text, one_line, snippet_of, truncate_chars};

pub const MAX_RAW: usize = 25 * 1024 * 1024;
const MAX_PARTS: usize = 400;
const MAX_ATTACHMENTS: usize = 50;

const SPF: &[(&str, &str)] = &[
    ("R_SPF_ALLOW", "pass"), ("R_SPF_FAIL", "fail"), ("R_SPF_SOFTFAIL", "softfail"), ("R_SPF_NEUTRAL", "neutral"),
    ("R_SPF_NA", "none"), ("R_SPF_DNSFAIL", "error"), ("R_SPF_PERMFAIL", "error"),
];
const DKIM: &[(&str, &str)] = &[
    ("R_DKIM_ALLOW", "pass"), ("R_DKIM_REJECT", "fail"), ("R_DKIM_TEMPFAIL", "error"),
    ("R_DKIM_PERMFAIL", "error"), ("R_DKIM_NA", "none"),
];
const DMARC: &[(&str, &str)] = &[
    ("DMARC_POLICY_ALLOW", "pass"), ("DMARC_POLICY_ALLOW_WITH_FAILURES", "pass"),
    ("DMARC_POLICY_REJECT", "fail"), ("DMARC_POLICY_QUARANTINE", "fail"), ("DMARC_POLICY_SOFTFAIL", "softfail"),
    ("DMARC_NA", "none"), ("DMARC_DNSFAIL", "error"), ("DMARC_BAD_POLICY", "error"),
];

fn symbol_fr(name: &str) -> &'static str {
    match name {
        "MARQUE_USURPEE" => "nom affiché d’une marque, envoyé depuis un autre domaine",
        "FR_DEPUIS_TLD_ETRANGER" => "texte en français envoyé depuis un domaine étranger",
        "FROM_TLD_DOUTEUSE" => "extension de domaine souvent utilisée pour le spam",
        "NOM_SOULIGNE_ETRANGER" => "nom affiché suspect depuis un domaine étranger",
        "BAYES_SPAM" => "ressemble aux spams déjà appris",
        "PHISHING" => "lien dont le texte et la cible diffèrent",
        "PHISHED_OPENPHISH" => "lien d’hameçonnage connu (OpenPhish)",
        "PHISHED_PHISHTANK" => "lien d’hameçonnage connu (PhishTank)",
        "DMARC_POLICY_REJECT" => "DMARC en échec (politique « rejeter »)",
        "DMARC_POLICY_QUARANTINE" => "DMARC en échec (politique « quarantaine »)",
        "R_SPF_FAIL" => "SPF en échec",
        "R_SPF_SOFTFAIL" => "SPF en échec léger",
        "R_DKIM_REJECT" => "signature DKIM invalide",
        "FORGED_SENDER" => "expéditeur d’enveloppe et en-tête From différents",
        "MISSING_MID" => "pas de Message-ID",
        "MISSING_DATE" => "pas de date",
        "RBL_SPAMHAUS_SBL" => "IP listée par Spamhaus",
        "RBL_SPAMHAUS_XBL" => "IP de machine infectée (Spamhaus)",
        "RBL_MAILSPIKE_BAD" => "IP de mauvaise réputation (Mailspike)",
        "URIBL_BLACK" => "lien vers un domaine listé (URIBL)",
        "DBL_SPAM" => "lien vers un domaine de spam (Spamhaus DBL)",
        "DBL_PHISH" => "lien vers un domaine d’hameçonnage (Spamhaus DBL)",
        "SURBL_MULTI" => "lien vers un domaine listé (SURBL)",
        "HFILTER_HOSTNAME_UNKNOWN" => "serveur d’envoi sans nom",
        "RDNS_NONE" => "serveur d’envoi sans DNS inverse",
        "FREEMAIL_REPLYTO" => "réponses détournées vers une messagerie gratuite",
        "REPLYTO_DOM_NEQ_FROM_DOM" => "adresse de réponse sur un autre domaine",
        "SUSPICIOUS_RECIPS" => "destinataires suspects",
        "MIME_BAD_EXTENSION" => "pièce jointe à l’extension dangereuse",
        "MIME_DOUBLE_BAD_EXTENSION" => "pièce jointe à double extension",
        "MIME_ARCHIVE_IN_ARCHIVE" => "archive dans une archive",
        "ENCRYPTED_PGP" => "message chiffré",
        "HTML_SHORT_LINK_IMG_1" => "presque uniquement une image avec lien",
        "R_SUSPICIOUS_URL" => "lien suspect",
        "FROM_NAME_HAS_TITLE" => "nom affiché avec un titre",
        "SPOOF_DISPLAY_NAME" => "nom affiché contenant une autre adresse",
        "GREYLIST" => "retardé par la liste grise",
        "ABUSE_SURBL" => "lien vers un domaine d’abus connu",
        _ => "",
    }
}

static SCORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[\s*(-?[0-9.]+)\s*/\s*(-?[0-9.]+)\s*\]").unwrap());
static SYMBOL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b([A-Z][A-Z0-9_]{2,})\((-?[0-9.]+)\)").unwrap());
static ADDR_IN_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+").unwrap());

#[derive(Serialize, Default)]
pub struct HeaderInfo {
    pub from_name: String,
    pub from_addr: String,
    pub from_domain: String,
    pub reply_to: Vec<String>,
    pub return_path: String,
    pub to: String,
    pub cc: String,
    pub date: String,
    pub subject: String,
    pub message_id: String,
}

#[derive(Serialize)]
pub struct Auth {
    pub spf: &'static str,
    pub dkim: &'static str,
    pub dmarc: &'static str,
}

#[derive(Serialize)]
pub struct Symbol {
    pub name: String,
    pub weight: f64,
    pub text: &'static str,
}

#[derive(Serialize, Default)]
pub struct Spam {
    pub score: Option<f64>,
    pub threshold: Option<f64>,
    pub symbols: Vec<Symbol>,
}

#[derive(Serialize, Debug)]
pub struct Warning {
    pub level: &'static str,
    pub text: String,
}

/// Vide (`{}`) quand le message n'a pas de HTML.
#[derive(Serialize, Default)]
pub struct Blocked {
    #[serde(flatten)]
    pub stats: Option<Stats>,
}

#[derive(Serialize)]
pub struct Preview {
    pub v: u8,
    pub headers: HeaderInfo,
    pub auth: Auth,
    pub spam: Spam,
    pub text: String,
    pub text_source: &'static str,
    pub html: Option<String>,
    pub html_truncated: bool,
    pub text_truncated: bool,
    pub links: Vec<Link>,
    pub attachments: Vec<Attachment>,
    pub blocked: Blocked,
    pub warnings: Vec<Warning>,
    pub snippet: String,
    pub headers_only: bool,
    pub encrypted: bool,
}

fn warn(level: &'static str, text: impl Into<String>) -> Warning {
    Warning { level, text: text.into() }
}

// ---------------------------------------------------------------------------- en-têtes

/// Premier champ d'un nom (comme `Message.get` en Python ; mail-parser renvoie le dernier).
fn first<'m>(headers: &Headers<'m>, name: &str) -> Option<Header<'m>> {
    headers.all(name).next()
}

fn decoded_text(h: &Header<'_>) -> String {
    let parsed = h.parse_as(HeaderForm::Text);
    match parsed.value().as_text() {
        Some(t) => t.to_string(),
        None => String::from_utf8_lossy(h.raw_value()).into_owned(),
    }
}

fn hval(headers: &Headers<'_>, name: &str) -> String {
    first(headers, name).map_or_else(String::new, |h| one_line(&decoded_text(&h), 500))
}

const SPECIALS: &[char] = &['(', ')', '<', '>', '@', ',', ':', ';', '.', '"', '[', ']'];

fn quote_name(name: &str) -> String {
    if name.contains(SPECIALS) {
        format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        name.to_string()
    }
}

fn mailbox_str(name: Option<&str>, addr: Option<&str>) -> String {
    let addr = addr.unwrap_or("");
    match name.filter(|n| !n.is_empty()) {
        Some(n) => format!("{} <{addr}>", quote_name(n)),
        None => addr.to_string(),
    }
}

/// Liste d'adresses réécrite comme le fait le module `email` de Python.
fn render_addresses(list: &AddressList<'_>) -> String {
    let items: Vec<String> = list
        .iter()
        .map(|item| match item {
            Address::Mailbox(m) => mailbox_str(m.name(), m.address()),
            Address::Group(g) => {
                let members: Vec<String> = g.mailboxes().map(|m| mailbox_str(m.name(), m.address())).collect();
                format!("{}: {};", quote_name(g.name().unwrap_or("")), members.join(", "))
            }
        })
        .collect();
    items.join(", ")
}

fn address_header(headers: &Headers<'_>, name: &str) -> String {
    let Some(h) = first(headers, name) else { return String::new() };
    let parsed = h.parse_as(HeaderForm::Addresses);
    let rendered = parsed.value().as_address().map(|l| render_addresses(&l)).unwrap_or_default();
    if rendered.is_empty() {
        one_line(&decoded_text(&h), 500)
    } else {
        one_line(&rendered, 500)
    }
}

/// Date réécrite au format RFC 5322 quand elle se lit, telle quelle sinon (comme Python).
fn date_header(headers: &Headers<'_>) -> String {
    let raw = hval(headers, "Date");
    let Some(dt) = mail_parser::DateTime::parse_rfc822(&raw).filter(|d| d.is_valid()) else { return raw };
    let zone = if raw.trim_end().ends_with("-0000") {
        "-0000".to_string()
    } else {
        let sign = if dt.tz_before_gmt && (dt.tz_hour > 0 || dt.tz_minute > 0) { '-' } else { '+' };
        format!("{sign}{:02}{:02}", dt.tz_hour, dt.tz_minute)
    };
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} {zone}",
        mail_parser::DOW.get(dt.day_of_week() as usize).copied().unwrap_or(""),
        dt.day,
        mail_parser::MONTH.get(usize::from(dt.month.saturating_sub(1))).copied().unwrap_or(""),
        dt.year,
        dt.hour,
        dt.minute,
        dt.second,
    )
}

fn rspamd(headers: &Headers<'_>) -> (Spam, HashSet<String>) {
    let Some(h) = first(headers, "X-Spamd-Result") else { return (Spam::default(), HashSet::new()) };
    let raw = String::from_utf8_lossy(h.raw_value());
    let line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let (score, threshold) = match SCORE.captures(&line) {
        Some(m) => (m[1].parse().ok(), m[2].parse().ok()),
        None => (None, None),
    };
    let syms: Vec<(String, f64)> = SYMBOL
        .captures_iter(&line)
        .filter_map(|m| Some((m[1].to_string(), m[2].parse::<f64>().ok()?)))
        .collect();
    let names = syms.iter().map(|(n, _)| n.clone()).collect();
    let mut top: Vec<&(String, f64)> = syms.iter().filter(|s| s.1 >= 0.5).collect();
    top.sort_by(|a, b| b.1.total_cmp(&a.1));
    let symbols = top
        .into_iter()
        .take(8)
        .map(|(n, w)| Symbol { name: n.clone(), weight: *w, text: symbol_fr(n) })
        .collect();
    (Spam { score, threshold, symbols }, names)
}

fn auth_of(names: &HashSet<String>, table: &[(&str, &'static str)]) -> &'static str {
    table.iter().find(|(sym, _)| names.contains(*sym)).map_or("unknown", |(_, v)| v)
}

fn addr_domain(a: &str) -> String {
    a.rsplit_once('@').map_or(String::new(), |(_, d)| d.to_lowercase())
}

// ---------------------------------------------------------------------------- parties MIME

/// Type MIME en minuscules, `text/plain` à défaut (ou `message/rfc822` dans un multipart/digest).
fn ctype_of(part: &MessagePart<'_>) -> (String, String) {
    if let Some(ct) = part.content_type()
        && let Some(sub) = ct.subtype()
    {
        let (main, sub) = (ct.ctype().trim().to_ascii_lowercase(), sub.trim().to_ascii_lowercase());
        if !main.is_empty() && !sub.is_empty() && !sub.contains('/') {
            return (main, sub);
        }
    }
    let in_digest = part.parent().is_some_and(|p| ctype_of(&p) == ("multipart".into(), "digest".into()));
    if in_digest { ("message".into(), "rfc822".into()) } else { ("text".into(), "plain".into()) }
}

fn full_type(part: &MessagePart<'_>) -> String {
    let (main, sub) = ctype_of(part);
    format!("{main}/{sub}")
}

fn header_value(part: &MessagePart<'_>, name: &str) -> Option<String> {
    first(&part.headers(), name).map(|h| decoded_text(&h))
}

fn is_attachment(part: &MessagePart<'_>) -> bool {
    part.content_disposition().is_some_and(|cd| cd.ctype().trim().eq_ignore_ascii_case("attachment"))
}

/// Corps préféré comme `EmailMessage.get_body` : premier `text/<want>` hors pièces jointes, en ne
/// suivant que la racine d'un multipart/related.
fn find_body<'m>(part: MessagePart<'m>, want: &str, depth: usize) -> Option<MessagePart<'m>> {
    if is_attachment(&part) || depth > 64 {
        return None;
    }
    let (main, sub) = ctype_of(&part);
    if main == "text" {
        return (sub == want).then_some(part);
    }
    if main != "multipart" || !part.is_multipart() {
        return None;
    }
    if sub != "related" {
        return part.children().find_map(|c| find_body(c, want, depth + 1));
    }
    let start = part.content_type().and_then(|ct| ct.attribute("start")).map(|s| s.trim().to_string());
    let candidate = start
        .and_then(|s| {
            part.children().find(|c| {
                header_value(c, "Content-ID").is_some_and(|id| id.trim() == s || format!("<{}>", id.trim()) == s)
            })
        })
        .or_else(|| part.children().next());
    candidate.and_then(|c| find_body(c, want, depth + 1))
}

/// Texte d'une partie décodé (transfert puis jeu de caractères), sans jamais échouer.
fn part_text(part: &MessagePart<'_>) -> String {
    let bytes = part.decoded();
    let label = part.content_type().and_then(|ct| ct.attribute("charset")).map(str::trim);
    if let Some(cs) = label.and_then(|l| Charset::from_label(l.as_bytes())) {
        return cs.decode(&bytes).into_owned();
    }
    match std::str::from_utf8(&bytes) {
        Ok(s) => s.to_string(),
        Err(_) => Charset::from_label(b"windows-1252")
            .map_or_else(|| String::from_utf8_lossy(&bytes).into_owned(), |cs| cs.decode(&bytes).into_owned()),
    }
}

fn content_id(part: &MessagePart<'_>) -> String {
    header_value(part, "Content-ID")
        .map(|v| v.trim().trim_matches(['<', '>']).to_lowercase())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------- aperçu

pub fn build_preview(raw: &[u8], headers_only: bool) -> Preview {
    let parser = MessageParser::new();
    let parsed = parser.parse(raw);
    let empty = mail_parser::Message::default();
    let msg = parsed.as_ref().unwrap_or(&empty);
    let headers = msg.headers();

    let (from_name, from_addr) = first(&headers, "From")
        .and_then(|h| {
            let parsed = h.parse_as(HeaderForm::Addresses);
            let first = parsed.value().as_address().and_then(|l| l.first());
            first.map(|m| (m.name().unwrap_or("").to_string(), m.address().unwrap_or("").to_string()))
        })
        .unwrap_or_default();
    let name = one_line(&from_name, 200);
    let addr = one_line(&from_addr, 254).to_lowercase();
    let reply: Vec<String> = first(&headers, "Reply-To")
        .map(|h| {
            let parsed = h.parse_as(HeaderForm::Addresses);
            parsed
                .value()
                .as_address()
                .map(|l| {
                    l.mailboxes()
                        .filter_map(|m| m.address())
                        .map(|a| one_line(a, 254).to_lowercase())
                        .filter(|a| !a.is_empty())
                        .take(3)
                        .collect()
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let rpath = one_line(hval(&headers, "Return-Path").trim_matches(['<', '>']), 254).to_lowercase();
    let (spam, names) = rspamd(&headers);
    let auth = Auth { spf: auth_of(&names, SPF), dkim: auth_of(&names, DKIM), dmarc: auth_of(&names, DMARC) };

    let mut warnings = Vec::new();
    if !name.is_empty() {
        let inner: Vec<&str> = ADDR_IN_NAME.find_iter(&name).map(|m| m.as_str()).collect();
        if inner.iter().any(|x| x.to_lowercase() != addr) {
            let from = if addr.is_empty() { "une autre adresse" } else { addr.as_str() };
            warnings.push(warn(
                "danger",
                format!("Le nom affiché contient l’adresse « {} », mais le message vient de {from}.", inner[0]),
            ));
        }
    }
    if !reply.is_empty() && !addr.is_empty() && reply.iter().any(|r| addr_domain(r) != addr_domain(&addr)) {
        warnings.push(warn(
            "warn",
            format!("Une réponse partirait vers {}, pas vers l’expéditeur affiché.", reply.join(", ")),
        ));
    }
    match auth.dmarc {
        "fail" => warnings.push(warn(
            "danger",
            "DMARC en échec : le domaine de l’expéditeur ne reconnaît pas ce message (usurpation probable).",
        )),
        "softfail" => warnings.push(warn(
            "warn",
            "DMARC en échec : le message n’est pas aligné sur le domaine de l’expéditeur (qui ne demande pas \
             de le rejeter).",
        )),
        _ if auth.spf == "fail" && auth.dkim != "pass" => {
            warnings.push(warn("warn", "SPF en échec et aucune signature DKIM valide."))
        }
        _ => {}
    }

    let mut data = Preview {
        v: 1,
        headers: HeaderInfo {
            from_name: name,
            from_domain: addr_domain(&addr),
            from_addr: addr,
            reply_to: reply,
            return_path: rpath,
            to: truncate_chars(&address_header(&headers, "To"), 300).to_string(),
            cc: truncate_chars(&address_header(&headers, "Cc"), 300).to_string(),
            date: truncate_chars(&date_header(&headers), 80).to_string(),
            subject: truncate_chars(&hval(&headers, "Subject"), 300).to_string(),
            message_id: truncate_chars(&hval(&headers, "Message-ID"), 300).to_string(),
        },
        auth,
        spam,
        text: String::new(),
        text_source: "none",
        html: None,
        html_truncated: false,
        text_truncated: false,
        links: Vec::new(),
        attachments: Vec::new(),
        blocked: Blocked::default(),
        warnings,
        snippet: String::new(),
        headers_only,
        encrypted: false,
    };
    if headers_only {
        data.warnings.push(warn("info", "Message trop volumineux : seuls les en-têtes sont analysés."));
        return data;
    }
    let Some(msg) = parsed.as_ref() else {
        data.warnings.push(warn("info", "Message illisible : aucun contenu n’a pu être lu."));
        return data;
    };

    let root = msg.root().root_part();
    let root_type = full_type(&root);
    data.encrypted =
        matches!(root_type.as_str(), "multipart/encrypted" | "application/pkcs7-mime" | "application/x-pkcs7-mime");
    let body_plain = find_body(root, "plain", 0);
    let body_html = find_body(root, "html", 0);
    let body_ids: Vec<_> = [&body_plain, &body_html].into_iter().flatten().map(|p| p.id()).collect();

    // Images intégrées (cid:) utilisables par le HTML, et parties candidates aux pièces jointes.
    let mut cids: HashMap<String, String> = HashMap::new();
    let mut parts: Vec<MessagePart<'_>> = Vec::new();
    for part in msg.parts().take(MAX_PARTS + 1) {
        let (main, _) = ctype_of(&part);
        if full_type(&part) == "message/rfc822" {
            parts.push(part);
            continue;
        }
        if part.is_multipart() || part.is_message() || main == "message" {
            continue;
        }
        parts.push(part);
        let cid = content_id(&part);
        if !cid.is_empty()
            && main == "image"
            && let Some(uri) = image_data_uri(&full_type(&part), &part.decoded())
        {
            cids.insert(cid, uri);
        }
    }

    let mut used_cids: HashSet<String> = HashSet::new();
    if let Some(html_part) = &body_html {
        let source = part_text(html_part);
        let res = sanitize_html(&source, &cids);
        data.html = Some(res.html);
        data.html_truncated = res.truncated;
        data.blocked = Blocked { stats: Some(res.stats) };
        data.links = res.links;
        let lower = source.to_lowercase();
        used_cids = cids
            .keys()
            .filter(|c| {
                lower.contains(&format!("cid:{c}")) || lower.contains(&format!("cid:{}", c.replace('@', "%40")))
            })
            .cloned()
            .collect();
        if body_plain.is_none() {
            data.text = res.text;
            data.text_source = "html";
        }
    }
    if let Some(plain) = &body_plain {
        let txt = part_text(plain);
        data.text_truncated = char_len(&txt) > MAX_TEXT;
        data.text = clean_text(&txt, MAX_TEXT);
        data.text_source = "plain";
        if body_html.is_none() {
            let mut seen = HashSet::new();
            for m in URL_IN_TEXT.find_iter(&data.text) {
                let found = m.as_str().trim_end_matches(['.', ',', ';', ':', '!', '?']);
                let url = if found.to_lowercase().starts_with("http") {
                    found.to_string()
                } else {
                    format!("http://{found}")
                };
                if data.links.len() >= MAX_LINKS || !seen.insert(url.clone()) {
                    continue;
                }
                if let Some(mut info) = analyse_url(&url, "") {
                    info.n = data.links.len() + 1;
                    data.links.push(info);
                }
            }
        }
    }

    for part in &parts {
        if body_ids.contains(&part.id()) {
            continue;
        }
        let cid = content_id(part);
        if !cid.is_empty() && used_cids.contains(&cid) {
            continue;
        }
        let ctype = full_type(part);
        let fname = part.attachment_name().map(str::trim).unwrap_or("");
        let has_disposition = header_value(part, "Content-Disposition").is_some_and(|v| !v.trim().is_empty());
        if fname.is_empty() && ctype.starts_with("text/") && !has_disposition {
            continue; // texte alternatif secondaire, pas une pièce jointe
        }
        if data.attachments.len() >= MAX_ATTACHMENTS {
            break;
        }
        let name: Cow<'_, str> = if fname.is_empty() && ctype == "message/rfc822" {
            "message joint".into()
        } else {
            fname.into()
        };
        data.attachments.push(attachment_info(&ctype, &name, &part.decoded()));
    }

    let st = data.blocked.stats.clone().unwrap_or_default();
    if st.remote_images > 0 || st.trackers > 0 || st.remote_css > 0 {
        data.warnings.push(warn("info", "Images et ressources distantes non chargées."));
    }
    if st.forms > 0 {
        data.warnings.push(warn(
            "warn",
            "Formulaire retiré : un mail n’a pas à vous demander de saisir quoi que ce soit.",
        ));
    }
    let bad_links = data.links.iter().filter(|l| l.is_mismatch()).count();
    if bad_links > 0 {
        data.warnings.push(warn(
            "danger",
            format!("{bad_links} lien(s) dont le texte affiché ne correspond pas à la vraie destination."),
        ));
    }
    if data.attachments.iter().any(|a| a.level == "danger") {
        data.warnings.push(warn("danger", "Pièce jointe dangereuse : ne l’ouvrez pas."));
    }
    if data.encrypted {
        data.warnings.push(warn("info", "Message chiffré : contenu illisible sans la clé."));
    }
    data.warnings.sort_by_key(|w| match w.level {
        "danger" => 0,
        "warn" => 1,
        "info" => 2,
        _ => 3,
    });
    data.snippet = snippet_of(&data.text);
    data
}
