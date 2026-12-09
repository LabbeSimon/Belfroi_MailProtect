//! Analyse des liens sans jamais les suivre : domaine réel, texte trompeur, punycode, IP, « …@ ».

use std::net::IpAddr;
use std::sync::LazyLock;

use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::Serialize;

use crate::text::{one_line, truncate_chars};

/// Suffixes sous lesquels chaque sous-domaine appartient à quelqu'un d'autre (liste courte, sans PSL complète),
/// dont les hébergements où le sous-domaine est le vrai propriétaire (fréquents en hameçonnage).
const MULTI_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
    "or.jp", "com.br", "com.cn", "com.tr", "co.za", "com.mx", "co.in", "co.il", "com.sg", "com.hk",
    "com.tw", "co.kr", "com.ar", "com.co", "com.pl", "com.ua", "com.ru", "gouv.fr", "asso.fr", "nom.fr",
    "gv.at", "co.at", "or.at",
    "github.io", "gitlab.io", "herokuapp.com", "blogspot.com", "web.app", "firebaseapp.com",
    "netlify.app", "vercel.app", "pages.dev", "workers.dev", "r2.dev", "azurewebsites.net",
    "cloudfront.net", "appspot.com", "wixsite.com", "weebly.com", "glitch.me", "ngrok.io",
    "ngrok-free.app", "000webhostapp.com", "sharepoint.com", "myshopify.com", "webflow.io",
    "framer.app", "godaddysites.com", "square.site", "s3.amazonaws.com", "blob.core.windows.net",
    "web.core.windows.net", "ipfs.io", "dweb.link", "repl.co", "replit.app", "onrender.com", "fly.dev",
    "surge.sh", "translate.goog",
];
const SHORTENERS: &[&str] = &[
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "lnkd.in", "s.id", "v.gd", "qrco.de", "bl.ink", "short.io",
];

static TEXT_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*(?:(?:https?|ftp)://)?(?:www\.)?((?:[\w-]+\.)+[a-z\x{a1}-\x{ffff}]{2,24})(?::\d+)?(?:[/?#]\S*)?\s*$",
    )
    .unwrap()
});
pub static URL_IN_TEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:https?://|www\.)[^\s<>"'\])]{3,}"#).unwrap());

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum LinkInfo {
    Web {
        url: String,
        scheme: String,
        text: String,
        host: String,
        host_unicode: String,
        host_prefix: String,
        domain: String,
        port: Option<u16>,
        tail: String,
        http: bool,
        mismatch: bool,
        warnings: Vec<String>,
    },
    Mailto { url: String, text: String, host: String, domain: String, warnings: Vec<String> },
    Tel { url: String, text: String, warnings: Vec<String> },
    Blocked { url: String, text: String, reason: String },
}

#[derive(Serialize, Clone, Debug)]
pub struct Link {
    #[serde(flatten)]
    pub info: LinkInfo,
    pub n: usize,
}

impl Link {
    fn new(info: LinkInfo) -> Self {
        Link { info, n: 0 }
    }

    pub fn is_web(&self) -> bool {
        matches!(self.info, LinkInfo::Web { .. })
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self.info, LinkInfo::Blocked { .. })
    }

    pub fn is_mismatch(&self) -> bool {
        matches!(self.info, LinkInfo::Web { mismatch: true, .. })
    }

    pub fn blocked_reason(&self) -> Option<&str> {
        match &self.info {
            LinkInfo::Blocked { reason, .. } => Some(reason),
            _ => None,
        }
    }

    pub fn url(&self) -> &str {
        match &self.info {
            LinkInfo::Web { url, .. }
            | LinkInfo::Mailto { url, .. }
            | LinkInfo::Tel { url, .. }
            | LinkInfo::Blocked { url, .. } => url,
        }
    }

    pub fn domain_or_host(&self) -> &str {
        match &self.info {
            LinkInfo::Web { domain, host, .. } | LinkInfo::Mailto { domain, host, .. } => {
                if domain.is_empty() { host } else { domain }
            }
            _ => "",
        }
    }

    pub fn has_warnings(&self) -> bool {
        match &self.info {
            LinkInfo::Web { warnings, .. } | LinkInfo::Mailto { warnings, .. } | LinkInfo::Tel { warnings, .. } => {
                !warnings.is_empty()
            }
            LinkInfo::Blocked { .. } => false,
        }
    }

    pub fn set_text(&mut self, new: String) {
        match &mut self.info {
            LinkInfo::Web { text, .. }
            | LinkInfo::Mailto { text, .. }
            | LinkInfo::Tel { text, .. }
            | LinkInfo::Blocked { text, .. } => *text = new,
        }
    }
}

fn parse_ip(host: &str) -> Option<IpAddr> {
    host.trim_matches(['[', ']']).parse().ok()
}

/// Domaine « réel » approché : deux derniers labels, un de plus sous un suffixe connu.
pub fn registrable(host: &str) -> String {
    let host = host.trim_matches('.').to_lowercase();
    if host.is_empty() || parse_ip(&host).is_some() {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    for n in [4, 3, 2] {
        if labels.len() > n && MULTI_SUFFIXES.contains(&labels[labels.len() - n..].join(".").as_str()) {
            return labels[labels.len() - n - 1..].join(".");
        }
    }
    labels[labels.len().saturating_sub(2)..].join(".")
}

pub fn to_ascii(host: &str) -> String {
    if host.is_ascii() {
        return host.to_string();
    }
    idna::domain_to_ascii(host).unwrap_or_else(|_| host.to_string())
}

fn has_punycode(host: &str) -> bool {
    host.split('.').any(|l| l.starts_with("xn--"))
}

/// Schéma au sens de `urllib.parse.urlsplit` : lettre puis lettres, chiffres, « + », « - », « . ».
fn split_scheme(href: &str) -> (String, &str) {
    if let Some(i) = href.find(':') {
        let candidate = &href[..i];
        if i > 0
            && candidate.starts_with(|c: char| c.is_ascii_alphabetic())
            && candidate.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return (candidate.to_ascii_lowercase(), &href[i + 1..]);
        }
    }
    (String::new(), href)
}

/// Autorité lue naïvement (comme `urlsplit`) : ce que voit un lecteur qui lit l'adresse.
fn split_authority(rest: &str) -> (&str, &str) {
    match rest.strip_prefix("//") {
        Some(after) => {
            let end = after.find(['/', '?', '#']).unwrap_or(after.len());
            (&after[..end], &after[end..])
        }
        None => ("", rest),
    }
}

fn naive_host(netloc: &str) -> String {
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = match hostinfo.split_once('[') {
        Some((_, bracketed)) => bracketed.split_once(']').map_or(bracketed, |(h, _)| h),
        None => hostinfo.split_once(':').map_or(hostinfo, |(h, _)| h),
    };
    host.to_lowercase()
}

fn path_part(rest: &str) -> &str {
    let rest = rest.strip_prefix("//").map_or(rest, |r| r.find(['/', '?', '#']).map_or("", |i| &r[i..]));
    &rest[..rest.find(['?', '#']).unwrap_or(rest.len())]
}

fn unquote(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn blocked(href: &str, text: &str, reason: &str) -> Option<Link> {
    Some(Link::new(LinkInfo::Blocked {
        url: truncate_chars(href, 300).to_string(),
        text: text.to_string(),
        reason: reason.to_string(),
    }))
}

/// Décrit un lien sans jamais le suivre ; `None` si ce n'est pas un lien à proposer.
///
/// Le domaine retenu est celui qu'ouvrirait un navigateur (analyse WHATWG) : une adresse que
/// l'œil et le navigateur lisent différemment (« \ » avant un « @ », hôte encodé en %…)
/// est signalée au lieu d'afficher le domaine trompeur.
pub fn analyse_url(href: &str, text: &str) -> Option<Link> {
    let href: String = href.chars().filter(|&c| c > ' ' && c != '\x7f').collect();
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    let text = one_line(text, 200);
    let (scheme, rest) = split_scheme(&href);
    match scheme.as_str() {
        "mailto" => {
            let addr = truncate_chars(&unquote(path_part(rest)), 200).to_string();
            let host = addr.rsplit('@').next().unwrap_or("").to_lowercase();
            return Some(Link::new(LinkInfo::Mailto {
                url: format!("mailto:{addr}"),
                text,
                domain: registrable(&host),
                host,
                warnings: Vec::new(),
            }));
        }
        "tel" => {
            let num = unquote(path_part(rest));
            return Some(Link::new(LinkInfo::Tel {
                url: format!("tel:{}", truncate_chars(&num, 40)),
                text,
                warnings: Vec::new(),
            }));
        }
        "http" | "https" => {}
        "" => return blocked(&href, &text, "lien relatif neutralisé"),
        other => return blocked(&href, &text, &format!("lien {other} neutralisé")),
    }
    let (netloc, raw_tail) = split_authority(rest);
    if netloc.contains('[') != netloc.contains(']') {
        return blocked(&href, &text, "adresse illisible");
    }
    let seen_host = naive_host(netloc);
    if seen_host.is_empty() {
        return blocked(&href, &text, "adresse sans domaine");
    }
    let Ok(parsed) = url::Url::parse(&href) else {
        return blocked(&href, &text, "adresse illisible");
    };
    let (ascii_host, is_ip) = match parsed.host() {
        Some(url::Host::Domain(d)) => (d.to_lowercase(), false),
        Some(url::Host::Ipv4(ip)) => (ip.to_string(), true),
        Some(url::Host::Ipv6(ip)) => (ip.to_string(), true),
        None => return blocked(&href, &text, "adresse sans domaine"),
    };

    let mut warns = Vec::new();
    let mut shown = ascii_host.clone();
    if !seen_host.is_ascii() {
        shown = idna::domain_to_unicode(&ascii_host).0;
        warns.push("Nom de domaine en caractères non latins : il peut imiter un domaine connu.".to_string());
    } else if has_punycode(&ascii_host) {
        let (unicode, res) = idna::domain_to_unicode(&ascii_host);
        if res.is_ok() {
            shown = unicode;
        }
        warns.push(format!("Nom de domaine internationalisé ({ascii_host}) : il peut imiter un domaine connu."));
    }
    if is_ip {
        warns.push("Le lien pointe vers une adresse IP, pas vers un nom de domaine.".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || netloc.contains('@') {
        warns.push(format!(
            "L’adresse contient « …@ » : tout ce qui précède le @ est ignoré, seul {ascii_host} compte."
        ));
    }
    let ambiguous = to_ascii(&seen_host).trim_matches(['[', ']']) != ascii_host;
    if ambiguous {
        warns.push(format!(
            "Adresse ambiguë : elle semble mener à « {seen_host} », mais un navigateur ouvrirait {ascii_host}."
        ));
    }
    let domain = registrable(&ascii_host);
    let shown_domain = registrable(&shown);
    if SHORTENERS.contains(&domain.as_str()) || SHORTENERS.contains(&ascii_host.as_str()) {
        warns.push("Lien raccourci : la vraie destination est masquée.".to_string());
    }
    let port = parsed.port().filter(|p| !matches!(p, 80 | 443));
    if let Some(p) = port {
        warns.push(format!("Port inhabituel ({p})."));
    }
    let mut mismatch = false;
    if let Some(m) = (!text.is_empty()).then(|| TEXT_URL.captures(&text)).flatten() {
        let t_host = m[1].to_lowercase();
        let t_host = t_host.trim_end_matches('.');
        if is_ip || registrable(&to_ascii(t_host)) != domain {
            mismatch = true;
            let alias = if shown_domain != domain {
                format!(" (qui s’affiche « {shown_domain} »)")
            } else {
                String::new()
            };
            warns.insert(0, format!("Le texte affiche « {t_host} » mais le lien mène à {domain}{alias}."));
        }
    }
    let tail = if ambiguous {
        parsed[url::Position::AfterPort..].to_string()
    } else {
        raw_tail.to_string()
    };
    let host_prefix = ascii_host.strip_suffix(domain.as_str()).unwrap_or("").to_string();
    Some(Link::new(LinkInfo::Web {
        url: truncate_chars(&href, 2000).to_string(),
        http: scheme == "http",
        scheme,
        text,
        host_unicode: if shown != ascii_host { shown } else { String::new() },
        host_prefix,
        domain: if domain.is_empty() { ascii_host.clone() } else { domain },
        host: ascii_host,
        port,
        tail: truncate_chars(&tail, 400).to_string(),
        mismatch,
        warnings: warns,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn web(href: &str, text: &str) -> (String, String, bool, Vec<String>) {
        match analyse_url(href, text).map(|l| l.info) {
            Some(LinkInfo::Web { host, domain, mismatch, warnings, .. }) => (host, domain, mismatch, warnings),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn domaines() {
        assert_eq!(registrable("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registrable("victime.sharepoint.com"), "victime.sharepoint.com");
        assert_eq!(registrable("x.victime.blob.core.windows.net"), "victime.blob.core.windows.net");
        assert_eq!(registrable("www.example.org."), "example.org");
        assert_eq!(registrable("203.0.113.7"), "203.0.113.7");
    }

    #[test]
    fn texte_trompeur_et_pieges() {
        let (_, d, m, w) = web("https://paypal.com.secure-login.example.net/x", "https://www.paypal.com/");
        assert_eq!(d, "example.net");
        assert!(m && w[0].contains("paypal.com"));
        // L'œil lit example.com, le navigateur ouvre evil.example.org.
        let (h, d, _, w) = web("https://evil.example.org\\@example.com/", "");
        assert_eq!((h.as_str(), d.as_str()), ("evil.example.org", "example.org"));
        assert!(w.iter().any(|x| x.contains("ambiguë")));
        let (h, _, _, w) = web("http://%65vil.example.org/", "");
        assert_eq!(h, "evil.example.org");
        assert!(w.iter().any(|x| x.contains("ambiguë")));
        let (h, _, _, w) = web("http://0x7f.1/", "example.org");
        assert_eq!(h, "127.0.0.1");
        assert!(w.iter().any(|x| x.contains("adresse IP")) && w[0].contains("example.org"));
    }

    #[test]
    fn neutralises() {
        let hostile = ["javascript:alert(1)", "java\tscript:alert(1)", "//example.org/x", "data:text/html,x", "http:x"];
        for href in hostile {
            assert!(analyse_url(href, "").is_some_and(|l| l.is_blocked()), "{href}");
        }
        assert!(analyse_url("#haut", "").is_none());
    }
}
