//! Header decoding and MIME parameters, following `email.header` and `email.message` (compat32).

use std::sync::LazyLock;

use regex::Regex;

use crate::charset;
use crate::py;

static ENCODED_WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"=\?([^?]*?)\?([qQbB])\?(.*?)\?=").expect("static regex"));
static QP_ESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"=[a-fA-F0-9]{2}").expect("static regex"));
static RFC2231_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?-u:(\w+))\*(?:([0-9]+)\*?)?$").expect("static regex"));

/// `str(make_header(decode_header(value))).strip()`, or `value.strip()` when that fails.
pub fn dec(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    match decode_and_join(value) {
        Some(s) => py::strip(&s).to_string(),
        None => py::strip(value).to_string(),
    }
}

struct Word {
    text: String,
    encoding: Option<char>,
    charset: Option<String>,
}

/// Unencoded text of `decode_header`; the first chunk of each line loses its leading blanks.
fn push_unencoded(text: &str, first: &mut bool, words: &mut Vec<Word>) {
    let text = if *first { py::lstrip(text) } else { text };
    *first = false;
    if !text.is_empty() {
        words.push(Word { text: text.to_string(), encoding: None, charset: None });
    }
}

fn decode_and_join(header: &str) -> Option<String> {
    if !ENCODED_WORD.is_match(header) {
        return Some(header.to_string());
    }
    let mut words: Vec<Word> = Vec::new();
    for line in py::splitlines(header) {
        let mut first = true;
        let mut last = 0;
        for caps in ENCODED_WORD.captures_iter(line) {
            let m = caps.get(0)?;
            push_unencoded(&line[last..m.start()], &mut first, &mut words);
            words.push(Word {
                text: caps[3].to_string(),
                encoding: caps[2].chars().next().map(|c| c.to_ascii_lowercase()),
                charset: Some(caps[1].to_lowercase()),
            });
            last = m.end();
        }
        push_unencoded(&line[last..], &mut first, &mut words);
    }

    // Whitespace between two encoded words is dropped.
    let drop: Vec<usize> = (2..words.len())
        .filter(|&n| {
            words[n].encoding.is_some() && words[n - 2].encoding.is_some() && py::is_all_space(&words[n - 1].text)
        })
        .map(|n| n - 1)
        .collect();
    for n in drop.into_iter().rev() {
        words.remove(n);
    }

    let mut collapsed: Vec<(Vec<u8>, Option<String>)> = Vec::new();
    for w in words {
        let bytes = match w.encoding {
            None => py::raw_unicode_escape(&w.text),
            Some('q') => {
                let spaced = w.text.replace('_', " ");
                let decoded = QP_ESCAPE.replace_all(&spaced, |c: &regex::Captures| {
                    let v = u32::from_str_radix(&c[0][1..], 16).unwrap_or(0);
                    char::from_u32(v).map(String::from).unwrap_or_default()
                });
                py::raw_unicode_escape(&decoded)
            }
            Some(_) => {
                let mut s = w.text.clone();
                let pad = s.chars().count() % 4;
                if pad != 0 {
                    s.push_str(&"==="[..4 - pad]);
                }
                if s.is_empty() {
                    Vec::new()
                } else {
                    crate::codec::a2b_base64(&py::raw_unicode_escape(&s))?
                }
            }
        };
        match collapsed.last_mut() {
            Some((last, cs)) if *cs == w.charset => {
                if cs.is_none() {
                    last.push(b' ');
                }
                last.extend_from_slice(&bytes);
            }
            _ => collapsed.push((bytes, w.charset)),
        }
    }

    // make_header: chunks tagged with the charset name Python's Charset would report.
    let mut chunks: Vec<(String, String)> = Vec::new();
    for (bytes, cs) in collapsed {
        let (name, codec) = match cs {
            None => ("us-ascii".to_string(), "us-ascii".to_string()),
            Some(cs) => {
                if !cs.is_ascii() {
                    return None;
                }
                let name = charset_alias(&cs);
                let codec = match name.as_str() {
                    "gb2312" => "eucgb2312_cn".to_string(),
                    "big5" => "big5_tw".to_string(),
                    _ => name.clone(),
                };
                (name, codec)
            }
        };
        let text = charset::decode(&bytes, &codec)?;
        let name = if name == "us-ascii" && !text.is_ascii() { "utf-8".to_string() } else { name };
        match chunks.last_mut() {
            Some((last, cs)) if *cs == name => {
                last.push(' ');
                last.push_str(&text);
            }
            _ => chunks.push((text, name)),
        }
    }

    // Header.__str__: a space is kept between encoded and unencoded neighbours.
    let nonctext = |c: Option<char>| c.is_some_and(|c| py::is_space(c) || matches!(c, '(' | ')' | '\\'));
    let mut out = String::new();
    let mut last_ascii = true;
    let mut last_space = false;
    for (i, (text, cs)) in chunks.iter().enumerate() {
        let next_ascii = cs == "us-ascii";
        if i > 0 {
            let has_space = nonctext(text.chars().next());
            if !last_ascii {
                if next_ascii && !has_space {
                    out.push(' ');
                }
            } else if !next_ascii && !last_space {
                out.push(' ');
            }
        }
        last_space = nonctext(text.chars().last());
        last_ascii = next_ascii;
        out.push_str(text);
    }
    Some(out)
}

/// `email.charset.ALIASES`.
fn charset_alias(cs: &str) -> String {
    let alias = match cs {
        "latin_1" | "latin-1" => "iso-8859-1",
        "latin_2" | "latin-2" => "iso-8859-2",
        "latin_3" | "latin-3" => "iso-8859-3",
        "latin_4" | "latin-4" => "iso-8859-4",
        "latin_5" | "latin-5" => "iso-8859-9",
        "latin_6" | "latin-6" => "iso-8859-10",
        "latin_7" | "latin-7" => "iso-8859-13",
        "latin_8" | "latin-8" => "iso-8859-14",
        "latin_9" | "latin-9" => "iso-8859-15",
        "latin_10" | "latin-10" => "iso-8859-16",
        "cp949" => "ks_c_5601-1987",
        "euc_jp" => "euc-jp",
        "euc_kr" => "euc-kr",
        "ascii" => "us-ascii",
        other => other,
    };
    alias.to_string()
}

/// A decoded MIME parameter value: plain, or RFC 2231 `(charset, language, value)`.
#[derive(Clone, Debug, PartialEq)]
pub enum ParamValue {
    Plain(String),
    Extended(Option<String>, Option<String>, String),
}

impl ParamValue {
    fn truthy(&self) -> bool {
        !matches!(self, ParamValue::Plain(s) if s.is_empty())
    }
}

/// `email.message._parseparam`.
fn parse_param_list(value: &str) -> Vec<String> {
    let mut s = format!(";{value}");
    let mut out = Vec::new();
    while let Some(rest) = s.strip_prefix(';') {
        let rest = rest.to_string();
        let quotes_open = |end: usize| {
            let head = &rest[..end];
            (head.matches('"').count() - head.matches("\\\"").count()) % 2 == 1
        };
        let mut end = rest.find(';');
        while let Some(e) = end {
            if e > 0 && quotes_open(e) {
                end = rest[e + 1..].find(';').map(|n| n + e + 1);
            } else {
                break;
            }
        }
        let end = end.unwrap_or(rest.len());
        let f = &rest[..end];
        let f = match f.find('=') {
            Some(i) => format!("{}={}", py::strip(&f[..i]).to_lowercase(), py::strip(&f[i + 1..])),
            None => f.to_string(),
        };
        out.push(py::strip(&f).to_string());
        s = rest[end..].to_string();
    }
    out
}

/// RFC 2231 continuation: number, value, percent-encoded.
type Segment = (Option<u32>, String, bool);

/// `Message.get_params(unquote=True)` on a header value (after `utils.decode_params`).
pub fn params(value: &str) -> Vec<(String, ParamValue)> {
    let raw: Vec<(String, String)> = parse_param_list(value)
        .into_iter()
        .map(|p| match p.split_once('=') {
            Some((n, v)) => (py::strip(n).to_string(), py::strip(v).to_string()),
            None => (py::strip(&p).to_string(), String::new()),
        })
        .collect();
    let Some((first, rest)) = raw.split_first() else { return Vec::new() };
    let mut out = vec![(first.0.clone(), ParamValue::Plain(py::unquote(&first.1)))];
    let mut continued: Vec<(String, Vec<Segment>)> = Vec::new();
    for (name, value) in rest {
        let encoded = name.ends_with('*');
        let value = py::unquote(value);
        match RFC2231_NAME.captures(name) {
            Some(c) => {
                let base = c[1].to_string();
                let num = c.get(2).and_then(|m| m.as_str().parse().ok());
                match continued.iter_mut().find(|(n, _)| *n == base) {
                    Some((_, list)) => list.push((num, value, encoded)),
                    None => continued.push((base, vec![(num, value, encoded)])),
                }
            }
            None => out.push((name.clone(), ParamValue::Plain(value))),
        }
    }
    for (name, mut parts) in continued {
        if parts.iter().any(|p| p.0 == Some(0)) {
            parts.retain(|p| p.0.is_some());
        }
        parts.sort_by_key(|p| p.0.unwrap_or(0));
        let mut extended = false;
        let mut joined = String::new();
        for (_, s, encoded) in parts {
            if encoded {
                joined.push_str(&percent_decode_latin1(&s));
                extended = true;
            } else {
                joined.push_str(&s);
            }
        }
        let joined = py::quote(&joined);
        let value = if extended {
            let mut it = joined.splitn(3, '\'');
            match (it.next(), it.next(), it.next()) {
                (Some(cs), Some(lang), Some(v)) => ParamValue::Extended(
                    Some(cs.to_string()),
                    Some(lang.to_string()),
                    py::unquote(&format!("\"{v}\"")),
                ),
                _ => ParamValue::Extended(None, None, py::unquote(&format!("\"{joined}\""))),
            }
        } else {
            ParamValue::Plain(py::unquote(&format!("\"{joined}\"")))
        };
        out.push((name, value));
    }
    out
}

fn percent_decode_latin1(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(0) as char);
            i += 3;
        } else {
            let c = s[i..].chars().next().unwrap_or('\u{fffd}');
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

pub fn get_param(value: &str, name: &str) -> Option<ParamValue> {
    params(value)
        .into_iter()
        .find(|(k, _)| k.to_lowercase() == name)
        .map(|(_, v)| v)
}

/// `Message.get_content_charset()`.
pub fn content_charset(content_type: &str) -> Option<String> {
    let cs = match get_param(content_type, "charset")? {
        ParamValue::Plain(s) => s,
        ParamValue::Extended(cs, _, v) => {
            let pcs = cs.filter(|c| !c.is_empty()).unwrap_or_else(|| "us-ascii".into());
            charset::decode(&py::raw_unicode_escape(&v), &pcs).unwrap_or(v)
        }
    };
    cs.is_ascii().then(|| cs.to_lowercase())
}

/// `Message.get_boundary()`.
pub fn boundary(content_type: &str) -> Option<String> {
    let b = match get_param(content_type, "boundary")? {
        ParamValue::Plain(s) => py::unquote(&s),
        ParamValue::Extended(cs, _, text) => {
            let cs = cs.unwrap_or_else(|| "us-ascii".into());
            let bytes = py::raw_unicode_escape(&text);
            charset::decode(&bytes, &cs).unwrap_or_else(|| py::unquote(&text))
        }
    };
    Some(py::rstrip(&b).to_string())
}

/// `email.message._formatparam(param, value, quote=True)`.
fn format_param(name: &str, value: &ParamValue) -> String {
    match value {
        ParamValue::Plain(v) if v.is_empty() => name.to_string(),
        ParamValue::Plain(v) if !v.is_ascii() => format!("{name}*=utf-8''{}", percent_encode(v)),
        ParamValue::Plain(v) => format!("{name}=\"{}\"", py::quote(v)),
        ParamValue::Extended(cs, lang, v) => match (cs, lang) {
            (None, None) => format!("{name}*={}", percent_encode(v)),
            _ => format!(
                "{name}*={}'{}'{}",
                cs.as_deref().unwrap_or("None"),
                lang.as_deref().unwrap_or(""),
                percent_encode(v)
            ),
        },
    }
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// New Content-Type value after `set_param('charset', 'utf-8')`; `None` when Python raises
/// (8-bit header without a charset parameter).
pub fn with_utf8_charset(content_type: &str, eight_bit: bool) -> Option<String> {
    let has_charset = get_param(content_type, "charset").is_some_and(|v| v.truthy());
    if !has_charset {
        if eight_bit {
            return None;
        }
        return Some(if content_type.is_empty() {
            "charset=\"utf-8\"".to_string()
        } else {
            format!("{content_type}; charset=\"utf-8\"")
        });
    }
    let utf8 = ParamValue::Plain("utf-8".into());
    let parts: Vec<String> = params(content_type)
        .iter()
        .map(|(k, v)| {
            if k.to_lowercase() == "charset" {
                format_param("charset", &utf8)
            } else {
                format_param(k, v)
            }
        })
        .collect();
    Some(parts.join("; "))
}

/// `Message.get_content_type()` for the raw Content-Type value, if any.
pub fn content_type(value: Option<&str>, default: &str) -> String {
    let Some(value) = value else { return default.to_string() };
    let main = value.split(';').next().unwrap_or("");
    let ctype = py::strip(main).to_lowercase();
    if ctype.matches('/').count() != 1 {
        return "text/plain".to_string();
    }
    ctype
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_like_python() {
        assert_eq!(dec("=?utf-8?q?Caf=C3=A9?= suite"), "Café suite");
        assert_eq!(dec("=?utf-8?b?w4lsb2RpZQ==?= =?utf-8?q?_B=C3=A9r?="), "Élodie Bér");
        assert_eq!(dec("suspendu =?utf-8?b?4oCU?= action requise"), "suspendu — action requise");
        assert_eq!(dec("=?bogus-charset?q?abc?="), "=?bogus-charset?q?abc?=");
        assert_eq!(dec("  plain  "), "plain");
    }

    #[test]
    fn params_like_python() {
        assert_eq!(boundary("multipart/mixed; boundary=\"b1\""), Some("b1".into()));
        assert_eq!(boundary("multipart/mixed; boundary=\"<b1>\""), Some("b1".into()));
        assert_eq!(content_charset("text/plain; charset=\"UTF-8\""), Some("utf-8".into()));
        assert_eq!(
            with_utf8_charset("text/plain; format=flowed; charset=iso-8859-1", false).unwrap(),
            "text/plain; format=\"flowed\"; charset=\"utf-8\""
        );
        assert_eq!(with_utf8_charset("text/html", false).unwrap(), "text/html; charset=\"utf-8\"");
    }
}
