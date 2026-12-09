//! Reconstruction du HTML d'un mail à partir d'une liste blanche : rien du document d'origine
//! n'est recopié tel quel (noms de balises de la liste, attributs filtrés et échappés, texte échappé).

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::links::{Link, analyse_url};
use crate::text::{MAX_TEXT, char_len, clean_text, is_space, one_line, truncate_chars};
use crate::tokenizer::{Token, Tokenizer};

pub const MAX_HTML: usize = 600_000;
pub const MAX_LINKS: usize = 150;
pub const MAX_IMG: usize = 1024 * 1024;
const MAX_IMG_TOTAL: usize = 3 * 1024 * 1024;

pub const ALLOWED_TAGS: &[&str] = &[
    "a", "abbr", "address", "article", "b", "bdi", "big", "blockquote", "br", "caption", "center", "cite",
    "code", "col", "colgroup", "dd", "del", "dfn", "div", "dl", "dt", "em", "figcaption", "figure", "font",
    "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "i", "img", "ins", "kbd", "li", "main",
    "mark", "ol", "p", "pre", "q", "s", "samp", "section", "small", "span", "strike", "strong", "sub",
    "sup", "table", "tbody", "td", "tfoot", "th", "thead", "time", "tr", "tt", "u", "ul", "var", "wbr",
];
const VOID: &[&str] = &["br", "hr", "img", "wbr", "col"];
/// Balises jetées avec tout leur contenu.
const DROP_CONTENT: &[&str] = &[
    "script", "style", "iframe", "object", "applet", "noscript", "noembed", "noframes", "template", "svg",
    "math", "title", "xmp", "plaintext", "video", "audio", "canvas", "select", "textarea", "map", "dialog",
    "frameset", "datalist", "portal", "fencedframe",
];
/// Balises vides dangereuses : jetées, sans contenu à sauter.
const DROP_VOID: &[&str] = &[
    "embed", "frame", "source", "track", "param", "area", "base", "link", "meta", "input", "keygen", "image",
];
const BLOCK: &[&str] = &[
    "p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote", "hr",
    "section", "article", "header", "footer", "dt", "dd", "pre", "ul", "ol", "center", "address",
    "figure", "caption", "main",
];
const COMMON_ATTRS: &[&str] = &["align", "valign", "dir", "lang", "title", "style", "width", "height", "bgcolor"];

fn tag_attrs(tag: &str) -> &'static [&'static str] {
    match tag {
        "img" => &["alt", "border", "hspace", "vspace"],
        "font" => &["color", "size", "face"],
        "table" => &["border", "cellpadding", "cellspacing"],
        "td" | "th" => &["colspan", "rowspan", "nowrap", "scope"],
        "col" | "colgroup" => &["span"],
        "ol" => &["start", "type", "reversed"],
        "ul" => &["type"],
        "li" => &["value", "type"],
        "time" => &["datetime"],
        "abbr" => &["title"],
        _ => &[],
    }
}

fn enum_values(attr: &str) -> Option<&'static [&'static str]> {
    Some(match attr {
        "align" => &["left", "right", "center", "justify", "middle", "top", "bottom", "absmiddle", "baseline"],
        "valign" => &["top", "middle", "bottom", "baseline"],
        "dir" => &["ltr", "rtl", "auto"],
        "type" => &["1", "a", "A", "i", "I", "disc", "circle", "square"],
        "scope" => &["row", "col", "rowgroup", "colgroup"],
        _ => return None,
    })
}

const CSS_PROPS: &[&str] = &[
    "color", "background-color", "background", "font", "font-family", "font-size", "font-style", "font-weight",
    "font-variant", "text-align", "text-decoration", "text-decoration-line", "text-decoration-color",
    "text-transform", "text-indent", "line-height", "letter-spacing", "word-spacing", "white-space",
    "word-break", "word-wrap", "overflow-wrap", "vertical-align", "direction", "unicode-bidi",
    "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
    "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
    "border", "border-top", "border-right", "border-bottom", "border-left", "border-color", "border-style",
    "border-width", "border-radius", "border-collapse", "border-spacing",
    "border-top-color", "border-right-color", "border-bottom-color", "border-left-color",
    "border-top-style", "border-right-style", "border-bottom-style", "border-left-style",
    "border-top-width", "border-right-width", "border-bottom-width", "border-left-width",
    "border-top-left-radius", "border-top-right-radius", "border-bottom-left-radius",
    "border-bottom-right-radius",
    "width", "max-width", "min-width", "height", "max-height", "min-height",
    "display", "list-style", "list-style-type", "list-style-position", "table-layout", "text-overflow",
    "overflow", "float", "clear", "opacity", "visibility", "box-sizing", "caption-side", "empty-cells",
];

fn css_enum(prop: &str) -> Option<&'static [&'static str]> {
    Some(match prop {
        "display" => &[
            "block", "inline", "inline-block", "none", "table", "table-row", "table-cell", "list-item",
            "table-row-group", "table-header-group", "table-footer-group", "flex", "inline-flex",
        ],
        "overflow" => &["hidden", "visible", "auto"],
        "float" => &["left", "right", "none"],
        _ => return None,
    })
}

static NUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]{1,4}(?:%|px)?$").unwrap());
static COLOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:#[0-9a-fA-F]{3,8}|[a-zA-Z]{3,25}|rgba?\([0-9\s.,%]{3,40}\))$").unwrap()
});
static CSS_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)url\s*\(").unwrap());
static CSS_IMPORTANT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\s*!\s*important\s*$").unwrap());
static CSS_BAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)url\s*\(|expression|script|@|\\|<|>|/\*|\b(?:attr|var|env|image-set|image|src|element|paint|cross-fade)\s*\(|behavior|binding",
    )
    .unwrap()
});
static CSS_CHARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^[\w\s#%(),.!'"+\-/]*$"#).unwrap());
static FACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^[\w\s,'"-]{1,100}$"#).unwrap());
static LANG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*$").unwrap());
static DATETIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9T:.+\-Z ]{1,40}$").unwrap());
static REMOTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*(https?:)?//").unwrap());
static DATA_IMG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^data:(image/[a-z]+);base64,([A-Za-z0-9+/=\s]+)$").unwrap());

/// Ressources et éléments retirés, affichés au titulaire.
#[derive(Serialize, Default, Debug, Clone)]
pub struct Stats {
    pub remote_images: u32,
    pub trackers: u32,
    pub remote_css: u32,
    pub scripts: u32,
    pub forms: u32,
    pub frames: u32,
    pub objects: u32,
    pub styles: u32,
    pub blocked_links: u32,
    pub inline_images: u32,
}

/// Guillemets et parenthèses équilibrés : une valeur ne peut pas déborder sur la déclaration suivante.
fn balanced(v: &str) -> bool {
    let mut depth = 0i32;
    let mut quote = None;
    for c in v.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0 && quote.is_none()
}

pub fn clean_style(value: &str, stats: &mut Stats) -> String {
    let mut out: Vec<String> = Vec::new();
    for decl in value.split(';') {
        let Some((prop, val)) = decl.split_once(':') else { continue };
        let prop = prop.trim().to_lowercase();
        let val = CSS_IMPORTANT.replace(val.trim(), "");
        if CSS_URL.is_match(&val) {
            stats.remote_css += 1;
            continue;
        }
        if !CSS_PROPS.contains(&prop.as_str()) || val.is_empty() || char_len(&val) > 200 {
            continue;
        }
        if CSS_BAD.is_match(&val) || !CSS_CHARS.is_match(&val) || !balanced(&val) {
            continue;
        }
        if css_enum(&prop).is_some_and(|allowed| !allowed.contains(&val.to_lowercase().as_str())) {
            continue;
        }
        out.push(format!("{prop}:{val}"));
    }
    out.join(";")
}

/// `data:` d'une image dont le contenu correspond vraiment au type annoncé (pas de SVG).
pub fn image_data_uri(ctype: &str, data: &[u8]) -> Option<String> {
    let ctype = match ctype.to_ascii_lowercase().as_str() {
        "image/jpg" => "image/jpeg".to_string(),
        other => other.to_string(),
    };
    let magic: &[&[u8]] = match ctype.as_str() {
        "image/png" => &[b"\x89PNG\r\n\x1a\n"],
        "image/jpeg" => &[b"\xff\xd8\xff"],
        "image/gif" => &[b"GIF87a", b"GIF89a"],
        "image/webp" => &[b"RIFF"],
        _ => return None,
    };
    if data.is_empty() || data.len() > MAX_IMG || !magic.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    if ctype == "image/webp" && data.get(8..12) != Some(b"WEBP") {
        return None;
    }
    Some(format!("data:{ctype};base64,{}", crate::codec::b64encode(data)))
}

pub fn escape(s: &str, quote: bool) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quote => out.push_str("&quot;"),
            '\'' if quote => out.push_str("&#x27;"),
            '\0' => {}
            c => out.push(c),
        }
    }
    out
}

/// Comme un navigateur : seul le premier attribut d'un même nom compte.
fn first_of_each(attrs: &[(String, String)]) -> impl Iterator<Item = &(String, String)> {
    let mut seen = HashSet::new();
    attrs.iter().filter(move |(k, _)| seen.insert(k.as_str()))
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> &'a str {
    attrs.iter().find(|(k, _)| k == name).map_or("", |(_, v)| v.as_str())
}

fn attr_html(attrs: &[(String, String)]) -> String {
    attrs.iter().map(|(k, v)| format!(" {k}=\"{}\"", escape(v, true))).collect()
}

struct OpenLink {
    index: Option<usize>,
    text: String,
}

pub struct Sanitized {
    pub html: String,
    pub text: String,
    pub links: Vec<Link>,
    pub stats: Stats,
    pub truncated: bool,
}

struct Sanitizer<'c> {
    cids: &'c HashMap<String, String>,
    out: String,
    size: usize,
    truncated: bool,
    stack: Vec<&'static str>,
    /// Nombre d'éléments ouverts par nom, pour ne pas parcourir la pile à chaque balise fermante.
    open: HashMap<&'static str, usize>,
    skip: Option<(String, u32)>,
    text: String,
    links: Vec<Link>,
    link_stack: Vec<OpenLink>,
    img_budget: usize,
    stats: Stats,
}

impl Sanitizer<'_> {
    fn emit(&mut self, s: &str) {
        if self.truncated {
            return;
        }
        let n = char_len(s);
        if self.size + n > MAX_HTML {
            self.truncated = true;
            return;
        }
        self.out.push_str(s);
        self.size += n;
    }

    fn count_drop(&mut self, tag: &str) {
        match tag {
            "script" => self.stats.scripts += 1,
            "style" => self.stats.styles += 1,
            "iframe" | "frame" | "frameset" | "portal" | "fencedframe" => self.stats.frames += 1,
            "object" | "embed" | "applet" | "video" | "audio" | "canvas" => self.stats.objects += 1,
            "link" => self.stats.remote_css += 1,
            _ => {}
        }
    }

    /// Comptage des attributs actifs ou distants, y compris sur les balises qui ne sortent pas
    /// (le style des balises de la liste est compté par `filter_attrs`).
    fn count_attrs(&mut self, attrs: &[(String, String)], allowed_tag: bool) {
        for (k, v) in attrs {
            if k.starts_with("on") {
                self.stats.scripts += 1;
            } else if k == "background" && REMOTE.is_match(v) {
                self.stats.remote_images += 1;
            } else if k == "style" && !allowed_tag {
                clean_style(v, &mut self.stats);
            }
        }
    }

    fn filter_attrs(&mut self, tag: &str, attrs: &[(String, String)]) -> Vec<(String, String)> {
        let extra = tag_attrs(tag);
        let mut out: Vec<(String, String)> = Vec::new();
        for (k, v) in first_of_each(attrs) {
            if !(COMMON_ATTRS.contains(&k.as_str()) || extra.contains(&k.as_str())) {
                continue;
            }
            let v = v.as_str();
            let t = v.trim_matches(is_space);
            let value = match k.as_str() {
                "style" => {
                    let cleaned = clean_style(v, &mut self.stats);
                    if cleaned.is_empty() {
                        continue;
                    }
                    cleaned
                }
                "width" | "height" | "border" | "cellpadding" | "cellspacing" | "colspan" | "rowspan" | "span"
                | "start" | "value" | "size" | "hspace" | "vspace" => {
                    if !NUM.is_match(t) {
                        continue;
                    }
                    t.to_string()
                }
                "bgcolor" | "color" => {
                    if !COLOR.is_match(t) {
                        continue;
                    }
                    t.to_string()
                }
                "face" => {
                    if !FACE.is_match(v) {
                        continue;
                    }
                    v.to_string()
                }
                "lang" => {
                    if !LANG.is_match(v) {
                        continue;
                    }
                    v.to_string()
                }
                "nowrap" | "reversed" => String::new(),
                "datetime" => {
                    if !DATETIME.is_match(v) {
                        continue;
                    }
                    v.to_string()
                }
                "title" | "alt" => one_line(v, 300),
                k => match enum_values(k) {
                    Some(allowed) => {
                        if !allowed.contains(&t) && !allowed.contains(&t.to_lowercase().as_str()) {
                            continue;
                        }
                        t.to_string()
                    }
                    None => continue,
                },
            };
            out.push((k.clone(), value));
        }
        out
    }

    fn start_tag(&mut self, tag: &str, attrs: &[(String, String)], self_closing: bool) {
        if let Some((name, depth)) = &mut self.skip {
            if name == tag && !(self_closing && matches!(tag, "svg" | "math")) {
                *depth += 1;
            }
            return;
        }
        if tag == "form" {
            self.stats.forms += 1;
        }
        if DROP_CONTENT.contains(&tag) {
            self.count_drop(tag);
            // Seuls svg et math (contenu étranger) se ferment par « /> » ; les autres
            // éléments sautent leur contenu jusqu'à la balise fermante, comme un navigateur.
            if !(self_closing && matches!(tag, "svg" | "math")) {
                self.skip = Some((tag.to_string(), 1));
            }
            return;
        }
        if DROP_VOID.contains(&tag) {
            self.count_drop(tag);
            if tag == "image" {
                self.stats.remote_images += 1;
            }
            return;
        }
        let allowed = ALLOWED_TAGS.iter().find(|t| **t == tag).copied();
        self.count_attrs(attrs, allowed.is_some());
        if BLOCK.contains(&tag) {
            self.text.push('\n');
        }
        let Some(tag) = allowed else { return };
        let clean = self.filter_attrs(tag, attrs);
        match tag {
            "img" => self.start_img(attrs, &clean),
            "a" => self.start_link(attrs, clean),
            _ => {
                self.emit(&format!("<{tag}{}>", attr_html(&clean)));
                if !VOID.contains(&tag) {
                    self.push(tag);
                    if self_closing {
                        self.end_tag(tag);
                    }
                }
            }
        }
        if tag == "a" && self_closing {
            self.end_tag(tag);
        }
    }

    fn start_img(&mut self, raw: &[(String, String)], clean: &[(String, String)]) {
        let get = |name: &str| attr(raw, name);
        let src = get("src").trim_matches(is_space);
        let lower = src.to_ascii_lowercase();
        let mut uri = None;
        if lower.starts_with("cid:") {
            let key = percent_encoding::percent_decode_str(&src[4..]).decode_utf8_lossy();
            let key = key.trim_matches(['<', '>']).to_lowercase();
            uri = self.cids.get(&key).cloned();
        } else if lower.starts_with("data:") {
            if let Some(m) = DATA_IMG.captures(src)
                && m[2].len() <= MAX_IMG * 4 / 3 + 8
            {
                uri = crate::codec::b64decode(&m[2]).and_then(|bytes| image_data_uri(&m[1], &bytes));
            }
        } else if REMOTE.is_match(src) || lower.starts_with("\\\\") {
            let (w, h) = (get("width").trim(), get("height").trim());
            let tiny = |s: &str| matches!(s, "0" | "1" | "2" | "0px" | "1px" | "2px");
            if tiny(w) || tiny(h) {
                self.stats.trackers += 1;
                return;
            }
            self.stats.remote_images += 1;
            let alt = one_line(get("alt"), 80);
            let label = if alt.is_empty() { "[image]".to_string() } else { format!("[image : {alt}]") };
            self.emit(&format!(
                "<span class=\"bmp-img\" title=\"Image distante non chargée\">{}</span>",
                escape(&label, true)
            ));
            return;
        }
        let Some(uri) = uri.filter(|u| u.len() <= self.img_budget) else { return };
        self.img_budget -= uri.len();
        self.stats.inline_images += 1;
        self.emit(&format!("<img src=\"{}\"{}>", escape(&uri, true), attr_html(clean)));
    }

    fn push(&mut self, tag: &'static str) {
        self.stack.push(tag);
        *self.open.entry(tag).or_default() += 1;
    }

    fn pop(&mut self) -> Option<&'static str> {
        let tag = self.stack.pop()?;
        if let Some(n) = self.open.get_mut(tag) {
            *n -= 1;
        }
        Some(tag)
    }

    fn start_link(&mut self, raw: &[(String, String)], clean: Vec<(String, String)>) {
        // Un lien ne peut pas en contenir un autre : le navigateur ferme le premier.
        if self.open.get("a").is_some_and(|&n| n > 0) {
            self.end_tag("a");
        }
        let href = attr(raw, "href");
        let info = if href.is_empty() { None } else { analyse_url(href, "") };
        if info.as_ref().is_some_and(Link::is_blocked) {
            self.stats.blocked_links += 1;
        }
        match info {
            Some(mut info) if self.links.len() < MAX_LINKS => {
                info.n = self.links.len() + 1;
                let mut attrs: Vec<(String, String)> = match info.blocked_reason() {
                    Some(reason) => vec![
                        ("class".into(), "bmpx".into()),
                        ("title".into(), format!("Lien neutralisé : {reason}")),
                    ],
                    None => {
                        let url = info.url();
                        let target = if char_len(url) <= 300 {
                            url.to_string()
                        } else {
                            format!("{}…", truncate_chars(url, 300))
                        };
                        vec![
                            ("class".into(), "bmpl".into()),
                            ("tabindex".into(), "0".into()),
                            ("title".into(), target),
                            ("data-n".into(), info.n.to_string()),
                            ("data-h".into(), info.domain_or_host().to_string()),
                        ]
                    }
                };
                attrs.extend(clean.into_iter().filter(|(k, _)| k != "title"));
                self.links.push(info);
                self.link_stack.push(OpenLink { index: Some(self.links.len() - 1), text: String::new() });
                self.emit(&format!("<a{}>", attr_html(&attrs)));
            }
            _ => {
                self.link_stack.push(OpenLink { index: None, text: String::new() });
                self.emit(&format!("<a{}>", attr_html(&clean)));
            }
        }
        self.push("a");
    }

    fn end_tag(&mut self, tag: &str) {
        if let Some((name, depth)) = &mut self.skip {
            if name == tag {
                *depth -= 1;
                if *depth == 0 {
                    self.skip = None;
                }
            }
            return;
        }
        if BLOCK.contains(&tag) {
            self.text.push('\n');
        }
        if VOID.contains(&tag) || self.open.get(tag).is_none_or(|&n| n == 0) {
            return;
        }
        while let Some(t) = self.pop() {
            self.close_tag(t);
            if t == tag {
                break;
            }
        }
    }

    fn close_tag(&mut self, tag: &str) {
        self.emit(&format!("</{tag}>"));
        if tag != "a" {
            return;
        }
        let Some(open) = self.link_stack.pop() else { return };
        let Some(idx) = open.index else { return };
        let text = one_line(&open.text, 200);
        let old = &self.links[idx];
        let info = if old.is_web() {
            let n = old.n;
            let mut fresh = analyse_url(old.url(), &text).unwrap_or_else(|| old.clone());
            fresh.n = n;
            fresh
        } else {
            let mut same = old.clone();
            same.set_text(text);
            same
        };
        let mark = (!info.is_blocked()).then(|| {
            let bad = if info.has_warnings() { " bad" } else { "" };
            format!("<sup class=\"bmpn{bad}\">[{}]</sup>", info.n)
        });
        self.links[idx] = info;
        if let Some(mark) = mark {
            self.emit(&mark);
        }
    }

    fn data(&mut self, data: &str) {
        if self.skip.is_some() {
            return;
        }
        self.text.push_str(data);
        for open in &mut self.link_stack {
            if open.text.len() < 16 * 1024 {
                open.text.push_str(data);
            }
        }
        self.emit(&escape(data, false));
    }

    fn finish(mut self) -> Sanitized {
        while let Some(t) = self.pop() {
            self.close_tag(t);
        }
        let text: Vec<String> = self
            .text
            .split('\n')
            .map(|ln| {
                let squeezed: String = ln
                    .split([' ', '\t', '\u{a0}'])
                    .filter(|w| !w.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                squeezed.trim_matches(is_space).to_string()
            })
            .collect();
        Sanitized {
            html: self.out.trim_matches(is_space).to_string(),
            text: clean_text(&text.join("\n"), MAX_TEXT),
            links: self.links,
            stats: self.stats,
            truncated: self.truncated,
        }
    }
}

/// HTML nettoyé, texte, liens et statistiques. Ne échoue jamais : au pire, HTML vide.
pub fn sanitize_html(source: &str, cids: &HashMap<String, String>) -> Sanitized {
    let mut s = Sanitizer {
        cids,
        out: String::new(),
        size: 0,
        truncated: false,
        stack: Vec::new(),
        open: HashMap::new(),
        skip: None,
        text: String::new(),
        links: Vec::new(),
        link_stack: Vec::new(),
        img_budget: MAX_IMG_TOTAL,
        stats: Stats::default(),
    };
    for token in Tokenizer::new(source) {
        match token {
            Token::Start { name, attrs, self_closing } => s.start_tag(&name, &attrs, self_closing),
            Token::End { name } => s.end_tag(&name),
            Token::Text(t) => s.data(&t),
        }
    }
    s.finish()
}
