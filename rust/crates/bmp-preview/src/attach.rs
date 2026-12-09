//! Pièces jointes décrites sans jamais être servies : extension, contenu réel, archives, PDF actifs.

use std::sync::LazyLock;

use regex::Regex;
use regex::bytes::Regex as BytesRegex;
use serde::Serialize;

use crate::text::{is_bidi, one_line};

const EXEC_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msix", "msixbundle", "appx", "appxbundle", "msp", "mst",
    "js", "jse", "vbs", "vbe", "wsf", "wsh", "wsc", "ws", "hta", "ps1", "ps1xml", "ps2", "psm1", "psd1", "psc1",
    "jar", "lnk", "url", "scf", "reg", "cpl", "inf", "ins", "isp", "chm", "msc", "gadget", "application",
    "appref-ms", "library-ms", "settingcontent-ms", "xll", "xla", "iqy", "slk", "sh", "command", "app", "apk",
    "dll", "sys", "drv", "ocx", "vb", "vbscript", "py", "pyw", "msh", "website",
    // Absents de la version Python, tout aussi exécutables.
    "one", "onepkg", "jnlp", "xbap", "appinstaller", "diagcab",
];
const WEB_EXT: &[&str] = &["html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg", "svgz", "xht", "hta"];
const MACRO_EXT: &[&str] = &["docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "pptm", "potm", "ppsm", "ppam", "sldm"];
const LEGACY_OFFICE: &[&str] = &["doc", "dot", "xls", "xlt", "ppt", "pps", "pot", "rtf", "wbk", "pub"];
const ARCHIVE_EXT: &[&str] = &[
    "zip", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz", "cab", "ace", "arj", "lzh", "lha", "zst", "z", "uue",
    "xxe", "zipx",
];
const DISK_EXT: &[&str] = &["iso", "img", "vhd", "vhdx", "dmg", "udf"];
const SAFE_LOOKING: &[&str] = &[
    "pdf", "jpg", "jpeg", "png", "gif", "webp", "txt", "doc", "docx", "xls", "xlsx", "csv", "odt", "ods", "mp3",
    "mp4", "heic",
];
const WEB_TYPES: &[&str] = &["text/html", "application/xhtml+xml", "image/svg+xml"];

static HTML_HEAD: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"(?-u)<(!doctype html|html|head|body|meta|script|svg|form|iframe|object|embed|frameset)\b")
        .unwrap()
});
static PDF_ACTIVE: LazyLock<BytesRegex> =
    LazyLock::new(|| BytesRegex::new(r"(?-u)/(JavaScript|JS|Launch)\b").unwrap());
static PADDED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s{5,}").unwrap());

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Alert {
    pub level: &'static str,
    pub text: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct Attachment {
    pub name: String,
    #[serde(rename = "type")]
    pub ctype: String,
    pub size: usize,
    pub level: &'static str,
    pub alerts: Vec<Alert>,
}

fn sniff(data: &[u8]) -> &'static str {
    if data.starts_with(b"MZ") {
        "exécutable Windows"
    } else if data.starts_with(b"\x7fELF") {
        "exécutable Linux"
    } else if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        "zip"
    } else if data.starts_with(b"Rar!") {
        "rar"
    } else if data.starts_with(b"7z\xbc\xaf\x27\x1c") {
        "7z"
    } else if data.starts_with(b"%PDF") {
        "pdf"
    } else if data.starts_with(b"\xd0\xcf\x11\xe0") {
        "ole"
    } else if HTML_HEAD.is_match(&data[..data.len().min(1024)].to_ascii_lowercase()) {
        "html"
    } else {
        ""
    }
}

pub fn ext_of(name: &str) -> String {
    let base = name.to_lowercase();
    let base = base.trim_end_matches(['.', ' ']);
    base.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_string())
}

type Found = (&'static str, String);

/// Alertes déduites du seul nom de fichier.
fn name_alerts(name: &str, nested: bool) -> Vec<Found> {
    let mut alerts = Vec::new();
    let ext = ext_of(name);
    let e = ext.as_str();
    let w = if nested { "dans l’archive : " } else { "" };
    if EXEC_EXT.contains(&e) {
        alerts.push(("danger", format!("{w}programme ou script (.{e}) : ne l’ouvrez pas.")));
    } else if WEB_EXT.contains(&e) {
        alerts.push((
            "danger",
            format!("{w}page web (.{e}) : technique courante pour afficher un faux formulaire de connexion."),
        ));
    } else if MACRO_EXT.contains(&e) {
        alerts.push(("danger", format!("{w}document Office avec macros (.{e}).")));
    } else if DISK_EXT.contains(&e) {
        alerts.push(("danger", format!("{w}image disque (.{e}) : sert souvent à cacher un programme.")));
    } else if LEGACY_OFFICE.contains(&e) {
        alerts.push(("warn", format!("{w}ancien format Office (.{e}) : peut contenir des macros.")));
    }
    let lower = name.to_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() >= 3
        && SAFE_LOOKING.contains(&parts[parts.len() - 2])
        && (EXEC_EXT.contains(&e) || WEB_EXT.contains(&e) || ARCHIVE_EXT.contains(&e))
    {
        alerts.push((
            "danger",
            format!("{w}double extension (.{}.{e}) pour paraître inoffensif.", parts[parts.len() - 2]),
        ));
    }
    if PADDED.is_match(name) {
        alerts.push(("warn", format!("{w}nom rempli d’espaces pour masquer l’extension.")));
    }
    if nested && name.chars().any(is_bidi) {
        alerts.push(("danger", format!("{w}nom contenant un caractère d’inversion d’écriture.")));
    }
    alerts
}

/// Noms et drapeaux des entrées d'une archive zip, lus dans son répertoire central.
mod zip {
    pub struct Entry {
        pub name: String,
        pub encrypted: bool,
    }

    fn u16_at(d: &[u8], i: usize) -> Option<usize> {
        Some(u16::from_le_bytes(d.get(i..i + 2)?.try_into().ok()?) as usize)
    }

    fn u32_at(d: &[u8], i: usize) -> Option<u64> {
        Some(u64::from(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?)))
    }

    fn u64_at(d: &[u8], i: usize) -> Option<u64> {
        Some(u64::from_le_bytes(d.get(i..i + 8)?.try_into().ok()?))
    }

    /// Moitié haute de la page de code 437, encodage des noms sans le drapeau UTF-8.
    const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

    fn decode_name(raw: &[u8], utf8: bool) -> String {
        if utf8 {
            return String::from_utf8_lossy(raw).into_owned();
        }
        raw.iter()
            .map(|&b| if b < 0x80 { b as char } else { CP437.chars().nth(usize::from(b - 0x80)).unwrap_or('?') })
            .collect()
    }

    pub fn entries(d: &[u8]) -> Option<Vec<Entry>> {
        const EOCD: &[u8] = b"PK\x05\x06";
        if d.len() < 22 {
            return None;
        }
        let search_from = d.len().saturating_sub(65_535 + 22);
        let eocd = search_from + d[search_from..].windows(4).rposition(|w| w == EOCD)?;
        if d.len() - eocd < 22 {
            return None;
        }
        let mut size_cd = u32_at(d, eocd + 12)?;
        let mut offset_cd = u32_at(d, eocd + 16)?;
        let mut end_of_cd = eocd as u64;
        if eocd >= 20 && d.get(eocd - 20..eocd - 16) == Some(b"PK\x06\x07") {
            let z64 = eocd.checked_sub(20 + 56)?;
            if d.get(z64..z64 + 4) != Some(b"PK\x06\x06") {
                return None;
            }
            size_cd = u64_at(d, z64 + 40)?;
            offset_cd = u64_at(d, z64 + 48)?;
            end_of_cd = z64 as u64;
        }
        // Données ajoutées avant l'archive (auto-extractible, par exemple) : décalage comme zipfile.
        let concat = end_of_cd.checked_sub(size_cd)?.checked_sub(offset_cd)?;
        let start = usize::try_from(concat + offset_cd).ok()?;
        let end = start.checked_add(usize::try_from(size_cd).ok()?)?;
        let cd = d.get(start..end)?;
        let mut out = Vec::new();
        let mut i = 0;
        while i < cd.len() {
            if cd.get(i..i + 4)? != b"PK\x01\x02" {
                return None;
            }
            let flags = u16_at(cd, i + 8)?;
            let (n, x, c) = (u16_at(cd, i + 28)?, u16_at(cd, i + 30)?, u16_at(cd, i + 32)?);
            let raw = cd.get(i + 46..i + 46 + n)?;
            out.push(Entry { name: decode_name(raw, flags & 0x800 != 0), encrypted: flags & 1 != 0 });
            i += 46 + n + x + c;
        }
        Some(out)
    }
}

fn zip_alerts(data: &[u8]) -> Vec<Found> {
    let Some(entries) = zip::entries(data) else {
        return vec![("warn", "Archive illisible ou corrompue.".to_string())];
    };
    let entries = &entries[..entries.len().min(2000)];
    let mut alerts = Vec::new();
    if entries.iter().any(|e| e.encrypted) {
        alerts.push((
            "danger",
            "Archive chiffrée par mot de passe : l’antivirus ne peut pas l’analyser, technique courante \
             pour cacher un logiciel malveillant."
                .to_string(),
        ));
    }
    if entries.iter().any(|e| e.name.to_lowercase().ends_with("vbaproject.bin")) {
        alerts.push(("danger", "Document Office contenant des macros (vbaProject.bin).".to_string()));
    }
    let mut seen: Vec<String> = Vec::new();
    for e in entries {
        let base = e.name.rsplit('/').next().unwrap_or("");
        for (lvl, txt) in name_alerts(base, true) {
            if !seen.contains(&txt) && seen.len() < 6 {
                let shown = txt.replace(
                    "dans l’archive : ",
                    &format!("dans l’archive ({}) : ", one_line(&e.name, 80)),
                );
                seen.push(txt);
                alerts.push((lvl, shown));
            }
        }
        if ARCHIVE_EXT.contains(&ext_of(&e.name).as_str()) && !seen.iter().any(|s| s == "nested") {
            seen.push("nested".to_string());
            alerts.push(("warn", "Archive dans l’archive.".to_string()));
        }
    }
    alerts
}

/// `/J#61vaScript` vaut `/JavaScript` dans un PDF : les noms sont lus une fois décodés.
fn pdf_names_decoded(head: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !head.contains(&b'#') {
        return head.into();
    }
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(head.len());
    let mut i = 0;
    while i < head.len() {
        let digit = |k: usize| head.get(k).and_then(|&b| hex(b));
        if head[i] == b'#'
            && let (Some(h), Some(l)) = (digit(i + 1), digit(i + 2))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(head[i]);
        i += 1;
    }
    out.into()
}

pub fn attachment_info(ctype: &str, raw_name: &str, data: &[u8]) -> Attachment {
    let mut alerts: Vec<Found> = Vec::new();
    if raw_name.chars().any(is_bidi) {
        alerts.push((
            "danger",
            "Le nom contient un caractère d’inversion d’écriture qui masque la vraie extension.".to_string(),
        ));
    }
    let stripped: String = raw_name.chars().filter(|&c| !is_bidi(c)).collect();
    let mut name = one_line(&stripped, 200);
    if name.is_empty() {
        name = "(sans nom)".to_string();
    }
    let ext = ext_of(&name);
    alerts.extend(name_alerts(&name, false));
    if PADDED.is_match(&stripped) && !PADDED.is_match(&name) {
        alerts.push(("warn", "nom rempli d’espaces pour masquer l’extension.".to_string()));
    }
    let kind = sniff(data);
    let has_name = !raw_name.trim().is_empty();
    if matches!(kind, "exécutable Windows" | "exécutable Linux") && !EXEC_EXT.contains(&ext.as_str()) {
        let shown = if ext.is_empty() { "fichier ordinaire" } else { ext.as_str() };
        alerts.push(("danger", format!("Le contenu est un {kind}, pas un .{shown}.")));
    } else if !WEB_EXT.contains(&ext.as_str())
        && ((kind == "html" && ctype != "text/html") || (has_name && WEB_TYPES.contains(&ctype)))
    {
        alerts.push(("danger", "Le contenu est une page web, malgré son nom.".to_string()));
    }
    if kind == "zip" {
        alerts.extend(zip_alerts(data));
    } else if ARCHIVE_EXT.contains(&ext.as_str()) || matches!(kind, "rar" | "7z") {
        alerts.push(("warn", "Archive : son contenu n’a pas été analysé.".to_string()));
    }
    let is_pdf = data[..data.len().min(1024)].windows(5).any(|w| w == b"%PDF-") || kind == "pdf";
    if is_pdf {
        let head = pdf_names_decoded(&data[..data.len().min(2 * 1024 * 1024)]);
        if PDF_ACTIVE.is_match(&head) {
            alerts.push(("danger", "PDF contenant du JavaScript ou une commande de lancement.".to_string()));
        }
        let has = |needle: &[u8]| head.windows(needle.len()).any(|w| w == needle);
        if has(b"/EmbeddedFile") {
            alerts.push(("warn", "PDF contenant un fichier caché.".to_string()));
        }
        if has(b"/URI") && has(b"/OpenAction") {
            alerts.push(("warn", "PDF qui ouvre un lien automatiquement.".to_string()));
        }
    }
    if ctype == "message/rfc822" {
        alerts.push(("info", "Message joint (transféré).".to_string()));
    }
    let level = if alerts.iter().any(|a| a.0 == "danger") {
        "danger"
    } else if alerts.iter().any(|a| a.0 == "warn") {
        "warn"
    } else {
        "ok"
    };
    let mut out: Vec<Alert> = Vec::new();
    for (lvl, text) in alerts {
        if !out.iter().any(|a| a.text == text) {
            out.push(Alert { level: lvl, text });
        }
    }
    Attachment { name, ctype: ctype.to_string(), size: data.len(), level, alerts: out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms() {
        let a = attachment_info("application/pdf", "Facture.pdf      .exe", b"MZ");
        assert_eq!(a.level, "danger");
        assert!(a.alerts.iter().any(|x| x.text.contains("espaces")));
        let a = attachment_info("application/pdf", "devis.pdf", b"%PDF-1.4 << /S /J#61vaScript >>");
        assert!(a.alerts.iter().any(|x| x.text.contains("JavaScript")));
        let a = attachment_info("text/html", "facture.pdf", b"<p>x</p>");
        assert_eq!(a.level, "danger");
        assert_eq!(attachment_info("image/png", "logo.png", b"\x89PNG").level, "ok");
    }

    #[test]
    fn archive_corrompue() {
        let a = attachment_info("application/zip", "a.zip", b"PK\x03\x04garbage");
        assert!(a.alerts.iter().any(|x| x.text.contains("illisible")));
    }
}
