//! `bytes.decode(charset)` with Python's codec names, strict errors.

use encoding_rs::Encoding;

/// `encodings.normalize_encoding` followed by lowercasing.
fn normalize(label: &str) -> String {
    let mut out = String::new();
    let mut punct = false;
    for c in label.chars() {
        if c.is_alphanumeric() || c == '.' {
            if punct && !out.is_empty() {
                out.push('_');
            }
            if c.is_ascii() {
                out.push(c.to_ascii_lowercase());
            }
            punct = false;
        } else {
            punct = true;
        }
    }
    out
}

enum Codec {
    Utf8,
    Ascii,
    Latin1,
    Other(&'static Encoding),
}

fn lookup(label: &str) -> Option<Codec> {
    let norm = normalize(label);
    let codec = match norm.as_str() {
        "utf_8" | "utf8" | "u8" | "utf" | "utf8_ucs2" | "utf8_ucs4" | "cp65001" => Codec::Utf8,
        "ascii" | "us_ascii" | "646" | "ansi_x3.4_1968" | "ansi_x3_4_1968" | "ansi_x3.4_1986" | "cp367"
        | "csascii" | "ibm367" | "iso646_us" | "iso_646.irv_1991" | "iso_ir_6" | "us" => Codec::Ascii,
        "latin_1" | "latin1" | "l1" | "latin" | "iso8859_1" | "iso_8859_1" | "iso_8859_1_1987" | "8859"
        | "cp819" | "ibm819" | "iso_ir_100" | "csisolatin1" => Codec::Latin1,
        "eucgb2312_cn" => Codec::Other(encoding_rs::GBK),
        "big5_tw" => Codec::Other(encoding_rs::BIG5),
        _ => {
            let enc = [label.trim(), &norm.replace('_', "-"), &norm]
                .iter()
                .find_map(|l| Encoding::for_label(l.as_bytes()))?;
            if enc == encoding_rs::REPLACEMENT || enc == encoding_rs::X_USER_DEFINED {
                return None;
            }
            Codec::Other(enc)
        }
    };
    Some(codec)
}

/// `None` stands for Python's `LookupError` or `UnicodeDecodeError`.
pub fn decode(data: &[u8], label: &str) -> Option<String> {
    match lookup(label)? {
        Codec::Utf8 => std::str::from_utf8(data).ok().map(str::to_owned),
        Codec::Ascii => data.is_ascii().then(|| String::from_utf8_lossy(data).into_owned()),
        Codec::Latin1 => Some(data.iter().map(|&b| b as char).collect()),
        Codec::Other(enc) => enc
            .decode_without_bom_handling_and_without_replacement(data)
            .map(std::borrow::Cow::into_owned),
    }
}

/// Body decoding as in bmp-banner: the declared charset, otherwise UTF-8 with replacement.
pub fn decode_or_replace(data: &[u8], label: &str) -> String {
    decode(data, label).unwrap_or_else(|| String::from_utf8_lossy(data).into_owned())
}
