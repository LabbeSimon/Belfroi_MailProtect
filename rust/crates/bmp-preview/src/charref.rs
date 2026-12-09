//! Références de caractères HTML (`&eacute;`, `&#233;`, `&#xE9;`), décodées comme le fait
//! `html.unescape` de Python pour le texte et `HTMLParser` pour les valeurs d'attributs.

use crate::entities::ENTITIES;

fn entity(name: &str) -> Option<&'static str> {
    ENTITIES
        .binary_search_by(|(k, _)| (*k).cmp(name))
        .ok()
        .map(|i| ENTITIES[i].1)
}

/// Codes 0x80 à 0x9F : lus comme du windows-1252, ainsi que le font les navigateurs.
const CP1252: [char; 32] = [
    '\u{20ac}', '\u{81}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{2c6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8d}', '\u{17d}', '\u{8f}',
    '\u{90}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}', '\u{153}', '\u{9d}', '\u{17e}', '\u{178}',
];

fn numeric(digits: &str, radix: u32, out: &mut String) {
    let num = digits.chars().fold(0u32, |acc, c| {
        acc.saturating_mul(radix).saturating_add(c.to_digit(radix).unwrap_or(0))
    });
    match num {
        0 => out.push('\u{fffd}'),
        0x0d => out.push('\r'),
        0x80..=0x9f => out.push(CP1252[(num - 0x80) as usize]),
        0xd800..=0xdfff | 0x11_0000.. => out.push('\u{fffd}'),
        0x01..=0x08 | 0x0b | 0x0e..=0x1f | 0x7f | 0xfdd0..=0xfdef => {}
        n if n & 0xfffe == 0xfffe => {}
        n => out.extend(char::from_u32(n)),
    }
}

/// Longueur (octets) d'une suite de chiffres en base `radix` au début de `s`.
fn digits_len(s: &str, radix: u32) -> usize {
    s.find(|c: char| !c.is_digit(radix)).unwrap_or(s.len())
}

/// Texte d'un document : références nommées (y compris les anciennes sans « ; ») et numériques.
pub fn unescape_text(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(num) = after.strip_prefix('#') {
            let (radix, body) = match num.strip_prefix(['x', 'X']) {
                Some(hex) => (16, hex),
                None => (10, num),
            };
            let n = digits_len(body, radix);
            if n == 0 {
                out.push('&');
                rest = after;
                continue;
            }
            numeric(&body[..n], radix, &mut out);
            let consumed = after.len() - body.len() + n;
            rest = &after[consumed..];
            rest = rest.strip_prefix(';').unwrap_or(rest);
            continue;
        }
        let name_len = after
            .char_indices()
            .take_while(|&(_, c)| !matches!(c, '\t' | '\n' | '\x0c' | ' ' | '<' | '&' | '#' | ';'))
            .take(32)
            .last()
            .map_or(0, |(i, c)| i + c.len_utf8());
        if name_len == 0 {
            out.push('&');
            rest = after;
            continue;
        }
        let end = if after[name_len..].starts_with(';') { name_len + 1 } else { name_len };
        let name = &after[..end];
        rest = &after[end..];
        if let Some(v) = entity(name) {
            out.push_str(v);
            continue;
        }
        // Plus long préfixe connu (références anciennes sans « ; », par exemple « &copy2026 »).
        let bounds: Vec<usize> = name.char_indices().map(|(i, _)| i).skip(2).collect();
        match bounds.iter().rev().find_map(|&i| entity(&name[..i]).map(|v| (i, v))) {
            Some((i, v)) => {
                out.push_str(v);
                out.push_str(&name[i..]);
            }
            None => {
                out.push('&');
                out.push_str(name);
            }
        }
    }
    out.push_str(rest);
    out
}

/// Valeur d'attribut : une référence nommée suivie de « = » ou d'une lettre reste telle quelle.
pub fn unescape_attr(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(num) = after.strip_prefix('#') {
            let (radix, body) = match num.strip_prefix(['x', 'X']) {
                Some(hex) => (16, hex),
                None => (10, num),
            };
            let n = digits_len(body, radix);
            if n == 0 {
                out.push('&');
                rest = after;
                continue;
            }
            numeric(&body[..n], radix, &mut out);
            rest = &after[after.len() - body.len() + n..];
            rest = rest.strip_prefix(';').unwrap_or(rest);
            continue;
        }
        let starts_alpha = after.starts_with(|c: char| c.is_ascii_alphabetic());
        let n = if starts_alpha {
            after.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(after.len())
        } else {
            0
        };
        if n == 0 {
            out.push('&');
            rest = after;
            continue;
        }
        let term = after[n..].chars().next().filter(|c| matches!(c, ';' | '='));
        let end = n + term.map_or(0, char::len_utf8);
        let reference = &after[..end];
        rest = &after[end..];
        match (term, entity(reference)) {
            (Some('='), _) | (_, None) => {
                out.push('&');
                out.push_str(reference);
            }
            (_, Some(v)) => out.push_str(v),
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texte() {
        assert_eq!(unescape_text("a &lt;b&gt; &amp;&eacute;&#233;&#xe9;&#X41;"), "a <b> &éééA");
        assert_eq!(unescape_text("&copy2026 &notit; &zzz; & &#; &#128;"), "©2026 ¬it; &zzz; & &#; €");
        assert_eq!(unescape_text("&#0;&#1;&#x110000;"), "\u{fffd}\u{fffd}");
    }

    #[test]
    fn attributs() {
        assert_eq!(unescape_attr("a?x=1&copy=2&amp;y&quot;"), "a?x=1&copy=2&y\"");
        assert_eq!(unescape_attr("&#106;avascript&colon;"), "javascript:");
        assert_eq!(unescape_attr("&notit;"), "&notit;");
    }
}
