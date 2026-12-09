//! Nettoyage du texte affiché : fins de ligne, caractères de contrôle, invisibles et d'inversion.

pub const MAX_TEXT: usize = 60_000;
pub const SNIPPET_LEN: usize = 240;

/// Caractères invisibles retirés des extraits et des valeurs sur une ligne.
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}')
}

/// Caractères d'inversion d'écriture (masquent une extension, retournent un texte).
pub fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{61c}')
}

pub fn is_control(c: char) -> bool {
    matches!(c, '\x00'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\x7f')
}

/// Blanc au sens de Python (`str.isspace`), qui compte aussi les séparateurs \x1c à \x1f.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Les `limit` premiers caractères (et non octets).
pub fn truncate_chars(s: &str, limit: usize) -> &str {
    match s.char_indices().nth(limit) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

pub fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// Blancs successifs réduits à une espace, sans blanc en tête ni en fin.
pub fn collapse_spaces(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split(is_space).filter(|w| !w.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Valeur affichée sur une ligne : contrôles et invisibles retirés, blancs réduits.
pub fn one_line(s: &str, limit: usize) -> String {
    let kept: String = s.chars().filter(|&c| !is_control(c) && !is_invisible(c)).collect();
    truncate_chars(&collapse_spaces(&kept), limit).to_string()
}

/// Texte affichable : fins de ligne normalisées, caractères de contrôle et d'inversion retirés.
pub fn clean_text(s: &str, limit: usize) -> String {
    let s = s.replace("\r\n", "\n").replace('\r', "\n");
    let s: String = s.chars().filter(|&c| !is_bidi(c) && !is_control(c)).collect();
    let lines: Vec<&str> = s.split('\n').collect();
    let last = lines.len() - 1;
    let mut joined = String::with_capacity(s.len());
    for (i, line) in lines.iter().enumerate() {
        if i < last {
            joined.push_str(line.trim_end_matches([' ', '\t', '\u{a0}']));
            joined.push('\n');
        } else {
            joined.push_str(line);
        }
    }
    let mut out = String::with_capacity(joined.len());
    let mut newlines = 0;
    for c in joined.chars() {
        if c == '\n' {
            newlines += 1;
            if newlines <= 2 {
                out.push('\n');
            }
        } else {
            newlines = 0;
            out.push(c);
        }
    }
    truncate_chars(out.trim_matches('\n'), limit).to_string()
}

/// Extrait de la liste : sans les lignes citées, sur une ligne.
pub fn snippet_of(text: &str) -> String {
    let lines: Vec<&str> = text
        .split('\n')
        .filter(|ln| !ln.trim_start_matches(is_space).starts_with('>'))
        .collect();
    let joined: String = lines
        .join(" ")
        .chars()
        .filter(|&c| !is_invisible(c))
        .map(|c| if c == '\u{a0}' { ' ' } else { c })
        .collect();
    truncate_chars(&collapse_spaces(&joined), SNIPPET_LEN).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nettoyage() {
        assert_eq!(clean_text("a  \r\n\r\n\r\n\r\nb\u{202e}c \n", 100), "a\n\nbc");
        assert_eq!(one_line(" a\u{200b}b \t\n c\x01 ", 10), "ab c");
        assert_eq!(snippet_of("Bonjour\n> cité\nsuite\u{a0}fin"), "Bonjour suite fin");
        assert_eq!(truncate_chars("éèà", 2), "éè");
    }
}
