//! Découpage d'un document HTML en balises et en texte, proche du tokeniseur WHATWG.
//!
//! Il ne sert qu'à reconstruire le document à partir d'une liste blanche : rien de ce qu'il lit
//! n'est recopié sans être filtré puis échappé. Le contenu des éléments « texte brut » (script,
//! style…) est lu jusqu'à la balise fermante, comme le ferait un navigateur, même si la balise
//! ouvrante se termine par « /> ».

use crate::charref::{unescape_attr, unescape_text};

pub type Attrs = Vec<(String, String)>;

#[derive(Debug, PartialEq)]
pub enum Token {
    Start { name: String, attrs: Attrs, self_closing: bool },
    End { name: String },
    Text(String),
}

/// Au-delà, les attributs d'une balise sont ignorés (aucune balise légitime n'en a autant).
const MAX_ATTRS: usize = 256;

const RAWTEXT: &[&str] = &["script", "style", "xmp", "iframe", "noembed", "noframes"];
const RCDATA: &[&str] = &["textarea", "title"];

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Data,
    RawText(&'static str),
    RcData(&'static str),
    PlainText,
}

fn is_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

pub struct Tokenizer<'a> {
    src: &'a str,
    pos: usize,
    mode: Mode,
}

impl<'a> Tokenizer<'a> {
    pub fn new(src: &'a str) -> Self {
        Tokenizer { src, pos: 0, mode: Mode::Data }
    }

    fn bytes(&self) -> &'a [u8] {
        self.src.as_bytes()
    }

    fn at(&self, i: usize) -> Option<u8> {
        self.bytes().get(i).copied()
    }

    fn skip_to_gt(&mut self, from: usize) {
        self.pos = match self.src[from..].find('>') {
            Some(i) => from + i + 1,
            None => self.src.len(),
        };
    }

    /// Commentaire `<!-- … -->` (fermetures abruptes `<!-->`, `<!--->` et `--!>` comprises).
    fn skip_comment(&mut self, start: usize) {
        let body = start + 4;
        let rest = &self.src[body..];
        if rest.starts_with('>') {
            self.pos = body + 1;
            return;
        }
        if rest.starts_with("->") {
            self.pos = body + 2;
            return;
        }
        let end = [rest.find("-->").map(|i| i + 3), rest.find("--!>").map(|i| i + 4)]
            .into_iter()
            .flatten()
            .min();
        self.pos = end.map_or(self.src.len(), |e| body + e);
    }

    /// Nom puis attributs d'une balise ; `None` si le document s'arrête avant le « > ».
    fn read_tag(&mut self, name_start: usize) -> Option<(String, Attrs, bool)> {
        let b = self.bytes();
        let mut i = name_start;
        while i < b.len() && !is_ws(b[i]) && b[i] != b'/' && b[i] != b'>' {
            i += 1;
        }
        let name = self.src[name_start..i].to_lowercase();
        let mut attrs = Vec::new();
        let mut self_closing = false;
        loop {
            while i < b.len() && (is_ws(b[i]) || b[i] == b'/') {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'>') {
                    self_closing = true;
                    i += 1;
                    break;
                }
                i += 1;
            }
            match b.get(i) {
                None => return None,
                Some(b'>') => {
                    self.pos = i + 1;
                    return Some((name, attrs, self_closing));
                }
                Some(_) => {}
            }
            self_closing = false;
            let a_start = i;
            i += 1;
            while i < b.len() && !is_ws(b[i]) && !matches!(b[i], b'/' | b'=' | b'>') {
                i += 1;
            }
            let a_name = self.src[a_start..i].to_lowercase();
            let mut j = i;
            while j < b.len() && is_ws(b[j]) {
                j += 1;
            }
            let mut value = String::new();
            if b.get(j) == Some(&b'=') {
                j += 1;
                while j < b.len() && is_ws(b[j]) {
                    j += 1;
                }
                match b.get(j) {
                    Some(&q @ (b'"' | b'\'')) => {
                        let close = self.src[j + 1..].find(q as char)?;
                        value = unescape_attr(&self.src[j + 1..j + 1 + close]);
                        j += close + 2;
                    }
                    _ => {
                        let v_start = j;
                        while j < b.len() && !is_ws(b[j]) && b[j] != b'>' {
                            j += 1;
                        }
                        value = unescape_attr(&self.src[v_start..j]);
                    }
                }
                i = j;
            }
            if attrs.len() < MAX_ATTRS {
                attrs.push((a_name, value));
            }
        }
    }

    fn start_mode(name: &str) -> Mode {
        if let Some(t) = RAWTEXT.iter().find(|t| **t == name) {
            Mode::RawText(t)
        } else if let Some(t) = RCDATA.iter().find(|t| **t == name) {
            Mode::RcData(t)
        } else if name == "plaintext" {
            Mode::PlainText
        } else {
            Mode::Data
        }
    }

    /// Position de la balise fermante `</name` (suivie d'un blanc, « / » ou « > ») à partir de `from`.
    fn find_close(&self, from: usize, name: &str) -> Option<usize> {
        let b = self.bytes();
        let mut i = from;
        while let Some(off) = self.src[i..].find("</") {
            let at = i + off;
            let n_end = at + 2 + name.len();
            if n_end <= b.len()
                && b[at + 2..n_end].eq_ignore_ascii_case(name.as_bytes())
                && b.get(n_end).is_none_or(|&c| is_ws(c) || c == b'/' || c == b'>')
            {
                return Some(at);
            }
            i = at + 2;
        }
        None
    }

    fn special_content(&mut self) -> Option<Token> {
        let (name, decode) = match self.mode {
            Mode::RawText(n) => (n, false),
            Mode::RcData(n) => (n, true),
            Mode::PlainText => {
                let rest = &self.src[self.pos..];
                self.pos = self.src.len();
                return (!rest.is_empty()).then(|| Token::Text(rest.to_string()));
            }
            Mode::Data => return None,
        };
        let end = self.find_close(self.pos, name).unwrap_or(self.src.len());
        let raw = &self.src[self.pos..end];
        self.pos = end;
        self.mode = Mode::Data;
        if raw.is_empty() {
            return None;
        }
        Some(Token::Text(if decode { unescape_text(raw) } else { raw.to_string() }))
    }

    pub fn next_token(&mut self) -> Option<Token> {
        loop {
            if self.mode != Mode::Data {
                if let Some(t) = self.special_content() {
                    return Some(t);
                }
                if self.mode == Mode::PlainText {
                    return None;
                }
            }
            if self.pos >= self.src.len() {
                return None;
            }
            let start = self.pos;
            // Texte jusqu'à la prochaine balise reconnue ; un « < » isolé reste du texte.
            let mut i = start;
            let text_end = loop {
                match self.src[i..].find('<') {
                    None => break self.src.len(),
                    Some(off) => {
                        let lt = i + off;
                        match self.at(lt + 1) {
                            Some(c) if c.is_ascii_alphabetic() || matches!(c, b'/' | b'!' | b'?') => {
                                break lt;
                            }
                            _ => i = lt + 1,
                        }
                    }
                }
            };
            if text_end > start {
                self.pos = text_end;
                return Some(Token::Text(unescape_text(&self.src[start..text_end])));
            }
            let lt = start;
            match self.at(lt + 1) {
                Some(c) if c.is_ascii_alphabetic() => match self.read_tag(lt + 1) {
                    Some((name, attrs, self_closing)) => {
                        self.mode = Self::start_mode(&name);
                        return Some(Token::Start { name, attrs, self_closing });
                    }
                    None => {
                        self.pos = self.src.len();
                        return None;
                    }
                },
                Some(b'/') => match self.at(lt + 2) {
                    Some(c) if c.is_ascii_alphabetic() => match self.read_tag(lt + 2) {
                        Some((name, _, _)) => return Some(Token::End { name }),
                        None => {
                            self.pos = self.src.len();
                            return None;
                        }
                    },
                    Some(b'>') => self.pos = lt + 3,
                    None => {
                        self.pos = self.src.len();
                        return Some(Token::Text("</".to_string()));
                    }
                    Some(_) => self.skip_to_gt(lt + 2),
                },
                Some(b'!') if self.src[lt..].starts_with("<!--") => self.skip_comment(lt),
                _ => self.skip_to_gt(lt + 1),
            }
        }
    }
}

impl Iterator for Tokenizer<'_> {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        self.next_token()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> Vec<Token> {
        Tokenizer::new(s).collect()
    }

    fn start(name: &str, attrs: &[(&str, &str)], sc: bool) -> Token {
        Token::Start {
            name: name.into(),
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            self_closing: sc,
        }
    }

    #[test]
    fn balises_et_attributs() {
        assert_eq!(
            toks(r#"<P Title="a&amp;b" x=1 y='2' z/>t &lt; u</p>"#),
            vec![
                start("p", &[("title", "a&b"), ("x", "1"), ("y", "2"), ("z", "")], true),
                Token::Text("t < u".into()),
                Token::End { name: "p".into() },
            ]
        );
    }

    #[test]
    fn texte_brut_et_commentaires() {
        assert_eq!(
            toks("<script/>x</p></script ><!-- <b> -->a < b<!--->c<?php x ?>d</>e"),
            vec![
                start("script", &[], true),
                Token::Text("x</p>".into()),
                Token::End { name: "script".into() },
                Token::Text("a < b".into()),
                Token::Text("c".into()),
                Token::Text("d".into()),
                Token::Text("e".into()),
            ]
        );
    }

    #[test]
    fn balise_coupee_par_la_fin() {
        assert_eq!(toks("a<img src=\"x"), vec![Token::Text("a".into())]);
        assert_eq!(toks("<p title=\"x>y\">z"), vec![start("p", &[("title", "x>y")], false), Token::Text("z".into())]);
    }
}
