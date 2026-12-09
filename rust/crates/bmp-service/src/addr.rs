//! `email.utils.getaddresses` (strict mode of Python 3.14), ported from `email._parseaddr`.

use crate::py;

const SPECIALS: &str = "()<>@,:;.\"[]";
const LWS: &str = " \t";
const FWS: &str = " \t\r\n";
const ATOMENDS: &str = "()<>@,:;.\"[] \t\r\n";
const PHRASEENDS: &str = "()<>@,:;\"[] \t\r\n";

/// `email.utils.quote`.
fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

struct AddrList {
    f: Vec<char>,
    pos: usize,
    comments: Vec<String>,
}

impl AddrList {
    fn at(&self) -> Option<char> {
        self.f.get(self.pos).copied()
    }

    fn at_in(&self, set: &str) -> bool {
        self.at().is_some_and(|c| set.contains(c))
    }

    fn gotonext(&mut self) -> String {
        let mut ws = String::new();
        while let Some(c) = self.at() {
            if " \t\n\r".contains(c) {
                if !"\n\r".contains(c) {
                    ws.push(c);
                }
                self.pos += 1;
            } else if c == '(' {
                let comment = self.getcomment();
                self.comments.push(comment);
            } else {
                break;
            }
        }
        ws
    }

    fn getaddrlist(&mut self) -> Vec<(String, String)> {
        let mut result = Vec::new();
        while self.pos < self.f.len() {
            let before = self.pos;
            let ad = self.getaddress();
            if ad.is_empty() {
                result.push((String::new(), String::new()));
            } else {
                result.extend(ad);
            }
            if self.pos == before {
                self.pos += 1;
            }
        }
        result
    }

    fn getaddress(&mut self) -> Vec<(String, String)> {
        self.comments = Vec::new();
        self.gotonext();
        let oldpos = self.pos;
        let plist = self.getphraselist();
        self.gotonext();
        let mut ret = Vec::new();
        match self.at() {
            None => {
                if let Some(first) = plist.first() {
                    ret.push((self.comments.join(" "), first.clone()));
                }
            }
            Some('.' | '@') => {
                self.pos = oldpos;
                let spec = self.getaddrspec();
                ret.push((self.comments.join(" "), spec));
            }
            Some(':') => {
                self.pos += 1;
                while self.pos < self.f.len() {
                    self.gotonext();
                    if self.at() == Some(';') {
                        self.pos += 1;
                        break;
                    }
                    let more = self.getaddress();
                    ret.extend(more);
                }
            }
            Some('<') => {
                let route = self.getrouteaddr();
                let name = if self.comments.is_empty() {
                    plist.join(" ")
                } else {
                    format!("{} ({})", plist.join(" "), self.comments.join(" "))
                };
                ret.push((name, route));
            }
            Some(c) => {
                if let Some(first) = plist.first() {
                    ret.push((self.comments.join(" "), first.clone()));
                } else if SPECIALS.contains(c) {
                    self.pos += 1;
                }
            }
        }
        self.gotonext();
        if self.at() == Some(',') {
            self.pos += 1;
        }
        ret
    }

    fn getrouteaddr(&mut self) -> String {
        let mut expectroute = false;
        self.pos += 1;
        self.gotonext();
        let mut adlist = String::new();
        while let Some(c) = self.at() {
            if expectroute {
                self.getdomain();
                expectroute = false;
            } else if c == '>' {
                self.pos += 1;
                break;
            } else if c == '@' {
                self.pos += 1;
                expectroute = true;
            } else if c == ':' {
                self.pos += 1;
            } else {
                adlist = self.getaddrspec();
                self.pos += 1;
                break;
            }
            self.gotonext();
        }
        adlist
    }

    fn getaddrspec(&mut self) -> String {
        let mut aslist: Vec<String> = Vec::new();
        let drop_blank = |l: &mut Vec<String>| {
            if l.last().is_some_and(|s| py::strip(s).is_empty()) {
                l.pop();
            }
        };
        self.gotonext();
        while let Some(c) = self.at() {
            let mut preserve_ws = true;
            if c == '.' {
                drop_blank(&mut aslist);
                aslist.push(".".into());
                self.pos += 1;
                preserve_ws = false;
            } else if c == '"' {
                let q = self.getquote();
                aslist.push(format!("\"{}\"", quote(&q)));
            } else if ATOMENDS.contains(c) {
                drop_blank(&mut aslist);
                break;
            } else {
                let atom = self.getatom(ATOMENDS);
                aslist.push(atom);
            }
            let ws = self.gotonext();
            if preserve_ws && !ws.is_empty() {
                aslist.push(ws);
            }
        }
        if self.at() != Some('@') {
            return aslist.concat();
        }
        aslist.push("@".into());
        self.pos += 1;
        self.gotonext();
        let domain = self.getdomain();
        if domain.is_empty() {
            return String::new();
        }
        aslist.concat() + &domain
    }

    fn getdomain(&mut self) -> String {
        let mut sdlist: Vec<String> = Vec::new();
        while let Some(c) = self.at() {
            if LWS.contains(c) {
                self.pos += 1;
            } else if c == '(' {
                let comment = self.getcomment();
                self.comments.push(comment);
            } else if c == '[' {
                let lit = self.getdelimited('[', "]\r", false);
                sdlist.push(format!("[{lit}]"));
            } else if c == '.' {
                self.pos += 1;
                sdlist.push(".".into());
            } else if c == '@' {
                return String::new();
            } else if ATOMENDS.contains(c) {
                break;
            } else {
                let atom = self.getatom(ATOMENDS);
                sdlist.push(atom);
            }
        }
        sdlist.concat()
    }

    fn getdelimited(&mut self, begin: char, endchars: &str, allowcomments: bool) -> String {
        if self.at() != Some(begin) {
            return String::new();
        }
        let mut out = String::new();
        let mut quote = false;
        self.pos += 1;
        while let Some(c) = self.at() {
            if quote {
                out.push(c);
                quote = false;
            } else if endchars.contains(c) {
                self.pos += 1;
                break;
            } else if allowcomments && c == '(' {
                let comment = self.getcomment();
                out.push_str(&comment);
                continue;
            } else if c == '\\' {
                quote = true;
            } else {
                out.push(c);
            }
            self.pos += 1;
        }
        out
    }

    fn getquote(&mut self) -> String {
        self.getdelimited('"', "\"\r", false)
    }

    fn getcomment(&mut self) -> String {
        self.getdelimited('(', ")\r", true)
    }

    fn getatom(&mut self, ends: &str) -> String {
        let mut atom = String::new();
        while let Some(c) = self.at() {
            if ends.contains(c) {
                break;
            }
            atom.push(c);
            self.pos += 1;
        }
        atom
    }

    fn getphraselist(&mut self) -> Vec<String> {
        let mut plist = Vec::new();
        while let Some(c) = self.at() {
            if FWS.contains(c) {
                self.pos += 1;
            } else if c == '"' {
                let q = self.getquote();
                plist.push(q);
            } else if c == '(' {
                let comment = self.getcomment();
                self.comments.push(comment);
            } else if self.at_in(PHRASEENDS) {
                break;
            } else {
                let atom = self.getatom(PHRASEENDS);
                plist.push(atom);
            }
        }
        plist
    }
}

/// `email.utils._iter_escaped_chars`: (position, character, escaped).
fn escaped_chars(chars: &[char]) -> Vec<(usize, char, bool)> {
    let mut out = Vec::new();
    let mut escape = false;
    for (pos, &ch) in chars.iter().enumerate() {
        if escape {
            out.push((pos, ch, true));
            escape = false;
        } else if ch == '\\' {
            escape = true;
        } else {
            out.push((pos, ch, false));
        }
    }
    if escape {
        out.push((chars.len() - 1, '\\', false));
    }
    out
}

fn strip_quoted_realnames(addr: &[char]) -> Vec<char> {
    if !addr.contains(&'"') {
        return addr.to_vec();
    }
    let mut start = 0;
    let mut open: Option<usize> = None;
    let mut result = Vec::new();
    for (pos, ch, escaped) in escaped_chars(addr) {
        if ch == '"' && !escaped {
            match open {
                None => open = Some(pos),
                Some(o) => {
                    if start != o {
                        result.extend_from_slice(&addr[start..o]);
                    }
                    start = pos + 1;
                    open = None;
                }
            }
        }
    }
    if start < addr.len() {
        result.extend_from_slice(&addr[start..]);
    }
    result
}

fn balanced_parentheses(addr: &[char]) -> bool {
    let stripped = strip_quoted_realnames(addr);
    let mut opens: i64 = 0;
    for (_, ch, escaped) in escaped_chars(&stripped) {
        if escaped {
            continue;
        }
        if ch == '(' {
            opens += 1;
        } else if ch == ')' {
            opens -= 1;
            if opens < 0 {
                return false;
            }
        }
    }
    opens == 0
}

/// Returns the `(realname, address)` pairs of all the fields, or a single empty pair when the
/// strict validation of Python rejects the whole list.
pub fn getaddresses(fields: &[String]) -> Vec<(String, String)> {
    let fields: Vec<Vec<char>> = fields
        .iter()
        .map(|f| {
            let chars: Vec<char> = f.chars().collect();
            if balanced_parentheses(&chars) {
                chars
            } else {
                "('', '')".chars().collect()
            }
        })
        .collect();
    let joined: Vec<char> = fields.join(&[',', ' '][..]);
    let parsed = if joined.is_empty() {
        Vec::new()
    } else {
        AddrList { f: joined, pos: 0, comments: Vec::new() }.getaddrlist()
    };
    let result: Vec<(String, String)> = parsed
        .into_iter()
        .map(|a| if a.1.contains('[') { (String::new(), String::new()) } else { a })
        .collect();
    let expected: usize = fields
        .iter()
        .map(|f| 1 + strip_quoted_realnames(f).iter().filter(|&&c| c == ',').count())
        .sum();
    if result.len() != expected {
        return vec![(String::new(), String::new())];
    }
    result
}

#[cfg(test)]
mod tests {
    use super::getaddresses;

    fn g(fields: &[&str]) -> Vec<(String, String)> {
        getaddresses(&fields.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    fn pair(n: &str, a: &str) -> (String, String) {
        (n.into(), a.into())
    }

    #[test]
    fn like_python() {
        assert_eq!(
            g(&["Jean Test <bob@example.net>", "a@example.org, \"Doe, J.\" <j@example.org>"]),
            vec![pair("Jean Test", "bob@example.net"), pair("", "a@example.org"), pair("Doe, J.", "j@example.org")]
        );
        assert_eq!(g(&["alice@example.org <bob@example.org>"]), vec![pair("", "")]);
        assert_eq!(g(&["Bob (unbalanced <bob@example.net>", "c@example.org"]), vec![pair("", "")]);
        assert_eq!(g(&["undisclosed-recipients:;"]), vec![pair("", "")]);
        assert!(g(&[]).is_empty());
    }
}
