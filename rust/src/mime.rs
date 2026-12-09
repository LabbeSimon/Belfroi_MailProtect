//! MIME tree with byte offsets, built with the rules of Python's `email.feedparser`
//! so that both implementations see the same parts, headers and payloads.

use std::ops::Range;

use crate::codec;
use crate::header;
use crate::py;

const MAX_DEPTH: usize = 200;

#[derive(Debug)]
pub struct Field {
    pub name: String,
    /// Value as Python sees it (`str(msg[name])`).
    pub text: String,
    pub eight_bit: bool,
    /// Raw lines of the field, line ends included.
    pub span: Range<usize>,
}

#[derive(Debug)]
pub struct Part {
    pub start: usize,
    pub body_start: usize,
    /// End of the payload (the line end before a boundary belongs to the boundary).
    pub end: usize,
    pub fields: Vec<Field>,
    pub separator: bool,
    /// Line given back to the payload, in front of it (see `HeaderBlock`).
    pub pre: Option<Range<usize>>,
    /// Multipart whose first delimiter never shows up: end of what Python keeps as payload.
    pub undelimited_end: Option<usize>,
    pub ctype: String,
    /// Sub-parts of a multipart, or the enclosed message of a message/* part.
    pub children: Vec<usize>,
    /// Python's `is_multipart()`.
    pub container: bool,
}

impl Part {
    pub fn get(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// Truthiness of `msg.get(name)`.
    pub fn has_value(&self, name: &str) -> bool {
        self.get(name).is_some_and(|f| f.eight_bit || !f.text.is_empty())
    }

    pub fn content_charset(&self) -> Option<String> {
        header::content_charset(&self.get("content-type")?.text)
    }

    /// `get_payload(decode=True)` for a non-multipart part.
    pub fn decoded_payload(&self, raw: &[u8]) -> Vec<u8> {
        let mut payload = self.pre.clone().map(|r| raw[r].to_vec()).unwrap_or_default();
        payload.extend_from_slice(&raw[self.body_start..self.end]);
        let body = payload.as_slice();
        let cte = self.get("content-transfer-encoding").map(|f| py::strip(&f.text).to_lowercase());
        match cte.as_deref() {
            Some("quoted-printable") => codec::qp_decode(body),
            Some("base64") => {
                let joined: Vec<u8> = body.iter().copied().filter(|&b| b != b'\r' && b != b'\n').collect();
                codec::decode_b(&joined)
            }
            _ => body.to_vec(),
        }
    }
}

/// Index just after the line starting at `pos` (line ends: CRLF, CR or LF).
pub fn line_end(raw: &[u8], pos: usize, end: usize) -> usize {
    match raw[pos..end].iter().position(|&b| b == b'\n' || b == b'\r') {
        None => end,
        Some(i) => {
            let i = pos + i;
            if raw[i] == b'\r' && i + 1 < end && raw[i + 1] == b'\n' {
                i + 2
            } else {
                i + 1
            }
        }
    }
}

fn eol_len(line: &[u8]) -> usize {
    if line.ends_with(b"\r\n") {
        2
    } else if line.ends_with(b"\n") || line.ends_with(b"\r") {
        1
    } else {
        0
    }
}

/// `feedparser.headerRE`.
fn is_header_line(line: &[u8]) -> bool {
    if line.starts_with(b"From ") || matches!(line.first(), Some(b' ' | b'\t')) {
        return true;
    }
    for &b in line {
        match b {
            b':' => return true,
            0x21..=0x39 | 0x3b..=0x7e => {}
            _ => return false,
        }
    }
    false
}

pub struct HeaderBlock {
    pub fields: Vec<Field>,
    pub body_start: usize,
    /// Whether a blank line closed the block.
    pub separator: bool,
    /// A "From " line ending the header block: Python hands it back to the body.
    pub pushed_back: Option<Range<usize>>,
}

/// Header block starting at `start`.
pub fn parse_headers(raw: &[u8], start: usize, end: usize) -> HeaderBlock {
    let mut lines: Vec<Range<usize>> = Vec::new();
    let mut pos = start;
    let mut body_start = end;
    let mut separator = false;
    while pos < end {
        let next = line_end(raw, pos, end);
        let line = &raw[pos..next];
        if !is_header_line(line) {
            separator = matches!(line.first(), Some(b'\r' | b'\n'));
            body_start = if separator { next } else { pos };
            break;
        }
        lines.push(pos..next);
        pos = next;
    }

    let mut fields = Vec::new();
    let mut current: Option<(String, Vec<u8>, Range<usize>)> = None;
    let finish = |cur: Option<(String, Vec<u8>, Range<usize>)>, fields: &mut Vec<Field>| {
        if let Some((name, mut value, span)) = cur {
            while matches!(value.last(), Some(b'\r' | b'\n')) {
                value.pop();
            }
            fields.push(Field {
                name,
                text: py::header_text(&value),
                eight_bit: !value.is_ascii(),
                span,
            });
        }
    };
    let mut pushed_back = None;
    for (lineno, range) in lines.iter().enumerate() {
        let line = &raw[range.clone()];
        if matches!(line[0], b' ' | b'\t') {
            if let Some((_, value, span)) = current.as_mut() {
                value.extend_from_slice(line);
                span.end = range.end;
            }
            continue;
        }
        finish(current.take(), &mut fields);
        if line.starts_with(b"From ") {
            // Envelope line (or a misplaced one): never a header field.
            if lineno > 0 && lineno == lines.len() - 1 {
                pushed_back = Some(range.clone());
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        if colon == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(&line[..colon]).into_owned();
        let rest = &line[colon + 1..];
        let skip = rest.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
        current = Some((name, rest[skip..].to_vec(), range.clone()));
    }
    finish(current.take(), &mut fields);
    HeaderBlock { fields, body_start, separator, pushed_back }
}

pub struct Message<'a> {
    pub raw: &'a [u8],
    pub parts: Vec<Part>,
}

#[derive(Debug)]
pub struct TooDeep;

impl<'a> Message<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, TooDeep> {
        let mut msg = Message { raw, parts: Vec::new() };
        msg.parse_part(0, raw.len(), "text/plain", false, 0)?;
        Ok(msg)
    }

    pub fn root(&self) -> &Part {
        &self.parts[0]
    }

    /// Parts in the order of Python's `Message.walk()`.
    pub fn walk(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![0];
        while let Some(i) = stack.pop() {
            out.push(i);
            stack.extend(self.parts[i].children.iter().rev());
        }
        out
    }

    fn parse_part(
        &mut self,
        start: usize,
        end: usize,
        default: &str,
        strip_tail: bool,
        depth: usize,
    ) -> Result<usize, TooDeep> {
        if depth > MAX_DEPTH {
            return Err(TooDeep);
        }
        let raw = self.raw;
        let HeaderBlock { fields, body_start, separator, pushed_back } = parse_headers(raw, start, end);
        let ct_field = fields.iter().find(|f| f.name.eq_ignore_ascii_case("content-type"));
        let ctype = header::content_type(ct_field.map(|f| f.text.as_str()), default);
        let boundary = ct_field.and_then(|f| header::boundary(&f.text));
        let idx = self.parts.len();
        self.parts.push(Part {
            start,
            body_start,
            end,
            fields,
            separator,
            pre: None,
            undelimited_end: None,
            ctype: ctype.clone(),
            children: Vec::new(),
            container: false,
        });

        let maintype = ctype.split('/').next().unwrap_or("");
        let mut children = Vec::new();
        if ctype != "message/delivery-status" && maintype == "message" {
            children.push(self.parse_part(body_start, end, "text/plain", strip_tail, depth + 1)?);
        } else if maintype == "multipart" {
            let split = match boundary.filter(|b| b.is_ascii()) {
                Some(b) => split_multipart(raw, body_start, end, b.as_bytes()),
                None => Err(end),
            };
            match split {
                Ok(ranges) => {
                    let child_default = if ctype == "multipart/digest" { "message/rfc822" } else { "text/plain" };
                    for r in ranges {
                        children.push(self.parse_part(r.start, r.end, child_default, true, depth + 1)?);
                    }
                }
                Err(payload_end) => self.parts[idx].undelimited_end = Some(payload_end),
            }
        }

        let part = &mut self.parts[idx];
        if children.is_empty() {
            part.pre = pushed_back;
            if strip_tail {
                if body_start < end {
                    part.end = end - eol_len(&raw[body_start..end]);
                } else if let Some(pre) = part.pre.as_mut() {
                    pre.end -= eol_len(&raw[pre.clone()]);
                }
            }
        } else {
            part.container = true;
            part.children = children;
        }
        Ok(idx)
    }
}

/// Is `line` a delimiter for `sep` (`--boundary`)? `Some(true)` for the closing one.
fn boundary_line(line: &[u8], sep: &[u8]) -> Option<bool> {
    let rest = line.strip_prefix(sep)?;
    let (close, rest) = match rest.strip_prefix(b"--") {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let ws = rest.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    matches!(&rest[ws..], b"" | b"\r\n" | b"\r" | b"\n").then_some(close)
}

/// Byte ranges of the sub-parts. When the first delimiter never shows up, Python keeps the
/// lines before the closing delimiter (or all of them) as a plain payload: `Err(its end)`.
fn split_multipart(raw: &[u8], start: usize, end: usize, boundary: &[u8]) -> Result<Vec<Range<usize>>, usize> {
    let mut sep = b"--".to_vec();
    sep.extend_from_slice(boundary);
    let mut ranges = Vec::new();
    let mut in_preamble = true;
    let mut pos = start;
    while pos < end {
        let next = line_end(raw, pos, end);
        match boundary_line(&raw[pos..next], &sep) {
            Some(true) if in_preamble => return Err(pos),
            Some(true) => break,
            Some(false) => {
                in_preamble = false;
                pos = next;
                while pos < end {
                    let n = line_end(raw, pos, end);
                    if boundary_line(&raw[pos..n], &sep).is_none() {
                        break;
                    }
                    pos = n;
                }
                let part_start = pos;
                while pos < end {
                    let n = line_end(raw, pos, end);
                    if boundary_line(&raw[pos..n], &sep).is_some() {
                        break;
                    }
                    pos = n;
                }
                ranges.push(part_start..pos);
            }
            None => pos = next,
        }
    }
    if in_preamble {
        Err(end)
    } else {
        Ok(ranges)
    }
}
