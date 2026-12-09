//! Transfer encodings with the same tolerance as CPython's `binascii`.

use std::fs::File;
use std::io::Read;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `binascii.a2b_base64(data)` in non-strict mode (Python 3.14): characters outside the
/// alphabet are skipped, `=` only counts as padding after the last data character.
pub fn a2b_base64(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    let mut quad = 0;
    let mut left: u8 = 0;
    let mut pads = 0;
    for &c in data {
        if c == b'=' {
            pads += 1;
            continue;
        }
        let Some(v) = b64_value(c) else { continue };
        pads = 0;
        match quad {
            0 => {
                left = v;
                quad = 1;
            }
            1 => {
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
                quad = 2;
            }
            2 => {
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
                quad = 3;
            }
            _ => {
                out.push((left << 6) | v);
                quad = 0;
            }
        }
    }
    (quad == 0 || (quad >= 2 && quad + pads >= 4)).then_some(out)
}

/// `email._encoded_words.decode_b`: falls back to the encoded bytes when nothing decodes.
pub fn decode_b(data: &[u8]) -> Vec<u8> {
    if let Some(v) = a2b_base64(data) {
        return v;
    }
    let mut padded = data.to_vec();
    padded.extend_from_slice(b"==");
    a2b_base64(&padded).unwrap_or_else(|| data.to_vec())
}

pub fn b64encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `email.base64mime.body_encode`: lines of 76 characters, each ended by `\n`.
pub fn body_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 4 / 3 + data.len() / 57 + 4);
    for chunk in data.chunks(57) {
        out.push_str(&b64encode(chunk));
        out.push('\n');
    }
    out
}

fn hex_value(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// `binascii.a2b_qp(data)` (body variant, as used by `quopri.decodestring`).
pub fn qp_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] != b'=' {
            out.push(data[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= data.len() {
            break;
        }
        match data[i] {
            b'\n' | b'\r' => {
                while i < data.len() && data[i] != b'\n' {
                    i += 1;
                }
                if i < data.len() {
                    i += 1;
                }
            }
            b'=' => {
                out.push(b'=');
                i += 1;
            }
            c => match (hex_value(c), data.get(i + 1).and_then(|&d| hex_value(d))) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'='),
            },
        }
    }
    out
}

pub fn random_bytes(n: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// `secrets.token_urlsafe(n)`.
pub fn token_urlsafe(n: usize) -> std::io::Result<String> {
    let b64 = b64encode(&random_bytes(n)?);
    Ok(b64.trim_end_matches('=').replace('+', "-").replace('/', "_"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_and_tolerance() {
        assert_eq!(b64encode(b"Caf\xc3\xa9"), "Q2Fmw6k=");
        assert_eq!(a2b_base64(b"Q2Fm\nw6k=").unwrap(), b"Caf\xc3\xa9");
        assert_eq!(a2b_base64(b"QQ"), None);
        assert_eq!(decode_b(b"QQ"), b"A");
        assert_eq!(decode_b(b"Q"), b"Q");
        assert_eq!(a2b_base64(b"QQ==QQ==").unwrap(), b"A\x04\x10");
        assert_eq!(a2b_base64(b"QQ==g"), None);
    }

    #[test]
    fn quoted_printable_like_binascii() {
        assert_eq!(qp_decode(b"caf=C3=A9 =\r\nsuite"), "café suite".as_bytes());
        assert_eq!(qp_decode(b"a=zz=3d="), b"a=zz=");
        assert_eq!(qp_decode(b"a==b"), b"a=b");
    }
}
