//! RS256 JWT helpers, RSA PEM decoding, and RFC 4648 Base64 encoding/decoding.

use aws_lc_rs::rsa::KeyPair as RsaKeyPair;

pub(crate) const BASE64_STD: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes using RFC 4648 Base64 with the supplied alphabet and optional `=` padding.
pub(crate) fn base64_encode(input: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((n >> 18) & 0x3f) as usize] as char);
        out.push(table[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((n >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(n & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

/// Encode bytes using unpadded URL-safe Base64 (RFC 4648 §5) for JWT segments.
pub(super) fn base64url_encode(input: &[u8]) -> String {
    base64_encode(input, BASE64_URL, false)
}

/// Decode standard Base64 (RFC 4648 §4) ignoring ASCII line breaks/spaces, rejecting
/// non-canonical padding bits, misplaced `=`, or invalid alphabet bytes.
pub(super) fn decode_base64_standard(input: &str) -> Result<Vec<u8>, String> {
    let mut clean = Vec::with_capacity(input.len());
    for &b in input.as_bytes() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        clean.push(b);
    }
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err("base64 length must be a non-zero multiple of 4".to_string());
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 byte".to_string()),
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (quads, _) = clean.as_chunks::<4>();
    let num_quads = quads.len();
    for (qi, q) in quads.iter().enumerate() {
        let is_last = qi + 1 == num_quads;
        if q[0] == b'=' || q[1] == b'=' {
            return Err("invalid base64 padding".to_string());
        }
        let v0 = val(q[0])?;
        let v1 = val(q[1])?;
        if q[2] == b'=' {
            if !is_last || q[3] != b'=' || (v1 & 0x0f) != 0 {
                return Err("invalid base64 padding".to_string());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if q[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_string());
            }
            let v2 = val(q[2])?;
            if (v2 & 0x03) != 0 {
                return Err("non-canonical base64 padding bits".to_string());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = val(q[2])?;
            let v3 = val(q[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

/// Parse a PEM-encoded RSA private key (PKCS#1 `BEGIN RSA PRIVATE KEY` or
/// PKCS#8 `BEGIN PRIVATE KEY`) into an `aws-lc-rs` `KeyPair`.
pub(super) fn decode_rsa_private_key_pem(pem: &[u8]) -> Result<RsaKeyPair, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "PEM is not valid UTF-8".to_string())?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let header = lines.next().ok_or_else(|| "empty PEM input".to_string())?;
    let (expected_footer, is_pkcs8) = match header {
        "-----BEGIN RSA PRIVATE KEY-----" => ("-----END RSA PRIVATE KEY-----", false),
        "-----BEGIN PRIVATE KEY-----" => ("-----END PRIVATE KEY-----", true),
        _ => return Err("unsupported PEM header".to_string()),
    };
    let mut body = String::new();
    let mut saw_footer = false;
    for line in lines {
        if line == expected_footer {
            saw_footer = true;
            break;
        }
        if line.starts_with("-----") {
            return Err("unexpected PEM boundary".to_string());
        }
        body.push_str(line);
    }
    if !saw_footer {
        return Err("missing PEM footer".to_string());
    }
    // Reject trailing non-whitespace content after the closing boundary.
    let after_footer = text
        .split_once(expected_footer)
        .map(|(_, rest)| rest)
        .unwrap_or("");
    if !after_footer.trim().is_empty() {
        return Err("unexpected trailing data after PEM footer".to_string());
    }
    let der = decode_base64_standard(&body)?;
    if is_pkcs8 {
        RsaKeyPair::from_pkcs8(&der).map_err(|_| "invalid PKCS#8 RSA key".to_string())
    } else {
        RsaKeyPair::from_der(&der).map_err(|_| "invalid PKCS#1 RSA key".to_string())
    }
}
