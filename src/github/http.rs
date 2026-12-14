//! Hardened HTTP/1.1 + `rustls` TLS transport for `git-bolt-app`.

use rustls::{ClientConfig, RootCertStore};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BYTES: usize = 64 * 1024;
pub(super) const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INTERIM_RESPONSES: usize = 4;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub(super) https: bool,
    /// Host without IPv6 brackets (used for DNS lookup and TLS SNI / IP SAN).
    pub(super) host: String,
    /// Exact value for the HTTP/1.1 `Host` header (brackets preserved for IPv6; `:port` if non-default).
    pub(super) host_header: String,
    pub(super) port: u16,
    /// Normalized path prefix (either empty or starting with `/` and without trailing `/`).
    pub(super) base_path: String,
}

pub(super) fn sanitize_preview(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn parse_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_ascii_u16(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub(super) fn validate_printable_ascii(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!("{label} contains invalid characters"));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn parse_api_base(api_base: &str) -> Result<Endpoint, String> {
    let (https, rest) = if let Some(r) = api_base.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = api_base.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!(
            "unsupported api_base scheme: {}",
            sanitize_preview(api_base, 128)
        ));
    };

    let default_port = if https { 443 } else { 80 };
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
        || !authority.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err("invalid api_base authority".to_string());
    }

    let (host, port, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| "unterminated IPv6 literal in api_base".to_string())?;
        let host_part = &after_open[..close];
        host_part
            .parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 literal in api_base".to_string())?;
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("invalid authority after IPv6 literal".to_string());
        };
        (host_part.to_string(), port, true)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("unbracketed IPv6 literal in api_base".to_string());
        }
        (h.to_string(), parse_port(port_str)?, false)
    } else {
        (authority.to_string(), default_port, false)
    };

    if host.is_empty()
        || (!is_ipv6
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
    {
        return Err("invalid host in api_base".to_string());
    }

    if !https && !is_loopback_host(&host) {
        return Err("cleartext http:// api_base is permitted only for loopback hosts".to_string());
    }

    if raw_path.contains('?')
        || raw_path.contains('#')
        || raw_path.contains("//")
        || raw_path.split('/').any(|s| s == "." || s == "..")
        || !raw_path.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err("invalid base path in api_base".to_string());
    }
    let base_path = raw_path.trim_end_matches('/').to_string();

    let host_for_header = if is_ipv6 {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        host_for_header
    } else {
        format!("{host_for_header}:{port}")
    };

    Ok(Endpoint {
        https,
        host,
        host_header,
        port,
        base_path,
    })
}

fn parse_port(port_str: &str) -> Result<u16, String> {
    let port = parse_ascii_u16(port_str).ok_or_else(|| "invalid port in api_base".to_string())?;
    if port == 0 {
        return Err("port 0 is not allowed in api_base".to_string());
    }
    Ok(port)
}

/// A `TcpStream` wrapper that enforces an overall deadline across all reads and writes.
pub(super) struct DeadlineStream {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn new(inner: TcpStream, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: Instant::now() + timeout,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "HTTP request timed out"))
    }

    fn map_timeout(err: io::Error) -> io::Error {
        if matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) {
            io::Error::new(io::ErrorKind::TimedOut, "HTTP request timed out")
        } else {
            err
        }
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        self.inner.set_read_timeout(Some(rem))?;
        self.inner.read(buf).map_err(Self::map_timeout)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.write(buf).map_err(Self::map_timeout)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self.remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.flush().map_err(Self::map_timeout)
    }
}

pub(super) fn connect_with_timeout(
    host: &str,
    port: u16,
    require_loopback: bool,
) -> Result<DeadlineStream, String> {
    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}:{port}: {e}"))?
        .collect();
    if require_loopback {
        addrs.retain(|a| a.ip().is_loopback());
    }
    if addrs.is_empty() {
        return Err(if require_loopback {
            format!("no loopback socket addresses resolved for {host}:{port}")
        } else {
            format!("no socket addresses resolved for {host}:{port}")
        });
    }

    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut last_err = None;
    for (idx, addr) in addrs.iter().enumerate() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        // Divide remaining connect budget across untried addresses so one blackholed
        // address (e.g., unreachable IPv6) cannot starve the remaining addresses.
        let left = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX);
        let attempt_timeout = remaining
            .checked_div(left)
            .unwrap_or(remaining)
            .max(Duration::from_millis(250))
            .min(remaining);
        match TcpStream::connect_timeout(addr, attempt_timeout) {
            Ok(stream) => return Ok(DeadlineStream::new(stream, HTTP_TIMEOUT)),
            Err(e) => last_err = Some(e),
        }
    }

    match last_err {
        Some(e) => Err(format!("TCP connect to {host}:{port} failed: {e}")),
        None => Err(format!("TCP connect to {host}:{port} timed out")),
    }
}

#[derive(Debug)]
pub(super) struct HttpResponse {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    total_bytes: &mut usize,
    max_total_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let mut raw = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("reading {label} failed: {e}"))?;
        if available.is_empty() {
            return Err(format!("unexpected EOF while reading {label}"));
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(available.len(), |i| i + 1);
        *total_bytes = total_bytes
            .checked_add(take)
            .ok_or_else(|| format!("{label} exceeds size limit"))?;
        if *total_bytes > max_total_bytes {
            return Err(format!("{label} exceeds {max_total_bytes} bytes"));
        }
        raw.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline_pos.is_some() {
            break;
        }
    }

    if raw.ends_with(b"\n") {
        raw.pop();
    }
    if raw.ends_with(b"\r") {
        raw.pop();
    }
    String::from_utf8(raw).map_err(|_| format!("{label} is not valid UTF-8"))
}

fn read_bounded_body<R: Read>(mut reader: R, label: &str) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let limit = MAX_RESPONSE_BYTES + 1;
    reader
        .by_ref()
        .take(limit)
        .read_to_end(&mut body)
        .map_err(|e| format!("reading {label} body failed: {e}"))?;
    if body.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(format!(
            "HTTP response body exceeds {MAX_RESPONSE_BYTES} bytes"
        ));
    }
    Ok(body)
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    total_header_bytes: &mut usize,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let mut line_bytes = 0usize;
        let line = read_bounded_line(
            reader,
            &mut line_bytes,
            MAX_CHUNK_LINE_BYTES,
            "HTTP chunk size line",
        )?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty()
            || size_hex.len() > 16
            || !size_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid HTTP chunk size".to_string());
        }
        let chunk_size =
            u64::from_str_radix(size_hex, 16).map_err(|_| "invalid HTTP chunk size".to_string())?;
        if chunk_size == 0 {
            // Consume optional trailer headers until the terminating empty line.
            loop {
                let trailer = read_bounded_line(
                    reader,
                    total_header_bytes,
                    MAX_HEADER_BYTES,
                    "HTTP chunk trailers",
                )?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }

        let new_total = (body.len() as u64)
            .checked_add(chunk_size)
            .ok_or_else(|| "HTTP chunked response size overflow".to_string())?;
        if new_total > MAX_RESPONSE_BYTES {
            return Err(format!(
                "HTTP response body exceeds {MAX_RESPONSE_BYTES} bytes"
            ));
        }

        let start = body.len();
        let new_total_usize =
            usize::try_from(new_total).map_err(|_| "HTTP response body size overflow")?;
        body.resize(new_total_usize, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|e| format!("reading chunked HTTP response body failed: {e}"))?;

        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("reading HTTP chunk terminator failed: {e}"))?;
        if crlf != *b"\r\n" {
            return Err("malformed HTTP chunk terminator".to_string());
        }
    }
}

pub(super) fn read_http_response<R: Read>(stream: R) -> Result<HttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut total_header_bytes = 0usize;

    let mut status: u16;
    let mut content_length: Option<u64>;
    let mut chunked: bool;
    let mut interim_count = 0usize;

    loop {
        let status_line = read_bounded_line(
            &mut reader,
            &mut total_header_bytes,
            MAX_HEADER_BYTES,
            "HTTP response headers",
        )?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts
            .next()
            .ok_or_else(|| "malformed HTTP status line".to_string())?;
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(format!(
                "unsupported HTTP version in status line: {}",
                sanitize_preview(&status_line, 128)
            ));
        }
        let code_str = parts
            .next()
            .ok_or_else(|| "missing HTTP status code".to_string())?;
        status = parse_ascii_u16(code_str)
            .filter(|&c| (100..=599).contains(&c))
            .ok_or_else(|| {
                format!(
                    "invalid HTTP status code: {}",
                    sanitize_preview(code_str, 32)
                )
            })?;

        content_length = None;
        let mut transfer_codings: Vec<String> = Vec::new();

        loop {
            let line = read_bounded_line(
                &mut reader,
                &mut total_header_bytes,
                MAX_HEADER_BYTES,
                "HTTP response headers",
            )?;
            if line.is_empty() {
                break;
            }
            if line.starts_with([' ', '\t']) {
                return Err("obsolete HTTP header line folding is not supported".to_string());
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| "malformed HTTP header line".to_string())?;
            if name.is_empty() || !name.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                return Err("invalid HTTP header name".to_string());
            }
            let value = value.trim();

            if name.eq_ignore_ascii_case("content-length") {
                let len = parse_ascii_u64(value)
                    .ok_or_else(|| "invalid Content-Length header".to_string())?;
                if let Some(prev) = content_length
                    && prev != len
                {
                    return Err("conflicting Content-Length headers".to_string());
                }
                content_length = Some(len);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                for coding in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    transfer_codings.push(coding.to_ascii_lowercase());
                }
            } else if name.eq_ignore_ascii_case("content-encoding")
                && !value.is_empty()
                && !value.eq_ignore_ascii_case("identity")
            {
                return Err(format!(
                    "unsupported Content-Encoding: {}",
                    sanitize_preview(value, 64)
                ));
            }
        }

        chunked = if transfer_codings.iter().all(|c| c == "identity") {
            false
        } else if transfer_codings.last().is_some_and(|c| c == "chunked")
            && transfer_codings[..transfer_codings.len() - 1]
                .iter()
                .all(|c| c == "identity")
        {
            true
        } else {
            return Err(format!(
                "unsupported Transfer-Encoding: {}",
                sanitize_preview(&transfer_codings.join(", "), 64)
            ));
        };

        if chunked && content_length.is_some() {
            return Err(
                "HTTP response contains both Transfer-Encoding and Content-Length".to_string(),
            );
        }

        if (100..200).contains(&status) && status != 101 {
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err("too many 1xx interim HTTP responses".to_string());
            }
            continue;
        }
        break;
    }

    let body = if matches!(status, 204 | 304) {
        Vec::new()
    } else if chunked {
        read_chunked_body(&mut reader, &mut total_header_bytes)?
    } else if let Some(len) = content_length {
        if len > MAX_RESPONSE_BYTES {
            return Err(format!(
                "HTTP Content-Length {len} exceeds {MAX_RESPONSE_BYTES} bytes"
            ));
        }
        let len_usize = usize::try_from(len).map_err(|_| "HTTP Content-Length overflow")?;
        let mut buf = vec![0u8; len_usize];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("reading HTTP response body failed: {e}"))?;
        buf
    } else {
        read_bounded_body(reader, "HTTP response")?
    };

    Ok(HttpResponse { status, body })
}

pub(super) fn exchange_http<S: Read + Write>(
    mut stream: S,
    request_bytes: &[u8],
) -> Result<HttpResponse, String> {
    stream
        .write_all(request_bytes)
        .map_err(|e| format!("writing HTTP request failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flushing HTTP request failed: {e}"))?;
    read_http_response(stream)
}

pub(super) fn build_tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .expect("rustls safe default TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}
