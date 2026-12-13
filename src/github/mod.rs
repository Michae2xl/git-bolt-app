//! GitHub App JWT authentication and Check Runs API client.

use aws_lc_rs::rand::SystemRandom;
mod crypto;
mod http;

use aws_lc_rs::signature::RSA_PKCS1_SHA256;
pub(crate) use crypto::{BASE64_STD, base64_encode};
use crypto::{base64url_encode, decode_rsa_private_key_pem};
use http::{
    build_tls_config, connect_with_timeout, exchange_http, parse_api_base, sanitize_preview,
    validate_printable_ascii,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const CHECK_RUN_NAME: &str = "git-bolt";
/// GitHub installation access tokens live for 60 minutes; reuse cached tokens for 50 minutes
/// to avoid hitting the per-installation token creation rate limit under bursty webhook traffic.
const INSTALL_TOKEN_CACHE_TTL: Duration = Duration::from_secs(50 * 60);
const MAX_CACHED_INSTALLATIONS: usize = 4096;

#[derive(Clone)]
pub struct GitHubAppConfig {
    pub app_id: u64,
    pub private_key_pem: Vec<u8>,
    pub api_base: String,
    tls_config: Arc<ClientConfig>,
    token_cache: Arc<Mutex<HashMap<u64, (String, Instant)>>>,
}

#[derive(Serialize)]
struct JwtClaims {
    iat: u64,
    exp: u64,
    iss: String,
}

#[derive(Deserialize)]
struct InstallTokenResp {
    token: String,
}

#[derive(Deserialize)]
struct CheckRunResp {
    id: u64,
}

#[derive(Deserialize)]
struct PermissionResp {
    permission: String,
}

#[derive(Deserialize)]
struct PrBranchRef {
    #[serde(rename = "ref")]
    ref_name: String,
    sha: String,
}

#[derive(Deserialize)]
struct PullRequestResp {
    number: u64,
    state: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    mergeable: Option<bool>,
    #[serde(default)]
    mergeable_state: Option<String>,
    title: String,
    base: PrBranchRef,
    head: PrBranchRef,
}

/// Typed GitHub Check Run conclusion (prevents invalid conclusion strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckConclusion {
    Success,
    Failure,
}

impl CheckConclusion {
    pub fn as_api_str(self) -> &'static str {
        match self {
            CheckConclusion::Success => "success",
            CheckConclusion::Failure => "failure",
        }
    }
}

/// Typed pull request lifecycle state from the GitHub REST API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrState {
    Open,
    Closed,
    Other(String),
}

impl PrState {
    pub fn from_api(s: &str) -> Self {
        match s {
            "open" => PrState::Open,
            "closed" => PrState::Closed,
            other => PrState::Other(other.to_owned()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            PrState::Open => "open",
            PrState::Closed => "closed",
            PrState::Other(s) => s.as_str(),
        }
    }
}

/// Typed pull request mergeability state from the GitHub REST API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mergeability {
    Clean,
    HasHooks,
    Unknown,
    Other(String),
}

impl Mergeability {
    pub fn from_api(s: Option<&str>) -> Self {
        match s.unwrap_or("") {
            "clean" => Mergeability::Clean,
            "has_hooks" => Mergeability::HasHooks,
            "" | "unknown" => Mergeability::Unknown,
            other => Mergeability::Other(other.to_owned()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Mergeability::Clean => "clean",
            Mergeability::HasHooks => "has_hooks",
            Mergeability::Unknown => "unknown",
            Mergeability::Other(s) => s.as_str(),
        }
    }
}

/// Metadata for a pull request retrieved from the GitHub REST API before merge-time stamping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestDetails {
    pub number: u64,
    pub state: PrState,
    pub draft: bool,
    pub mergeable: Option<bool>,
    pub mergeable_state: Mergeability,
    pub title: String,
    pub base_ref: String,
    pub base_sha: String,
    pub head_sha: String,
}

/// Validate that a pull request is currently open, non-draft, cleanly mergeable with all
/// required checks/reviews satisfied (`mergeable == Some(true)` and `mergeable_state` is
/// `Clean` or `HasHooks`), and optionally matches an expected head SHA.
pub fn validate_pr_mergeable(
    pr: &PullRequestDetails,
    expected_head_sha: Option<&str>,
) -> Result<(), String> {
    if pr.state != PrState::Open {
        return Err(format!(
            "pull request #{} is not open (state: {})",
            pr.number,
            pr.state.as_str()
        ));
    }
    if pr.draft {
        return Err(format!(
            "pull request #{} is a draft; mark it ready for review before merging",
            pr.number
        ));
    }
    if let Some(exp) = expected_head_sha
        && !exp.eq_ignore_ascii_case(&pr.head_sha)
    {
        return Err(format!(
            "pull request #{} head is `{}`, which does not match pinned `{}`",
            pr.number, pr.head_sha, exp
        ));
    }
    match (pr.mergeable, &pr.mergeable_state) {
        (Some(true), Mergeability::Clean | Mergeability::HasHooks) => Ok(()),
        (None, _) | (_, Mergeability::Unknown) => Err(format!(
            "GitHub is still computing mergeability for pull request #{}; retry `/bolt-merge` shortly",
            pr.number
        )),
        (_, state) => Err(format!(
            "pull request #{} is not cleanly mergeable (mergeable={:?}, mergeable_state={:?}); required reviews, status checks, or conflict resolution must pass first",
            pr.number,
            pr.mergeable,
            state.as_str()
        )),
    }
}

/// Return `true` only for GitHub collaborator permission levels authorized to merge PRs.
pub fn can_merge_permission(permission: &str) -> bool {
    matches!(permission, "admin" | "maintain" | "write")
}

impl GitHubAppConfig {
    pub fn new(app_id: u64, private_key_pem: Vec<u8>, api_base: String) -> Self {
        Self {
            app_id,
            private_key_pem,
            api_base,
            tls_config: build_tls_config(),
            token_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Sends a single HTTP/1.1 request to `self.api_base`. Redirects (`3xx`) are intentionally
    /// not followed so `Authorization` headers are never forwarded to another host or URL.
    fn send_request(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        body: Option<Value>,
        label: &str,
    ) -> Result<Vec<u8>, String> {
        validate_printable_ascii("HTTP method", method)?;
        validate_printable_ascii("HTTP path", path)?;
        validate_printable_ascii("bearer token", bearer)?;
        if !path.starts_with('/') {
            return Err("invalid HTTP request path".to_string());
        }

        let endpoint = parse_api_base(&self.api_base)?;
        let full_path = format!("{}{path}", endpoint.base_path);
        let body_bytes = match body {
            Some(v) => Some(
                serde_json::to_vec(&v)
                    .map_err(|e| format!("serializing {label} JSON body failed: {e}"))?,
            ),
            None => None,
        };

        let mut req = Vec::with_capacity(256 + body_bytes.as_ref().map_or(0, Vec::len));
        let _ = write!(
            req,
            "{method} {full_path} HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: Bearer {bearer}\r\n\
             Accept: application/vnd.github+json\r\n\
             User-Agent: git-bolt-app/0.1\r\n\
             X-GitHub-Api-Version: 2022-11-28\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n",
            endpoint.host_header,
        );
        if let Some(ref bytes) = body_bytes {
            let _ = write!(
                req,
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            req.extend_from_slice(bytes);
        } else if matches!(method, "POST" | "PATCH" | "PUT") {
            req.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        } else {
            req.extend_from_slice(b"\r\n");
        }

        let tcp = connect_with_timeout(&endpoint.host, endpoint.port, !endpoint.https)
            .map_err(|e| format!("{label} failed: {e}"))?;
        let resp = if endpoint.https {
            let server_name = ServerName::try_from(endpoint.host.clone()).map_err(|_| {
                format!("{label} failed: invalid TLS server name {}", endpoint.host)
            })?;
            let conn = ClientConnection::new(Arc::clone(&self.tls_config), server_name)
                .map_err(|e| format!("{label} failed: TLS handshake setup error: {e}"))?;
            let tls_stream = StreamOwned::new(conn, tcp);
            exchange_http(tls_stream, &req)
        } else {
            exchange_http(tcp, &req)
        }
        .map_err(|e| format!("{label} failed: {e}"))?;

        if !(200..300).contains(&resp.status) {
            let preview = sanitize_preview(&String::from_utf8_lossy(&resp.body), 512);
            return Err(format!("{label} failed: HTTP {}: {preview}", resp.status));
        }

        Ok(resp.body)
    }

    fn call_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        body: Option<Value>,
        label: &str,
    ) -> Result<T, String> {
        let bytes = self.send_request(method, path, bearer, body, label)?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid {label} response: {e}"))
    }

    /// Mint a short-lived RS256 App JWT valid for 9 minutes.
    pub fn mint_jwt(&self) -> Result<String, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock error: {e}"))?
            .as_secs();
        let claims = JwtClaims {
            iat: now.saturating_sub(60),
            exp: now + 540,
            iss: self.app_id.to_string(),
        };
        let key = decode_rsa_private_key_pem(&self.private_key_pem)
            .map_err(|e| format!("invalid RSA private key PEM: {e}"))?;
        let header_b64 = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims_json = serde_json::to_vec(&claims)
            .map_err(|e| format!("JWT claims serialization failed: {e}"))?;
        let signing_input = format!("{header_b64}.{}", base64url_encode(&claims_json));
        let mut sig = vec![0u8; key.public_modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut sig,
        )
        .map_err(|_| "JWT signing failed".to_string())?;
        Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
    }

    /// Exchange the App JWT for a repository-scoped installation access token,
    /// caching per installation for up to 50 minutes to avoid rate-limit DoS.
    pub fn installation_token(&self, installation_id: u64) -> Result<String, String> {
        let now = Instant::now();
        {
            let cache = self.token_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((tok, issued_at)) = cache.get(&installation_id)
                && now.saturating_duration_since(*issued_at) < INSTALL_TOKEN_CACHE_TTL
            {
                return Ok(tok.clone());
            }
        }
        let jwt = self.mint_jwt()?;
        let resp: InstallTokenResp = self.call_json(
            "POST",
            &format!("/app/installations/{installation_id}/access_tokens"),
            &jwt,
            None,
            "installation token request",
        )?;
        {
            let mut cache = self.token_cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.len() >= MAX_CACHED_INSTALLATIONS {
                cache.retain(|_, (_, ts)| {
                    now.saturating_duration_since(*ts) < INSTALL_TOKEN_CACHE_TTL
                });
                if cache.len() >= MAX_CACHED_INSTALLATIONS {
                    cache.clear();
                }
            }
            cache.insert(installation_id, (resp.token.clone(), now));
        }
        Ok(resp.token)
    }

    fn repo_path(owner: &str, repo: &str) -> Result<String, String> {
        crate::webhook::validate_repo_segment("owner", owner)?;
        crate::webhook::validate_repo_segment("repo", repo)?;
        Ok(format!("/repos/{owner}/{repo}"))
    }

    /// Resolve `(pr_number, base_sha)` for a commit when a `check_suite` or `check_run` rerequest
    /// omits `pull_requests` (e.g., fork PRs). Returns `None` if no matching open PR exists,
    /// and fails closed if multiple open PRs disagree on `base_sha`.
    pub fn resolve_pr_for_commit(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        head_sha: &str,
    ) -> Result<Option<(u64, String)>, String> {
        let base = Self::repo_path(owner, repo)?;
        if !crate::webhook::is_valid_sha(head_sha)
            || head_sha.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err("invalid commit SHA path segment".to_string());
        }
        let prs: Vec<crate::webhook::AssociatedPr> = self.call_json(
            "GET",
            &format!("{base}/commits/{head_sha}/pulls"),
            token,
            None,
            "resolve_pr_for_commit",
        )?;
        Ok(crate::webhook::select_unambiguous_pr(prs, head_sha)?.map(|p| (p.number, p.base.sha)))
    }

    /// Create an `in_progress` Check Run named `git-bolt` on `head_sha`.
    pub fn create_check_run(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        head_sha: &str,
    ) -> Result<u64, String> {
        let base = Self::repo_path(owner, repo)?;
        if !crate::webhook::is_valid_sha(head_sha)
            || head_sha.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err("invalid commit SHA path segment".to_string());
        }
        let payload = json!({
            "name": CHECK_RUN_NAME,
            "head_sha": head_sha,
            "status": "in_progress",
            "output": {
                "title": "Verifying git-bolt BLAKE3 commitments...",
                "summary": "Fetching pull request commits and verifying BLAKE3 commitment chains."
            }
        });
        let resp: CheckRunResp = self.call_json(
            "POST",
            &format!("{base}/check-runs"),
            token,
            Some(payload),
            "create_check_run",
        )?;
        Ok(resp.id)
    }

    /// Complete a Check Run with `conclusion`, `title`, and Markdown `summary`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_check_run(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        check_run_id: u64,
        conclusion: CheckConclusion,
        title: &str,
        summary: &str,
    ) -> Result<(), String> {
        let base = Self::repo_path(owner, repo)?;
        let payload = json!({
            "status": "completed",
            "conclusion": conclusion.as_api_str(),
            "output": { "title": title, "summary": summary }
        });
        self.send_request(
            "PATCH",
            &format!("{base}/check-runs/{check_run_id}"),
            token,
            Some(payload),
            "complete_check_run",
        )?;
        Ok(())
    }

    /// Query a GitHub user's repository collaborator permission (`admin`, `maintain`, `write`,
    /// `triage`, `read`, or `none`).
    pub fn get_collaborator_permission(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        username: &str,
    ) -> Result<String, String> {
        let base = Self::repo_path(owner, repo)?;
        if !crate::webhook::is_valid_github_login(username) {
            return Err("invalid username path segment".to_string());
        }
        let resp: PermissionResp = self.call_json(
            "GET",
            &format!("{base}/collaborators/{username}/permission"),
            token,
            None,
            "get_collaborator_permission",
        )?;
        Ok(resp.permission)
    }

    /// Fetch pull request state, draft flag, title, `base.ref`, `base.sha`, and `head.sha`.
    pub fn get_pull_request(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<PullRequestDetails, String> {
        let base = Self::repo_path(owner, repo)?;
        let resp: PullRequestResp = self.call_json(
            "GET",
            &format!("{base}/pulls/{pr_number}"),
            token,
            None,
            "get_pull_request",
        )?;
        if !crate::webhook::is_valid_branch_name(&resp.base.ref_name) {
            return Err(format!(
                "invalid pull request base.ref: {}",
                sanitize_preview(&resp.base.ref_name, 128)
            ));
        }
        if !crate::webhook::is_valid_sha(&resp.base.sha)
            || !crate::webhook::is_valid_sha(&resp.head.sha)
        {
            return Err("pull request response contained invalid base or head SHA".to_string());
        }
        Ok(PullRequestDetails {
            number: resp.number,
            state: PrState::from_api(&resp.state),
            draft: resp.draft,
            mergeable: resp.mergeable,
            mergeable_state: Mergeability::from_api(resp.mergeable_state.as_deref()),
            title: resp.title,
            base_ref: resp.base.ref_name,
            base_sha: resp.base.sha.to_ascii_lowercase(),
            head_sha: resp.head.sha.to_ascii_lowercase(),
        })
    }

    /// Post a Markdown comment on a pull request / issue thread.
    pub fn post_issue_comment(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        pr_number: u64,
        body: &str,
    ) -> Result<(), String> {
        let base = Self::repo_path(owner, repo)?;
        let payload = json!({ "body": body });
        self.send_request(
            "POST",
            &format!("{base}/issues/{pr_number}/comments"),
            token,
            Some(payload),
            "post_issue_comment",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::crypto::{decode_base64_standard, decode_rsa_private_key_pem};
    use super::http::{MAX_CHUNK_LINE_BYTES, parse_api_base, read_http_response};
    use super::*;
    use aws_lc_rs::rsa::KeyPair as RsaKeyPair;
    use std::io::Cursor;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "1111111111111111111111111111111111111111";

    #[test]
    fn parses_https_and_http_api_bases_and_rejects_malformed() {
        let gh = parse_api_base("https://api.github.com").unwrap();
        assert!(gh.https);
        assert_eq!(gh.host, "api.github.com");
        assert_eq!(gh.host_header, "api.github.com");
        assert_eq!(gh.port, 443);
        assert_eq!(gh.base_path, "");

        let ghe = parse_api_base("https://ghe.example.com:8443/api/v3/").unwrap();
        assert!(ghe.https);
        assert_eq!(ghe.host, "ghe.example.com");
        assert_eq!(ghe.host_header, "ghe.example.com:8443");
        assert_eq!(ghe.port, 8443);
        assert_eq!(ghe.base_path, "/api/v3");

        let v6 = parse_api_base("http://[::1]:8080/prefix").unwrap();
        assert!(!v6.https);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.host_header, "[::1]:8080");
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.base_path, "/prefix");

        // Cleartext HTTP is rejected for non-loopback hosts.
        assert!(parse_api_base("http://api.github.com").is_err());
        assert!(parse_api_base("http://192.0.2.1:8080").is_err());
        assert!(parse_api_base("https://[not-ipv6]:443").is_err());
        assert!(parse_api_base("https://api.github.com:+443").is_err());
        assert!(parse_api_base("ftp://api.github.com").is_err());
        assert!(parse_api_base("https://").is_err());
        assert!(parse_api_base("https://user@api.github.com").is_err());
        assert!(parse_api_base("https://api.github.com:0").is_err());
        assert!(parse_api_base("https://api.github.com\r\nX-Injected: 1").is_err());
        assert!(parse_api_base("https://api.github.com/api?foo=bar").is_err());
        assert!(parse_api_base("https://api.github.com/api/../v3").is_err());
    }

    #[test]
    fn reads_content_length_chunked_trailers_and_rejects_malformed() {
        let raw_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"id\":1234}";
        let resp = read_http_response(Cursor::new(&raw_cl[..])).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, br#"{"id":1234}"#);

        // Chunked response with 1xx interim, chunk extension, and trailer headers.
        let raw_chunked = b"HTTP/1.1 100 Continue\r\n\r\n\
            HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n\
            4;ext=1\r\n{\"ok\r\n7\r\n\":true}\r\n0\r\nX-Trailer: value\r\n\r\n";
        let resp = read_http_response(Cursor::new(&raw_chunked[..])).unwrap();
        assert_eq!(resp.status, 201);
        assert_eq!(resp.body, br#"{"ok":true}"#);

        // Oversized chunk-size line (via chunk extension) hits the line cap, not hex-digit cap.
        let mut oversized_chunk =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;".to_vec();
        oversized_chunk.extend(std::iter::repeat_n(b'a', MAX_CHUNK_LINE_BYTES + 16));
        oversized_chunk.extend_from_slice(b"\r\n");
        let err = read_http_response(Cursor::new(oversized_chunk)).unwrap_err();
        assert!(err.contains("exceeds"), "unexpected error: {err}");

        // Reject '+'-prefixed Content-Length, whitespace before colon, and bad TE ordering.
        let err = read_http_response(Cursor::new(
            &b"HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\n1234"[..],
        ))
        .unwrap_err();
        assert!(err.contains("Content-Length"), "unexpected error: {err}");

        let err = read_http_response(Cursor::new(
            &b"HTTP/1.1 200 OK\r\nContent-Length : 4\r\n\r\n1234"[..],
        ))
        .unwrap_err();
        assert!(err.contains("header name"), "unexpected error: {err}");

        let err = read_http_response(Cursor::new(
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n"[..],
        ))
        .unwrap_err();
        assert!(err.contains("Transfer-Encoding"), "unexpected error: {err}");

        let err = read_http_response(Cursor::new(
            &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n12345"[..],
        ))
        .unwrap_err();
        assert!(err.contains("conflicting"), "unexpected error: {err}");

        let err = read_http_response(Cursor::new(
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
                [..],
        ))
        .unwrap_err();
        assert!(
            err.contains("both Transfer-Encoding and Content-Length"),
            "unexpected error: {err}"
        );

        let err = read_http_response(Cursor::new(
            &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nab"[..],
        ))
        .unwrap_err();
        assert!(err.contains("Content-Encoding"), "unexpected error: {err}");

        let err = read_http_response(Cursor::new(
            &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"[..],
        ))
        .unwrap_err();
        assert!(
            err.contains("response body failed"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn round_trips_get_post_patch_and_rejects_injection_against_local_http_server() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let expected_pr_url = format!("/repos/org/demo/commits/{SHA_A}/pulls");

        let handle = thread::spawn(move || {
            // 1. GET resolve_pr_for_commit
            let req = server.recv().unwrap();
            assert_eq!(req.method().as_str(), "GET");
            assert_eq!(req.url(), expected_pr_url);
            let auth = req
                .headers()
                .iter()
                .find(|h| h.field.equiv("Authorization"))
                .unwrap();
            assert_eq!(auth.value.as_str(), "Bearer tok-1");
            req.respond(tiny_http::Response::from_string(format!(
                r#"[{{"number":9,"base":{{"sha":"{SHA_B}"}}}}]"#
            )))
            .unwrap();

            // 2. POST create_check_run
            let mut req = server.recv().unwrap();
            assert_eq!(req.method().as_str(), "POST");
            assert_eq!(req.url(), "/repos/org/demo/check-runs");
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["name"], CHECK_RUN_NAME);
            assert_eq!(parsed["status"], "in_progress");
            req.respond(tiny_http::Response::from_string(r#"{"id":777}"#).with_status_code(201))
                .unwrap();

            // 3. PATCH complete_check_run
            let mut req = server.recv().unwrap();
            assert_eq!(req.method().as_str(), "PATCH");
            assert_eq!(req.url(), "/repos/org/demo/check-runs/777");
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["conclusion"], "success");
            req.respond(tiny_http::Response::from_string(r#"{"id":777}"#))
                .unwrap();

            // 4. Non-2xx error response
            let req = server.recv().unwrap();
            req.respond(
                tiny_http::Response::from_string(r#"{"message":"Not Found"}"#)
                    .with_status_code(404),
            )
            .unwrap();
        });

        let cfg = GitHubAppConfig::new(1, Vec::new(), format!("http://{addr}"));
        let pr = cfg
            .resolve_pr_for_commit("tok-1", "org", "demo", SHA_A)
            .unwrap();
        assert_eq!(pr, Some((9, SHA_B.to_string())));

        let run_id = cfg.create_check_run("tok-1", "org", "demo", SHA_A).unwrap();
        assert_eq!(run_id, 777);

        cfg.complete_check_run(
            "tok-1",
            "org",
            "demo",
            run_id,
            CheckConclusion::Success,
            "ok",
            "all good",
        )
        .unwrap();

        let err = cfg
            .resolve_pr_for_commit("tok-1", "org", "demo", SHA_B)
            .unwrap_err();
        assert!(err.contains("HTTP 404"), "unexpected error: {err}");

        // Reject CRLF header injection, percent-encoded traversal, and bad SHAs before hitting network.
        assert!(
            cfg.resolve_pr_for_commit("tok\r\nX-Evil: 1", "org", "demo", SHA_A)
                .is_err()
        );
        assert!(
            cfg.resolve_pr_for_commit("tok", "../evil", "demo", SHA_A)
                .is_err()
        );
        assert!(
            cfg.resolve_pr_for_commit("tok", "%2e%2e", "demo", SHA_A)
                .is_err()
        );
        assert!(
            cfg.resolve_pr_for_commit("tok", "org", "demo%2fextra", SHA_A)
                .is_err()
        );
        assert!(
            cfg.create_check_run("tok", "org", "demo", "not-a-sha")
                .is_err()
        );

        handle.join().unwrap();
    }

    #[test]
    fn reads_chunked_response_over_tcp_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).unwrap();
                assert!(n > 0, "unexpected EOF reading request headers");
                req_buf.extend_from_slice(&tmp[..n]);
            }
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                  2\r\n[]\r\n0\r\nX-Done: yes\r\n\r\n",
            )
            .unwrap();
        });

        let cfg = GitHubAppConfig::new(1, Vec::new(), format!("http://{addr}"));
        let pr = cfg
            .resolve_pr_for_commit("tok", "org", "demo", SHA_A)
            .unwrap();
        assert_eq!(pr, None);
        handle.join().unwrap();
    }

    #[test]
    fn merge_api_endpoints_and_permission_validation() {
        assert!(can_merge_permission("admin"));
        assert!(can_merge_permission("maintain"));
        assert!(can_merge_permission("write"));
        assert!(!can_merge_permission("triage"));
        assert!(!can_merge_permission("read"));
        assert!(!can_merge_permission("none"));

        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let handle = thread::spawn(move || {
            // 1. GET collaborator permission
            let req = server.recv().unwrap();
            assert_eq!(req.method().as_str(), "GET");
            assert_eq!(req.url(), "/repos/org/demo/collaborators/alice/permission");
            req.respond(tiny_http::Response::from_string(
                r#"{"permission":"maintain"}"#,
            ))
            .unwrap();

            // 2. GET pull request details
            let req = server.recv().unwrap();
            assert_eq!(req.method().as_str(), "GET");
            assert_eq!(req.url(), "/repos/org/demo/pulls/42");
            req.respond(tiny_http::Response::from_string(format!(
                r#"{{"number":42,"state":"open","draft":false,"mergeable":true,"mergeable_state":"clean","title":"Add feature","base":{{"ref":"main","sha":"{SHA_B}"}},"head":{{"ref":"feat","sha":"{SHA_A}"}}}}"#
            )))
            .unwrap();

            // 3. POST issue comment
            let mut req = server.recv().unwrap();
            assert_eq!(req.method().as_str(), "POST");
            assert_eq!(req.url(), "/repos/org/demo/issues/42/comments");
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["body"], "Merged cleanly");
            req.respond(tiny_http::Response::from_string(r#"{"id":1}"#).with_status_code(201))
                .unwrap();

            // 4. GET pull request with invalid base.ref rejected
            let req = server.recv().unwrap();
            req.respond(tiny_http::Response::from_string(format!(
                r#"{{"number":43,"state":"open","draft":false,"mergeable":true,"mergeable_state":"clean","title":"Bad","base":{{"ref":"../escape","sha":"{SHA_B}"}},"head":{{"ref":"feat","sha":"{SHA_A}"}}}}"#
            )))
            .unwrap();
        });

        let cfg = GitHubAppConfig::new(1, Vec::new(), format!("http://{addr}"));
        let perm = cfg
            .get_collaborator_permission("tok-1", "org", "demo", "alice")
            .unwrap();
        assert_eq!(perm, "maintain");

        let pr = cfg.get_pull_request("tok-1", "org", "demo", 42).unwrap();
        assert_eq!(pr.number, 42);
        assert_eq!(pr.state, PrState::Open);
        assert!(!pr.draft);
        assert_eq!(pr.mergeable, Some(true));
        assert_eq!(pr.mergeable_state, Mergeability::Clean);
        assert_eq!(pr.base_ref, "main");
        assert_eq!(pr.base_sha, SHA_B);
        assert_eq!(pr.head_sha, SHA_A);
        validate_pr_mergeable(&pr, Some(SHA_A)).unwrap();
        assert!(validate_pr_mergeable(&pr, Some(SHA_B)).is_err());

        let mut blocked = pr.clone();
        blocked.mergeable_state = Mergeability::Other("blocked".to_string());
        assert!(validate_pr_mergeable(&blocked, None).is_err());
        let mut unknown = pr.clone();
        unknown.mergeable = None;
        unknown.mergeable_state = Mergeability::Unknown;
        assert!(validate_pr_mergeable(&unknown, None).is_err());
        let mut draft = pr.clone();
        draft.draft = true;
        assert!(validate_pr_mergeable(&draft, None).is_err());
        let mut closed = pr.clone();
        closed.state = PrState::Closed;
        assert!(validate_pr_mergeable(&closed, None).is_err());

        cfg.post_issue_comment("tok-1", "org", "demo", 42, "Merged cleanly")
            .unwrap();

        let err = cfg
            .get_pull_request("tok-1", "org", "demo", 43)
            .unwrap_err();
        assert!(err.contains("invalid pull request base.ref"), "{err}");

        // Reject bot logins and traversal usernames before hitting network.
        assert!(
            cfg.get_collaborator_permission("tok", "org", "demo", "dependabot[bot]")
                .is_err()
        );
        assert!(
            cfg.get_collaborator_permission("tok", "org", "demo", "../admin")
                .is_err()
        );

        handle.join().unwrap();
    }

    fn base64_standard_encode(input: &[u8]) -> String {
        base64_encode(input, BASE64_STD, true)
    }

    fn extract_pkcs1_from_pkcs8_rsa(pkcs8: &[u8]) -> &[u8] {
        fn read_tlv(buf: &[u8]) -> (u8, &[u8], &[u8]) {
            let tag = buf[0];
            let (len, hdr) = if buf[1] & 0x80 == 0 {
                (buf[1] as usize, 2)
            } else {
                let n = (buf[1] & 0x7f) as usize;
                let mut len = 0usize;
                for &b in &buf[2..2 + n] {
                    len = (len << 8) | (b as usize);
                }
                (len, 2 + n)
            };
            (tag, &buf[hdr..hdr + len], &buf[hdr + len..])
        }
        let (tag, body, rest) = read_tlv(pkcs8);
        assert_eq!(tag, 0x30);
        assert!(rest.is_empty());
        let (vtag, _ver, body) = read_tlv(body);
        assert_eq!(vtag, 0x02);
        let (atag, _alg, body) = read_tlv(body);
        assert_eq!(atag, 0x30);
        let (otag, octets, rest) = read_tlv(body);
        assert_eq!(otag, 0x04);
        assert!(rest.is_empty());
        octets
    }

    fn base64url_decode_test(s: &str) -> Vec<u8> {
        let mut std_b64: String = s
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                other => other,
            })
            .collect();
        while !std_b64.len().is_multiple_of(4) {
            std_b64.push('=');
        }
        decode_base64_standard(&std_b64).unwrap()
    }

    #[test]
    fn base64_and_base64url_match_rfc4648_vectors_and_reject_malformed() {
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
        assert_eq!(base64url_encode(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url_encode(&[0xfb, 0xff, 0xbf]), "-_-_");

        assert_eq!(decode_base64_standard("Zg==").unwrap(), b"f");
        assert_eq!(decode_base64_standard("Zm8=").unwrap(), b"fo");
        assert_eq!(decode_base64_standard("Zm9v\r\nYmFy\n").unwrap(), b"foobar");
        // Reject empty, bad length, non-canonical unused bits, misplaced '=', bad chars.
        assert!(decode_base64_standard("").is_err());
        assert!(decode_base64_standard("Zg=").is_err());
        assert!(decode_base64_standard("Zh==").is_err()); // non-zero low nibble
        assert!(decode_base64_standard("Zm9=").is_err()); // non-zero low 2 bits
        assert!(decode_base64_standard("Zg==AAAA").is_err());
        assert!(decode_base64_standard("Zm9!").is_err());
    }

    #[test]
    fn mint_jwt_signs_verifiable_rs256_for_pkcs8_and_pkcs1_and_rejects_bad_pem() {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::rsa::KeySize;
        use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

        let kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let pkcs8_der: Pkcs8V1Der<'static> = kp.as_der().unwrap();
        let pkcs1_der = extract_pkcs1_from_pkcs8_rsa(pkcs8_der.as_ref());

        let wrap_pem = |label: &str, der: &[u8]| -> Vec<u8> {
            let b64 = base64_standard_encode(der);
            let mut pem = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(chunk).unwrap());
                pem.push('\n');
            }
            pem.push_str(&format!("-----END {label}-----\n"));
            pem.into_bytes()
        };

        for (label, der) in [
            ("PRIVATE KEY", pkcs8_der.as_ref()),
            ("RSA PRIVATE KEY", pkcs1_der),
        ] {
            let pem = wrap_pem(label, der);
            let cfg = GitHubAppConfig::new(12345, pem, "https://api.github.com".to_string());
            let jwt = cfg.mint_jwt().unwrap();
            let parts: Vec<&str> = jwt.split('.').collect();
            assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated segments");

            let hdr: Value = serde_json::from_slice(&base64url_decode_test(parts[0])).unwrap();
            assert_eq!(hdr["alg"], "RS256");
            assert_eq!(hdr["typ"], "JWT");

            let claims: Value = serde_json::from_slice(&base64url_decode_test(parts[1])).unwrap();
            assert_eq!(claims["iss"], "12345");
            let iat = claims["iat"].as_u64().unwrap();
            let exp = claims["exp"].as_u64().unwrap();
            assert_eq!(exp - iat, 600);

            let sig = base64url_decode_test(parts[2]);
            let signing_input = format!("{}.{}", parts[0], parts[1]);
            let pubkey =
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, kp.public_key().as_ref());
            pubkey
                .verify(signing_input.as_bytes(), &sig)
                .expect("minted JWT RS256 signature must verify");
        }

        // CRLF line endings work identically.
        let crlf_pem: Vec<u8> = String::from_utf8(wrap_pem("RSA PRIVATE KEY", pkcs1_der))
            .unwrap()
            .replace('\n', "\r\n")
            .into_bytes();
        let crlf_cfg = GitHubAppConfig::new(12345, crlf_pem, "https://api.github.com".to_string());
        assert!(crlf_cfg.mint_jwt().is_ok());

        // Malformed PEM rejection checks (must never echo key material into errors).
        assert!(decode_rsa_private_key_pem(b"").is_err());
        assert!(
            decode_rsa_private_key_pem(
                b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
            )
            .is_err()
        );
        assert!(decode_rsa_private_key_pem(b"-----BEGIN PRIVATE KEY-----\nAAAA\n").is_err());
        assert!(
            decode_rsa_private_key_pem(
                b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"
            )
            .is_err()
        );
        // Encrypted legacy PEM headers fail closed.
        assert!(
            decode_rsa_private_key_pem(
                b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
            )
            .is_err()
        );
        // Literal `\n`-escaped single-line secret must never leak into the error string.
        let escaped_secret =
            b"-----BEGIN RSA PRIVATE KEY-----\\nSECRET_KEY_MATERIAL_DO_NOT_LEAK\\n-----END RSA PRIVATE KEY-----";
        let leak_err = decode_rsa_private_key_pem(escaped_secret).unwrap_err();
        assert!(
            !leak_err.contains("SECRET_KEY_MATERIAL"),
            "error leaked secret: {leak_err}"
        );
        let mut with_trailing = wrap_pem("PRIVATE KEY", pkcs8_der.as_ref());
        with_trailing.extend_from_slice(b"extra-garbage\n");
        assert!(decode_rsa_private_key_pem(&with_trailing).is_err());
    }
}
