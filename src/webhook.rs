//! GitHub webhook HMAC-SHA256 signature verification and event parsing.

use aws_lc_rs::hmac;
use serde::Deserialize;

/// Verify GitHub's `X-Hub-Signature-256` header (`sha256=<64-lower-hex>`) in constant time.
pub fn verify_signature(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
    let Some(hex_sig) = sig_header.strip_prefix("sha256=") else {
        return false;
    };
    let Some(provided) = decode_hex_32(hex_sig) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, body, &provided).is_ok()
}

/// Compute the `sha256=<hex>` header value for a webhook payload (used in tests).
pub fn sign_payload(secret: &[u8], body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, body);
    format!("sha256={}", git_bolt::hex::to_hex(tag.as_ref()))
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validate that `s` is a strict 40-character (SHA-1) or 64-character (SHA-256) hexadecimal Git OID.
pub fn is_valid_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate a GitHub username/login (`[A-Za-z0-9-]`, non-empty, no leading/trailing `-`).
/// Intentionally rejects `[bot]` logins so bot comments cannot trigger recursive merge loops.
pub fn is_valid_github_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 39
        && !login.starts_with('-')
        && !login.ends_with('-')
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Validate a Git branch name (`refs/heads/<name>`) against Git ref-format rules.
pub fn is_valid_branch_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || name == "@"
    {
        return false;
    }
    if name.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    }) {
        return false;
    }
    for component in name.split('/') {
        if component.is_empty() || component.starts_with('.') || component.ends_with(".lock") {
            return false;
        }
    }
    true
}

/// Validate a single GitHub owner or repository path segment (`[A-Za-z0-9._-]`,
/// non-empty, neither `.` nor `..`).
pub fn validate_repo_segment(label: &str, segment: &str) -> Result<(), String> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid {label} path segment"));
    }
    Ok(())
}

/// Validate that `clone_url` is a safe `https://github.com/<owner>/<repo>[.git]` URL.
pub fn is_valid_github_clone_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://github.com/") else {
        return false;
    };
    let Some((owner, repo_raw)) = rest.split_once('/') else {
        return false;
    };
    if repo_raw.contains('/') {
        return false;
    }
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    validate_repo_segment("owner", owner).is_ok() && validate_repo_segment("repo", repo).is_ok()
}

/// Normalized verification job extracted from a GitHub webhook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckTarget {
    pub installation_id: u64,
    pub owner: String,
    pub repo: String,
    pub clone_url: String,
    pub pr_number: Option<u64>,
    pub base_sha: Option<String>,
    pub head_sha: String,
}

/// Merge mode requested by a `/bolt-merge` pull request comment command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeMode {
    /// Two-parent non-fast-forward merge commit (`git merge --no-ff`).
    Merge,
    /// Single-parent squash commit (`git merge --squash`).
    Squash,
}

impl MergeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
        }
    }
}

/// Normalized merge-time stamping command parsed from an `issue_comment` webhook on a PR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeCommand {
    pub installation_id: u64,
    pub owner: String,
    pub repo: String,
    pub clone_url: String,
    pub pr_number: u64,
    pub commenter: String,
    pub mode: MergeMode,
    /// Optional 40-hex PR head SHA pin (`/bolt-merge [squash] <sha>`) to guard against races.
    pub expected_head_sha: Option<String>,
}

/// Work item dispatched from a verified GitHub webhook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookJob {
    Check(CheckTarget),
    MergeCommand(MergeCommand),
}

#[derive(Deserialize)]
struct InstallationRef {
    id: u64,
}

#[derive(Deserialize)]
struct RepoRef {
    name: String,
    clone_url: String,
    owner: OwnerRef,
}

#[derive(Deserialize)]
struct OwnerRef {
    login: String,
}

#[derive(Deserialize)]
pub(crate) struct CommitRef {
    pub(crate) sha: String,
}

#[derive(Deserialize)]
struct PullRequestRef {
    number: u64,
    base: CommitRef,
    head: CommitRef,
}

#[derive(Deserialize)]
struct PullRequestChanges {
    #[serde(default)]
    base: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct PullRequestEvent {
    action: String,
    #[serde(default)]
    changes: Option<PullRequestChanges>,
    installation: Option<InstallationRef>,
    repository: RepoRef,
    pull_request: PullRequestRef,
}

#[derive(Deserialize)]
pub(crate) struct AssociatedPr {
    pub(crate) number: u64,
    #[serde(default)]
    pub(crate) state: Option<String>,
    pub(crate) base: CommitRef,
    #[serde(default)]
    pub(crate) head: Option<CommitRef>,
}

#[derive(Deserialize)]
struct RerequestObj {
    head_sha: String,
    #[serde(default)]
    pull_requests: Vec<AssociatedPr>,
}

#[derive(Deserialize)]
struct RerequestEvent {
    action: String,
    installation: Option<InstallationRef>,
    repository: RepoRef,
    check_suite: Option<RerequestObj>,
    check_run: Option<RerequestObj>,
}

#[derive(Deserialize)]
struct IssueRef {
    number: u64,
    pull_request: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CommentRef {
    body: String,
    user: OwnerRef,
}

#[derive(Deserialize)]
struct IssueCommentEvent {
    action: String,
    installation: Option<InstallationRef>,
    repository: RepoRef,
    issue: IssueRef,
    comment: CommentRef,
}

/// Parse an optional `/bolt-merge` command from the FIRST non-empty line of a PR comment.
///
/// Supported forms:
/// - `/bolt-merge`
/// - `/bolt-merge merge [<40-hex-head-sha>]`
/// - `/bolt-merge squash [<40-hex-head-sha>]`
/// - `/bolt-merge <40-hex-head-sha>`
///
/// Only the first non-empty line is inspected so quoting `/bolt-merge` inside a discussion
/// paragraph never triggers an accidental merge.
pub fn parse_merge_command_body(body: &str) -> Option<Result<(MergeMode, Option<String>), String>> {
    let first_line = body.lines().map(str::trim).find(|l| !l.is_empty())?;
    let tokens: Vec<&str> = first_line.split_ascii_whitespace().collect();
    if tokens.first().copied() != Some("/bolt-merge") {
        return None;
    }
    let mut rest = &tokens[1..];
    let mode = match rest.first().copied() {
        Some("squash") => {
            rest = &rest[1..];
            MergeMode::Squash
        }
        Some("merge") => {
            rest = &rest[1..];
            MergeMode::Merge
        }
        _ => MergeMode::Merge,
    };
    match rest {
        [] => Some(Ok((mode, None))),
        [sha] if is_valid_sha(sha) => Some(Ok((mode, Some(sha.to_ascii_lowercase())))),
        _ => Some(Err(
            "invalid /bolt-merge command; expected `/bolt-merge [merge|squash] [<40-hex-head-sha>]`"
                .to_string(),
        )),
    }
}

fn validate_repo_installation(
    event_name: &str,
    installation: Option<InstallationRef>,
    repository: &RepoRef,
) -> Result<u64, String> {
    let inst = installation.ok_or_else(|| format!("{event_name} event missing installation.id"))?;
    if !is_valid_github_clone_url(&repository.clone_url) {
        return Err(format!(
            "rejected non-GitHub clone_url: {}",
            repository.clone_url
        ));
    }
    Ok(inst.id)
}

fn build_target(
    event_name: &str,
    installation: Option<InstallationRef>,
    repository: RepoRef,
    pr_number: Option<u64>,
    base_sha: Option<String>,
    head_sha: String,
) -> Result<CheckTarget, String> {
    let installation_id = validate_repo_installation(event_name, installation, &repository)?;
    if !is_valid_sha(&head_sha) {
        return Err(format!("{event_name} event contains invalid head_sha"));
    }
    if let Some(ref base) = base_sha
        && !is_valid_sha(base)
    {
        return Err(format!("{event_name} event contains invalid base_sha"));
    }
    Ok(CheckTarget {
        installation_id,
        owner: repository.owner.login,
        repo: repository.name,
        clone_url: repository.clone_url,
        pr_number,
        base_sha,
        head_sha,
    })
}

/// Parse a GitHub webhook event into a `WebhookJob` (either a PR verification check or an
/// opt-in `/bolt-merge` pull request command).
pub fn parse_webhook_job(event_name: &str, body: &[u8]) -> Result<Option<WebhookJob>, String> {
    if event_name == "issue_comment" {
        let ev: IssueCommentEvent = serde_json::from_slice(body)
            .map_err(|e| format!("invalid issue_comment payload: {e}"))?;
        if ev.action != "created" || ev.issue.pull_request.is_none() {
            return Ok(None);
        }
        let Some(cmd_res) = parse_merge_command_body(&ev.comment.body) else {
            return Ok(None);
        };
        let (mode, expected_head_sha) = cmd_res?;
        let installation_id =
            validate_repo_installation("issue_comment", ev.installation, &ev.repository)?;
        if !is_valid_github_login(&ev.comment.user.login) {
            return Err("issue_comment event contains invalid or bot commenter login".to_string());
        }
        return Ok(Some(WebhookJob::MergeCommand(MergeCommand {
            installation_id,
            owner: ev.repository.owner.login,
            repo: ev.repository.name,
            clone_url: ev.repository.clone_url,
            pr_number: ev.issue.number,
            commenter: ev.comment.user.login,
            mode,
            expected_head_sha,
        })));
    }
    Ok(parse_event(event_name, body)?.map(WebhookJob::Check))
}

/// Parse a GitHub webhook event into a `CheckTarget` if it requires running `git-bolt` verification.
/// Returns `Ok(None)` for events/actions we intentionally ignore (e.g., `pull_request.closed`, `ping`).
pub fn parse_event(event_name: &str, body: &[u8]) -> Result<Option<CheckTarget>, String> {
    match event_name {
        "ping" => Ok(None),
        "pull_request" => {
            let ev: PullRequestEvent = serde_json::from_slice(body)
                .map_err(|e| format!("invalid pull_request payload: {e}"))?;
            let base_retargeted =
                ev.action == "edited" && ev.changes.as_ref().is_some_and(|c| c.base.is_some());
            if !matches!(ev.action.as_str(), "opened" | "synchronize" | "reopened")
                && !base_retargeted
            {
                return Ok(None);
            }
            Ok(Some(build_target(
                "pull_request",
                ev.installation,
                ev.repository,
                Some(ev.pull_request.number),
                Some(ev.pull_request.base.sha),
                ev.pull_request.head.sha,
            )?))
        }
        "check_suite" | "check_run" => {
            let ev: RerequestEvent = serde_json::from_slice(body)
                .map_err(|e| format!("invalid {event_name} payload: {e}"))?;
            let obj = if event_name == "check_suite" {
                ev.check_suite
            } else {
                ev.check_run
            }
            .ok_or_else(|| {
                format!("invalid {event_name} payload: missing `{event_name}` object")
            })?;
            if ev.action != "rerequested" {
                return Ok(None);
            }
            let pr = select_unambiguous_pr(obj.pull_requests, &obj.head_sha)?;
            Ok(Some(build_target(
                event_name,
                ev.installation,
                ev.repository,
                pr.as_ref().map(|p| p.number),
                pr.map(|p| p.base.sha),
                obj.head_sha,
            )?))
        }
        _ => Ok(None),
    }
}

/// Select a single unambiguous open PR matching `head_sha` from `prs`.
/// Fails closed if multiple matching PRs disagree on `base.sha`, preventing a
/// smaller verified commit range from green-stamping a wider PR on the same head.
pub(crate) fn select_unambiguous_pr(
    prs: Vec<AssociatedPr>,
    head_sha: &str,
) -> Result<Option<AssociatedPr>, String> {
    let mut matching: Vec<AssociatedPr> = prs
        .into_iter()
        .filter(|p| p.state.as_deref().is_none_or(|s| s == "open"))
        .filter(|p| p.head.as_ref().is_none_or(|h| h.sha == head_sha))
        .collect();
    if matching.len() > 1 {
        let first_base = &matching[0].base.sha;
        if matching.iter().any(|p| &p.base.sha != first_base) {
            return Err(format!(
                "ambiguous pull request base_sha for commit {head_sha} across {} open PRs; failing closed",
                matching.len()
            ));
        }
    }
    Ok(matching.drain(..).next())
}

#[cfg(test)]
mod tests {
    use super::{parse_event, sign_payload, verify_signature};

    #[test]
    fn pull_request_edited_base_retarget_triggers_verification() {
        let base = "a".repeat(40);
        let head = "b".repeat(40);
        let retargeted = format!(
            r#"{{
              "action": "edited",
              "changes": {{ "base": {{ "ref": {{ "from": "release" }}, "sha": {{ "from": "{}" }} }} }},
              "installation": {{ "id": 42 }},
              "repository": {{
                "name": "repo",
                "clone_url": "https://github.com/org/repo.git",
                "owner": {{ "login": "org" }}
              }},
              "pull_request": {{
                "number": 7,
                "base": {{ "sha": "{base}" }},
                "head": {{ "sha": "{head}" }}
              }}
            }}"#,
            "c".repeat(40)
        );
        let target = parse_event("pull_request", retargeted.as_bytes())
            .expect("retargeted edited event must parse")
            .expect("retargeted edited event must enqueue verification");
        assert_eq!(target.base_sha.as_deref(), Some(base.as_str()));
        assert_eq!(target.head_sha, head);

        // Title/body edits without `changes.base` remain ignored.
        let title_edit = format!(
            r#"{{
              "action": "edited",
              "changes": {{ "title": {{ "from": "old" }} }},
              "installation": {{ "id": 42 }},
              "repository": {{
                "name": "repo",
                "clone_url": "https://github.com/org/repo.git",
                "owner": {{ "login": "org" }}
              }},
              "pull_request": {{
                "number": 7,
                "base": {{ "sha": "{base}" }},
                "head": {{ "sha": "{head}" }}
              }}
            }}"#
        );
        assert!(
            parse_event("pull_request", title_edit.as_bytes())
                .expect("title edit must parse")
                .is_none()
        );
    }

    #[test]
    fn rerequest_with_conflicting_pr_bases_fails_closed() {
        let head = "b".repeat(40);
        let payload = format!(
            r#"{{
              "action": "rerequested",
              "installation": {{ "id": 42 }},
              "repository": {{
                "name": "repo",
                "clone_url": "https://github.com/org/repo.git",
                "owner": {{ "login": "org" }}
              }},
              "check_suite": {{
                "head_sha": "{head}",
                "pull_requests": [
                  {{ "number": 1, "base": {{ "sha": "{}" }} }},
                  {{ "number": 2, "base": {{ "sha": "{}" }} }}
                ]
              }}
            }}"#,
            "a".repeat(40),
            "c".repeat(40)
        );
        let err = parse_event("check_suite", payload.as_bytes())
            .expect_err("conflicting bases must fail closed");
        assert!(err.contains("ambiguous"), "unexpected error: {err}");
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let expected = "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        let got = sign_payload(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(got, expected);
        assert!(verify_signature(
            b"Jefe",
            b"what do ya want for nothing?",
            expected
        ));
        assert!(!verify_signature(
            b"Jefe",
            b"what do ya want for nothing!",
            expected
        ));
        assert!(!verify_signature(
            b"Jefe",
            b"what do ya want for nothing?",
            "sha256=short"
        ));
        assert!(!verify_signature(
            b"Jefe",
            b"what do ya want for nothing?",
            "md5=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        ));
        // Empty secret does not panic.
        let empty_sig = sign_payload(b"", b"payload");
        assert!(verify_signature(b"", b"payload", &empty_sig));
        assert!(!verify_signature(b"", b"other", &empty_sig));
    }
}
