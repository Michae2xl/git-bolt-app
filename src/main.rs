//! HTTP webhook server for `git-bolt-app`.
//!
//! Required environment variables:
//! - `GITHUB_APP_ID`: numeric GitHub App ID
//! - `GITHUB_PRIVATE_KEY_PATH` (or `GITHUB_PRIVATE_KEY_PEM`): RSA private key PEM
//! - `GITHUB_WEBHOOK_SECRET`: webhook secret for `X-Hub-Signature-256`
//!
//! Optional environment variables:
//! - `BIND_ADDR` (default: `0.0.0.0:8080`)
//! - `GITHUB_API_BASE` (default: `https://api.github.com`)
//! - `ENABLE_MERGE_STAMPING` (`1` or `true` to enable opt-in `/bolt-merge` merge-time stamping; default off)

#![forbid(unsafe_code)]

use git_bolt_app::github::{
    CheckConclusion, GitHubAppConfig, can_merge_permission, validate_pr_mergeable,
};
use git_bolt_app::merge::{MergeRequest, execute_github_merge, sanitize_comment_error};
use git_bolt_app::verify::{fetch_pr_into_bare_repo, verify_pr_commits};
use git_bolt_app::webhook::{
    CheckTarget, MergeCommand, WebhookJob, parse_webhook_job, verify_signature,
};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Read;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server, StatusCode};

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const WORKER_COUNT: usize = 4;
const MAX_QUEUE_LEN: usize = 64;
const DELIVERY_TTL: Duration = Duration::from_secs(600);
const MAX_DELIVERY_CACHE: usize = 10_000;

#[derive(Default)]
struct DeliveryCache {
    seen: HashMap<String, Instant>,
}

impl DeliveryCache {
    /// Returns `true` if `delivery_id` was recorded within `DELIVERY_TTL`.
    fn is_seen(&self, delivery_id: &str) -> bool {
        let now = Instant::now();
        self.seen
            .get(delivery_id)
            .is_some_and(|ts| now.saturating_duration_since(*ts) < DELIVERY_TTL)
    }

    /// Record `delivery_id` after the delivery has been accepted or handled cleanly.
    fn record(&mut self, delivery_id: &str) {
        let now = Instant::now();
        if self.seen.len() >= MAX_DELIVERY_CACHE {
            self.seen
                .retain(|_, ts| now.saturating_duration_since(*ts) < DELIVERY_TTL);
            if self.seen.len() >= MAX_DELIVERY_CACHE {
                self.seen.clear();
            }
        }
        self.seen.insert(delivery_id.to_owned(), now);
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("git-bolt-app: fatal: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn parse_non_empty_webhook_secret(raw: String) -> Result<Vec<u8>, String> {
    if raw.trim().is_empty() {
        return Err("GITHUB_WEBHOOK_SECRET must be non-empty".into());
    }
    Ok(raw.into_bytes())
}

fn run() -> Result<(), String> {
    let app_id: u64 = env::var("GITHUB_APP_ID")
        .map_err(|_| "GITHUB_APP_ID is required")?
        .parse()
        .map_err(|e| format!("GITHUB_APP_ID must be a u64: {e}"))?;

    let private_key_pem = if let Ok(path) = env::var("GITHUB_PRIVATE_KEY_PATH") {
        fs::read(&path)
            .map_err(|e| format!("failed to read GITHUB_PRIVATE_KEY_PATH ({path}): {e}"))?
    } else if let Ok(pem) = env::var("GITHUB_PRIVATE_KEY_PEM") {
        pem.into_bytes()
    } else {
        return Err("GITHUB_PRIVATE_KEY_PATH or GITHUB_PRIVATE_KEY_PEM is required".into());
    };

    let webhook_secret = parse_non_empty_webhook_secret(
        env::var("GITHUB_WEBHOOK_SECRET").map_err(|_| "GITHUB_WEBHOOK_SECRET is required")?,
    )?;

    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let api_base =
        env::var("GITHUB_API_BASE").unwrap_or_else(|_| "https://api.github.com".to_string());
    let merge_stamping_enabled = env::var("ENABLE_MERGE_STAMPING")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));

    let cfg = Arc::new(GitHubAppConfig::new(app_id, private_key_pem, api_base));
    let (tx, rx) = mpsc::sync_channel::<WebhookJob>(MAX_QUEUE_LEN);
    let rx = Arc::new(Mutex::new(rx));
    let mut deliveries = DeliveryCache::default();

    for _ in 0..WORKER_COUNT {
        let cfg_w = Arc::clone(&cfg);
        let rx_w = Arc::clone(&rx);
        thread::spawn(move || {
            loop {
                let Ok(job) = rx_w.lock().unwrap_or_else(|e| e.into_inner()).recv() else {
                    break;
                };
                match job {
                    WebhookJob::Check(target) => {
                        if let Err(e) = process_target(&cfg_w, &target) {
                            eprintln!(
                                "git-bolt-app: error processing check {}/{}@{}: {e}",
                                target.owner, target.repo, target.head_sha
                            );
                        }
                    }
                    WebhookJob::MergeCommand(cmd) => {
                        if let Err(e) = process_merge_command(&cfg_w, &cmd) {
                            eprintln!(
                                "git-bolt-app: error processing merge {}/{}#{}: {e}",
                                cmd.owner, cmd.repo, cmd.pr_number
                            );
                        }
                    }
                }
            }
        });
    }

    let server = Server::http(&bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    eprintln!(
        "git-bolt-app listening on {bind_addr} (app_id={app_id}, workers={WORKER_COUNT}, merge_stamping={merge_stamping_enabled})"
    );

    for mut req in server.incoming_requests() {
        let (code, body) = handle_http_request(
            &mut req,
            &webhook_secret,
            merge_stamping_enabled,
            &mut deliveries,
            &tx,
        );
        let _ = req.respond(Response::from_string(body).with_status_code(StatusCode(code)));
    }

    Ok(())
}

fn handle_http_request(
    req: &mut tiny_http::Request,
    webhook_secret: &[u8],
    merge_stamping_enabled: bool,
    deliveries: &mut DeliveryCache,
    tx: &mpsc::SyncSender<WebhookJob>,
) -> (u16, String) {
    let method = req.method().clone();
    let url = req.url().to_string();

    if method == Method::Get && url == "/healthz" {
        return (200, "ok\n".into());
    }
    if method != Method::Post || url != "/webhook" {
        return (404, "not found\n".into());
    }
    if let Some(len) = req.body_length()
        && len > MAX_BODY_BYTES
    {
        return (413, "payload too large\n".into());
    }

    let event_name = header_value(req.headers(), "X-GitHub-Event")
        .unwrap_or("")
        .to_owned();
    let sig = header_value(req.headers(), "X-Hub-Signature-256")
        .unwrap_or("")
        .to_owned();
    let delivery_id = header_value(req.headers(), "X-GitHub-Delivery").map(str::to_owned);

    let mut body = Vec::new();
    if req
        .as_reader()
        .take((MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .is_err()
    {
        return (400, "bad body\n".into());
    }
    if body.len() > MAX_BODY_BYTES {
        return (413, "payload too large\n".into());
    }
    if !verify_signature(webhook_secret, &body, &sig) {
        return (401, "invalid signature\n".into());
    }
    dispatch_verified_webhook(
        &event_name,
        &body,
        delivery_id.as_deref(),
        &sig,
        merge_stamping_enabled,
        deliveries,
        tx,
    )
}

fn dispatch_verified_webhook(
    event_name: &str,
    body: &[u8],
    delivery_id: Option<&str>,
    signature: &str,
    merge_stamping_enabled: bool,
    deliveries: &mut DeliveryCache,
    tx: &mpsc::SyncSender<WebhookJob>,
) -> (u16, String) {
    let Some(did) = delivery_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return (400, "missing X-GitHub-Delivery header\n".into());
    };
    let sig_key = format!("sig:{event_name}:{signature}");
    let did_key = format!("did:{did}");
    if deliveries.is_seen(&did_key) || deliveries.is_seen(&sig_key) {
        return (200, "duplicate delivery\n".into());
    }

    match parse_webhook_job(event_name, body) {
        Ok(Some(WebhookJob::MergeCommand(_))) if !merge_stamping_enabled => {
            deliveries.record(&did_key);
            deliveries.record(&sig_key);
            (200, "merge stamping disabled\n".into())
        }
        Ok(Some(job)) => {
            if tx.try_send(job).is_ok() {
                deliveries.record(&did_key);
                deliveries.record(&sig_key);
                (202, "accepted\n".into())
            } else {
                // Do not poison the dedupe cache on 503 so a subsequent redelivery can be accepted.
                (503, "queue full\n".into())
            }
        }
        Ok(None) => {
            deliveries.record(&did_key);
            deliveries.record(&sig_key);
            (200, "ignored\n".into())
        }
        Err(e) => (400, format!("{e}\n")),
    }
}

fn header_value<'a>(headers: &'a [Header], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn process_target(cfg: &GitHubAppConfig, target: &CheckTarget) -> Result<(), String> {
    let token = cfg.installation_token(target.installation_id)?;
    let check_id = cfg.create_check_run(&token, &target.owner, &target.repo, &target.head_sha)?;

    let outcome = (|| -> Result<(CheckConclusion, String, String), String> {
        // Resolve base_sha for check_suite/check_run rerequests (including fork PRs); fail closed if unresolved.
        let (pr_number, base_sha) = match (target.pr_number, target.base_sha.clone()) {
            (pr, Some(base)) => (pr, base),
            (_, None) => match cfg.resolve_pr_for_commit(
                &token,
                &target.owner,
                &target.repo,
                &target.head_sha,
            )? {
                Some((num, base)) => (Some(num), base),
                None => {
                    return Err(
                        "unable to resolve pull request base_sha for rerequest; failing closed to avoid under-verifying commits"
                            .to_string(),
                    );
                }
            },
        };

        let work_dir = git_bolt_app::tempdir::TempDir::with_prefix("git-bolt-app-")
            .map_err(|e| format!("create temp dir: {e}"))?;

        fetch_pr_into_bare_repo(
            work_dir.path(),
            &target.clone_url,
            &token,
            pr_number,
            &base_sha,
            &target.head_sha,
        )?;
        let res = verify_pr_commits(work_dir.path(), &base_sha, &target.head_sha)?;
        let (title, summary) = res.to_check_output();
        let conclusion = if res.all_verified() {
            CheckConclusion::Success
        } else {
            CheckConclusion::Failure
        };
        Ok((conclusion, title, summary))
    })();

    let (conclusion, title, summary, err) = match outcome {
        Ok((conclusion, title, summary)) => (conclusion, title, summary, None),
        Err(e) => (
            CheckConclusion::Failure,
            "git-bolt verification error".to_string(),
            format!("Verification failed:\n\n```\n{e}\n```\n"),
            Some(e),
        ),
    };
    let complete_res = cfg.complete_check_run(
        &token,
        &target.owner,
        &target.repo,
        check_id,
        conclusion,
        &title,
        &summary,
    );
    match err {
        Some(e) => Err(e),
        None => complete_res,
    }
}

fn process_merge_command(cfg: &GitHubAppConfig, cmd: &MergeCommand) -> Result<(), String> {
    let token = cfg.installation_token(cmd.installation_id)?;
    let perm = cfg.get_collaborator_permission(&token, &cmd.owner, &cmd.repo, &cmd.commenter)?;
    if !can_merge_permission(&perm) {
        // Silently refuse unauthorized commenters (no reply comment, avoiding spam amplification).
        return Err(format!(
            "commenter @{} has permission {perm:?}, not authorized to merge",
            cmd.commenter
        ));
    }

    let outcome = (|| -> Result<String, String> {
        let pr = cfg.get_pull_request(&token, &cmd.owner, &cmd.repo, cmd.pr_number)?;
        validate_pr_mergeable(&pr, cmd.expected_head_sha.as_deref())?;

        let work_dir = git_bolt_app::tempdir::TempDir::with_prefix("git-bolt-merge-")
            .map_err(|e| format!("create temp dir: {e}"))?;
        let bot_email = format!("{}+git-bolt-app[bot]@users.noreply.github.com", cfg.app_id);
        let req = MergeRequest {
            pr_number: cmd.pr_number,
            base_ref: &pr.base_ref,
            expected_base_sha: &pr.base_sha,
            expected_head_sha: &pr.head_sha,
            title: &pr.title,
            commenter: &cmd.commenter,
            mode: cmd.mode,
            bot_name: "git-bolt-app[bot]",
            bot_email: &bot_email,
        };
        let res = execute_github_merge(work_dir.path(), &cmd.clone_url, &token, &req, || {
            let live = cfg.get_pull_request(&token, &cmd.owner, &cmd.repo, cmd.pr_number)?;
            validate_pr_mergeable(&live, Some(&pr.head_sha))?;
            if live.base_ref != pr.base_ref || live.base_sha != pr.base_sha {
                return Err(format!(
                    "pull request #{} base changed while preparing merge; re-run `/bolt-merge`",
                    cmd.pr_number
                ));
            }
            Ok(())
        })?;
        Ok(res.to_comment_markdown(&pr.base_ref, &cmd.commenter))
    })();

    match outcome {
        Ok(comment) => {
            cfg.post_issue_comment(&token, &cmd.owner, &cmd.repo, cmd.pr_number, &comment)
        }
        Err(e) => {
            let safe = sanitize_comment_error(&e);
            let msg = format!("`/bolt-merge` refused:\n\n```\n{safe}\n```\n");
            let _ = cfg.post_issue_comment(&token, &cmd.owner, &cmd.repo, cmd.pr_number, &msg);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pr_payload(pr_num: u64) -> Vec<u8> {
        let base = "a".repeat(40);
        let head = "b".repeat(40);
        format!(
            r#"{{
              "action": "opened",
              "installation": {{ "id": 42 }},
              "repository": {{
                "name": "repo",
                "clone_url": "https://github.com/org/repo.git",
                "owner": {{ "login": "org" }}
              }},
              "pull_request": {{
                "number": {pr_num},
                "base": {{ "sha": "{base}" }},
                "head": {{ "sha": "{head}" }}
              }}
            }}"#
        )
        .into_bytes()
    }

    #[test]
    fn empty_or_whitespace_webhook_secret_is_rejected() {
        assert!(parse_non_empty_webhook_secret(String::new()).is_err());
        assert!(parse_non_empty_webhook_secret("   \t\n ".into()).is_err());
        assert_eq!(
            parse_non_empty_webhook_secret("s3cr3t".into()).unwrap(),
            b"s3cr3t"
        );
    }

    #[test]
    fn missing_delivery_header_and_forged_delivery_replay_are_blocked() {
        let (tx, _rx) = mpsc::sync_channel::<WebhookJob>(4);
        let mut deliveries = DeliveryCache::default();
        let body = sample_pr_payload(7);

        // Missing or empty X-GitHub-Delivery must be rejected fail-closed.
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body,
                None,
                "sha256=aaa",
                false,
                &mut deliveries,
                &tx,
            )
            .0,
            400
        );
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body,
                Some("   "),
                "sha256=aaa",
                false,
                &mut deliveries,
                &tx,
            )
            .0,
            400
        );

        // First signed delivery accepted.
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body,
                Some("delivery-real"),
                "sha256=aaa",
                false,
                &mut deliveries,
                &tx,
            ),
            (202, "accepted\n".to_string())
        );

        // Replaying the same captured (body, signature) with a forged fresh X-GitHub-Delivery
        // must still be deduped via the HMAC-bound signature key.
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body,
                Some("delivery-forged-fresh"),
                "sha256=aaa",
                false,
                &mut deliveries,
                &tx,
            ),
            (200, "duplicate delivery\n".to_string())
        );
    }

    #[test]
    fn queue_full_503_does_not_poison_delivery_dedupe_cache() {
        let (tx, rx) = mpsc::sync_channel::<WebhookJob>(1);
        let mut deliveries = DeliveryCache::default();
        let body1 = sample_pr_payload(7);
        let body2 = sample_pr_payload(8);
        let body3 = sample_pr_payload(9);

        // Fill the single queue slot with delivery-1.
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body1,
                Some("delivery-1"),
                "sha256=111",
                false,
                &mut deliveries,
                &tx,
            ),
            (202, "accepted\n".to_string())
        );

        // delivery-2 arrives while queue is full -> 503, must NOT be cached.
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body2,
                Some("delivery-2"),
                "sha256=222",
                false,
                &mut deliveries,
                &tx,
            ),
            (503, "queue full\n".to_string())
        );

        // Drain one item from the queue, then retry delivery-2 -> must succeed with 202.
        assert!(rx.try_recv().is_ok());
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body2,
                Some("delivery-2"),
                "sha256=222",
                false,
                &mut deliveries,
                &tx,
            ),
            (202, "accepted\n".to_string())
        );

        // Now that delivery-2 was accepted, a duplicate replay returns 200 duplicate.
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body2,
                Some("delivery-2"),
                "sha256=222",
                false,
                &mut deliveries,
                &tx,
            ),
            (200, "duplicate delivery\n".to_string())
        );

        // A 400 parse failure must also leave the delivery ID uncached.
        assert!(rx.try_recv().is_ok());
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                b"not json",
                Some("delivery-3"),
                "sha256=bad",
                false,
                &mut deliveries,
                &tx,
            )
            .0,
            400
        );
        assert_eq!(
            dispatch_verified_webhook(
                "pull_request",
                &body3,
                Some("delivery-3"),
                "sha256=333",
                false,
                &mut deliveries,
                &tx,
            ),
            (202, "accepted\n".to_string())
        );
    }
}
