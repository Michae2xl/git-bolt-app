//! PR commit-range verification backed directly by `git_bolt::chain`.

use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{CommitmentStatus, VerifySession, inspect_commit_chain_in_session_oid};
use git_bolt::git::{GitOid, GitRepo};
use git_bolt::hex::to_hex;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const GIT_TIMEOUT: Duration = Duration::from_secs(120);

/// Verification outcome for a single commit in a pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitCheck {
    pub sha1: String,
    pub blake3_id: Option<String>,
    pub status: CommitmentStatus,
}

impl CommitCheck {
    pub fn is_verified(&self) -> bool {
        self.status == CommitmentStatus::Verified && self.blake3_id.is_some()
    }
}

// Leave room for the remediation text and an omission notice.
const MAX_SUMMARY_BYTES: usize = 60 * 1024;
const TABLE_BUDGET: usize = MAX_SUMMARY_BYTES - 1024;

fn table_detail(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if out.len() >= 768 {
            out.push('…');
            break;
        }
        match ch {
            '|' => out.push_str("&#124;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Aggregated verification result for all commits in a pull request.
#[derive(Debug, Clone)]
pub struct PrVerification {
    pub commits: Vec<CommitCheck>,
}

impl PrVerification {
    pub fn all_verified(&self) -> bool {
        !self.commits.is_empty() && self.commits.iter().all(CommitCheck::is_verified)
    }

    pub fn failed_commits(&self) -> Vec<&CommitCheck> {
        self.commits.iter().filter(|c| !c.is_verified()).collect()
    }

    pub fn failed_count(&self) -> usize {
        self.commits.iter().filter(|c| !c.is_verified()).count()
    }

    fn check_table<'a>(commits: impl Iterator<Item = &'a CommitCheck>) -> (String, usize, usize) {
        let mut shown = 0;
        let mut failures = 0;
        let mut md = String::new();
        md.push_str("| Commit | Status | BLAKE3 ID / Reason |\n");
        md.push_str("|---|---|---|\n");
        for c in commits {
            let before = md.len();
            let short = &c.sha1[..c.sha1.len().min(12)];
            match &c.status {
                CommitmentStatus::Verified => {
                    let b3 = c.blake3_id.as_deref().unwrap_or("-");
                    md.push_str(&format!("| `{short}` | Verified | `{b3}` |\n"));
                }
                CommitmentStatus::Absent => {
                    md.push_str(&format!(
                        "| `{short}` | **Missing** | No `bolt-tree`/`bolt-parent` headers |\n"
                    ));
                }
                CommitmentStatus::Stale => {
                    md.push_str(&format!(
                        "| `{short}` | **Stale** | Stale `bolt-*` headers |\n"
                    ));
                }
                CommitmentStatus::Unsupported { algorithms } => {
                    md.push_str(&format!(
                        "| `{short}` | **Unsupported** | Unknown algorithms: {} |\n",
                        table_detail(&algorithms.join(", "))
                    ));
                }
                CommitmentStatus::Malformed { message } => {
                    let message = table_detail(message);
                    md.push_str(&format!("| `{short}` | **Malformed** | {message} |\n"));
                }
                CommitmentStatus::DigestMismatch { message } => {
                    let message = table_detail(message);
                    md.push_str(&format!(
                        "| `{short}` | **Digest mismatch** | {message} |\n"
                    ));
                }
            }

            if md.len() > TABLE_BUDGET {
                md.truncate(before);
                break;
            }

            shown += 1;
            failures += usize::from(!c.is_verified());
        }
        (md, shown, failures)
    }

    /// Render a concise GitHub Check Run `(title, summary_markdown)` pair.
    pub fn to_check_output(&self) -> (String, String) {
        let total = self.commits.len();
        let failed_count = self.failed_count();
        let title = if failed_count == 0 && total > 0 {
            format!("All {total} commit(s) carry valid git-bolt BLAKE3 commitments")
        } else if total == 0 {
            "No commits found in pull request range".to_string()
        } else {
            format!("{failed_count} of {total} commit(s) failed strict git-bolt verification")
        };

        let (mut md, shown, _) = Self::check_table(self.commits.iter());
        if shown < total {
            // Keep ordinary results in commit order. On overflow, show failures
            // requiring investigation before missing headers and successful rows.
            let priority = self
                .commits
                .iter()
                .filter(|c| !c.is_verified() && c.status != CommitmentStatus::Absent)
                .chain(
                    self.commits
                        .iter()
                        .filter(|c| c.status == CommitmentStatus::Absent),
                )
                .chain(self.commits.iter().filter(|c| c.is_verified()));
            let (table, shown, failures) = Self::check_table(priority);
            md = table;
            md.push_str(&format!(
                "\nShowing {shown} of {total} commits, failures first ({} failures omitted). All {total} were checked.\n",
                failed_count - failures,
            ));
        }

        if failed_count > 0 {
            let only_missing = self
                .commits
                .iter()
                .all(|c| c.is_verified() || c.status == CommitmentStatus::Absent);
            if only_missing {
                md.push_str(
                    "\n### How to fix missing headers\n\n\
                     Check `git bolt --version` and your existing hooks. To stamp future commits \
                     in this repository, use the command for your installed CLI on Git 2.56+.\n\n\
                     - **2.x** `git bolt enable --local --stamp-commits`\n\
                     - **1.x** `git bolt enable --local`\n\n\
                     On 2.x, `--local` alone enables verification without stamping. \
                     Stamping changes commit IDs and can prompt you to sign again.\n\n\
                     Existing PR commits still need valid headers. Coordinate with the maintainer \
                     before rewriting shared history.\n",
                );
            } else {
                md.push_str(
                    "\n### Review required\n\n\
                     Investigate the reported failures with a maintainer before changing any commits. \
                     Compare the affected commits with a verified copy of the repository.\n",
                );
            }
        }
        (title, md)
    }
}

/// Enumerate commits in `base_sha..head_sha` and strictly verify every single commit's BLAKE3
/// commitment chain using a shared `VerifySession`. Fails closed if `base_sha` is empty or invalid.
pub fn verify_pr_commits(
    repo_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<PrVerification, String> {
    if !crate::webhook::is_valid_sha(base_sha) || !crate::webhook::is_valid_sha(head_sha) {
        return Err("base_sha and head_sha must be valid 40- or 64-hex Git OIDs".to_string());
    }
    let range = format!("{base_sha}..{head_sha}");
    let rev_list = run_git_capture(
        Some(repo_dir),
        &["rev-list", "--reverse", &range, "--"],
        None,
    )?;
    let mut repo = GitRepo::open(Some(repo_dir)).map_err(|e| format!("open repo: {e}"))?;
    let ctx = ContextKeys::default();
    let mut session = VerifySession::new(false);
    let mut commits = Vec::new();

    for sha_str in rev_list.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let oid = GitOid::from_hex(sha_str, repo.object_format)
            .map_err(|e| format!("invalid commit OID {sha_str}: {e}"))?;
        let report =
            inspect_commit_chain_in_session_oid(&mut repo, &ctx, &oid, None, true, &mut session)
                .map_err(|e| format!("object store read error at {sha_str}: {e:?}"))?;
        let blake3_id = report.digest.map(|d| to_hex(&d));
        commits.push(CommitCheck {
            sha1: sha_str.to_owned(),
            blake3_id,
            status: report.status,
        });
    }

    Ok(PrVerification { commits })
}

/// Initialize a bare repository at `bare_dir` and fetch `refspecs` from `remote` using
/// optional token auth via `GIT_CONFIG_*` environment variables (never argv/disk).
pub(crate) fn init_and_fetch_bare(
    bare_dir: &Path,
    remote: &str,
    token: Option<&str>,
    sha256: bool,
    refspecs: &[&str],
) -> Result<(), String> {
    let bare_s = bare_dir.to_string_lossy();
    let mut init_args = vec!["init", "--bare", "--quiet"];
    if sha256 {
        init_args.push("--object-format=sha256");
    }
    init_args.push(&bare_s);
    let _ = run_git_capture(None, &init_args, None)?;

    let mut fetch_args = Vec::with_capacity(5 + refspecs.len());
    fetch_args.extend(["fetch", "--no-tags", "--quiet", "--", remote]);
    fetch_args.extend_from_slice(refspecs);
    let _ = run_git_capture(Some(bare_dir), &fetch_args, token)?;
    Ok(())
}

/// Fetch a GitHub repository into a fresh temporary bare repo using `GIT_CONFIG_*` environment
/// variables (zero shell invocation, cleared global/system git config, token never in argv/disk).
pub fn fetch_pr_into_bare_repo(
    bare_dir: &Path,
    clone_url: &str,
    install_token: &str,
    pr_number: Option<u64>,
    base_sha: &str,
    head_sha: &str,
) -> Result<(), String> {
    if !crate::webhook::is_valid_github_clone_url(clone_url) {
        return Err(format!("rejected non-GitHub clone_url: {clone_url}"));
    }
    if !crate::webhook::is_valid_sha(base_sha) || !crate::webhook::is_valid_sha(head_sha) {
        return Err("invalid base_sha or head_sha".to_string());
    }
    let head_refspec = match pr_number {
        Some(num) => format!("+refs/pull/{num}/head:refs/heads/pr-head"),
        None => format!("+{head_sha}:refs/heads/pr-head"),
    };
    let base_refspec = format!("+{base_sha}:refs/heads/pr-base");
    init_and_fetch_bare(
        bare_dir,
        clone_url,
        Some(install_token),
        head_sha.len() == 64,
        &[&head_refspec, &base_refspec],
    )
}

pub(crate) fn run_git_capture(
    dir: Option<&Path>,
    args: &[&str],
    token: Option<&str>,
) -> Result<String, String> {
    run_git_capture_with_env(dir, args, token, &[])
}

pub(crate) fn run_git_capture_with_env(
    dir: Option<&Path>,
    args: &[&str],
    token: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Result<String, String> {
    let out = run_git_output_with_env(dir, args, token, extra_env)?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed ({}): {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(crate) fn run_git_output_with_env(
    dir: Option<&Path>,
    args: &[&str],
    token: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Result<std::process::Output, String> {
    let mut cmd = Command::new("git");
    if let Some(d) = dir {
        cmd.arg("-C").arg(d);
    }
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_CONFIG_SYSTEM", "/dev/null");
    cmd.env("GIT_CONFIG_KEY_0", "credential.helper");
    cmd.env("GIT_CONFIG_VALUE_0", "");
    if let Some(tok) = token {
        let basic = crate::github::base64_encode(
            format!("x-access-token:{tok}").as_bytes(),
            crate::github::BASE64_STD,
            true,
        );
        cmd.env("GIT_CONFIG_COUNT", "2");
        cmd.env("GIT_CONFIG_KEY_1", "http.https://github.com/.extraheader");
        cmd.env(
            "GIT_CONFIG_VALUE_1",
            format!("AUTHORIZATION: basic {basic}"),
        );
    } else {
        cmd.env("GIT_CONFIG_COUNT", "1");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn git: {e}"))?;
    collect_git_output(child, args, GIT_TIMEOUT)
}

type PipeReader = thread::JoinHandle<std::io::Result<Vec<u8>>>;

fn drain(mut pipe: impl std::io::Read + Send + 'static) -> std::io::Result<PipeReader> {
    thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes)?;
        Ok(bytes)
    })
}

fn collect_git_output(
    mut child: std::process::Child,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    // A full pipe can block Git before it exits. Drain both streams concurrently
    // while retaining the ability to kill and reap Git on timeout.
    let deadline = Instant::now() + timeout;
    let result = (|| {
        let stdout = drain(child.stdout.take().expect("piped stdout"))
            .map_err(|e| format!("start git stdout reader: {e}"))?;
        let stderr = drain(child.stderr.take().expect("piped stderr"))
            .map_err(|e| format!("start git stderr reader: {e}"))?;
        loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| format!("wait on git failed: {e}"))?
                && stdout.is_finished()
                && stderr.is_finished()
            {
                let collect = |reader: PipeReader| {
                    reader
                        .join()
                        .map_err(|_| "git output reader panicked".to_string())?
                        .map_err(|e| format!("collect git output failed: {e}"))
                };
                return Ok(std::process::Output {
                    status,
                    stdout: collect(stdout)?,
                    stderr: collect(stderr)?,
                });
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "git {args:?} timed out after {}s",
                    timeout.as_secs()
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod output_tests {
    use super::*;
    use crate::tempdir::TempDir;

    #[test]
    fn git_output_larger_than_a_pipe_is_captured_in_full() {
        let temp = TempDir::with_prefix("git-bolt-large-output-").unwrap();
        let value = "a".repeat(2 * 1024 * 1024);
        std::fs::write(
            temp.path().join("large.cfg"),
            format!("[test]\nvalue = {value}\n"),
        )
        .unwrap();
        let out = run_git_capture(
            Some(temp.path()),
            &["config", "--file", "large.cfg", "--get", "test.value"],
            None,
        )
        .unwrap();
        assert_eq!(out.len(), value.len() + 1);
        assert_eq!(out.strip_suffix('\n'), Some(value.as_str()));
    }

    #[cfg(unix)]
    #[test]
    fn stderr_and_nonzero_exit_are_preserved() {
        let child = Command::new("sh")
            .args([
                "-c",
                "printf '\\377'; head -c 1048576 /dev/zero >&2; exit 7",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = collect_git_output(child, &["test"], Duration::from_secs(10)).unwrap();
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stdout, [0xff]);
        assert_eq!(out.stderr.len(), 1024 * 1024);
    }

    #[cfg(unix)]
    #[test]
    fn deadline_still_stops_a_stalled_process() {
        let child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let err = collect_git_output(child, &["test"], Duration::from_secs(1)).unwrap_err();
        assert!(err.contains("timed out after 1s"));
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
