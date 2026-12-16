use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{CommitmentStatus, add_blake3_headers_to_commit, verify_commit_chain};
use git_bolt::git::{GitRepo, ObjKind};
use git_bolt::hex::decode_lower_hex;
use git_bolt_app::merge::{MergeRequest, execute_merge_against_remote, sanitize_comment_error};
use git_bolt_app::tempdir::TempDir;
use git_bolt_app::verify::{CommitCheck, PrVerification, verify_pr_commits};
use git_bolt_app::webhook::{
    MergeMode, WebhookJob, is_valid_branch_name, is_valid_github_clone_url, is_valid_sha,
    parse_event, parse_merge_command_body, parse_webhook_job, sign_payload, verify_signature,
};
use std::fs;
use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_plain(dir: &Path, file: &str, content: &str, msg: &str) -> String {
    fs::write(dir.join(file), content).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn commit_with_bolt(dir: &Path, file: &str, content: &str, msg: &str) -> String {
    let plain_sha = commit_plain(dir, file, content, msg);
    let oid = decode_lower_hex::<20>(&plain_sha).unwrap();
    let mut repo = GitRepo::open(Some(dir)).unwrap();
    let new_oid = add_blake3_headers_to_commit(&mut repo, &oid).unwrap();
    let new_hex = git_bolt::hex::to_hex(&new_oid);
    git(dir, &["reset", "--hard", "-q", &new_hex]);
    new_hex
}

fn init_repo() -> TempDir {
    let tmp = TempDir::new().unwrap();
    git(tmp.path(), &["init", "-q", "-b", "main"]);
    tmp
}

#[test]
fn webhook_hmac_signature_accepts_valid_and_rejects_tampered() {
    let secret = b"super-secret-webhook-key";
    let body = br#"{"action":"opened"}"#;
    let sig = sign_payload(secret, body);
    assert!(verify_signature(secret, body, &sig));
    assert!(!verify_signature(secret, br#"{"action":"closed"}"#, &sig));
    assert!(!verify_signature(b"wrong-secret", body, &sig));
    assert!(!verify_signature(secret, body, "sha1=deadbeef"));
    assert!(!verify_signature(secret, body, ""));
}

#[test]
fn webhook_parses_pull_request_opened_and_ignores_closed() {
    let opened = br#"{
      "action": "opened",
      "installation": {"id": 42},
      "repository": {
        "name": "demo",
        "clone_url": "https://github.com/org/demo.git",
        "owner": {"login": "org"}
      },
      "pull_request": {
        "number": 7,
        "base": {"sha": "1111111111111111111111111111111111111111"},
        "head": {"sha": "2222222222222222222222222222222222222222"}
      }
    }"#;
    let target = parse_event("pull_request", opened)
        .unwrap()
        .expect("opened should produce CheckTarget");
    assert_eq!(target.installation_id, 42);
    assert_eq!(target.owner, "org");
    assert_eq!(target.repo, "demo");
    assert_eq!(target.pr_number, Some(7));

    let closed = br#"{
      "action": "closed",
      "installation": {"id": 42},
      "repository": {
        "name": "demo",
        "clone_url": "https://github.com/org/demo.git",
        "owner": {"login": "org"}
      },
      "pull_request": {
        "number": 7,
        "base": {"sha": "1111111111111111111111111111111111111111"},
        "head": {"sha": "2222222222222222222222222222222222222222"}
      }
    }"#;
    assert_eq!(parse_event("pull_request", closed).unwrap(), None);
    assert_eq!(parse_event("ping", b"{}").unwrap(), None);
}

#[test]
fn pr_with_all_bolt_commits_passes_verification() {
    let tmp = init_repo();
    let base = commit_plain(tmp.path(), "base.txt", "base\n", "base commit");
    let c1 = commit_with_bolt(tmp.path(), "a.txt", "alpha\n", "bolt commit 1");
    let c2 = commit_with_bolt(tmp.path(), "b.txt", "beta\n", "bolt commit 2");

    let res = verify_pr_commits(tmp.path(), &base, &c2).unwrap();
    assert!(
        res.all_verified(),
        "expected all commits verified: {:?}",
        res.commits
    );
    assert_eq!(res.commits.len(), 2);
    assert_eq!(res.commits[0].sha1, c1);
    assert_eq!(res.commits[1].sha1, c2);
    assert!(res.commits[0].blake3_id.is_some());
    assert!(res.commits[1].blake3_id.is_some());
    let (title, summary) = res.to_check_output();
    assert!(title.contains("All 2 commit(s) carry valid git-bolt BLAKE3 commitments"));
    assert!(summary.contains("Verified"));
    assert!(!summary.contains("git bolt enable"));
    assert!(!summary.contains("Review required"));
}

#[test]
fn pr_with_plain_headerless_commit_fails_and_names_offender() {
    let tmp = init_repo();
    let base = commit_plain(tmp.path(), "base.txt", "base\n", "base commit");
    let _c1 = commit_with_bolt(tmp.path(), "a.txt", "alpha\n", "bolt commit 1");
    let c2_plain = commit_plain(tmp.path(), "b.txt", "beta\n", "plain headerless commit");

    let res = verify_pr_commits(tmp.path(), &base, &c2_plain).unwrap();
    assert!(!res.all_verified());
    let failed = res.failed_commits();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].sha1, c2_plain);
    assert_eq!(failed[0].status, CommitmentStatus::Absent);
    let (title, summary) = res.to_check_output();
    assert!(title.contains("1 of 2 commit(s) failed"));
    assert!(summary.contains(&c2_plain[..12]));
    assert!(summary.contains("How to fix missing headers"));
    assert!(summary.contains("**2.x** `git bolt enable --local --stamp-commits`"));
    assert!(summary.contains("**1.x** `git bolt enable --local`"));
    assert!(!summary.contains("git rebase"));
    assert!(!summary.contains("git push"));
}

#[test]
fn pr_with_tampered_bolt_tree_header_fails_with_digest_mismatch() {
    let tmp = init_repo();
    let base = commit_plain(tmp.path(), "base.txt", "base\n", "base commit");
    let good = commit_with_bolt(tmp.path(), "a.txt", "alpha\n", "bolt commit");

    // Read the carrying commit, flip one hex character in `bolt-tree`, write it back.
    let raw = git(tmp.path(), &["cat-file", "commit", &good]);
    let mut tampered = String::new();
    let mut flipped = false;
    for line in raw.lines() {
        if line.starts_with("bolt-links ") || line.starts_with("bolt-tree ") {
            let mut chars: Vec<char> = line.chars().collect();
            let last = chars.len() - 1;
            chars[last] = if chars[last] == '0' { '1' } else { '0' };
            tampered.extend(chars);
            tampered.push('\n');
            flipped = true;
        } else {
            tampered.push_str(line);
            tampered.push('\n');
        }
    }
    assert!(
        flipped,
        "expected bolt-links or bolt-tree header in carrying commit"
    );

    let repo = GitRepo::open(Some(tmp.path())).unwrap();
    let bad_oid = repo
        .hash_object_write(ObjKind::Commit, tampered.as_bytes())
        .unwrap();
    let bad_hex = git_bolt::hex::to_hex(&bad_oid);
    git(tmp.path(), &["reset", "--hard", "-q", &bad_hex]);

    let res = verify_pr_commits(tmp.path(), &base, &bad_hex).unwrap();
    assert!(!res.all_verified());
    assert!(matches!(
        res.commits[0].status,
        CommitmentStatus::DigestMismatch { .. }
    ));
    let (_, summary) = res.to_check_output();
    assert!(summary.contains("Review required"));
    assert!(!summary.contains("git bolt enable"));
    assert!(!summary.contains("git rebase"));
    assert!(!summary.contains("git push"));
}

#[test]
fn missing_headers_do_not_hide_other_verification_failures() {
    for status in [
        CommitmentStatus::Stale,
        CommitmentStatus::Unsupported {
            algorithms: vec!["unknown".into()],
        },
        CommitmentStatus::Malformed {
            message: "incomplete header".into(),
        },
        CommitmentStatus::DigestMismatch {
            message: "tree mismatch".into(),
        },
    ] {
        let res = PrVerification {
            commits: vec![
                CommitCheck {
                    sha1: "a".repeat(40),
                    blake3_id: None,
                    status: CommitmentStatus::Absent,
                },
                CommitCheck {
                    sha1: "b".repeat(40),
                    blake3_id: None,
                    status,
                },
            ],
        };
        let (_, summary) = res.to_check_output();
        assert!(summary.contains("Review required"));
        assert!(!summary.contains("git bolt enable"));
        assert!(!summary.contains("git rebase"));
        assert!(!summary.contains("git push"));
    }
}

#[test]
fn validates_github_clone_urls_and_commit_shas() {
    assert!(is_valid_github_clone_url("https://github.com/org/repo.git"));
    assert!(is_valid_github_clone_url("https://github.com/org/repo"));
    assert!(!is_valid_github_clone_url("file:///etc/passwd"));
    assert!(!is_valid_github_clone_url("ext::sh -c id"));
    assert!(!is_valid_github_clone_url(
        "https://evil.example/org/repo.git"
    ));
    assert!(!is_valid_github_clone_url(
        "https://github.com/org/../other.git"
    ));

    assert!(is_valid_sha("0123456789abcdef0123456789abcdef01234567"));
    assert!(!is_valid_sha("--upload-pack=sh"));
    assert!(!is_valid_sha("short"));

    assert!(is_valid_branch_name("main"));
    assert!(is_valid_branch_name("release/v1.0"));
    assert!(!is_valid_branch_name("-flag"));
    assert!(!is_valid_branch_name("a..b"));
    assert!(!is_valid_branch_name("main.lock"));
    assert!(!is_valid_branch_name("a@{b}"));
    assert!(!is_valid_branch_name("foo bar"));
    assert!(!is_valid_branch_name("/leading"));
    assert!(!is_valid_branch_name("trailing/"));
}

#[test]
fn webhook_parses_bolt_merge_commands_and_ignores_quotes_and_issues() {
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(
        parse_merge_command_body("/bolt-merge\n\nLooks great!"),
        Some(Ok((MergeMode::Merge, None)))
    );
    assert_eq!(
        parse_merge_command_body("  /bolt-merge squash  "),
        Some(Ok((MergeMode::Squash, None)))
    );
    assert_eq!(
        parse_merge_command_body(&format!("/bolt-merge {sha}")),
        Some(Ok((MergeMode::Merge, Some(sha.to_string()))))
    );
    assert_eq!(
        parse_merge_command_body(&format!("/bolt-merge squash {sha}")),
        Some(Ok((MergeMode::Squash, Some(sha.to_string()))))
    );
    // Quoting `/bolt-merge` after another line must NEVER trigger a merge.
    assert_eq!(
        parse_merge_command_body("Thanks! Once CI passes I will run\n/bolt-merge"),
        None
    );
    assert!(
        parse_merge_command_body("/bolt-merge bogus")
            .unwrap()
            .is_err()
    );
    assert!(
        parse_merge_command_body("/bolt-merge squash notasha")
            .unwrap()
            .is_err()
    );

    let pr_comment = format!(
        r#"{{
          "action": "created",
          "installation": {{"id": 99}},
          "repository": {{
            "name": "demo",
            "clone_url": "https://github.com/org/demo.git",
            "owner": {{"login": "org"}}
          }},
          "issue": {{"number": 12, "pull_request": {{"url": "https://api.github.com/repos/org/demo/pulls/12"}}}},
          "comment": {{"body": "/bolt-merge squash {sha}", "user": {{"login": "alice"}}}}
        }}"#
    );
    let job = parse_webhook_job("issue_comment", pr_comment.as_bytes())
        .unwrap()
        .expect("PR /bolt-merge comment should parse");
    match job {
        WebhookJob::MergeCommand(cmd) => {
            assert_eq!(cmd.installation_id, 99);
            assert_eq!(cmd.pr_number, 12);
            assert_eq!(cmd.commenter, "alice");
            assert_eq!(cmd.mode, MergeMode::Squash);
            assert_eq!(cmd.expected_head_sha.as_deref(), Some(sha));
        }
        other => panic!("expected MergeCommand, got {other:?}"),
    }

    // Plain issue comment (no `pull_request` key) is ignored.
    let plain_issue = pr_comment.replace(
        r#""pull_request": {"url": "https://api.github.com/repos/org/demo/pulls/12"}"#,
        r#""state": "open""#,
    );
    assert_eq!(
        parse_webhook_job("issue_comment", plain_issue.as_bytes()).unwrap(),
        None
    );

    // Edited comment is ignored.
    let edited = pr_comment.replace(r#""action": "created""#, r#""action": "edited""#);
    assert_eq!(
        parse_webhook_job("issue_comment", edited.as_bytes()).unwrap(),
        None
    );

    // Bot commenter login is rejected.
    let bot = pr_comment.replace(r#""login": "alice""#, r#""login": "git-bolt-app[bot]""#);
    assert!(parse_webhook_job("issue_comment", bot.as_bytes()).is_err());
}

fn setup_remote_with_pr(
    pr_number: u64,
    pr_file: &str,
    pr_content: &str,
    stamp_pr: bool,
) -> (TempDir, TempDir, String, String) {
    let remote = TempDir::new().unwrap();
    git(remote.path(), &["init", "--bare", "-q", "-b", "main"]);

    let work = init_repo();
    git(
        work.path(),
        &["remote", "add", "origin", &remote.path().to_string_lossy()],
    );
    let base_sha = commit_with_bolt(work.path(), "base.txt", "base\n", "base commit");
    git(
        work.path(),
        &["push", "-q", "origin", "main:refs/heads/main"],
    );

    git(work.path(), &["checkout", "-q", "-b", "pr-branch"]);
    let head_sha = if stamp_pr {
        commit_with_bolt(work.path(), pr_file, pr_content, "stamped PR commit")
    } else {
        commit_plain(work.path(), pr_file, pr_content, "plain PR commit")
    };
    let pr_ref = format!("HEAD:refs/pull/{pr_number}/head");
    git(work.path(), &["push", "-q", "origin", &pr_ref]);

    (remote, work, base_sha, head_sha)
}

#[test]
fn merge_time_stamping_creates_verified_merge_and_squash_commits_and_pushes_ff() {
    // 1. Two-parent `/bolt-merge` on a plain contributor PR
    let (remote, _work, base_sha, head_sha) =
        setup_remote_with_pr(17, "feat.txt", "hello\n", false);
    let scratch = TempDir::new().unwrap();
    let req = MergeRequest {
        pr_number: 17,
        base_ref: "main",
        expected_base_sha: &base_sha,
        expected_head_sha: &head_sha,
        title: "Add feat.txt",
        commenter: "alice",
        mode: MergeMode::Merge,
        bot_name: "git-bolt-app[bot]",
        bot_email: "1+git-bolt-app[bot]@users.noreply.github.com",
    };
    let res = execute_merge_against_remote(
        scratch.path(),
        &remote.path().to_string_lossy(),
        None,
        &req,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(res.mode, MergeMode::Merge);
    assert_eq!(res.pr_commit_count, 1);
    assert_eq!(res.pr_author_stamped_count, 0);

    // Remote `refs/heads/main` must now point at the stamped 2-parent merge commit and pass strict verification.
    let remote_tip = git(remote.path(), &["rev-parse", "refs/heads/main"]);
    assert_eq!(remote_tip, res.stamped_commit_sha);
    let parents = git(remote.path(), &["show", "-s", "--format=%P", &remote_tip]);
    assert_eq!(parents, format!("{base_sha} {head_sha}"));

    let tip_oid = decode_lower_hex::<20>(&remote_tip).unwrap();
    let mut remote_repo = GitRepo::open(Some(remote.path())).unwrap();
    let report = verify_commit_chain(
        &mut remote_repo,
        &ContextKeys::default(),
        &tip_oid,
        None,
        false,
        true,
    )
    .unwrap();
    assert_eq!(report.status, CommitmentStatus::Verified);
    assert_eq!(
        git_bolt::hex::to_hex(&report.digest.unwrap()),
        res.blake3_id
    );
    let comment = res.to_comment_markdown("main", "alice");
    assert!(comment.contains(&res.blake3_id));
    assert!(comment.contains("relying on GitHub"));
    assert!(!comment.to_ascii_lowercase().contains("trust"));

    // 2. Single-parent `/bolt-merge squash` on an already-stamped PR
    let (remote2, _work2, base2, head2) = setup_remote_with_pr(18, "sq.txt", "squashed\n", true);
    let scratch2 = TempDir::new().unwrap();
    let req2 = MergeRequest {
        pr_number: 18,
        base_ref: "main",
        expected_base_sha: &base2,
        expected_head_sha: &head2,
        title: "Squash feature",
        commenter: "bob",
        mode: MergeMode::Squash,
        bot_name: "git-bolt-app[bot]",
        bot_email: "1+git-bolt-app[bot]@users.noreply.github.com",
    };
    let res2 = execute_merge_against_remote(
        scratch2.path(),
        &remote2.path().to_string_lossy(),
        None,
        &req2,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(res2.mode, MergeMode::Squash);
    assert_eq!(res2.pr_author_stamped_count, 1);
    let tip2 = git(remote2.path(), &["rev-parse", "refs/heads/main"]);
    assert_eq!(tip2, res2.stamped_commit_sha);
    let parents2 = git(remote2.path(), &["show", "-s", "--format=%P", &tip2]);
    assert_eq!(parents2, base2);
    assert_eq!(
        git(remote2.path(), &["show", &format!("{tip2}:sq.txt")]),
        "squashed"
    );
    let author2 = git(remote2.path(), &["show", "-s", "--format=%an", &tip2]);
    assert_eq!(author2, "Test User");
    let comment2 = res2.to_comment_markdown("main", "bob");
    assert!(comment2.contains("author-side BLAKE3 commitments"));
}

#[test]
fn merge_time_stamping_refuses_tampered_pr_conflicts_and_concurrent_base_advance() {
    // 1. Tampered `bolt-tree` in PR must be refused under BOTH merge and squash!
    let (remote, work, base_sha, good_head) = setup_remote_with_pr(21, "t.txt", "ok\n", true);
    let raw = git(work.path(), &["cat-file", "commit", &good_head]);
    let mut tampered = String::new();
    let mut flipped = false;
    for line in raw.lines() {
        if line.starts_with("bolt-links ") || line.starts_with("bolt-tree ") {
            let mut chars: Vec<char> = line.chars().collect();
            let last = chars.len() - 1;
            chars[last] = if chars[last] == '0' { '1' } else { '0' };
            tampered.extend(chars);
            tampered.push('\n');
            flipped = true;
        } else {
            tampered.push_str(line);
            tampered.push('\n');
        }
    }
    assert!(
        flipped,
        "expected bolt-links or bolt-tree header in carrying commit"
    );
    let wrepo = GitRepo::open(Some(work.path())).unwrap();
    let bad_oid = wrepo
        .hash_object_write(ObjKind::Commit, tampered.as_bytes())
        .unwrap();
    let bad_hex = git_bolt::hex::to_hex(&bad_oid);
    git(
        work.path(),
        &[
            "push",
            "-q",
            "--force",
            "origin",
            &format!("{bad_hex}:refs/pull/21/head"),
        ],
    );

    for mode in [MergeMode::Merge, MergeMode::Squash] {
        let scratch = TempDir::new().unwrap();
        let req = MergeRequest {
            pr_number: 21,
            base_ref: "main",
            expected_base_sha: &base_sha,
            expected_head_sha: &bad_hex,
            title: "Tampered PR",
            commenter: "alice",
            mode,
            bot_name: "git-bolt-app[bot]",
            bot_email: "1+git-bolt-app[bot]@users.noreply.github.com",
        };
        let err = execute_merge_against_remote(
            scratch.path(),
            &remote.path().to_string_lossy(),
            None,
            &req,
            || Ok(()),
        )
        .unwrap_err();
        assert!(
            err.contains("digest mismatch"),
            "expected digest mismatch, got: {err}"
        );
        assert_eq!(
            git(remote.path(), &["rev-parse", "refs/heads/main"]),
            base_sha
        );
    }

    // 2. Merge conflict is refused cleanly with conflicting path named.
    let (remote_c, work_c, base_c, head_c) =
        setup_remote_with_pr(22, "base.txt", "pr-side\n", false);
    git(work_c.path(), &["checkout", "-q", "main"]);
    let moved_base = commit_with_bolt(work_c.path(), "base.txt", "main-side\n", "main edit");
    git(
        work_c.path(),
        &["push", "-q", "origin", "main:refs/heads/main"],
    );

    // 2a. Stale expected_base_sha (concurrent base advance) is rejected immediately.
    let scratch_stale = TempDir::new().unwrap();
    let stale_req = MergeRequest {
        pr_number: 22,
        base_ref: "main",
        expected_base_sha: &base_c,
        expected_head_sha: &head_c,
        title: "Stale base",
        commenter: "alice",
        mode: MergeMode::Merge,
        bot_name: "git-bolt-app[bot]",
        bot_email: "1+git-bolt-app[bot]@users.noreply.github.com",
    };
    let err = execute_merge_against_remote(
        scratch_stale.path(),
        &remote_c.path().to_string_lossy(),
        None,
        &stale_req,
        || Ok(()),
    )
    .unwrap_err();
    assert!(
        err.contains("moved concurrently"),
        "unexpected error: {err}"
    );

    // 2b. With updated base SHA, merge conflict is cleanly reported and remote untouched.
    let scratch_conf = TempDir::new().unwrap();
    let conf_req = MergeRequest {
        expected_base_sha: &moved_base,
        ..stale_req
    };
    let err = execute_merge_against_remote(
        scratch_conf.path(),
        &remote_c.path().to_string_lossy(),
        None,
        &conf_req,
        || Ok(()),
    )
    .unwrap_err();
    assert!(
        err.contains("merge conflict") && err.contains("base.txt"),
        "unexpected error: {err}"
    );
    assert_eq!(
        git(remote_c.path(), &["rev-parse", "refs/heads/main"]),
        moved_base
    );

    // 3. Already-merged PR head (ancestor of base) is refused cleanly.
    let scratch_anc = TempDir::new().unwrap();
    let anc_req = MergeRequest {
        pr_number: 22,
        base_ref: "main",
        expected_base_sha: &moved_base,
        expected_head_sha: &base_c,
        title: "Already merged",
        commenter: "alice",
        mode: MergeMode::Merge,
        bot_name: "git-bolt-app[bot]",
        bot_email: "1+git-bolt-app[bot]@users.noreply.github.com",
    };
    git(
        work_c.path(),
        &[
            "push",
            "-q",
            "--force",
            "origin",
            &format!("{base_c}:refs/pull/22/head"),
        ],
    );
    let err = execute_merge_against_remote(
        scratch_anc.path(),
        &remote_c.path().to_string_lossy(),
        None,
        &anc_req,
        || Ok(()),
    )
    .unwrap_err();
    assert!(
        err.contains("already an ancestor"),
        "unexpected error: {err}"
    );

    // 4. Pre-push TOCTOU re-check abort (e.g. PR closed or converted to draft mid-merge) prevents push!
    let (remote_t, _work_t, base_t, head_t) =
        setup_remote_with_pr(23, "toctou.txt", "data\n", false);
    let scratch_t = TempDir::new().unwrap();
    let toctou_req = MergeRequest {
        pr_number: 23,
        base_ref: "main",
        expected_base_sha: &base_t,
        expected_head_sha: &head_t,
        title: "Closed mid-flight",
        commenter: "alice",
        mode: MergeMode::Merge,
        bot_name: "git-bolt-app[bot]",
        bot_email: "1+git-bolt-app[bot]@users.noreply.github.com",
    };
    let err = execute_merge_against_remote(
        scratch_t.path(),
        &remote_t.path().to_string_lossy(),
        None,
        &toctou_req,
        || Err("pull request #23 is not open (state: closed)".to_string()),
    )
    .unwrap_err();
    assert!(err.contains("not open"), "unexpected error: {err}");
    assert_eq!(
        git(remote_t.path(), &["rev-parse", "refs/heads/main"]),
        base_t
    );

    // 5. Error sanitization neutralizes Markdown code-fence escapes and control bytes.
    assert_eq!(
        sanitize_comment_error("bad\x1b```injected```"),
        "bad '''injected'''"
    );
}
