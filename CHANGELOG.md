# Changelog

All notable changes to `git-bolt-app` are documented in this file.

## 0.1.0 — 2026-12-13 (Initial Pre-1.0 Release)

### Features
- GitHub App webhook server enforcing strict `git-bolt` 256-bit BLAKE3 commit-chain verification on pull request check runs (`opened`, `synchronize`, `reopened`, and `edited` base-branch retargets, plus `check_suite` / `check_run` rerequests).
- Opt-in `/bolt-merge` merge-time stamping (`ENABLE_MERGE_STAMPING=1`): constructs verified BLAKE3-committed merge/squash commits in isolated bare temporary repositories (`git merge-tree --write-tree`, zero working-tree checkouts), re-verifies live PR state immediately before push, and performs non-force fast-forward pushes only.
- Hardened outbound HTTP/1.1 + `rustls`/`aws-lc-rs` GitHub App client (`RS256` JWTs, per-installation 50-minute token caching, no redirects, strict header/body caps, loopback-only cleartext HTTP for tests).
- Built on published `git-bolt 1.3.0` (`blake3-servil-core 0.20.0`), `serde_json 1.0.157` (fixing `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`), and `serde 1.0.230`; zero `unsafe` (`#![forbid(unsafe_code)]`).

### Security Hardening (Pre-Release Two-Family Audit)
- Trigger re-verification on `pull_request.edited` when `changes.base` changes so base-branch retargets cannot reuse stale green checks over a different commit range.
- Reject empty or whitespace-only `GITHUB_WEBHOOK_SECRET` at startup.
- Fail closed on ambiguous PR resolution (`resolve_pr_for_commit` and rerequest `pull_requests`) when multiple open PRs disagree on `base.sha`.
- Cache installation access tokens for 50 minutes per installation to prevent GitHub token-creation rate-limit DoS.
- Require non-empty `X-GitHub-Delivery` and deduplicate on both `X-GitHub-Delivery` and HMAC-bound `(event, X-Hub-Signature-256)`.
- Log `TempDir` cleanup failures on drop instead of ignoring them silently.
