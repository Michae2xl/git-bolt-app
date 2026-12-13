# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/servil-software-factory/git-bolt-app/security/advisories/new) on `servil-software-factory/git-bolt-app`, or through the organization's security contact listed in [`servil-software-factory/.github`](https://github.com/servil-software-factory/.github).

## Supported Versions & Security Model

`git-bolt-app` is a **Pre-1.0 Candidate** on the path to Official `1.0` status. Active security fixes apply to the latest `0.x` release line.

**Key defenses:**
- Constant-time `HMAC-SHA256` webhook verification (`aws_lc_rs::hmac::verify`), rejecting empty/whitespace `GITHUB_WEBHOOK_SECRET` at startup.
- Replay deduplication requiring non-empty `X-GitHub-Delivery` and keying on both `X-GitHub-Delivery` and HMAC-bound `(event, X-Hub-Signature-256)`.
- Base-branch retarget coverage (`pull_request.edited` when `changes.base` changes) and fail-closed rejection of ambiguous multi-PR rerequest commit ranges.
- Zero working-tree checkouts: all PR fetches and opt-in `/bolt-merge` merges run in isolated bare temporary repositories (`git merge-tree --write-tree`, `0700` CSPRNG tempdirs), never passing tokens in `argv` or disk config, and never invoking a shell.
- Hardened outbound HTTP/1.1 + `rustls` client (`RS256` JWTs, 50-minute per-installation token cache, no redirects, strict header/body size caps, loopback-only cleartext HTTP for tests).
- `#![forbid(unsafe_code)]` across the entire crate.

**Operational & honest boundaries:**
- Public deployments should mount `/tmp` with a container disk quota and apply cgroup CPU/memory limits (git commands are time-bounded to 120s across 4 workers and a 64-item queue).
- Opt-in `/bolt-merge` (`ENABLE_MERGE_STAMPING=1`, off by default) re-checks live PR mergeability immediately before a non-force fast-forward push; when stamping a plain contributor PR without author-side `bolt-*` headers, it protects `main` from post-merge tampering while relying on GitHub for the un-stamped PR input.
- Audits so far are independent cross-family AI high-reasoning audits under human direction and release approval; no independent external human security audit has been commissioned yet.
