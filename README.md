# git-bolt-app

A minimal, zero-`unsafe` Rust GitHub App that enforces [`git-bolt`](https://github.com/servil-software-factory/git-bolt) BLAKE3 commitments on **every commit** in pull request merge rules.

## What it checks

The verdict covers the entire commit range. If the table would exceed the summary budget, the App shows failures first and reports the number of omitted commits and failures.

On every `pull_request` (`opened`, `synchronize`, `reopened`) and `check_suite` / `check_run` (`rerequested`) webhook:

1. Verifies GitHub's `X-Hub-Signature-256` HMAC-SHA256 signature in constant time.
2. Mints a short-lived RS256 App JWT and installation token, and creates a **`git-bolt`** Check Run on `head_sha`.
3. Fetches `base_sha` and `refs/pull/<n>/head` (supporting both same-repo and fork PRs) into an isolated temporary bare repo without exposing the token in `argv` or disk config.
4. Verifies **every commit** in `base_sha..head_sha` using `git_bolt::chain::inspect_commit_chain_in_session` (shared `VerifySession`, directly linked to `servil-software-factory/git-bolt` — zero re-implementation of `git-bolt-blake3-v1`):
   - **Pass (`success`):** every commit in the PR has `CommitmentStatus::Verified` (valid `bolt-tree` and `bolt-parent` BLAKE3 commitments matching all blobs, trees, and parents).
   - **Fail (`failure`):** any commit is missing headers (`Absent`), `Stale`, `Malformed`, `Unsupported`, or fails BLAKE3 verification (`DigestMismatch`). The Check Run summary lists each commit's ID, status and BLAKE3 ID or failure reason. When all failures are missing headers, it shows the local stamping commands for git-bolt 1.x and 2.x. Other failures require review before changing history.

## Enforcing in GitHub PR merge rules (Rulesets / Branch Protection)

1. Register a GitHub App using [`app-manifest.json`](app-manifest.json) (permissions: `checks: write`, `contents: read`, `pull_requests: read`; events: `pull_request`, `check_suite`, `check_run`) and install it on your repositories.
2. Deploy `git-bolt-app` (binary or [`Dockerfile`](Dockerfile)) with:
   ```sh
   GITHUB_APP_ID=<app-id>
   GITHUB_PRIVATE_KEY_PATH=/path/to/private-key.pem
   GITHUB_WEBHOOK_SECRET=<webhook-secret>
   BIND_ADDR=0.0.0.0:8080
   ```
3. In your repository's **Settings → Rules → Rulesets** (for `main` / `next`):
   - Enable **Require status checks to pass** and add **`git-bolt`** (selected from this GitHub App).
   - Enable **Require linear history** and allow only **Rebase and merge** (or fast-forward merges) so GitHub itself does not synthesize a headerless merge or squash commit on the protected branch.

## Optional merge-time BLAKE3 stamping (`/bolt-merge`)

By default, `git-bolt-app` is a read-only check enforcer (`contents: read`). If you want to allow
merging or squashing pull requests — including plain PRs from contributors who do not have
`git-bolt` installed locally — while guaranteeing every commit landing on `main` carries verified
BLAKE3 commitments, you can opt into **merge-time stamping**:

1. Grant the GitHub App `contents: write` and `issues: write`, and subscribe to the `issue_comment`
   webhook event.
2. Start `git-bolt-app` with `ENABLE_MERGE_STAMPING=1`.
3. A collaborator with `write`, `maintain`, or `admin` permission comments on an open, non-draft PR
   with the command on the **first non-empty line**:
   - `/bolt-merge` (or `/bolt-merge <40-hex-head-sha>`) — creates a 2-parent merge commit
   - `/bolt-merge squash` (or `/bolt-merge squash <40-hex-head-sha>`) — creates a 1-parent squash commit

`git-bolt-app` verifies the commenter's repository permission, requires the PR to be open,
non-draft, and cleanly mergeable with all required checks and reviews satisfied
(`mergeable == true` and `mergeable_state` in `clean`/`has_hooks`), performs a bare-repository
`git merge-tree --write-tree` + `git commit-tree` (zero working-tree checkout), rejects any PR
containing tampered/malformed `bolt-*` headers, stamps the resulting commit with `git-bolt`,
strictly verifies the full commitment chain, re-checks live PR state immediately before pushing,
pushes fast-forward (never `--force`) to the base branch, and posts the canonical 64-hex BLAKE3
ID on the PR.

**Reliance boundary:** When a contributor stamps locally with `git-bolt`, the BLAKE3 chain extends
end-to-end from the author's machine. When `/bolt-merge` merges a plain PR without author-side
`bolt-*` headers, `git-bolt-app` computes the BLAKE3 commitment at merge time from the objects
fetched from GitHub — protecting `main` from post-merge tampering while relying on GitHub for the
un-stamped PR input.

## Running tests

```sh
cargo test
```

## License

Dual-licensed under MIT or Apache-2.0.
