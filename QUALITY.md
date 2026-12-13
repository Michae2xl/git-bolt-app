# Quality & Assurance (`git-bolt-app`)

`git-bolt-app` follows the [Servil Software Factory Manual](https://github.com/servil-software-factory/.github/tree/main/manual) practices for Pre-1.0 Candidates:

## Mechanical Gates (run on every PR and push)
1. **CI (`.github/workflows/ci.yml`):** `cargo clippy --all-targets --locked -- -D warnings`, full unit + end-to-end test suite (`cargo test --locked`), and CodeQL Rust/Python analysis.
2. **Zero-unsafe & safety counts ratchet (`tools/counts.py`):** `#![forbid(unsafe_code)]`, `counts.py --self-test`, `--enforce`, and `--check <PR_BASE_SHA>` ensuring non-rising safety counts.
3. **Supply-chain policy (`tools/dependency_policy.py`):** hash-verified `cargo-deny` (advisories, bans, licenses, sources) + `cargo-vet` + planted-fault controls.
4. **Strict BLAKE3 Git commitments:** every commit and release tag carries verified `git-bolt` 256-bit BLAKE3 commitments (`require-git-bolt.yml` + `verify-tag.yml`).
5. **Pre-release two-family adversarial audits:** independent cross-family high-reasoning reviews (`google/gemini-3.1-pro-preview` + `openai/gpt-5.4`) prior to releases.
