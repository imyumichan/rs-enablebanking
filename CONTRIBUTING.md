# Contributing to `rs-enablebanking`

Thank you for contributing to `rs-enablebanking`. This guide covers local setup, contributor rules, local CI verification, and testing patterns.

## Prerequisites

- **Rust 1.88+** (Edition 2024) with `rustfmt` and `clippy` components installed
- Optional local tooling:
  - [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) for supply-chain, license, and crypto/TLS ban verification
  - [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov) for HTML/LCOV coverage inspection

## Codebase Navigation

See [docs/architecture.md](docs/architecture.md) for the 5-layer sans-I/O topology, generated module codemap, and architectural invariants.

At the top level, the workspace consists of the publishable library in `src/`, unpublished workspace tools in `crates/{mockserver,diagnose,xtask}` (`publish = false`), offline test suites in `tests/`, and published developer guides in `docs/`.

## Engineering & Security Rules

All contributions must uphold the crate's core invariants:

1. **Compiler & lint invariants:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]` in non-test code (return structured `Error` variants instead), and `#![warn(missing_docs)]` are enforced crate-wide.
2. **Supply-chain & pure-Rust crypto/TLS policy:** Core (`--no-default-features`) and local RS256 signing (`--no-default-features --features local-jwt`) must remain 100% pure Rust with zero C/assembly build dependencies (`cc`, `cmake`, `nasm`). Default `http` uses `reqwest` + `rustls`; `openssl`, `openssl-sys`, `native-tls`, `aws-lc-rs`, and `aws-lc-sys` are banned in [deny.toml](deny.toml).
3. **Architectural & domain invariants:** Preserve the read-only route allowlist (no `/payments` write code or raw HTTP write escape hatches in default builds), exact `rust_decimal::Decimal` and `jiff` UTC types (never `f32`/`f64`), `#[non_exhaustive]` wire structs/enums with `Unknown(String)` variants, and strict `ErrorCode`-first error classification. See [docs/architecture.md](docs/architecture.md) and [docs/troubleshooting.md](docs/troubleshooting.md) for full specifications.
4. **Secret hygiene, PII redaction & vulnerability reporting:** Never log, format, or serialize private keys, `BearerToken`, or `AuthCode`; redact PII in `fmt::Debug` and `tracing`; and never commit `.pem`/`.key` files, `pending.json`, `session.json`, or live bank payloads. See [SECURITY.md](SECURITY.md) for the full security policy and vulnerability disclosure process.
5. **Public API & Markdown documentation:**
   - Rustdoc must build warning-free (`RUSTDOCFLAGS="-D warnings"`) under both `--no-default-features` and `--workspace --all-features`. Annotate feature-gated public items with `#[cfg_attr(docsrs, doc(cfg(feature = "...")))]` and avoid intra-doc links to feature-gated items from always-compiled docs.
   - Rust code blocks in external Markdown guides (`README.md`, `docs/`, and `crates/mockserver/README.md`) are compile-checked via `#[cfg(doctest)]`.
   - Keep generated tables and CLI docs in sync with `cargo xtask update-docs` / `cargo xtask check-docs`, and prefix new doc-sync tests with `doc_check_`.
   - PRs modifying public Rust APIs, `#[serde(...)]` wire attributes, CLI flags, or `Cargo.toml` features/MSRV must update matching narrative docs (`cargo xtask check-doc-impact`), or opt out explicitly via the `docs-not-needed` PR label or a `Docs: none — <reason>` commit trailer.

## Running the Full CI Verification Suite Locally

GitHub Actions splits verification across three workflows:

- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): formatting, Clippy feature matrix, `deny.toml` policy/crypto bans, Conventional Commit PR title check, cross-platform tests, and package verification.
- **Docs** ([.github/workflows/docs.yml](.github/workflows/docs.yml)): rustdoc (`-D warnings`) and doctests across feature permutations, `cargo xtask check-docs`, `doc_check_*` sync/link/CLI/symbol checks, and the `check-doc-impact` PR gate.
- **Docs Autofix** ([.github/workflows/docs-autofix.yml](.github/workflows/docs-autofix.yml)): auto-commits refreshed generated blocks on same-repo PRs.

### Enable the Local Pre-Commit Hook

A pre-commit hook at `.githooks/pre-commit` runs `cargo xtask check-docs` and the feature-matrix test and doctest suite before every commit. Enable it once per clone:

```bash
git config core.hooksPath .githooks
```

### Run Local CI Verification

Run the unified local verification task from the `rs-enablebanking/` directory before opening a pull request:

```bash
cargo xtask ci
```

`cargo xtask ci` runs formatting, the Clippy feature matrix, `cargo deny`, the zero-C/asm `local-jwt` dependency tree check, tests across feature permutations, `cargo xtask check-docs`, rustdoc (`-D warnings`), doctests, `doc_check_*`, and `cargo package`. To run an individual step in isolation, refer to the exact commands in [.github/workflows/ci.yml](.github/workflows/ci.yml) and [.github/workflows/docs.yml](.github/workflows/docs.yml).

### Automated Changelog Generation (`git-cliff`)

Commit messages and PR titles follow [Conventional Commits](https://www.conventionalcommits.org/) (checked in CI by `cargo xtask check-commit-subject`). Preview or prepend release entries to [CHANGELOG.md](CHANGELOG.md) using [cliff.toml](cliff.toml):

```bash
git-cliff --unreleased
git-cliff --unreleased --tag v0.2.0 --prepend CHANGELOG.md
```

### Optional Code Coverage (`cargo-llvm-cov`)

```bash
cargo llvm-cov --workspace --all-features --html
```

## Testing Patterns

- **Offline synthetic protocol tests (`crates/mockserver`):** Use `MockServer` directly as an in-process `Arc<dyn Transport>` (works even under `--no-default-features`) or spawn a loopback HTTP/1.1 listener via `MockServer::spawn_http()` with `HttpTransport::allow_insecure_loopback_for_tests(true)`. See [crates/mockserver/README.md](crates/mockserver/README.md).
- **Canary zero-leak & `proptest` suites:** New PII-bearing structs or parsers must add redaction assertions in [tests/redaction_debug.rs](tests/redaction_debug.rs) / [tests/errors_and_security.rs](tests/errors_and_security.rs) and zero-panic property tests where untrusted input is parsed.
- **Manual live/sandbox verification:** Never require live credentials in CI. For manual checks against Enable Banking's Sandbox Mock ASPSP or a personal Linked Account, use `enablebanking-diagnose` ([crates/diagnose/README.md](crates/diagnose/README.md)) with credentials exported only in your local shell environment.
