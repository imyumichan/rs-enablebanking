# Contributing to `rs-enablebanking`

Thank you for contributing to `rs-enablebanking`. This guide covers local setup, engineering and security invariants, testing with `mockserver`, documentation sync expectations, and the full CI verification suite.

## Prerequisites

- **Rust 1.88+** (Edition 2024) with `rustfmt` and `clippy` components installed
- Optional local tooling:
  - [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) for supply-chain, license, and crypto/TLS ban verification
  - [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov) for HTML/LCOV coverage inspection

## Workspace Layout

*(Generated from `Cargo.toml` and `//!` module docs via `cargo xtask update-docs`.)*

<!-- BEGIN GENERATED WORKSPACE LAYOUT -->
### Library Modules (`src/`)

| Module | Summary (from `//!` module docs) |
| --- | --- |
| `src/auth.rs` | Pluggable async `TokenProvider` key custody and optional pure-Rust RS256 local signer. |
| `src/callback.rs` | Cross-process `PendingAuth` persistence, CSPRNG CSRF state generation, and constant-time OAuth 2.0 redirect callback verification. |
| `src/client.rs` | Read-only Enable Banking AIS `Client`, `ClientBuilder`, and defense-in-depth route allowlist covering all 10 AIS and discovery endpoints. |
| `src/clock.rs` | Injectable wall-clock abstraction for deterministic JWT, expiry, and `Retry-After` logic. |
| `src/error.rs` | Semantic error taxonomy, all 43 Enable Banking `ErrorCode`s, strict `ErrorCode`-first classification, and defensive HTTP `Retry-After` parsing. |
| `src/helpers.rs` | Pure, lossless helpers guarding against recurring real-world European ASPSP quirks. |
| `src/models/` | Enable Banking AIS wire models and common ISO 20022 structures. |
| `src/pagination.rs` | Transaction query construction and bounded, cycle-safe, partial-result-preserving pagination types (`GET /accounts/{uid}/transactions`). |
| `src/psu.rs` | PSD2 Payment Services User (`Psu-*`) header container and all-or-nothing validator. |
| `src/secret.rs` | Zeroized, redacted secret wrappers for Enable Banking tokens, authorization codes, and session identifiers. |
| `src/session.rs` | Session persistence (`SessionRecord`), DST-proof consent validity computation, idempotent revocation outcomes, and cross-session account reconciliation. |
| `src/transport.rs` | Sans-I/O async `Transport` abstraction and optional hardened `HttpTransport`. |
| `src/types.rs` | Compile-time distinct identity newtypes and validated financial domain primitives. |
| `src/wire.rs` | Resilient wire-format serde helpers, forward-compatible enum macro, and zero-PII structural JSON shape renderer. |

### Companion Workspace Crates & Directories

| Path | Purpose |
| --- | --- |
| [`crates/mockserver/`](crates/mockserver/README.md) | Stateful offline synthetic Enable Banking API server (in-process Transport and loopback HTTP/1.1) (`publish = false`) |
| [`crates/diagnose/`](crates/diagnose/README.md) | Read-only Enable Banking live-bank and sandbox diagnostic CLI built on rs-enablebanking (`publish = false`) |
| [`crates/xtask/`](crates/xtask/README.md) | Internal workspace maintenance and documentation automation tasks for rs-enablebanking (`publish = false`) |
| `examples/` | Compile-checked library examples (`sandbox_smoke`, `custom_token_provider`) |
| `scripts/` | Unpublished helper scripts (`enablebanking_cli_bridge.py`) |
| `tests/` | Offline integration, quirk, security/canary, transport, and proptest suites |
| `docs/` | Developer guides (included in published crate for doctests) |
<!-- END GENERATED WORKSPACE LAYOUT -->

## Engineering & Security Rules

All contributions must uphold the crate's non-negotiable invariants:

1. **No `unsafe` code:** `#![forbid(unsafe_code)]` is enabled crate-wide (including `crates/diagnose`).
2. **No panics in library code:** `#![deny(clippy::unwrap_used, clippy::expect_used)]` applies to all non-test code. Return structured `Error` variants instead.
3. **Supply-chain & crypto/TLS policy (`deny.toml`):**
   - Core (`--no-default-features`) and local RS256 signing (`--no-default-features --features local-jwt`, via `rsa 0.10` + `base64`) must remain **100% pure Rust with zero C/assembly crates**.
   - Default `http` uses `reqwest 0.12` + `rustls-tls` (`ring`).
   - `openssl`, `openssl-sys`, `native-tls`, `aws-lc-rs`, and `aws-lc-sys` are unconditionally banned in `deny.toml` and enforced in CI.
4. **Compile-time read-only default:**
   - Default builds must never compile `/payments` types, endpoints, or raw HTTP write escape hatches.
   - Every outbound request must pass through `ALLOWED_AIS_ROUTES` in `src/client.rs`.
5. **Secret hygiene & PII redaction:**
   - Never log, format, or serialize `BearerToken`, `AuthCode`, or RSA private key material.
   - Redact PII (`Iban`, `Amount`, names, postal addresses, contact details, remittance lines, `Psu-*` values, `ApiError.detail`) in `fmt::Debug` and `tracing` events.
   - Never commit `.pem`/`.key` files, `pending.json`, `session.json`, or live banking payloads.
6. **Exact financial fidelity & non-breaking evolution:**
   - Always use `rust_decimal::Decimal` (never `f32`/`f64`) and `jiff` UTC types.
   - Keep public wire/query structs and enums `#[non_exhaustive]` with `Unknown(String)` enum variants, omitting `None` on outbound JSON while tolerating `null` on inbound JSON.
7. **Strict `ErrorCode`-first classification:**
   - Never branch on bank `detail` or `message` text when classifying API errors (HTTP `429` mentioning `"consented multiplicity"` must always classify as `Error::RateLimited`).
8. **Public API & Markdown documentation:**
   - `#![warn(missing_docs)]` is enabled, and CI runs rustdoc with `RUSTDOCFLAGS="-D warnings"` under both `--no-default-features` and `--workspace --all-features`.
   - Annotate feature-gated public items with `#[cfg_attr(docsrs, doc(cfg(feature = "...")))]` so `docs.rs` renders feature badges, and avoid intra-doc links to feature-gated items from always-compiled docs so `--no-default-features` rustdoc stays warning-free.
   - Rust code blocks in `README.md`, `docs/getting-started.md`, `docs/consent-and-key-custody.md`, `docs/troubleshooting.md`, and `crates/mockserver/README.md` are compile-checked/executed via `#[cfg(doctest)]`.
   - Keep generated tables and CLI docs synchronized via `cargo xtask update-docs` (enforced by `cargo xtask check-docs`, `doc_check_*` tests, and automated PR refresh in `.github/workflows/docs-autofix.yml`).
   - On PRs touching public Rust APIs, wire `#[serde(...)]` attributes, CLI flags, or `Cargo.toml` features/MSRV, CI enforces matching narrative doc updates via `cargo xtask check-doc-impact` (opt out explicitly with the `docs-not-needed` PR label or a `Docs: none — <reason>` commit trailer).

## Running the Full CI Verification Suite Locally

GitHub Actions splits verification into **CI** (`.github/workflows/ci.yml`: formatting, Clippy, `deny.toml` policy/crypto bans, Conventional Commit PR title check, cross-platform tests, and package verification), **Docs** (`.github/workflows/docs.yml`: rustdoc under all feature modes, doctests across feature permutations, `cargo xtask check-docs`, `doc_check_*` sync/CLI/anchor/symbol checks, and the `check-doc-impact` PR gate), and **Docs Autofix** (`.github/workflows/docs-autofix.yml`: auto-commits refreshed generated blocks on same-repo PRs).

### Enable the Local Pre-Commit Hook

A pre-commit hook at `.githooks/pre-commit` runs `cargo xtask check-docs` and the full feature-matrix test and doctest suite before every commit. Enable it once per clone:

```bash
git config core.hooksPath .githooks
```

### Full Local Verification Commands

Run from the `rs-enablebanking/` directory before opening a pull request:

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. Clippy across all feature combinations
cargo clippy -p rs-enablebanking --no-default-features -- -D warnings
cargo clippy -p rs-enablebanking -- -D warnings
cargo clippy -p rs-enablebanking --no-default-features --features local-jwt -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 3. Supply-chain, license & crypto/TLS bans (requires `cargo install cargo-deny --locked`)
cargo deny --all-features check
! cargo tree -p rs-enablebanking --no-default-features --features local-jwt -e build | grep -E '\b(cc|cmake|nasm)\b'

# 4. Functional tests (all feature permutations)
cargo test -p rs-enablebanking --lib --tests --no-default-features
cargo test -p rs-enablebanking --lib --tests
cargo test -p rs-enablebanking --lib --tests --no-default-features --features local-jwt
cargo test --workspace --lib --bins --tests --all-features -- --skip doc_check_

# 5. Documentation checks (xtask sync, rustdoc, doctests across feature combos, doc_check_* suite)
cargo xtask check-docs
RUSTDOCFLAGS="-D warnings" cargo doc -p rs-enablebanking --no-deps --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo test --doc -p rs-enablebanking --no-default-features
cargo test --doc -p rs-enablebanking
cargo test --doc -p rs-enablebanking --no-default-features --features local-jwt
cargo test --doc --workspace --all-features
cargo test --workspace --all-features --tests doc_check_

# 6. Publishable package verification
cargo package -p rs-enablebanking --list
cargo package -p rs-enablebanking --locked --allow-dirty
```

### Automated Changelog Generation (`git-cliff`)

Commit messages and PR titles follow [Conventional Commits](https://www.conventionalcommits.org/) (checked in CI by `cargo xtask check-commit-subject`). Preview or prepend release entries to [CHANGELOG.md](CHANGELOG.md) using `cliff.toml`:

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
- **Canary zero-leak & `proptest` suites:** New PII-bearing structs or parsers must add redaction assertions in `tests/redaction_debug.rs` / `tests/errors_and_security.rs` and zero-panic property tests where untrusted input is parsed.
- **Manual live/sandbox verification:** Never require live credentials in CI. For manual checks against Enable Banking's Sandbox Mock ASPSP or a personal Linked Account, use `enablebanking-diagnose` ([crates/diagnose/README.md](crates/diagnose/README.md)) with credentials exported only in your local shell environment.
