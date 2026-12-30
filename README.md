# `rs-enablebanking`

[![crates.io](https://img.shields.io/crates/v/rs-enablebanking.svg)](https://crates.io/crates/rs-enablebanking)
[![docs.rs](https://docs.rs/rs-enablebanking/badge.svg)](https://docs.rs/rs-enablebanking)
[![CI](https://github.com/imyumichan/rs-enablebanking/actions/workflows/ci.yml/badge.svg)](https://github.com/imyumichan/rs-enablebanking/actions/workflows/ci.yml)
[![Docs](https://github.com/imyumichan/rs-enablebanking/actions/workflows/docs.yml/badge.svg)](https://github.com/imyumichan/rs-enablebanking/actions/workflows/docs.yml)
[![MSRV: 1.88](https://img.shields.io/badge/MSRV-1.88-blue.svg)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](#license)

A clean-room, pure-Rust **Enable Banking (PSD2 AIS)** client library with pluggable async key custody, compile-time read-only defaults, zero-C signing & zero CMake/NASM crypto dependencies, non-breaking `#[non_exhaustive]` models, and built-in guards against real-world European ASPSP quirks.

## Key Features

- **100% Pure-Rust Core & Zero-C Signing:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, `reqwest` + `rustls` (`http` feature, default), and pure-Rust RS256 signing via `rsa 0.10` (`local-jwt` feature, opt-in). Zero `openssl`, `native-tls`, or `aws-lc-rs`.
- **Pluggable Async `TokenProvider`:** Decouples key custody from the HTTP client — use `LocalRsaTokenProvider` for personal/self-hosted apps, Cloud KMS / HSM signers for SaaS, or remote signing brokers for distributed mobile/desktop apps. Zero process-global state; multiple Enable Banking applications can share one `Transport`.
- **Compile-Time Read-Only Default:** Implements all 10 read-only AIS & discovery endpoints (`GET /application`, `GET /aspsps`, `POST /auth`, `POST /sessions`, `GET/DELETE /sessions/{session_id}`, `GET /accounts/{uid}/{details,balances,transactions,transactions/{tx_id}}`) with an internal read-only route allowlist and zero `/payments` write code in default builds.
- **Battle-Tested European ASPSP Quirk Resilience:**
  - `#[non_exhaustive]` models & `Unknown(String)` wire enums (plus `"DRBT"` alias for `"DBIT"`).
  - Resilient serde (`null` optionals, empty `""` references, `1970-01-01T...` dates, integer `member_id`, single-or-array additional IDs, outbound zero-`null` JSON).
  - Distinct compile-time `AccountUid` vs. `IdentificationHash` newtypes + 3-tier `reconcile_session_accounts`.
  - Type-safe `DateRange` enum preventing `422 DATE_TO_WITHOUT_DATE_FROM`.
  - Bounded, cycle-safe, verbatim-replay pagination (`transactions_all`) preserving already-fetched pages in `FetchCompleteness::PartialFailure` on mid-stream errors, cycles, or `max_pages` caps.
  - Strict `ErrorCode`-first classification across all 43 documented `ErrorCode`s (HTTP `429` with `"consented multiplicity"` is **never** misclassified as an expired consent) + clamped `Retry-After` parsing.
  - Lossless helpers: `compute_valid_until` (DST-proof UTC), `select_balance` (including `ITAV`-only accounts), `signed_amount()` + `has_sign_contradiction()`, `effective_date()` (skipping `1970-01-01` placeholders), directional `counterparty()` (with BLIK `address_line` fallback), and versioned SHA-256 `fingerprint_transactions`.
- **Secret Hygiene & Transport Hardening:** `zeroize`-on-drop secrets, redacted `Debug` on all secrets and PII-bearing structs, zero-PII `describe_payload_shape`, HTTPS-only `HttpTransport` with HTTP `3xx` redirects unconditionally blocked.

## Installation & Cargo Features

<!-- BEGIN GENERATED FEATURES -->
Minimum Supported Rust Version (MSRV): **Rust 1.88** (Edition 2024).

| Feature | Default | Description |
| --- | :---: | --- |
| `http` | Yes | Enables `HttpTransport` (`reqwest 0.12` + `rustls`, no OpenSSL / `native-tls` / `aws-lc-rs`) |
| `local-jwt` | No | Enables 100% pure-Rust `LocalRsaTokenProvider` (`rsa 0.10` + `base64`, zero C/asm) |
<!-- END GENERATED FEATURES -->

```toml
# Default (distributed mobile / SaaS with custom async TokenProvider + rustls HttpTransport):
[dependencies]
rs-enablebanking = "0.1"

# Self-hosted / personal deployment with pure-Rust local RS256 PEM signing:
[dependencies]
rs-enablebanking = { version = "0.1", features = ["local-jwt"] }

# Sans-I/O pure-Rust core only (custom Transport + custom TokenProvider, zero C/asm):
[dependencies]
rs-enablebanking = { version = "0.1", default-features = false }
```

## Quick Start

```rust,no_run
use std::sync::Arc;
use jiff::{SignedDuration, Timestamp};
use rs_enablebanking::{
    ApplicationId, AspspsFilter, BalancePreference, Client, CountryCode, DateRange,
    LocalRsaTokenProvider, PaginationOptions, PsuHeaders, PsuType, Service, StartAuthRequest,
    TransactionsQuery, compute_valid_until, select_balance,
};

# async fn run() -> rs_enablebanking::Result<()> {
let app_id = ApplicationId::new("11111111-2222-4333-8444-555555555555")?;
let provider = Arc::new(LocalRsaTokenProvider::from_pem_file(app_id, "./private.pem")?);
let client = Client::new(provider)?;

// Discover AIS ASPSPs and compute a DST-proof UTC consent expiration:
let aspsps = client
    .aspsps(&AspspsFilter::new().country(CountryCode::new("DE")?).service(Service::Ais))
    .await?;
let bank = &aspsps[0];
let valid_until = compute_valid_until(bank, Timestamp::now(), SignedDuration::from_hours(1))?;

// Start browser consent (persist `started.pending` across process restarts):
let req = StartAuthRequest::builder(bank.aspsp_ref(), "https://app.example.test/callback", valid_until)
    .psu_type(PsuType::Personal)
    .balances(true)
    .transactions(true)
    .validate_against_aspsp(bank)?
    .build()?;
let started = client.start_authorization(&req).await?;
println!("Open in system browser: {}", started.response.url);

// After exchanging the callback `code` with `client.create_session(&code)`:
# let record = rs_enablebanking::SessionRecord::from_json("{}")?;
let psu = PsuHeaders::background();
let query = TransactionsQuery::new(DateRange::All);
for (uid, _acct) in record.queryable_accounts() {
    let balances = client.balances(uid, &psu).await?;
    let _primary = select_balance(&balances, BalancePreference::BookedFirst);
    let _pages = client
        .transactions_all(uid, &query, PaginationOptions::default(), &psu)
        .await?;
}
# Ok(())
# }
```

## Documentation & Workspace Tools

- **[Getting Started Guide](docs/getting-started.md):** Complete walkthrough for self-hosted (`local-jwt`), custom KMS/broker `TokenProvider`, and live-bank / sandbox verification.
- **[Architecture](docs/architecture.md):** Generated workspace codemap, 5-layer sans-I/O design, boundaries and invariants, and read-only route allowlist.
- **[Consent Lifecycle & Key Custody](docs/consent-and-key-custody.md):** Custody models, multi-application isolation, DST-proof validity, cross-process `PendingAuth`/`SessionRecord`, account reconciliation, and idempotent revocation.
- **[Troubleshooting & ASPSP Quirks](docs/troubleshooting.md):** Strict `ErrorCode`-first classification table, European bank quirk remedies, PSU header all-or-nothing rules, and zero-PII `describe_payload_shape`.
- **[API Reference (docs.rs)](https://docs.rs/rs-enablebanking):** Full rustdoc documentation with feature-flag annotations.
- **[Security Policy](SECURITY.md):** Vulnerability disclosure process, supported versions, and threat-model scope.
- **[Contributing Guide](CONTRIBUTING.md):** Local setup, `.githooks/pre-commit` hook, contributor workflow, and `cargo xtask ci`.
- **Unpublished Workspace Tools (GitHub repository only, excluded from `.crate` tarballs):**
  - [`crates/diagnose`](crates/diagnose/README.md) (`enablebanking-diagnose` CLI) & `scripts/enablebanking_cli_bridge.py` (Python `--json` subprocess bridge).
  - [`crates/mockserver`](crates/mockserver/README.md) (in-process `Transport` + loopback HTTP/1.1 synthetic Enable Banking test server).
  - [`crates/xtask`](crates/xtask/README.md) (doc generation, doc-impact enforcement, Conventional Commit validation, and `cargo xtask ci`).

## Live-Bank Verification CLI (`enablebanking-diagnose`)

An unpublished CLI (`crates/diagnose`) is included in the GitHub repository to verify live banks or Enable Banking's Sandbox Mock ASPSP:

```bash
export ENABLEBANKING_APP_ID="<your-app-uuid>"
export ENABLEBANKING_PRIVATE_KEY_PATH="/path/to/your-private.pem"

# 1. Verify RS256 JWT auth against GET /application
cargo run -p enablebanking-diagnose -- app

# 2. Discover Sandbox Mock ASPSP (or use --country DE for German banks)
cargo run -p enablebanking-diagnose -- aspsps --country FI --service AIS --search "Mock"

# 3. Start consent & save PendingAuth (mode 0600 on Unix)
cargo run -p enablebanking-diagnose -- auth-start \
  --bank "Mock ASPSP" --country FI \
  --redirect-url "https://app.example.test/callback" \
  --pending-out ./pending.json

# 4. Complete consent after browser redirect & save SessionRecord (mode 0600 on Unix)
cargo run -p enablebanking-diagnose -- auth-complete \
  --pending ./pending.json \
  --callback "https://app.example.test/callback?code=...&state=..." \
  --session-out ./session.json

# 5. Fetch all balances & normalized transactions (optionally with --json for Python/scripts)
cargo run -p enablebanking-diagnose -- --json fetch-all \
  --session ./session.json --from 2026-12-01 --status BOOK
```

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
