# `rs-enablebanking`

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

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

## Cargo Features

| Feature | Default | Description |
| --- | :---: | --- |
| `http` | Yes | Enables `HttpTransport` (`reqwest 0.12` + `rustls`, no OpenSSL) |
| `local-jwt` | No | Enables pure-Rust `LocalRsaTokenProvider` (`rsa 0.10` + `base64`) |

## Quick Start

See [docs/getting-started.md](docs/getting-started.md) for a complete walkthrough covering:
- Personal / self-hosted setups (`features = ["http", "local-jwt"]`)
- Distributed mobile / SaaS setups with a custom async `TokenProvider`
- Live-bank & sandbox verification using the unpublished `enablebanking-diagnose` CLI (and its `--json` Python subprocess bridge in `scripts/enablebanking_cli_bridge.py`).

## Live-Bank Verification CLI (`enablebanking-diagnose`)

An unpublished developer CLI (`crates/diagnose`) is included in the workspace to verify live banks or Enable Banking's Sandbox Mock ASPSP:

```bash
export ENABLEBANKING_APP_ID="<your-app-uuid>"
export ENABLEBANKING_PRIVATE_KEY_PATH="/path/to/your-private.pem"

# 1. Verify RS256 JWT auth against GET /application
cargo run -p enablebanking-diagnose -- app

# 2. Discover Sandbox Mock ASPSP (or use --country DE for German banks)
cargo run -p enablebanking-diagnose -- aspsps --country FI --service AIS --search "Mock"

# 3. Start consent & save PendingAuth (mode 0600)
cargo run -p enablebanking-diagnose -- auth-start \
  --bank "Mock ASPSP" --country FI \
  --redirect-url "https://app.example.test/callback" \
  --pending-out ./pending.json

# 4. Complete consent after browser redirect & save SessionRecord (mode 0600)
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
