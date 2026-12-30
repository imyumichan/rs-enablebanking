# Changelog

All notable changes to `rs-enablebanking` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added
- Initial pure-Rust, read-only Enable Banking (PSD2 AIS) client library (`rs-enablebanking`) implementing all 10 AIS and discovery endpoints with an internal read-only route allowlist.
- Object-safe async `TokenProvider` trait with multi-application zero-global-state isolation and opt-in pure-Rust `LocalRsaTokenProvider` (`local-jwt` feature, `rsa 0.10`, PKCS#8 + PKCS#1 PEM, clock-driven token caching, 24h TTL ceiling, directory-path rejection).
- Sans-I/O `Transport` trait and hardened `HttpTransport` (`http` feature, `reqwest` + `rustls`, HTTPS enforcement, HTTP `3xx` redirect blocking, streaming 16 MiB response cap).
- Compile-time distinct identity newtypes (`AccountUid` vs. `IdentificationHash`, `EntryReference` vs. `TransactionHandle`), `Currency` (including ISO 4217 `XXX`), exact `rust_decimal::Decimal` `Amount`, `DateRange`, and resilient wire serde codecs (`null_as_default`, `opt_empty_str_as_none`, `opt_flexible_date`, `opt_string_or_int`, `one_or_many`, `Unknown(String)` enums, `"DRBT"` alias).
- Consent & session lifecycle primitives: DST-proof UTC `compute_valid_until`, portable `PendingAuth` & `SessionRecord`, constant-time `parse_auth_callback` (full URL/query/`#fragment`/whitespace/duplicate-param guard/`access_denied`), idempotent `revoke_session`, and 3-tier `reconcile_session_accounts`.
- Bounded, cycle-safe, verbatim-replay pagination (`transactions_page`, `transactions_all`) preserving already-fetched pages in `FetchCompleteness::PartialFailure`.
- All 43 documented `ErrorCode`s + strict `ErrorCode`-first classification (never regex-matching `detail`) + defensive clamped `Retry-After` parser.
- Real-world ASPSP quirk helpers: `select_balance` (including `ITAV`), `signed_amount` + `has_sign_contradiction`, `effective_date` (`1970-01-01` placeholder skip), directional `counterparty()` (with BLIK `address_line` fallback), and versioned SHA-256 `fingerprint_transactions`.
- Secret hygiene (`zeroize`, redacted `Debug`, zero-PII `describe_payload_shape`).
- Unpublished workspace crates: `crates/mockserver` (offline synthetic Enable Banking server over in-process `Transport` and loopback HTTP/1.1) and `crates/diagnose` (`enablebanking-diagnose` read-only CLI with `--json` output + Python subprocess bridge).

[0.1.0]: https://github.com/imyumichan/rs-enablebanking/releases/tag/v0.1.0
