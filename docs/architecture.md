# Architecture of `rs-enablebanking`

`rs-enablebanking` is organized into five strictly layered modules around a **sans-I/O, read-only Account Information Services (AIS) core**. No layer outside the opt-in `HttpTransport` (`http` feature) or `LocalRsaTokenProvider::from_pem_file` (`local-jwt` feature) performs network sockets, TLS, sleeps, browser launches, or filesystem I/O.

## Layer Topology

```mermaid
flowchart TB
    ROOT["Crate Root: Public API, Feature Gates & Doctests (src/lib.rs)"]
    L5["Layer 5: Lifecycle, Pagination, PSU & Quirk Helpers\n(src/session.rs, src/callback.rs, src/pagination.rs, src/psu.rs, src/helpers.rs)"]
    L4["Layer 4: Read-Only AIS Client, Route Allowlist & Wire Models\n(src/client.rs, src/models/*)"]
    L3["Layer 3: Pluggable Async Transport\n(src/transport.rs: Transport trait + optional HttpTransport)"]
    L2["Layer 2: Pluggable Async Auth & Key Custody\n(src/auth.rs: TokenProvider trait + optional LocalRsaTokenProvider)"]
    L1["Layer 1: Primitives, Secrets, Resilient Wire Codec, Errors & Clock\n(src/types.rs, src/secret.rs, src/wire.rs, src/error.rs, src/clock.rs)"]

    ROOT --> L5
    ROOT --> L4
    L5 --> L4
    L4 --> L3
    L4 --> L2
    L4 --> L1
    L5 --> L1
    L3 --> L1
    L2 --> L1
```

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
| [`crates/mockserver/`](../crates/mockserver/README.md) | Stateful offline synthetic Enable Banking API server (in-process Transport and loopback HTTP/1.1) (`publish = false`) |
| [`crates/diagnose/`](../crates/diagnose/README.md) | Read-only Enable Banking live-bank and sandbox diagnostic CLI built on rs-enablebanking (`publish = false`) |
| [`crates/xtask/`](../crates/xtask/README.md) | Internal workspace maintenance and documentation automation tasks for rs-enablebanking (`publish = false`) |
| `examples/` | Compile-checked library examples (`sandbox_smoke`, `custom_token_provider`) |
| `scripts/` | Unpublished helper scripts (`enablebanking_cli_bridge.py`) |
| `tests/` | Offline integration, quirk, security/canary, transport, and proptest suites |
| `docs/` | Developer guides (included in published crate for doctests) |
<!-- END GENERATED WORKSPACE LAYOUT -->

## Architectural Invariants & Boundaries

Every layer enforces strict negative invariants — things the library must **never** do:

- **No hidden I/O or timing:** Zero sockets, TLS, sleeps, browser launches, callback listeners, or filesystem I/O outside `HttpTransport` (`http`) and `LocalRsaTokenProvider::from_pem_file` (`local-jwt`).
- **No process-global state:** Zero static mutable state or singletons; `Client` is cheaply `Clone`-able (`Arc`) so isolated applications can share one `Transport`.
- **No write routes in default builds:** Zero `/payments` types, endpoints, or generic raw HTTP write escape hatches; every outbound request passes `ALLOWED_AIS_ROUTES`.
- **No text-matching error classification:** Zero substring matching on bank `detail` or `message` text — classify strictly by `ErrorCode` first and HTTP status second.
- **No outbound JSON `null`s:** Omit `None` and empty optional fields on outbound requests while tolerating inbound `null`s via `src/wire.rs`.
- **No `unsafe`, panics, floats, or secret/PII leaks:** Enforce `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, exact `rust_decimal::Decimal` money (never `f32`/`f64`), zeroized non-serializable `BearerToken`/`AuthCode`, and redacted PII in `fmt::Debug` and `tracing`.

## Layer-by-Layer Responsibilities

### Crate Root (`src/lib.rs`)

- Enforces crate-wide safety lints: `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]` (relaxed only in tests), and `#![warn(missing_docs)]`.
- Declares `#![cfg_attr(docsrs, feature(doc_cfg))]` so feature-gated items (`http` and `local-jwt`) display feature badges on `docs.rs`.
- Re-exports the curated public API surface at crate root and compiles external Markdown guides under `#[cfg(doctest)] mod external_docs`.

### Layer 1: Core Primitives, Secrets, Wire Codec, Errors & Clock

- **Validated Identity & Domain Types (`src/types.rs`):**
  - Separates session-scoped `AccountUid` (UUID required by `/accounts/{uid}/...`) from cross-session `IdentificationHash`, and account-scoped `EntryReference` from ephemeral `TransactionHandle`, preventing identifier mix-ups at compile time.
  - Enforces exact `rust_decimal::Decimal` money (`Amount`) paired with ISO 4217 `Currency` (explicitly preserving `Currency::XXX` for multi-currency/unknown accounts).
  - Provides `ApplicationId`, `AuthorizationId`, `CountryCode`, `AspspRef` (`(name, country)`), normalized `Iban`, and `DateRange` (`All`, `From(Date)`, `Between { from, to }`) making `422 DATE_TO_WITHOUT_DATE_FROM` unrepresentable.
- **Zeroized, Redacted Secrets (`src/secret.rs`):**
  - `BearerToken`, `AuthCode`, and `SessionId` wrap `zeroize::Zeroizing<String>` and redact in `Debug`/`Display`.
  - `BearerToken` and `AuthCode` intentionally omit `serde::Serialize` so short-lived credentials cannot be accidentally persisted into JSON state files.
- **Resilient Wire Codec & Shape Renderer (`src/wire.rs`):**
  - Handles documented real-world Enable Banking wire quirks without losing fidelity: `null_as_default`, `opt_empty_str_as_none`, `opt_flexible_date` (civil `YYYY-MM-DD` or ISO datetime prefix), `opt_string_or_int` (integer `member_id`), `one_or_many` (single object or array for additional account IDs), and `opt_decimal_str_or_num`.
  - `define_wire_enum!` generates `#[non_exhaustive]` enums with lossless `Unknown(String)` round-tripping and wire aliases (e.g., `"DBIT" | "DRBT"`).
  - `describe_payload_shape` renders depth-bounded (max depth 16, max 64 keys/object), zero-PII structural JSON shapes for deserialization diagnostics.
- **Semantic Error Taxonomy (`src/error.rs`):**
  - Models all 43 documented Enable Banking `ErrorCode`s plus `Unknown(String)`.
  - `classify_api_error` branches strictly on `ErrorCode` first and HTTP status second — **never** substring-matching bank `detail` text — so HTTP `429` responses mentioning `"consented multiplicity"` are always `Error::RateLimited` and never `Error::SessionInvalid`.
  - `parse_retry_after` parses both delta-seconds and RFC 7231 HTTP-date values relative to an injectable `Clock`, clamping delays to 7 days and returning `None` on malformed input without panicking.
- **Injectable Wall Clock (`src/clock.rs`):**
  - Object-safe `Clock` trait (`SystemClock` default) drives deterministic JWT caching/renewal, `PendingAuth` timestamps, and `Retry-After` date math without sleeping.

### Layer 2: Pluggable Async Auth & Key Custody (`src/auth.rs`)

- **Object-safe `TokenProvider`:** Decouples Enable Banking RS256 Bearer JWT issuance from `Client` so callers can plug in local keys, Cloud KMS / HSM signers, or server-side signing brokers (required by Enable Banking ToS for distributed desktop/mobile binaries).
- **Optional `LocalRsaTokenProvider` (`local-jwt` feature):** 100% pure-Rust RS256 signing via `rsa 0.10` + `base64 0.22` (zero C/CMake/NASM toolchain). Decodes both PKCS#8 and PKCS#1 PEMs (≥ 2048 bits), explicitly rejects directory paths, enforces Enable Banking's 60s..=86,400s TTL bounds, caches JWTs until `now + renewal_margin >= expires_at` behind a poison-safe `Mutex`, and wipes private key material and cached tokens on drop.

### Layer 3: Pluggable Async Transport (`src/transport.rs`)

- **Sans-I/O `Transport` trait:** Sends `HttpRequest` (storing `authorization: Option<BearerToken>` separately from `headers` so `Debug` redaction never leaks JWTs) and returns raw `HttpResponse`.
- **Optional `HttpTransport` (`http` feature, default):** Backed by `reqwest 0.12` + `rustls` (zero OpenSSL, `native-tls`, or `aws-lc-rs`). Enforces `https://` for remote hosts (loopback `http://` only via explicit test opt-in), unconditionally disables HTTP redirects (`redirect::Policy::none()`, returning `TransportErrorKind::RedirectBlocked` on any `3xx` to protect Bearer JWTs), and enforces streaming `max_response_bytes` limits (default 16 MiB).

### Layer 4: Read-Only AIS Client & Wire Models (`src/client.rs`, `src/models/`)

- **`Client` & `ClientBuilder` (`src/client.rs`):** Cheaply `Clone`-able (`Arc`), holds zero process-global state, and allows multiple isolated Enable Banking applications to share one `Arc<dyn Transport>`.
- **Compile-Time & Runtime Read-Only Guard:** Default builds compile zero `/payments` types or endpoints and expose no generic raw HTTP write method. As defense-in-depth, every request passes through `enforce_read_only_route` against `ALLOWED_AIS_ROUTES`, returning `Error::ReadOnlyViolation` before requesting a JWT or touching `Transport`.

#### Permitted Read-Only AIS Routes (`ALLOWED_AIS_ROUTES`)

<!-- BEGIN GENERATED ROUTES -->
| # | Method | Route Template | Purpose |
| :---: | :---: | --- | --- |
| 1 | `GET` | `/application` | Inspect registered application metadata (`Client::application`) |
| 2 | `GET` | `/aspsps` | Discover supported ASPSPs and consent constraints (`Client::aspsps`) |
| 3 | `POST` | `/auth` | Initiate PSD2 browser OAuth authorization (`Client::start_authorization`) |
| 4 | `POST` | `/sessions` | Exchange single-use OAuth `code` for session & one-time accounts (`Client::create_session`) |
| 5 | `GET` | `/sessions/{session_id}` | Inspect live session status and queryable UIDs (`Client::session`) |
| 6 | `DELETE` | `/sessions/{session_id}` | Idempotently close/revoke an active consent (`Client::revoke_session`) |
| 7 | `GET` | `/accounts/{account_id}/details` | Fetch refreshed metadata for one account (`Client::account_details`) |
| 8 | `GET` | `/accounts/{account_id}/balances` | Fetch account balances (`Client::balances`) |
| 9 | `GET` | `/accounts/{account_id}/transactions` | Fetch paginated account transactions (`Client::transactions_page`, `Client::transactions_all`) |
| 10 | `GET` | `/accounts/{account_id}/transactions/{transaction_id}` | Fetch single transaction detail by handle (`Client::transaction_details`) |
<!-- END GENERATED ROUTES -->

- **Wire Models (`src/models/`):** Split by domain (`application.rs`, `aspsp.rs`, `session.rs`, `account.rs`, `balance.rs`, `transaction.rs`, and shared ISO 20022 structures in `mod.rs`). All public wire and query structs/enums (excluding opaque builders) are `#[non_exhaustive]`; outbound requests omit `None`/empty fields so zero JSON `null`s are sent; all PII-bearing models redact sensitive fields in `Debug`.

### Layer 5: Lifecycle, Pagination, PSU & Quirk Helpers

- **OAuth Redirect Callback (`src/callback.rs`):** `PendingAuth` (`"rs-enablebanking-pending-auth/1"`, `#[serde(deny_unknown_fields)]`), 128-bit CSPRNG `generate_csrf_state`, and `parse_auth_callback` (handling full URLs, `#fragment`, bare query strings, whitespace, duplicate-parameter pollution rejection, constant-time `state` verification, and `error=access_denied`).
- **Session Persistence & Reconciliation (`src/session.rs`):** `SessionRecord` (`"rs-enablebanking-session/1"`, `#[serde(deny_unknown_fields)]`), DST-proof pure-UTC `compute_valid_until`, `RevocationOutcome` (`Revoked` vs. `AlreadyEnded` on session-end codes or bare HTTP `404`), and 3-tier deterministic `reconcile_session_accounts` (`PrimaryHash` → `SecondaryHash` → `AccountId`, reporting ties in `ambiguous`).
- **Bounded, Cycle-Safe Pagination (`src/pagination.rs` + `Client::transactions_all`):** Snapshots `TransactionsQuery` and `PsuHeaders` verbatim across follow-up pages, continues across empty `transactions: []` pages when `continuation_key` is present, tracks all seen cursors in a `HashSet` (catching immediate and multi-step cycles), enforces `max_pages`, and preserves already-fetched pages in `FetchCompleteness::PartialFailure` on any page `k > 1` fault.
- **PSD2 PSU Headers (`src/psu.rs`):** Typed 8-header `PsuHeaders` container with control-byte/coordinate validation and `validate_for_aspsp` enforcing Enable Banking's all-or-nothing rule (`PsuMode::Background` vs. `PsuMode::Online`).

#### Supported PSD2 `Psu-*` Headers (`ALL_PSU_HEADERS`)

<!-- BEGIN GENERATED PSU HEADERS -->
| HTTP Header | Rust Constant | Builder Method |
| --- | --- | --- |
| `Psu-Ip-Address` | `PSU_IP_ADDRESS` | `PsuHeaders::ip_address` |
| `Psu-User-Agent` | `PSU_USER_AGENT` | `PsuHeaders::user_agent` |
| `Psu-Referer` | `PSU_REFERER` | `PsuHeaders::referer` |
| `Psu-Accept` | `PSU_ACCEPT` | `PsuHeaders::accept` |
| `Psu-Accept-Charset` | `PSU_ACCEPT_CHARSET` | `PsuHeaders::accept_charset` |
| `Psu-Accept-Encoding` | `PSU_ACCEPT_ENCODING` | `PsuHeaders::accept_encoding` |
| `Psu-Accept-Language` | `PSU_ACCEPT_LANGUAGE` | `PsuHeaders::accept_language` |
| `Psu-Geo-Location` | `PSU_GEO_LOCATION` | `PsuHeaders::geo_location` / `PsuHeaders::geo_location_raw` |
<!-- END GENERATED PSU HEADERS -->

- **Lossless Quirk Helpers (`src/helpers.rs`):** `select_balance` (including `ITAV`-only accounts), `Transaction::signed_amount` + `has_sign_contradiction` + `has_negative_debit_wire_amount`, `Transaction::effective_date` (skipping `<= 1970-01-01`), directional `Transaction::counterparty` + `CounterpartyView::display_name` (BLIK `address_line` fallback), and versioned SHA-256 `fingerprint_transactions` (`"eb-fp1:<hex>"`).

## Workspace Utilities (`crates/mockserver`, `crates/diagnose`, `crates/xtask`, `scripts/`)

All companion crates and helper scripts are unpublished (`publish = false` / excluded via `Cargo.toml`) so the published `rs-enablebanking` crate stays a lean, pure-library dependency:

- **[`crates/mockserver`](../crates/mockserver/README.md):** Stateful offline synthetic Enable Banking server implementing `Transport` in-process (even under `--no-default-features`) and spawning an ephemeral loopback HTTP/1.1 server (`MockServer::spawn_http`) for `HttpTransport` and CLI tests, with preset scenarios covering strict continuation binding, empty middle pages, cycles, page-2 `429`/`502`, revocation matrix, and real-world bank quirks.
- **[`crates/diagnose`](../crates/diagnose/README.md) (`enablebanking-diagnose`):** Read-only developer diagnostic CLI built strictly on `rs-enablebanking`'s public API (`app`, `aspsps`, `auth-start`, `auth-complete`, `session`, `accounts`, `balances`, `transactions`, `fetch-all`, `revoke`), supporting versioned `"enablebanking-diagnose/1"` `--json` output and mode `0600` persistence on Unix.
- **[`crates/xtask`](../crates/xtask/README.md) (`cargo xtask`):** Internal workspace automation for refreshing/verifying generated documentation blocks (`update-docs`, `check-docs`), enforcing PR doc-impact and Conventional Commit checks (`check-doc-impact`, `check-commit-subject`), and running the full local CI matrix (`ci`).
- **`scripts/enablebanking_cli_bridge.py`:** Zero-dependency Python subprocess wrapper around `enablebanking-diagnose --json` for the core 6-step workflow.
- **`examples/`:** Compile-checked library examples (`sandbox_smoke.rs` and `custom_token_provider.rs`).
