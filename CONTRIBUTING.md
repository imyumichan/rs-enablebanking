# Contributing to `rs-enablebanking`

Thank you for contributing to `rs-enablebanking`. This guide covers local setup, engineering and security invariants, testing with `mockserver`, documentation sync expectations, and the full CI verification suite.

## Prerequisites

- **Rust 1.88+** (Edition 2024) with `rustfmt` and `clippy` components installed
- Optional local tooling:
  - [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) for supply-chain, license, and crypto/TLS ban verification
  - [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov) for HTML/LCOV coverage inspection

## Workspace Layout

```text
rs-enablebanking/
├── src/                      # Publishable `rs-enablebanking` library crate
│   ├── lib.rs                # Crate root: public re-exports, feature gates, docs.rs doc_cfg, Markdown doctests
│   ├── types.rs              # Layer 1: AccountUid, IdentificationHash, EntryReference, TransactionHandle, Amount, Currency, DateRange, Iban
│   ├── secret.rs             # Layer 1: Zeroized, redacted BearerToken, AuthCode, SessionId
│   ├── clock.rs              # Layer 1: Injectable Clock trait & SystemClock
│   ├── wire.rs               # Layer 1: Resilient serde helpers, define_wire_enum!, describe_payload_shape
│   ├── error.rs              # Layer 1: Error, ApiError, ErrorCode (43 + Unknown), classify_api_error, parse_retry_after
│   ├── auth.rs               # Layer 2: Async TokenProvider trait & optional LocalRsaTokenProvider (`local-jwt`)
│   ├── transport.rs          # Layer 3: Async Transport trait & optional rustls HttpTransport (`http`)
│   ├── client.rs             # Layer 4: Read-only Client, ClientBuilder, ALLOWED_AIS_ROUTES, all 10 AIS endpoints
│   ├── models/               # Layer 4: Wire models (application, aspsp, session, account, balance, transaction, ISO 20022)
│   ├── callback.rs           # Layer 5: PendingAuth, generate_csrf_state, constant-time parse_auth_callback
│   ├── session.rs            # Layer 5: SessionRecord, compute_valid_until, RevocationOutcome, reconcile_session_accounts
│   ├── pagination.rs         # Layer 5: TransactionsQuery, PaginationOptions, TransactionPageSet, FetchCompleteness
│   ├── psu.rs                # Layer 5: 8-header PsuHeaders & validate_for_aspsp all-or-nothing guard
│   └── helpers.rs            # Layer 5: select_balance, signed_amount, effective_date, counterparty, fingerprint_transactions
├── crates/
│   ├── mockserver/           # Unpublished (`publish = false`) in-process & loopback HTTP/1.1 synthetic Enable Banking server
│   └── diagnose/             # Unpublished (`publish = false`) read-only live-bank/sandbox CLI (`enablebanking-diagnose`)
├── examples/                 # Compile-checked library examples (`sandbox_smoke`, `custom_token_provider`)
├── scripts/                  # Unpublished helper scripts (`enablebanking_cli_bridge.py`)
├── tests/                    # Offline integration, quirk, security/canary, transport, and proptest suites
└── docs/                     # Developer guides (included in published crate for doctests)
```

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
   - Keep `crates/diagnose/README.md` synchronized with `enablebanking-diagnose --help` (enforced by `doc_check_*` tests in CI).

### Code-to-Documentation Checklist

When changing public APIs, CLI flags, or protocol behavior, review and update the matching docs:

| Changed Area | Docs to Review / Refresh |
| --- | --- |
| `src/lib.rs`, `Cargo.toml` (features, exports) | [src/lib.rs](src/lib.rs), [README.md](README.md), [docs/architecture.md](docs/architecture.md) |
| `src/auth.rs`, `src/callback.rs`, `src/session.rs` | [docs/consent-and-key-custody.md](docs/consent-and-key-custody.md), [docs/getting-started.md](docs/getting-started.md), [docs/architecture.md](docs/architecture.md) |
| `src/client.rs`, `src/models/`, `src/pagination.rs`, `src/helpers.rs` | [docs/troubleshooting.md](docs/troubleshooting.md), [docs/architecture.md](docs/architecture.md), [README.md](README.md) |
| `src/error.rs`, `src/psu.rs`, `src/wire.rs` | [docs/troubleshooting.md](docs/troubleshooting.md), [docs/architecture.md](docs/architecture.md) |
| `crates/diagnose/` (CLI flags, env vars, subcommands) | [crates/diagnose/README.md](crates/diagnose/README.md), [README.md](README.md), [docs/getting-started.md](docs/getting-started.md), `scripts/enablebanking_cli_bridge.py` |
| `crates/mockserver/` (defaults, scenarios, helpers) | [crates/mockserver/README.md](crates/mockserver/README.md) |

## Running the Full CI Verification Suite Locally

GitHub Actions splits verification into **CI** (`.github/workflows/ci.yml`: formatting, Clippy, `deny.toml` policy/crypto bans, cross-platform tests, and package verification) and **Docs** (`.github/workflows/docs.yml`: rustdoc under all feature modes, doctests across feature permutations, and `doc_check_*` sync/link integrity checks).

### Enable the Local Pre-Commit Hook

A pre-commit hook at `.githooks/pre-commit` runs the full feature-matrix test and doctest suite before every commit. Enable it once per clone:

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

# 5. Documentation checks (rustdoc, doctests across feature combos, doc_check_* sync/link checks)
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

### Optional Code Coverage (`cargo-llvm-cov`)

```bash
cargo llvm-cov --workspace --all-features --html
```

## Testing Patterns

- **Offline synthetic protocol tests (`crates/mockserver`):** Use `MockServer` directly as an in-process `Arc<dyn Transport>` (works even under `--no-default-features`) or spawn a loopback HTTP/1.1 listener via `MockServer::spawn_http()` with `HttpTransport::allow_insecure_loopback_for_tests(true)`. See [crates/mockserver/README.md](crates/mockserver/README.md).
- **Canary zero-leak & `proptest` suites:** New PII-bearing structs or parsers must add redaction assertions in `tests/redaction_debug.rs` / `tests/errors_and_security.rs` and zero-panic property tests where untrusted input is parsed.
- **Manual live/sandbox verification:** Never require live credentials in CI. For manual checks against Enable Banking's Sandbox Mock ASPSP or a personal Linked Account, use `enablebanking-diagnose` ([crates/diagnose/README.md](crates/diagnose/README.md)) with credentials exported only in your local shell environment.
