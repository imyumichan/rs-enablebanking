# AGENTS.md

## Project overview
- Clean-room, pure-Rust Enable Banking (PSD2 AIS) client library across desktop, mobile, and server targets.
- Prioritize financial fidelity, compliant key custody, PII hygiene, and European ASPSP quirk resilience over feature count.
- Keep default builds strictly read-only AIS; any future payment initiation (`payments`) must remain opt-in and off by default.

## Dev environment tips
- Enable the local pre-commit hook once per clone: `git config core.hooksPath .githooks`.
- `crates/{mockserver,diagnose}` and `scripts/` are unpublished (`publish = false` / excluded in [Cargo.toml](Cargo.toml)); keep `mockserver` as a path-only dev-dependency so `cargo package` strips it (RFC 2052), and keep `*.json` excluded.
- Annotate feature-gated public items (`http`, `local-jwt`) with `#[cfg_attr(docsrs, doc(cfg(feature = "...")))]` (CI runs stable rustdoc without `--cfg docsrs`).
- Updates to `enablebanking-diagnose --json` or its 6 wrapped subcommands (`app`, `aspsps`, `auth-start`, `auth-complete`, `fetch-all`, `revoke`) must stay compatible with [scripts/enablebanking_cli_bridge.py](scripts/enablebanking_cli_bridge.py) (verified end-to-end by [crates/diagnose/tests/python_bridge.rs](crates/diagnose/tests/python_bridge.rs)).

## Enable Banking guardrails
- **Sans-I/O & stateless core:** Preserve the 5-layer topology ([docs/architecture.md](docs/architecture.md)) with zero process-global state, sleeps, browser launching, callback listeners, encrypted storage, or scheduling. Restrict network I/O to `HttpTransport` (`http`) and PEM file reads to `LocalRsaTokenProvider::from_pem_file` (`local-jwt`).
- **Zero-C/asm core & signing:** Keep `--no-default-features` and `--no-default-features --features local-jwt` (`rsa 0.10` + `base64`) 100% pure Rust with no `cc`/`cmake`/`nasm` build dependencies (`deny.toml` only bans specific TLS/crypto crates).
- **Read-only route boundary:** Route every outbound `Client` call through `ALLOWED_AIS_ROUTES` in [src/client.rs](src/client.rs); never add raw HTTP write escape hatches.
- **Financial & wire fidelity:** Use `rust_decimal::Decimal` (never `f32`/`f64`) and `jiff` UTC types. Mark new public wire/query structs and wire enums `#[non_exhaustive]` with `Unknown(String)` variants; omit `None` on outbound JSON while tolerating `null` inbound via [src/wire.rs](src/wire.rs).
- **Error & pagination semantics:** Classify API errors by `ErrorCode` first and HTTP status second — never match bank `detail`/`message` text (HTTP `429` mentioning `"consented multiplicity"` is `Error::RateLimited`, not `Error::SessionInvalid`). Preserve already-fetched pages in `FetchCompleteness::PartialFailure` on mid-stream pagination faults.

## Testing instructions
- Full CI & docs matrices live in [.github/workflows/ci.yml](.github/workflows/ci.yml) and [.github/workflows/docs.yml](.github/workflows/docs.yml).
- Verify the pure-Rust zero-C/asm `local-jwt` dependency graph (not run in CI):
  ```sh
  ! cargo tree -p rs-enablebanking --no-default-features --features local-jwt -e build | grep -E '\b(cc|cmake|nasm)\b'
  ```
- For offline protocol tests, use [crates/mockserver](crates/mockserver/README.md) directly as `Arc<dyn Transport>` (works with `--no-default-features`) or via `MockServer::spawn_http()` + `HttpTransport::allow_insecure_loopback_for_tests(true)`.
- Prefix new doc-sync tests with `doc_check_` so `ci.yml` skips them and `docs.yml` runs them.
- After modifying public APIs, `ErrorCode`, routes, `Psu-*` headers, `Cargo.toml` features/MSRV, or `enablebanking-diagnose` flags, run `cargo xtask update-docs && cargo xtask check-docs` before finishing.

## Security considerations
- **Key custody (Enable Banking ToS):** Never embed an application RSA private key in distributed desktop/mobile binaries; those builds omit `local-jwt` and supply a custom `TokenProvider` (KMS/HSM or signing broker).
- **Secrets & PII on new types:** Short-lived credentials (`BearerToken`, `AuthCode`) must zeroize on drop and omit `serde::Serialize`; new PII-bearing structs must redact sensitive fields in `Debug` (canary checks in [tests/redaction_debug.rs](tests/redaction_debug.rs)) and never emit PII to `tracing`.
- **Persistence & live data:** `SessionRecord` contains `SessionId` and account PII — callers must encrypt it at rest. Never put real keys, JWTs, auth codes, IBANs, or live bank payloads in fixtures or docs; run manual sandbox/live checks via `enablebanking-diagnose` ([crates/diagnose/README.md](crates/diagnose/README.md)) with shell-exported env vars only.

## Release instructions
- Keep `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) between releases (or generate entries via `git-cliff` using `cliff.toml` from Conventional Commits); for releases, remove `## [Unreleased]` and its reference link in a release-prep PR merged to `main` before tagging.
