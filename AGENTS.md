# AGENTS.md

## Guardrails & architecture
- **Read-only AIS boundary:** Default builds stay strictly read-only AIS (any future `payments` must be opt-in and off by default). Route every outbound `Client` call through `ALLOWED_AIS_ROUTES` in [src/client.rs](src/client.rs); never add raw HTTP write escape hatches.
- **Sans-I/O & zero global state:** Preserve the 5-layer topology ([docs/architecture.md](docs/architecture.md)) with zero process-global state, sleeps, browser launches, callback listeners, encrypted storage, or scheduling. Confine I/O to `HttpTransport` (`http`) and `LocalRsaTokenProvider::from_pem_file` (`local-jwt`).
- **Zero-C/asm core & signing:** Keep `--no-default-features` and `--no-default-features --features local-jwt` (`rsa 0.10` + `base64`) free of `cc`/`cmake`/`nasm` build dependencies (`deny.toml` only bans specific TLS/crypto crates).
- **Financial & wire fidelity:** Use `rust_decimal::Decimal` (never `f32`/`f64`) and `jiff` UTC types. Mark public wire/query structs and wire enums `#[non_exhaustive]` with `Unknown(String)` variants; omit `None` outbound and tolerate `null` inbound via [src/wire.rs](src/wire.rs).
- **Error & pagination semantics:** Classify API errors by `ErrorCode` first and HTTP status second — never match bank `detail`/`message` text (HTTP `429` mentioning `"consented multiplicity"` is `Error::RateLimited`, not `Error::SessionInvalid`). Preserve already-fetched pages in `FetchCompleteness::PartialFailure` on mid-stream faults.

## Packaging & tooling traps
- Enable the local pre-commit hook once per clone: `git config core.hooksPath .githooks`.
- `crates/{mockserver,diagnose,xtask}` and `scripts/` are unpublished (`publish = false` / excluded in [Cargo.toml](Cargo.toml)); keep `mockserver` as a path-only dev-dependency so `cargo package` strips it (RFC 2052), and keep `*.json` excluded.
- Annotate feature-gated public items (`http`, `local-jwt`) with `#[cfg_attr(docsrs, doc(cfg(feature = "...")))]` (CI runs stable rustdoc without `--cfg docsrs`).
- Keep `enablebanking-diagnose --json` and its 6 wrapped subcommands (`app`, `aspsps`, `auth-start`, `auth-complete`, `fetch-all`, `revoke`) compatible with [scripts/enablebanking_cli_bridge.py](scripts/enablebanking_cli_bridge.py) (tested in [crates/diagnose/tests/python_bridge.rs](crates/diagnose/tests/python_bridge.rs)).

## Testing instructions
- Run `cargo xtask ci` for full local CI + docs + pure-Rust zero-C/asm build-dep checks (mirrors [.github/workflows/ci.yml](.github/workflows/ci.yml) and [.github/workflows/docs.yml](.github/workflows/docs.yml)).
- After changing public APIs, `ErrorCode`, routes, `Psu-*` headers, `Cargo.toml` features/MSRV, or `enablebanking-diagnose` flags, run `cargo xtask update-docs && cargo xtask check-docs`.
- Prefix doc-sync tests with `doc_check_` so `ci.yml` skips them and `docs.yml` runs them.
- For offline protocol tests, use [crates/mockserver](crates/mockserver/README.md) as `Arc<dyn Transport>` (works with `--no-default-features`) or via `MockServer::spawn_http()` + `HttpTransport::allow_insecure_loopback_for_tests(true)`.

## Security redlines
- Disclosure policy and threat model: [SECURITY.md](SECURITY.md).
- **Key custody (Enable Banking ToS):** Never embed an application RSA private key in distributed desktop/mobile binaries; omit `local-jwt` and supply a custom `TokenProvider` (KMS/HSM or signing broker).
- **Secrets & PII:** Short-lived credentials (`BearerToken`, `AuthCode`) must zeroize on drop and omit `serde::Serialize`; redact PII in `Debug` (canary checks in [tests/redaction_debug.rs](tests/redaction_debug.rs)) and never emit PII to `tracing`.
- **Persistence & live data:** `SessionRecord` contains `SessionId` and account PII — callers must encrypt it at rest. Never commit real keys, JWTs, auth codes, IBANs, or live bank payloads; run manual live checks via `enablebanking-diagnose` ([crates/diagnose/README.md](crates/diagnose/README.md)) with shell-exported env vars only.

## Release instructions
- Use Conventional Commits (parsed by `git-cliff` via `cliff.toml`).
- Keep `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) between releases; remove `## [Unreleased]` and its reference link in a release-prep PR merged to `main` before tagging.
