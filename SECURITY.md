# Security Policy

`rs-enablebanking` is a pure-Rust Enable Banking PSD2 Account Information Services (AIS) client library designed around strict secret hygiene, PII redaction, pluggable key custody, and read-only enforcement.

## Supported Versions

Security fixes are released for the latest minor release series:

| Version | Supported |
| --- | --- |
| `0.1.x` (latest minor release) | :white_check_mark: |
| `< 0.1.0` | :x: |

## Reporting a Vulnerability

**Please do not open a public GitHub issue, pull request, or discussion for a suspected security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

- <https://github.com/imyumichan/rs-enablebanking/security/advisories/new>

To help us reproduce and assess the issue quickly, please include:

- **Affected version and Cargo feature flags** (for example, default `http`, `local-jwt`, or `--no-default-features`).
- **Reproduction steps** or a minimal synthetic test case.
- **Expected vs. actual behavior** and the security impact (which boundary or invariant is violated).
- **Suggested mitigation or patch**, if you have one.

> **Important — Never include live secrets or banking data in reports:**
> Do **not** attach or paste real RSA private keys (`.pem`/`.key`), Enable Banking Bearer JWTs, OAuth authorization codes, live `SessionId`s, IBANs, account holder names, or raw live banking payloads. Use synthetic placeholders or offline fixtures instead.

## Security Scope & Threat Model Boundaries

`rs-enablebanking` is a sans-I/O library core with optional HTTP transport (`http`) and local RS256 signing (`local-jwt`). The sections below define what is covered by this policy versus what remains the responsibility of the host application and runtime environment.

### In Scope

Vulnerabilities affecting the library's own security invariants are in scope:

- **Secret and PII leakage:** Accidental exposure of secrets or banking PII in `fmt::Debug`, `fmt::Display`, `tracing` events, error messages, or serialization — including `BearerToken`, `AuthCode`, `SessionId`, `Iban`, `Amount`, `PsuHeaders`, `ApiError`, and PII-bearing wire models (as well as `BearerToken` or `AuthCode` accidentally becoming serializable via `serde::Serialize`).
- **Key-material handling & zeroization (`local-jwt`):** Failure to zeroize private key material or cached tokens on drop in `LocalRsaTokenProvider`, acceptance of weak RSA keys (`< 2048` bits), or malformed JWT signing/validation behavior.
- **Read-only route boundary bypass:** Any way to issue non-AIS write requests or bypass `ALLOWED_AIS_ROUTES` (enforced via `Error::ReadOnlyViolation`) in default read-only builds.
- **HTTP transport hardening (`http`):** Bypasses of `HttpTransport` protections — including `https://` enforcement for remote hosts, unconditional `3xx` redirect blocking (preventing Bearer JWT forwarding to redirect targets), `rustls`-only TLS configuration, and streaming response size caps (default 16 MiB).
- **OAuth callback & CSRF validation:** Bypasses of constant-time `state` comparison, duplicate parameter rejection, or `Error::CallbackStateMismatch` enforcement in `parse_auth_callback`.
- **Memory safety & supply-chain crypto/TLS policy:** Violations of `#![forbid(unsafe_code)]`, introduction of banned C/native TLS or crypto dependencies in [deny.toml](deny.toml) (`openssl`, `openssl-sys`, `native-tls`, `aws-lc-rs`, `aws-lc-sys`), or C/assembly build dependencies entering the core or `local-jwt` dependency graph.

### Out of Scope / Caller Responsibility

The following are outside `rs-enablebanking`'s trust boundary and must be addressed by the integrating application or deployment environment:

- **Application RSA private key custody:** Enable Banking's Terms of Service prohibit embedding an application's RSA private key in distributed desktop or mobile binaries. Distributed clients must omit the `local-jwt` feature and implement a custom `TokenProvider` backed by Cloud KMS/HSM or an authenticated backend signing broker. See [docs/consent-and-key-custody.md](docs/consent-and-key-custody.md) for recommended architectures.
- **Encryption at rest for persisted state:** `PendingAuth` (which holds the OAuth CSRF `state` bound to an initiating user session) and `SessionRecord` (which holds `SessionId` and account PII such as IBANs, holder names, and postal addresses) serialize to plain JSON by design because the library performs no storage I/O. Callers are responsible for protecting and encrypting persisted JSON at rest (for example via OS Keychain/Keystore, SQLCipher, KMS envelope encryption, or AEAD).
- **Host environment & trusted proxies:** Compromised host machines, memory dumps by privileged local processes, or TLS-intercepting corporate/local proxies explicitly trusted by the host OS certificate store.
- **Upstream & third-party services:** Vulnerabilities, outages, or ASPSP-side authorization bugs in Enable Banking's API servers or downstream banks (ASPSPs). Report those directly to Enable Banking or the respective institution.
