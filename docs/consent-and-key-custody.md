# Consent Lifecycle & Key Custody

Enable Banking combines **application-level RS256 JWT authentication** (identifying your registered application) with **per-user PSD2 OAuth 2.0 browser consents** (valid for up to `aspsp.maximum_consent_validity`, typically 90–180 days). `rs-enablebanking` keeps both concerns non-blocking, stateless, and safe across process restarts.

## Consent & Renewal Lifecycle

```mermaid
sequenceDiagram
    participant App as Host Application
    participant Lib as rs-enablebanking
    participant EB as Enable Banking API
    participant Browser as System Browser / Bank SCA

    App->>Lib: client.aspsps(filter) + compute_valid_until(bank, now, margin)
    Lib->>EB: GET /aspsps
    EB-->>Lib: AspspData (maximum_consent_validity, psu_types, required_psu_headers)
    App->>Lib: client.start_authorization(&req)
    Lib->>EB: POST /auth
    EB-->>Lib: { url, authorization_id }
    Lib-->>App: StartedAuthorization { response, pending }
    Note over App: Persist pending.to_json() across redirect / process death
    App->>Browser: Open response.url (system browser, NOT iframe/WebView)
    Browser-->>App: Redirect to https://.../callback?code=...&state=...
    App->>Lib: parse_auth_callback(&callback_url, &pending.state)
    Lib-->>App: AuthCallbackOutcome::Authorized { code }
    App->>Lib: client.create_session(&code)
    Lib->>EB: POST /sessions
    EB-->>Lib: AuthorizeSessionResponse (one-time AccountResource list)
    Note over App: Persist encrypted SessionRecord via into_session_record()
    Note over App: 90/180 days later -> renew & call reconcile_session_accounts(prev, renewed)
```

## 1. Key Custody Architectures (`TokenProvider`)

Every Enable Banking JWT grants access to **all** sessions belonging to that `ApplicationId`. Choose the custody model matching your deployment:

| Deployment | Recommended Features | `TokenProvider` Implementation | Private Key Location |
| --- | --- | --- | --- |
| Personal / self-hosted single server | `["http", "local-jwt"]` | Built-in `LocalRsaTokenProvider` | Local PKCS#8 or PKCS#1 PEM file (≥ 2048-bit RSA, mode `0600`) |
| Multi-tenant SaaS backend | `["http"]` *(no `local-jwt`)* | Custom async `TokenProvider` | Cloud KMS / HSM (AWS KMS, GCP KMS, Azure Key Vault, PKCS#11) |
| Distributed mobile / desktop app | `["http"]` *(no `local-jwt`)* | Custom async `TokenProvider` calling your authenticated signing broker | Your backend signing service (**never** bundled in client binaries) |
| Custom runtime / WASM / proxy | `default-features = false` | Custom async `TokenProvider` + custom async `Transport` | Caller-managed |

### Multi-Application Isolation (Zero Global State)

Households and multi-tenant services frequently operate multiple Enable Banking applications in one process. `Client` holds no global state and shares an `Arc<dyn Transport>` safely across applications:

```rust,no_run
use std::sync::Arc;
use rs_enablebanking::{Client, TokenProvider, Transport};

fn build_isolated_clients(
    provider_a: Arc<dyn TokenProvider>,
    provider_b: Arc<dyn TokenProvider>,
    shared_transport: Arc<dyn Transport>,
) -> rs_enablebanking::Result<(Client, Client)> {
    let client_a = Client::builder(provider_a)
        .transport(Arc::clone(&shared_transport))
        .build()?;
    let client_b = Client::builder(provider_b)
        .transport(shared_transport)
        .build()?;
    Ok((client_a, client_b))
}
```

## 2. DST-Proof Consent Validity (`compute_valid_until`)

Computing `now + 90 days` in local wall time across an autumn DST fall-back adds 1 extra hour and fails `POST /auth` with HTTP `422`. Always use `compute_valid_until`, which performs pure UTC second arithmetic directly from `aspsp.maximum_consent_validity` minus a safety margin (for example, 1 hour):

```rust
use jiff::{SignedDuration, Timestamp};
use rs_enablebanking::{AspspData, compute_valid_until};

let bank: AspspData = serde_json::from_str(r#"{
    "name": "Dummy Bank AG",
    "country": "DE",
    "maximum_consent_validity": 7776000
}"#).unwrap();

let now: Timestamp = "2026-10-25T00:30:00Z".parse().unwrap();
let valid_until = compute_valid_until(&bank, now, SignedDuration::from_hours(1))?;
assert!(valid_until < now + SignedDuration::from_secs(bank.maximum_consent_validity));
# Ok::<(), rs_enablebanking::Error>(())
```

## 3. Cross-Process Persistence & Encryption at Rest

Mobile OS suspension and web server request boundaries routinely separate `POST /auth` from the OAuth redirect callback and from subsequent daily syncs.

- **`PendingAuth` (`"rs-enablebanking-pending-auth/1"`):** Serializes via `to_json()` / `from_json()` with `#[serde(deny_unknown_fields)]`. Contains `format`, `state`, `authorization_id`, `aspsp`, `psu_type`, `redirect_url`, `requested_valid_until`, `psu_id_hash`, and `created_at` — never private keys, JWTs, or auth codes. Treat `state` as an integrity-protected CSRF secret bound to the initiating user session.
- **`SessionRecord` (`"rs-enablebanking-session/1"`):** Captures the full one-time `AccountResource` list returned by `POST /sessions` (Enable Banking does not repeat all account metadata in `GET /sessions/{id}`). Never embeds RSA private keys, Bearer JWTs, or `AuthCode`s, **but does contain `SessionId` and account PII (IBANs, holder names, postal addresses)**. Callers **must** encrypt persisted `SessionRecord` payloads at rest (e.g., OS Keychain/Keystore, SQLCipher, KMS envelope encryption, or `age`/AEAD with a host-managed key).

### Verifying the Redirect Callback

`parse_auth_callback` trims pasted whitespace/newlines, accepts full `https://...` URLs, `#fragment` callbacks, and bare query strings, rejects duplicate `code`/`state`/`error` parameters, compares `state` in constant time, and separates `AuthCallbackOutcome::Authorized { code }` from `AuthCallbackOutcome::Denied { error, description }`:

```rust
use rs_enablebanking::{AuthCallbackOutcome, Error, generate_csrf_state, parse_auth_callback};

let state = generate_csrf_state();
let ok = parse_auth_callback(
    &format!("  https://app.example.test/cb?code=abc123&state={state}\n"),
    &state,
)?;
assert!(matches!(ok, AuthCallbackOutcome::Authorized { .. }));

let denied = parse_auth_callback(
    &format!("https://app.example.test/cb?error=access_denied&error_description=User+cancelled&state={state}"),
    &state,
)?;
assert!(denied.is_access_denied());

let err = parse_auth_callback(
    "https://app.example.test/cb?code=abc123&state=wrong-state",
    &state,
).unwrap_err();
assert!(matches!(err, Error::CallbackStateMismatch));
# Ok::<(), rs_enablebanking::Error>(())
```

## 4. Reconciling Accounts Across Consent Renewal

When a 90- or 180-day consent expires, `POST /sessions` issues **brand-new session-scoped `AccountUid`s**. Use `SessionRecord::expires_within(now, horizon)` to schedule proactive renewal and `reconcile_session_accounts(&previous.accounts, &renewed.accounts)` to map old accounts to their new `AccountUid`s without guessing:

1. **Tier 1 (`ReconciliationStrategy::PrimaryHash`):** Exact `identification_hash` match.
2. **Tier 2 (`ReconciliationStrategy::SecondaryHash`):** Unique intersection across `identification_hashes`.
3. **Tier 3 (`ReconciliationStrategy::AccountId`):** Unique normalized IBAN or `(scheme_name, identification)` match.
4. **Ambiguity safety:** Multiple equally ranked candidates are never guessed — they are reported in `ReconciliationReport::ambiguous`.

Blocked or closed accounts arrive with `uid: None` and are skipped cleanly by `SessionRecord::queryable_accounts()`.

## 5. Idempotent Session Revocation (`revoke_session`)

`Client::revoke_session(&session_id, &psu)` prevents both infinite cleanup retry loops and accidental dropping of active consents:

- Returns `Ok(RevocationOutcome::Revoked)` on HTTP `2xx`.
- Returns `Ok(RevocationOutcome::AlreadyEnded(reason))` when Enable Banking reports `EXPIRED_SESSION`, `CLOSED_SESSION`, `REVOKED_SESSION`, `SESSION_DOES_NOT_EXIST`, `WRONG_SESSION_STATUS`, or a **bare** HTTP `404` (without an `ErrorCode`).
- Returns `Err(...)` on `403` (e.g., inactive application), coded `404` (e.g., `ACCOUNT_DOES_NOT_EXIST`), `429`, `5xx`, or transport failures so callers retry safely instead of deleting a still-active consent locally.
