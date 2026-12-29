# mockserver

`mockserver` is an unpublished (`publish = false`), stateful synthetic Enable Banking API server for deterministic offline testing. It implements `rs_enablebanking::Transport` directly in-process (working even under `--no-default-features`) and can also bind an ephemeral loopback TCP HTTP/1.1 listener (`127.0.0.1:0`) via `MockServer::spawn_http` to test `HttpTransport`, JWT header forwarding, `307` redirect blocking, and `Retry-After` parsing over real sockets.

Because it is an unpublished workspace member referenced only under `[dev-dependencies]`, it is excluded from published `rs-enablebanking` `.crate` tarballs and downstream builds.

## Quick Usage

Inject `Arc<MockServer>` into `Client::builder` directly in memory for sans-I/O tests:

```rust
use std::sync::Arc;
use mockserver::MockServer;
use rs_enablebanking::{
    AuthTokenError, BearerToken, BoxFuture, Client, CountryCode, AspspsFilter, Service,
    TokenProvider, Transport,
};

struct DummyTokenProvider;

impl TokenProvider for DummyTokenProvider {
    fn bearer_token<'a>(&'a self) -> BoxFuture<'a, Result<BearerToken, AuthTokenError>> {
        Box::pin(async { BearerToken::new("dummy.jwt.token").map_err(|e| AuthTokenError::Provider(e.to_string())) })
    }
}

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let server = Arc::new(MockServer::new());
let client = Client::builder(Arc::new(DummyTokenProvider))
    .transport(Arc::clone(&server) as Arc<dyn Transport>)
    .build()?;

let app = client.application().await?;
assert_eq!(app.name, "Dummy Enable Banking App");

let banks = client
    .aspsps(&AspspsFilter::new().country(CountryCode::new("DE")?).service(Service::Ais))
    .await?;
assert_eq!(banks.len(), 1);
assert_eq!(banks[0].name, "Dummy Bank AG");
assert_eq!(server.recorded_requests().len(), 2);
# Ok(())
# }
```

To test over real loopback HTTP sockets with `HttpTransport`, spawn the server and enable loopback opt-in:

```rust,ignore
let running = server.spawn_http().await?;
let transport = HttpTransport::builder()
    .allow_insecure_loopback_for_tests(true)
    .build()?;
let client = Client::builder(provider)
    .transport(Arc::new(transport))
    .base_url(running.base_url())
    .allow_insecure_redirect_urls_for_tests(true)
    .build()?;
```

## Synthetic Defaults (`mockserver::scenarios`)

All fixtures use 100% fictional dummy identifiers and amounts — zero personal or live banking data.

| Setting | Default Value |
| --- | --- |
| Application ID (`DUMMY_APP_ID`) | `11111111-2222-4333-8444-555555555555` (`SANDBOX`, `active: true`) |
| ASPSP Catalog | `Dummy Bank AG` (`DE`, 90d, `personal`+`business`, requires `Psu-Ip-Address` + `Psu-User-Agent`), `Swan Business Mock` (`FR`, 180d, `business`-only), `Revolut Mock` (`LT`, 90d, `DECOUPLED`, beta) |
| Session 1 Account UIDs | `DUMMY_UID_CHECKING_S1` (EUR, `CLBD`+`ITAV`, `member_id: 20368`), `DUMMY_UID_REVOLUT_ITAV_S1` (EUR, `ITAV`-only), `DUMMY_UID_MULTICURRENCY_S1` (`XXX` currency, `CARD`), plus 1 closed account with `uid: null` |
| Session 2 (Renewal) UIDs | `DUMMY_UID_CHECKING_S2` (primary hash match), `DUMMY_UID_REVOLUT_ITAV_S2` (secondary hash match), `DUMMY_UID_MULTICURRENCY_S2` (IBAN match), `DUMMY_UID_NEW_SAVINGS_S2` (newly added) |
| Transaction Handle (`DUMMY_TX_HANDLE_1`) | `tx-handle-dummy-001` |

## Supported Scenarios & Fault Injection

- **Auth & Callback Simulation:**
  - `simulate_browser_approval(authorization_id)` → callback URL with valid `code` & `state`.
  - `simulate_browser_denial(authorization_id)` → callback URL with `error=access_denied`.
  - `set_jwt_verifier(JwtVerifier)` → pluggable cryptographic RS256 signature verification.
  - `set_empty_accounts_on_session(true)` → simulates restricted-production `accounts: []`.
  - `expire_session(session_id)` → transitions an active session to `EXPIRED`.
- **Pagination Scenarios (`PaginationScenario`):**
  - `StandardWithEmptyMiddlePage` (default): 3 pages with empty page 2 (`transactions: []` + cursor), strict query+PSU binding check, Trade Republic `-70.000000` + `DBIT`, `1970-01-01T05:00:00Z` booking date, `"DRBT"` alias, negative `CRDT`, Polish BLIK `address_line`, and single-object additional IDs.
  - `ImmediateCycle` (`A → A`), `MultiStepCycle` (`A → B → A`), `InfiniteUniquePages` (`max_pages` cap).
  - `Page2RateLimited429` (`429 ASPSP_RATE_LIMIT_EXCEEDED` with `"exceeding the consented multiplicity per day"` + `Retry-After: 3600`).
  - `Page2Gateway502Html` (non-JSON HTML `502` gateway error on page 2).
- **Revocation Scenarios (`RevocationScenario`):** `Stateful`, `ExpiredSession401`, `RevokedSession401`, `NotFound404`, `InactiveApp403`, `ServerError500`.
- **One-Shot Overrides & Inspection:** `push_forced_response(ForcedResponse)`, `push_redirect_307(location)`, `recorded_requests()`, `clear_recorded_requests()`.

## Running Tests & Rustdoc

From the `rs-enablebanking/` workspace root:

```bash
cargo test --workspace --all-features
cargo doc -p mockserver --no-deps --open
```
