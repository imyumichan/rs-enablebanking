# Getting Started with `rs-enablebanking`

This guide walks through both supported key-custody architectures and live-bank verification.

## 1. Self-Hosted / Personal Flow (`features = ["http", "local-jwt"]`)

Enable `local-jwt` when running in a trusted personal or server environment with a local PKCS#8 or PKCS#1 RSA private key PEM:

```rust,no_run
use std::sync::Arc;
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use rs_enablebanking::{
    ApplicationId, AspspsFilter, AuthCallbackOutcome, BalancePreference, Client, CountryCode,
    DateRange, LocalRsaTokenProvider, PaginationOptions, PendingAuth, PsuHeaders, PsuType,
    Service, StartAuthRequest, TransactionsQuery, compute_valid_until, parse_auth_callback,
    select_balance,
};

# async fn run() -> rs_enablebanking::Result<()> {
// 1. Initialize pure-Rust local RS256 signer (reads PKCS#8 or PKCS#1 PEM)
let app_id = ApplicationId::new("11111111-2222-4333-8444-555555555555")?;
let provider = Arc::new(LocalRsaTokenProvider::from_pem_file(app_id, "./private.pem")?);
let client = Client::new(provider)?;

// 2. Discover ASPSP and compute DST-proof UTC valid_until
let aspsps = client
    .aspsps(&AspspsFilter::new().country(CountryCode::new("DE")?).service(Service::Ais))
    .await?;
let bank = &aspsps[0];
let valid_until = compute_valid_until(bank, Timestamp::now(), SignedDuration::from_hours(1))?;

// 3. Start non-blocking browser consent (persist `started.pending` across process death)
let req = StartAuthRequest::builder(bank.aspsp_ref(), "https://app.example.test/callback", valid_until)
    .psu_type(PsuType::Personal)
    .balances(true)
    .transactions(true)
    .validate_against_aspsp(bank)?
    .build()?;
let started = client.start_authorization(&req).await?;
let pending_json = started.pending.to_json()?;
// -> Open `started.response.url` in the system browser (NOT an iframe or default WebView).

// 4. Verify redirect callback & constant-time CSRF state
let pending = PendingAuth::from_json(&pending_json)?;
let callback_url = "https://app.example.test/callback?code=dummy&state=dummy";
let AuthCallbackOutcome::Authorized { code } = parse_auth_callback(callback_url, &pending.state)? else {
    return Ok(());
};

// 5. Exchange code for session and preserve one-time AccountResource fields
let record = client.create_session(&code).await?.into_session_record(Timestamp::now());
let psu = PsuHeaders::background(); // empty = background mode (all-or-nothing rule)

// 6. Query balances & paginated transactions using compile-time AccountUid
let query = TransactionsQuery::new(DateRange::between(
    Date::constant(2026, 12, 1),
    Date::constant(2026, 12, 27),
)?);
for (uid, _acct) in record.queryable_accounts() {
    let balances = client.balances(uid, &psu).await?;
    let _primary = select_balance(&balances, BalancePreference::BookedFirst);
    let _page_set = client
        .transactions_all(uid, &query, PaginationOptions::default(), &psu)
        .await?;
}
# Ok(())
# }
```

## 2. Distributed Mobile / Multi-Tenant SaaS Flow (Custom `TokenProvider`)

Do **not** embed an Enable Banking RSA private key inside distributed mobile or desktop binaries. Instead, compile with default features (`["http"]`, without `local-jwt`) and supply a custom async `TokenProvider` calling your signing broker or Cloud KMS:

```rust,no_run
use std::sync::Arc;
use rs_enablebanking::{AuthTokenError, BearerToken, BoxFuture, Client, HttpTransport, TokenProvider};

struct BrokerProvider;

impl TokenProvider for BrokerProvider {
    fn bearer_token<'a>(&'a self) -> BoxFuture<'a, Result<BearerToken, AuthTokenError>> {
        Box::pin(async {
            let jwt = "short-lived-jwt-from-broker".to_owned();
            BearerToken::new(jwt).map_err(|e| AuthTokenError::Provider(e.to_string()))
        })
    }
}

# fn build_clients() -> rs_enablebanking::Result<()> {
let shared_transport = Arc::new(HttpTransport::new()?);
let _client_a = Client::builder(Arc::new(BrokerProvider))
    .transport(shared_transport.clone())
    .build()?;
let _client_b = Client::builder(Arc::new(BrokerProvider))
    .transport(shared_transport)
    .build()?;
# Ok(())
# }
```

## 3. Verifying Against a Live Bank or Enable Banking Sandbox

Use the unpublished `enablebanking-diagnose` CLI (or `scripts/enablebanking_cli_bridge.py` from Python automation tools):

```bash
# 1. Export credentials in your local shell (never commit keys or session files)
export ENABLEBANKING_APP_ID="<your-app-uuid>"
export ENABLEBANKING_PRIVATE_KEY_PATH="/path/to/your-private.pem"

# 2. Verify RS256 JWT authentication against GET /application
cargo run -p enablebanking-diagnose -- app

# 3. Start consent & persist PendingAuth (mode 0600 on Unix); open the printed URL in your system browser
cargo run -p enablebanking-diagnose -- auth-start \
  --bank "Mock ASPSP" --country FI \
  --redirect-url "https://app.example.test/callback" \
  --pending-out ./local.pending.json

# 4. Paste the redirect callback URL into auth-complete to save SessionRecord (mode 0600 on Unix)
cargo run -p enablebanking-diagnose -- auth-complete \
  --pending ./local.pending.json \
  --callback "https://app.example.test/callback?code=...&state=..." \
  --session-out ./local.session.json

# 5. Fetch normalized balances, signed amounts, effective dates, counterparties, fingerprints,
#    and pagination completeness as versioned JSON (global `--json` may appear before or after the subcommand)
cargo run -p enablebanking-diagnose -- --json fetch-all \
  --session ./local.session.json
```
