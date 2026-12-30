//! Full dummy-account protocol end-to-end tests exercising the complete Enable Banking AIS
//! lifecycle:
//! 1. In-process sans-I/O protocol E2E (runs under `--no-default-features` too)
//! 2. Real loopback HTTP/1.1 + cryptographic RS256 JWS verification E2E
//!    (under `features = ["http", "local-jwt"]`)

use std::sync::Arc;

use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use mockserver::MockServer;
use mockserver::scenarios::DUMMY_TX_HANDLE_1;
use rs_enablebanking::{
    AspspsFilter, AuthCallbackOutcome, AuthTokenError, BalancePreference, BearerToken, BoxFuture,
    Client, Clock, CountryCode, DateRange, PaginationOptions, PendingAuth, PsuHeaders, PsuType,
    RevocationOutcome, Service, SessionEndReason, SessionRecord, SessionStatus, StartAuthRequest,
    TokenProvider, TransactionHandle, TransactionsQuery, compute_valid_until,
    fingerprint_transactions, parse_auth_callback, reconcile_session_accounts, select_balance,
};

struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

struct InProcessTokenProvider;

impl TokenProvider for InProcessTokenProvider {
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
        Box::pin(async {
            BearerToken::new("dummy-e2e-jwt").map_err(|e| AuthTokenError::Provider(e.to_string()))
        })
    }
}

async fn run_full_dummy_account_protocol(client: &Client, server: &MockServer) {
    let now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();

    // Step 1: Verify application registration
    let app = client.application().await.unwrap();
    assert!(app.active);
    assert!(app.services.contains(&Service::Ais));

    // Step 2: Discover German AIS ASPSPs
    let aspsps = client
        .aspsps(
            &AspspsFilter::new()
                .country(CountryCode::new("DE").unwrap())
                .service(Service::Ais),
        )
        .await
        .unwrap();
    let dummy_bank = aspsps
        .iter()
        .find(|a| a.name == "Dummy Bank AG")
        .expect("Dummy Bank AG present");

    // Step 3: Compute DST-proof UTC valid_until & start non-blocking browser consent
    let valid_until = compute_valid_until(dummy_bank, now, SignedDuration::from_hours(1)).unwrap();
    let auth_req = StartAuthRequest::builder(
        dummy_bank.aspsp_ref(),
        "https://app.example.test/callback",
        valid_until,
    )
    .psu_type(PsuType::Personal)
    .balances(true)
    .transactions(true)
    .validate_against_aspsp_at(dummy_bank, now)
    .unwrap()
    .build()
    .unwrap();

    let started = client.start_authorization(&auth_req).await.unwrap();
    assert!(
        started
            .response
            .url
            .starts_with("https://auth.example.test/")
    );

    // Step 4: Simulate mobile/CLI process termination via PendingAuth JSON round-trip
    let pending_json = started.pending.to_json().unwrap();
    let restored_pending = PendingAuth::from_json(&pending_json).unwrap();

    // Also verify user-denial branch on a separate auth attempt
    let denied_cb = server
        .simulate_browser_denial(started.response.authorization_id.as_str())
        .unwrap();
    let denied_outcome = parse_auth_callback(&denied_cb, &restored_pending.state).unwrap();
    assert!(denied_outcome.is_access_denied());

    // Step 5: Simulate browser approval & verify callback + constant-time CSRF state
    let approved_cb = server
        .simulate_browser_approval(started.response.authorization_id.as_str())
        .unwrap();
    let AuthCallbackOutcome::Authorized { code } =
        parse_auth_callback(&approved_cb, &restored_pending.state).unwrap()
    else {
        panic!("expected Authorized callback");
    };

    // Step 6: Exchange code for session & persist portable SessionRecord
    let session_resp = client.create_session(&code).await.unwrap();
    let record_json = session_resp.into_session_record(now).to_json().unwrap();
    let record = SessionRecord::from_json(&record_json).unwrap();
    assert!(!record.is_expired(now));
    assert_eq!(record.queryable_accounts().count(), 3);

    // Step 7: Inspect live session status via GET /sessions/{id}
    let session_status = client.session(&record.session_id).await.unwrap();
    assert_eq!(session_status.status, SessionStatus::Authorized);

    // Step 8: Fetch details, balances, multi-page transactions & single tx detail
    let psu = PsuHeaders::new()
        .ip_address("198.51.100.42")
        .unwrap()
        .user_agent("rs-enablebanking-e2e/0.1")
        .unwrap();
    psu.validate_for_aspsp(dummy_bank).unwrap();

    let query = TransactionsQuery::new(
        DateRange::between(Date::constant(2026, 12, 1), Date::constant(2026, 12, 27)).unwrap(),
    );

    let mut total_tx_fetched = 0usize;
    for (uid, _acct) in record.queryable_accounts() {
        let details = client.account_details(uid, &psu).await.unwrap();
        assert_eq!(details.uid.as_ref(), Some(uid));

        let balances = client.balances(uid, &psu).await.unwrap();
        let primary = select_balance(&balances, BalancePreference::BookedFirst)
            .expect("every queryable dummy account yields a primary balance (incl. ITAV-only)");
        assert!(!primary.balance_amount.currency.as_str().is_empty());

        let tx_set = client
            .transactions_all(uid, &query, PaginationOptions::default(), &psu)
            .await
            .unwrap();
        assert!(tx_set.completeness.is_complete());
        assert_eq!(tx_set.pages_fetched, 3);
        let fps = fingerprint_transactions(&tx_set.transactions);
        assert_eq!(fps.len(), tx_set.transactions.len());
        total_tx_fetched += tx_set.transactions.len();
    }
    assert_eq!(total_tx_fetched, 12);

    // Fetch single transaction detail by ephemeral TransactionHandle
    let (first_uid, _) = record.queryable_accounts().next().unwrap();
    let single_tx = client
        .transaction_details(
            first_uid,
            &TransactionHandle::new(DUMMY_TX_HANDLE_1).unwrap(),
            &psu,
        )
        .await
        .unwrap();
    assert!(single_tx.signed_amount().is_sign_negative());

    // Step 9: Simulate 90-day consent renewal & reconcile old -> new AccountUids
    let renewed_start = client.start_authorization(&auth_req).await.unwrap();
    let renewed_cb = server
        .simulate_browser_approval(renewed_start.response.authorization_id.as_str())
        .unwrap();
    let AuthCallbackOutcome::Authorized { code: renewed_code } =
        parse_auth_callback(&renewed_cb, &renewed_start.pending.state).unwrap()
    else {
        panic!("expected Authorized renewal callback");
    };
    let renewed_session = client.create_session(&renewed_code).await.unwrap();
    let reconciliation = reconcile_session_accounts(&record.accounts, &renewed_session.accounts);
    assert_eq!(reconciliation.matched.len(), 3);
    assert_eq!(reconciliation.newly_added.len(), 1);
    assert!(reconciliation.ambiguous.is_empty());

    // Step 10: Idempotently revoke both sessions and confirm closed session rejects queries
    let bg = PsuHeaders::background();
    assert_eq!(
        client
            .revoke_session(&record.session_id, &bg)
            .await
            .unwrap(),
        RevocationOutcome::Revoked
    );
    assert_eq!(
        client
            .revoke_session(&record.session_id, &bg)
            .await
            .unwrap(),
        RevocationOutcome::AlreadyEnded(SessionEndReason::Closed)
    );
    assert_eq!(
        client
            .revoke_session(&renewed_session.session_id, &bg)
            .await
            .unwrap(),
        RevocationOutcome::Revoked
    );

    let after_close = client.balances(first_uid, &bg).await;
    assert!(matches!(
        after_close,
        Err(rs_enablebanking::Error::SessionInvalid {
            reason: SessionEndReason::Closed,
            ..
        })
    ));
}

#[tokio::test]
async fn dummy_account_full_protocol_in_process() {
    let fixed_now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
    let server = MockServer::new();
    let client = Client::builder(Arc::new(InProcessTokenProvider))
        .transport(Arc::new(server.clone()))
        .clock(Arc::new(FixedClock(fixed_now)))
        .build()
        .unwrap();

    run_full_dummy_account_protocol(&client, &server).await;
}

#[cfg(all(feature = "http", feature = "local-jwt"))]
#[tokio::test]
async fn dummy_account_full_protocol_over_real_loopback_http_with_rs256_verification() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use mockserver::scenarios::DUMMY_APP_ID;
    use rs_enablebanking::{ApplicationId, HttpTransport, LocalRsaTokenProvider};
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::sha2::Sha256;
    use rsa::{Generate, PrivateKey};

    let key = PrivateKey::generate();
    let pub_key = key.to_public_key();
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("PKCS#8 PEM encode")
        .to_string();

    let server = MockServer::new();
    // Cryptographically verify every single HTTP request's RS256 Bearer JWT on the mock server!
    server.set_jwt_verifier(Arc::new(move |jwt: &str| {
        let parts: Vec<&str> = jwt.split('.').collect();
        if parts.len() != 3 {
            return Err("malformed JWS".into());
        }
        let header: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(parts[0])
                .map_err(|e| format!("bad header b64: {e}"))?,
        )
        .map_err(|e| format!("bad header json: {e}"))?;
        if header["alg"] != "RS256" || header["typ"] != "JWT" || header["kid"] != DUMMY_APP_ID {
            return Err("unexpected JWT header claims".into());
        }
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|e| format!("bad claims b64: {e}"))?,
        )
        .map_err(|e| format!("bad claims json: {e}"))?;
        if claims["iss"] != "enablebanking.com" || claims["aud"] != "api.enablebanking.com" {
            return Err("unexpected JWT iss/aud".into());
        }
        let sig = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|e| format!("bad sig b64: {e}"))?;
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        pub_key
            .pkcs1v15_verify::<Sha256>(signing_input.as_bytes(), &sig)
            .map_err(|e| format!("RS256 signature verification failed: {e}"))
    }));

    let running = server.spawn_http().await.unwrap();
    let app_id = ApplicationId::new(DUMMY_APP_ID).unwrap();
    let provider = Arc::new(LocalRsaTokenProvider::from_pem_str(app_id, &pem).unwrap());
    let transport = Arc::new(
        HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap(),
    );
    let fixed_now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
    let client = Client::builder(provider)
        .transport(transport)
        .base_url(running.base_url())
        .clock(Arc::new(FixedClock(fixed_now)))
        .build()
        .unwrap();

    run_full_dummy_account_protocol(&client, &server).await;

    // Confirm real HTTP requests flowed over the loopback socket with verified RS256 JWTs
    assert!(server.recorded_requests().len() >= 15);
}
