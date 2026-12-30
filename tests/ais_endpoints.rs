//! Integration tests covering all 10 read-only AIS endpoints, DST-proof consent validity,
//! PSU header all-or-nothing validation, idempotent session revocation, `SessionRecord`
//! expiry horizons, empty restricted-app accounts, and cross-session account reconciliation.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use mockserver::MockServer;
use mockserver::scenarios::{DUMMY_TX_HANDLE_1, DUMMY_UID_CHECKING_S1, RevocationScenario};
use rs_enablebanking::{
    AccountResource, AccountUid, AspspsFilter, AuthCallbackOutcome, AuthTokenError, BearerToken,
    BoxFuture, Client, Clock, CountryCode, Currency, Error, IdentificationHash, PsuHeaders,
    PsuMode, PsuType, ReconciliationStrategy, RevocationOutcome, SESSION_RECORD_FORMAT, Service,
    SessionEndReason, SessionRecord, SessionStatus, StartAuthRequest, TokenProvider,
    TransactionHandle, compute_valid_until, parse_auth_callback, reconcile_session_accounts,
};

struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

struct DummyTokenProvider;

impl TokenProvider for DummyTokenProvider {
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
        Box::pin(async {
            BearerToken::new("dummy-jwt-token").map_err(|e| AuthTokenError::Provider(e.to_string()))
        })
    }
}

fn test_client(server: &MockServer) -> Client {
    let fixed_now: Timestamp = "2026-10-24T12:00:00Z".parse().unwrap();
    Client::builder(Arc::new(DummyTokenProvider))
        .transport(Arc::new(server.clone()))
        .clock(Arc::new(FixedClock(fixed_now)))
        .build()
        .unwrap()
}

#[tokio::test]
async fn all_ten_ais_endpoints_and_validation_guards_work_end_to_end() {
    let server = MockServer::new();
    let client = test_client(&server);

    // 1. GET /application
    let app = client.application().await.unwrap();
    assert!(app.active);
    assert_eq!(app.services, vec![Service::Ais]);

    // 2. GET /aspsps with country & psu_type filters
    let de_aspsps = client
        .aspsps(
            &AspspsFilter::new()
                .country(CountryCode::new("DE").unwrap())
                .service(Service::Ais),
        )
        .await
        .unwrap();
    assert_eq!(de_aspsps.len(), 1);
    let bank = &de_aspsps[0];
    assert_eq!(bank.name, "Dummy Bank AG");

    // Business-only ASPSP rejects PsuType::Personal pre-flight
    let fr_aspsps = client
        .aspsps(&AspspsFilter::new().country(CountryCode::new("FR").unwrap()))
        .await
        .unwrap();
    let swan = &fr_aspsps[0];
    let now: Timestamp = "2026-10-24T12:00:00Z".parse().unwrap();
    let valid_swan = compute_valid_until(swan, now, SignedDuration::from_hours(1)).unwrap();
    let wrong_psu = StartAuthRequest::builder(
        swan.aspsp_ref(),
        "https://app.example.test/callback",
        valid_swan,
    )
    .psu_type(PsuType::Personal)
    .validate_against_aspsp_at(swan, now);
    assert!(matches!(wrong_psu, Err(Error::InvalidConfig(_))));

    // Custom app:// redirect_url rejected by default
    let app_scheme = StartAuthRequest::builder(
        bank.aspsp_ref(),
        "app://myapp/callback",
        now + SignedDuration::from_hours(24),
    )
    .build();
    assert!(matches!(app_scheme, Err(Error::InvalidConfig(_))));

    // Credentials without auth_method rejected pre-flight
    let mut creds = BTreeMap::new();
    creds.insert("username".to_owned(), "dummy".to_owned());
    let no_method = StartAuthRequest::builder(
        bank.aspsp_ref(),
        "https://app.example.test/callback",
        now + SignedDuration::from_hours(24),
    )
    .credentials(creds)
    .build();
    assert!(matches!(no_method, Err(Error::InvalidConfig(_))));

    // 3. POST /auth with DST-proof valid_until
    let valid_until = compute_valid_until(bank, now, SignedDuration::from_hours(1)).unwrap();
    assert_eq!(
        valid_until.as_second() - now.as_second(),
        bank.maximum_consent_validity - 3600
    );

    let auth_req = StartAuthRequest::builder(
        bank.aspsp_ref(),
        "https://app.example.test/callback",
        valid_until,
    )
    .psu_type(PsuType::Personal)
    .balances(true)
    .transactions(true)
    .validate_against_aspsp_at(bank, now)
    .unwrap()
    .build()
    .unwrap();

    let started = client.start_authorization(&auth_req).await.unwrap();
    let callback_url = server
        .simulate_browser_approval(started.response.authorization_id.as_str())
        .unwrap();
    let AuthCallbackOutcome::Authorized { code } =
        parse_auth_callback(&callback_url, &started.pending.state).unwrap()
    else {
        panic!("expected authorized callback");
    };

    // 4. POST /sessions
    let created = client.create_session(&code).await.unwrap();
    assert_eq!(created.accounts.len(), 4);
    let record = created.into_session_record(now);
    assert_eq!(record.format, SESSION_RECORD_FORMAT);
    assert_eq!(record.queryable_accounts().count(), 3); // skips uid: null closed account

    // SessionRecord JSON round-trip & expiry horizon checks
    let record_json = record.to_json().unwrap();
    let restored = SessionRecord::from_json(&record_json).unwrap();
    assert_eq!(restored, record);
    assert!(!restored.is_expired(now));
    assert!(!restored.expires_within(now, SignedDuration::from_hours(24 * 30)));
    assert!(restored.expires_within(
        valid_until - SignedDuration::from_hours(2),
        SignedDuration::from_hours(3)
    ));
    assert!(restored.is_expired(valid_until));

    // 5. GET /sessions/{id}
    let inspected = client.session(&restored.session_id).await.unwrap();
    assert_eq!(inspected.status, SessionStatus::Authorized);
    assert_eq!(inspected.accounts.len(), 3);
    assert_eq!(inspected.accounts_data.len(), 4);
    assert!(inspected.psu_id_hash.is_none());

    let queryable_data: Vec<&AccountUid> = inspected
        .accounts_data
        .iter()
        .filter_map(|acct| acct.uid.as_ref())
        .collect();
    assert_eq!(queryable_data.len(), 3);
    for expected_uid in &inspected.accounts {
        assert!(queryable_data.contains(&expected_uid));
    }

    let closed_entries: Vec<_> = inspected
        .accounts_data
        .iter()
        .filter(|acct| acct.uid.is_none())
        .collect();
    assert_eq!(closed_entries.len(), 1);
    assert!(!closed_entries[0].identification_hash.as_str().is_empty());

    // PSU headers: background vs online all-or-nothing
    let bg_psu = PsuHeaders::background();
    assert_eq!(
        bg_psu.validate_for_aspsp(bank).unwrap(),
        PsuMode::Background
    );

    let partial_psu = PsuHeaders::new().ip_address("203.0.113.10").unwrap();
    assert!(matches!(
        partial_psu.validate_for_aspsp(bank),
        Err(Error::MissingRequiredPsuHeaders { missing }) if missing == vec!["Psu-User-Agent".to_owned()]
    ));

    // Server also enforces 422 PSU_HEADER_NOT_PROVIDED if caller skipped pre-flight check
    let uid = AccountUid::new(DUMMY_UID_CHECKING_S1).unwrap();
    let server_psu_err = client.account_details(&uid, &partial_psu).await;
    assert!(matches!(server_psu_err, Err(Error::PsuHeader { .. })));

    let full_psu = PsuHeaders::new()
        .ip_address("203.0.113.10")
        .unwrap()
        .user_agent("DummyClient/0.1")
        .unwrap()
        .geo_location(52.52, 13.405)
        .unwrap();
    assert_eq!(full_psu.validate_for_aspsp(bank).unwrap(), PsuMode::Online);

    // Case-insensitive match against Swan's `Psu-Accept-language`
    let swan_psu = PsuHeaders::new()
        .ip_address("203.0.113.10")
        .unwrap()
        .accept_language("fr-FR")
        .unwrap();
    assert_eq!(swan_psu.validate_for_aspsp(swan).unwrap(), PsuMode::Online);

    // 6. GET /accounts/{uid}/details
    let details = client.account_details(&uid, &full_psu).await.unwrap();
    assert_eq!(details.uid.as_ref(), Some(&uid));
    assert_eq!(details.currency, Currency::new("EUR").unwrap());

    // 7. GET /accounts/{uid}/balances
    let balances = client.balances(&uid, &full_psu).await.unwrap();
    assert_eq!(balances.len(), 2);

    // 8 & 9. GET /accounts/{uid}/transactions & /transactions/{tx_id}
    let page = client
        .transactions_page(&uid, &Default::default(), None, &full_psu)
        .await
        .unwrap();
    assert_eq!(page.transactions.len(), 2);
    assert!(page.continuation_key.is_some());

    let tx_handle = TransactionHandle::new(DUMMY_TX_HANDLE_1).unwrap();
    let tx_detail = client
        .transaction_details(&uid, &tx_handle, &full_psu)
        .await
        .unwrap();
    assert_eq!(tx_detail.transaction_id.as_ref(), Some(&tx_handle));

    // 10. DELETE /sessions/{id} (idempotent!)
    let first_revoke = client
        .revoke_session(&restored.session_id, &bg_psu)
        .await
        .unwrap();
    assert_eq!(first_revoke, RevocationOutcome::Revoked);

    let second_revoke = client
        .revoke_session(&restored.session_id, &bg_psu)
        .await
        .unwrap();
    assert_eq!(
        second_revoke,
        RevocationOutcome::AlreadyEnded(SessionEndReason::Closed)
    );
}

#[tokio::test]
async fn idempotent_revoke_session_distinguishes_already_ended_from_hard_errors() {
    let server = MockServer::new();
    let client = test_client(&server);
    let sid = rs_enablebanking::SessionId::new("sess-dummy-any").unwrap();
    let psu = PsuHeaders::background();

    server.set_revocation_scenario(RevocationScenario::ExpiredSession401);
    assert_eq!(
        client.revoke_session(&sid, &psu).await.unwrap(),
        RevocationOutcome::AlreadyEnded(SessionEndReason::Expired)
    );

    server.set_revocation_scenario(RevocationScenario::RevokedSession401);
    assert_eq!(
        client.revoke_session(&sid, &psu).await.unwrap(),
        RevocationOutcome::AlreadyEnded(SessionEndReason::Revoked)
    );

    server.set_revocation_scenario(RevocationScenario::NotFound404);
    assert_eq!(
        client.revoke_session(&sid, &psu).await.unwrap(),
        RevocationOutcome::AlreadyEnded(SessionEndReason::NotFound)
    );

    // 403 Inactive App and 500 MUST stay Err so live consents are never silently dropped
    server.set_revocation_scenario(RevocationScenario::InactiveApp403);
    assert!(matches!(
        client.revoke_session(&sid, &psu).await,
        Err(Error::ApplicationAuth { .. })
    ));

    server.set_revocation_scenario(RevocationScenario::ServerError500);
    assert!(matches!(
        client.revoke_session(&sid, &psu).await,
        Err(Error::AspspTransient { .. })
    ));
}

#[tokio::test]
async fn empty_accounts_restricted_app_and_cross_session_reconciliation() {
    // Restricted app with no linked accounts -> accounts: [] handled cleanly
    let empty_server = MockServer::new();
    empty_server.set_empty_accounts_on_session(true);
    let empty_client = test_client(&empty_server);
    let bank = &empty_client
        .aspsps(&AspspsFilter::new().country(CountryCode::new("DE").unwrap()))
        .await
        .unwrap()[0];
    let now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
    let valid_until = compute_valid_until(bank, now, SignedDuration::from_hours(1)).unwrap();
    let req = StartAuthRequest::builder(
        bank.aspsp_ref(),
        "https://app.example.test/callback",
        valid_until,
    )
    .build()
    .unwrap();
    let started = empty_client.start_authorization(&req).await.unwrap();
    let cb = empty_server
        .simulate_browser_approval(started.response.authorization_id.as_str())
        .unwrap();
    let AuthCallbackOutcome::Authorized { code } =
        parse_auth_callback(&cb, &started.pending.state).unwrap()
    else {
        panic!("expected authorized");
    };
    let empty_session = empty_client.create_session(&code).await.unwrap();
    assert!(empty_session.accounts.is_empty());

    // Renewal reconciliation across 2 sessions
    let server = MockServer::new();
    let client = test_client(&server);
    let req1 = StartAuthRequest::builder(
        bank.aspsp_ref(),
        "https://app.example.test/callback",
        valid_until,
    )
    .build()
    .unwrap();
    let s1_start = client.start_authorization(&req1).await.unwrap();
    let cb1 = server
        .simulate_browser_approval(s1_start.response.authorization_id.as_str())
        .unwrap();
    let AuthCallbackOutcome::Authorized { code: code1 } =
        parse_auth_callback(&cb1, &s1_start.pending.state).unwrap()
    else {
        panic!("expected authorized");
    };
    let session1 = client.create_session(&code1).await.unwrap();

    let s2_start = client.start_authorization(&req1).await.unwrap();
    let cb2 = server
        .simulate_browser_approval(s2_start.response.authorization_id.as_str())
        .unwrap();
    let AuthCallbackOutcome::Authorized { code: code2 } =
        parse_auth_callback(&cb2, &s2_start.pending.state).unwrap()
    else {
        panic!("expected authorized");
    };
    let session2 = client.create_session(&code2).await.unwrap();

    let report = reconcile_session_accounts(&session1.accounts, &session2.accounts);
    assert_eq!(report.matched.len(), 3);
    assert_eq!(report.unmatched_previous.len(), 1); // closed account
    assert_eq!(report.newly_added.len(), 1); // new savings account
    assert!(report.ambiguous.is_empty());

    assert_eq!(
        report.matched[0].strategy,
        ReconciliationStrategy::PrimaryHash
    );
    assert_eq!(
        report.matched[1].strategy,
        ReconciliationStrategy::SecondaryHash
    );
    assert_eq!(
        report.matched[2].strategy,
        ReconciliationStrategy::AccountId
    );
    assert_ne!(
        report.matched[0].previous.uid,
        report.matched[0].renewed.uid
    );

    // Verify ambiguous tie handling does not guess
    let dup_prev: AccountResource = serde_json::from_value(serde_json::json!({
        "currency": "EUR",
        "identification_hash": "shared-tie-hash",
        "identification_hashes": []
    }))
    .unwrap();
    let dup_ren_a = dup_prev.clone();
    let mut dup_ren_b = dup_prev.clone();
    dup_ren_b.identification_hash = IdentificationHash::new("shared-tie-hash").unwrap();
    let prev_slice = [dup_prev];
    let ren_slice = [dup_ren_a, dup_ren_b];
    let tie_report = reconcile_session_accounts(&prev_slice, &ren_slice);
    assert!(tie_report.matched.is_empty());
    assert_eq!(tie_report.ambiguous.len(), 1);
    assert_eq!(tie_report.newly_added.len(), 2);
}

#[test]
fn compute_valid_until_is_dst_proof_across_autumn_fallback_boundary() {
    // 2026-08-01 + 90 days crosses Europe/Berlin autumn DST fallback (2026-10-25).
    // Pure-UTC arithmetic MUST stay <= now + maximum_consent_validity (7_776_000s).
    let aspsp: rs_enablebanking::AspspData = serde_json::from_value(serde_json::json!({
        "name": "DST Test Bank",
        "country": "DE",
        "maximum_consent_validity": 7_776_000
    }))
    .unwrap();
    let summer_now: Timestamp = "2026-08-01T12:00:00Z".parse().unwrap();
    let valid_until =
        compute_valid_until(&aspsp, summer_now, SignedDuration::from_hours(1)).unwrap();
    let delta_secs = valid_until.as_second() - summer_now.as_second();
    assert_eq!(delta_secs, 7_776_000 - 3600);
    assert!(delta_secs <= aspsp.maximum_consent_validity);

    // Negative safety margin or margin >= max_validity rejected
    assert!(compute_valid_until(&aspsp, summer_now, SignedDuration::from_secs(-1)).is_err());
    assert!(compute_valid_until(&aspsp, summer_now, SignedDuration::from_secs(7_776_000)).is_err());
}

#[test]
fn psu_headers_reject_control_characters_and_invalid_geo_coordinates() {
    assert!(
        PsuHeaders::new()
            .ip_address("1.2.3.4\r\nX-Injected: 1")
            .is_err()
    );
    assert!(PsuHeaders::new().user_agent("   ").is_err());
    assert!(PsuHeaders::new().geo_location(91.0, 0.0).is_err());
    assert!(PsuHeaders::new().geo_location(0.0, -181.0).is_err());
    assert!(PsuHeaders::new().geo_location(f64::NAN, 10.0).is_err());
    assert!(PsuHeaders::new().geo_location_raw("52.52, 13.405").is_err()); // space forbidden
    assert!(PsuHeaders::new().geo_location_raw("52.52,13.405").is_ok());
}
