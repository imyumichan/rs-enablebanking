//! Integration tests covering `SessionRecord` serialization/validation,
//! `compute_valid_until` boundary rejections, `reconcile_session_accounts` ambiguity and
//! 3-tier normalization edge cases, `Client` / `ClientBuilder` configuration and error paths,
//! and `PaginationOptions` / `TransactionsQuery` edge cases.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use mockserver::{ForcedResponse, MockServer};
use rs_enablebanking::{
    Access, AccountIdentification, AccountResource, AccountUid, AspspData, AspspRef,
    AuthTokenError, BearerToken, BoxFuture, Client, Clock, CountryCode, Error, ErrorCode,
    GenericIdentification, PaginationOptions, PsuHeaders, PsuType, ReconciliationStrategy,
    RevocationOutcome, SESSION_RECORD_FORMAT, SchemeName, SessionEndReason, SessionId,
    SessionRecord, StartAuthRequest, TokenProvider, TransactionsQuery, compute_valid_until,
    reconcile_session_accounts,
};
use serde_json::json;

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

struct FailingTokenProvider;

impl TokenProvider for FailingTokenProvider {
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
        Box::pin(async { Err(AuthTokenError::Provider("kms unavailable".into())) })
    }
}

struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

fn test_client(server: &MockServer) -> Client {
    let fixed_now: Timestamp = "2026-12-28T12:00:00Z".parse().unwrap();
    Client::builder(Arc::new(DummyTokenProvider))
        .transport(Arc::new(server.clone()))
        .clock(Arc::new(FixedClock(fixed_now)))
        .build()
        .unwrap()
}

fn sample_aspsp_ref() -> AspspRef {
    AspspRef::new("Dummy Bank AG", CountryCode::new("DE").unwrap()).unwrap()
}

fn sample_aspsp_data(maximum_consent_validity: i64) -> AspspData {
    serde_json::from_value(json!({
        "name": "Dummy Bank AG",
        "country": "DE",
        "maximum_consent_validity": maximum_consent_validity
    }))
    .unwrap()
}

fn sample_session_record() -> SessionRecord {
    let created_at: Timestamp = "2026-12-01T10:00:00Z".parse().unwrap();
    let valid_until: Timestamp = "2027-03-01T10:00:00Z".parse().unwrap();
    SessionRecord::new(
        SessionId::new("sess-test-1").unwrap(),
        sample_aspsp_ref(),
        PsuType::Personal,
        Access::new(valid_until),
        vec![],
        created_at,
        Some(created_at),
    )
}

fn test_uid_str(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

fn test_account_uid(n: u32) -> AccountUid {
    AccountUid::new(test_uid_str(n)).unwrap()
}

fn make_account(
    uid_num: Option<u32>,
    primary_hash: &str,
    secondary_hashes: &[&str],
    account_id: Option<AccountIdentification>,
    all_account_ids: Vec<GenericIdentification>,
) -> AccountResource {
    let mut value = json!({
        "currency": "EUR",
        "identification_hash": primary_hash,
        "identification_hashes": secondary_hashes,
    });
    if let Some(n) = uid_num {
        value["uid"] = json!(test_uid_str(n));
    }
    let mut account: AccountResource = serde_json::from_value(value).unwrap();
    account.account_id = account_id;
    account.all_account_ids = all_account_ids;
    account
}

fn sample_start_auth_request(redirect_url: &str, allow_insecure: bool) -> StartAuthRequest {
    let valid_until: Timestamp = "2027-03-01T10:00:00Z".parse().unwrap();
    StartAuthRequest::builder(sample_aspsp_ref(), redirect_url, valid_until)
        .allow_insecure_redirect_url_for_tests(allow_insecure)
        .build()
        .unwrap()
}

// ============================================================================
// A. SessionRecord, compute_valid_until, & reconcile_session_accounts
// ============================================================================

#[test]
fn session_record_from_json_rejects_malformed_json() {
    // Given malformed JSON input
    let raw = "{not valid json";

    // When deserializing SessionRecord
    let err = SessionRecord::from_json(raw).unwrap_err();

    // Then it fails with Error::InvalidConfig
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn session_record_from_json_rejects_mismatched_format_tag() {
    // Given a serialized SessionRecord whose format tag is unsupported
    let record = sample_session_record();
    let mut value: serde_json::Value = serde_json::to_value(&record).unwrap();
    value["format"] = json!("rs-enablebanking-session/99");
    let raw = serde_json::to_string(&value).unwrap();

    // When deserializing SessionRecord
    let err = SessionRecord::from_json(&raw).unwrap_err();

    // Then validate() rejects the mismatched format tag
    assert!(matches!(
        err,
        Error::InvalidConfig(msg) if msg.contains("unsupported SessionRecord format")
    ));
}

#[test]
fn session_record_from_json_rejects_unknown_extra_field() {
    // Given a valid SessionRecord JSON with an unknown extra field
    let record = sample_session_record();
    let mut value: serde_json::Value = serde_json::to_value(&record).unwrap();
    value["unexpected_extra_field"] = json!(true);
    let raw = serde_json::to_string(&value).unwrap();

    // When deserializing SessionRecord
    let err = SessionRecord::from_json(&raw).unwrap_err();

    // Then deny_unknown_fields rejects it with Error::InvalidConfig
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn session_record_to_json_rejects_mutated_invalid_format_tag() {
    // Given a SessionRecord whose public format field is mutated to an invalid tag
    let mut record = sample_session_record();
    assert_eq!(record.format, SESSION_RECORD_FORMAT);
    assert_eq!(record.valid_until(), record.access.valid_until);
    record.format = "rs-enablebanking-session/999".to_owned();

    // When serializing via to_json()
    let err = record.to_json().unwrap_err();

    // Then validate() fails with Error::InvalidConfig
    assert!(matches!(
        err,
        Error::InvalidConfig(msg) if msg.contains("unsupported SessionRecord format")
    ));
}

#[test]
fn compute_valid_until_rejects_invalid_validity_and_safety_margin_boundaries() {
    // Given a fixed UTC timestamp
    let now: Timestamp = "2026-12-28T12:00:00Z".parse().unwrap();

    // When maximum_consent_validity is 0 or negative -> InvalidConfig
    let zero_aspsp = sample_aspsp_data(0);
    assert!(matches!(
        compute_valid_until(&zero_aspsp, now, SignedDuration::from_secs(60)),
        Err(Error::InvalidConfig(_))
    ));

    let negative_aspsp = sample_aspsp_data(-10);
    assert!(matches!(
        compute_valid_until(&negative_aspsp, now, SignedDuration::from_secs(60)),
        Err(Error::InvalidConfig(_))
    ));

    // When safety_margin is negative -> InvalidConfig
    let valid_aspsp = sample_aspsp_data(3600);
    assert!(matches!(
        compute_valid_until(&valid_aspsp, now, SignedDuration::from_secs(-1)),
        Err(Error::InvalidConfig(_))
    ));

    // When safety_margin == maximum_consent_validity or > maximum_consent_validity -> InvalidConfig
    assert!(matches!(
        compute_valid_until(&valid_aspsp, now, SignedDuration::from_secs(3600)),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        compute_valid_until(&valid_aspsp, now, SignedDuration::from_secs(3601)),
        Err(Error::InvalidConfig(_))
    ));

    // Boundary: zero safety_margin is permitted and returns exact now + max_validity
    let exact = compute_valid_until(&valid_aspsp, now, SignedDuration::ZERO).unwrap();
    assert_eq!(exact.as_second() - now.as_second(), 3600);
}

#[test]
fn reconcile_tier1_ambiguity_marks_ambiguous_and_skips_tiers_2_and_3() {
    // Given 1 previous account matching 2 renewed accounts on primary identification_hash,
    // even though it also has a unique secondary hash and unique IBAN matching only renewed[0]
    let unique_iban = rs_enablebanking::Iban::new("DE89370400440532013000").unwrap();
    let prev = [make_account(
        Some(1),
        "shared-primary-hash",
        &["unique-sec-only-on-ren0"],
        Some(AccountIdentification::from_iban(unique_iban.clone())),
        vec![],
    )];
    let ren = [
        make_account(
            Some(2),
            "shared-primary-hash",
            &["unique-sec-only-on-ren0"],
            Some(AccountIdentification::from_iban(unique_iban)),
            vec![],
        ),
        make_account(Some(3), "shared-primary-hash", &[], None, vec![]),
    ];

    // When reconciling
    let report = reconcile_session_accounts(&prev, &ren);

    // Then Tier 1 marks prev[0] ambiguous and Tiers 2 & 3 skip it (never matched)
    assert!(report.matched.is_empty());
    assert!(report.unmatched_previous.is_empty());
    assert_eq!(report.ambiguous, vec![&prev[0]]);
    assert_eq!(report.newly_added, vec![&ren[0], &ren[1]]);
}

#[test]
fn reconcile_multi_claim_ambiguity_marks_both_previous_ambiguous_and_renewed_newly_added() {
    // Given 2 distinct previous accounts uniquely claiming the SAME single renewed account
    let prev = [
        make_account(
            Some(10),
            "prev-hash-a",
            &["contested-sec-hash"],
            None,
            vec![],
        ),
        make_account(
            Some(11),
            "prev-hash-b",
            &["contested-sec-hash"],
            None,
            vec![],
        ),
    ];
    let ren = [make_account(
        Some(12),
        "ren-hash-single",
        &["contested-sec-hash"],
        None,
        vec![],
    )];

    // When reconciling
    let report = reconcile_session_accounts(&prev, &ren);

    // Then both previous accounts are reported ambiguous and the renewed account is newly_added
    assert!(report.matched.is_empty());
    assert!(report.unmatched_previous.is_empty());
    assert_eq!(report.ambiguous, vec![&prev[0], &prev[1]]);
    assert_eq!(report.newly_added, vec![&ren[0]]);
}

#[test]
fn reconcile_tier2_secondary_hash_matches_in_both_directions() {
    // Given 3 account pairs exercising every secondary-hash intersection direction:
    // 0: renewed.identification_hash in previous.identification_hashes
    // 1: renewed.identification_hashes contains previous.identification_hash
    // 2: renewed.identification_hashes intersects previous.identification_hashes
    let prev = [
        make_account(Some(20), "p0-primary", &["r0-primary"], None, vec![]),
        make_account(Some(21), "p1-primary", &[], None, vec![]),
        make_account(
            Some(22),
            "p2-primary",
            &["shared-secondary-2"],
            None,
            vec![],
        ),
    ];
    let ren = [
        make_account(Some(23), "r0-primary", &[], None, vec![]),
        make_account(Some(24), "r1-primary", &["p1-primary"], None, vec![]),
        make_account(
            Some(25),
            "r2-primary",
            &["shared-secondary-2"],
            None,
            vec![],
        ),
    ];

    // When reconciling
    let report = reconcile_session_accounts(&prev, &ren);

    // Then all 3 pairs match via Tier 2 SecondaryHash
    assert_eq!(report.matched.len(), 3);
    assert!(report.unmatched_previous.is_empty());
    assert!(report.newly_added.is_empty());
    assert!(report.ambiguous.is_empty());
    for (idx, m) in report.matched.iter().enumerate() {
        assert_eq!(m.strategy, ReconciliationStrategy::SecondaryHash);
        assert_eq!(m.previous, &prev[idx]);
        assert_eq!(m.renewed, &ren[idx]);
    }
}

#[test]
fn reconcile_tier3_account_id_other_normalizes_whitespace_case_and_defaults_none_scheme() {
    // Given:
    // 0: account_id.other with BBAN scheme and lowercase/whitespace vs normalized uppercase
    // 1: account_id.other with scheme_name: None (defaults to "OTHER")
    // 2: scheme_name: None ("OTHER") must NOT collide with SchemeName::Othr ("OTHR")
    let prev = [
        make_account(
            Some(30),
            "p0-hash",
            &[],
            Some(AccountIdentification::from_other(
                GenericIdentification::new("  bban 1234-ab ", Some(SchemeName::Bban), None),
            )),
            vec![],
        ),
        make_account(
            Some(31),
            "p1-hash",
            &[],
            Some(AccountIdentification::from_other(
                GenericIdentification::new(" acc 77-xy ", None, None),
            )),
            vec![],
        ),
        make_account(
            Some(32),
            "p2-hash",
            &[],
            Some(AccountIdentification::from_other(
                GenericIdentification::new("SAME-ID-99", None, None),
            )),
            vec![],
        ),
    ];
    let ren = [
        make_account(
            Some(33),
            "r0-hash",
            &[],
            Some(AccountIdentification::from_other(
                GenericIdentification::new("BBAN1234-AB", Some(SchemeName::Bban), None),
            )),
            vec![],
        ),
        make_account(
            Some(34),
            "r1-hash",
            &[],
            Some(AccountIdentification::from_other(
                GenericIdentification::new("ACC77-XY", None, None),
            )),
            vec![],
        ),
        make_account(
            Some(35),
            "r2-hash",
            &[],
            Some(AccountIdentification::from_other(
                GenericIdentification::new("SAME-ID-99", Some(SchemeName::Othr), None),
            )),
            vec![],
        ),
    ];

    // When reconciling
    let report = reconcile_session_accounts(&prev, &ren);

    // Then pairs 0 and 1 match via Tier 3 AccountId, while None ("OTHER") vs Othr ("OTHR") do not
    assert_eq!(report.matched.len(), 2);
    assert_eq!(
        report.matched[0].strategy,
        ReconciliationStrategy::AccountId
    );
    assert_eq!(report.matched[0].previous, &prev[0]);
    assert_eq!(report.matched[0].renewed, &ren[0]);
    assert_eq!(
        report.matched[1].strategy,
        ReconciliationStrategy::AccountId
    );
    assert_eq!(report.matched[1].previous, &prev[1]);
    assert_eq!(report.matched[1].renewed, &ren[1]);
    assert_eq!(report.unmatched_previous, vec![&prev[2]]);
    assert_eq!(report.newly_added, vec![&ren[2]]);
    assert!(report.ambiguous.is_empty());
}

#[test]
fn reconcile_tier3_all_account_ids_matches_and_skips_whitespace_only_entries() {
    // Given:
    // 0: matches via all_account_ids entry (with a leading whitespace-only entry skipped)
    // 1: only has whitespace-only identification in all_account_ids -> must not match renewed[1]
    let prev = [
        make_account(
            Some(40),
            "p0-hash",
            &[],
            None,
            vec![
                GenericIdentification::new("   \t\n ", Some(SchemeName::Cpan), None),
                GenericIdentification::new("  cpan 9999-ab ", Some(SchemeName::Cpan), None),
            ],
        ),
        make_account(
            Some(41),
            "p1-hash",
            &[],
            None,
            vec![GenericIdentification::new(
                "   ",
                Some(SchemeName::Bban),
                None,
            )],
        ),
    ];
    let ren = [
        make_account(
            Some(42),
            "r0-hash",
            &[],
            None,
            vec![GenericIdentification::new(
                "CPAN9999-AB",
                Some(SchemeName::Cpan),
                None,
            )],
        ),
        make_account(
            Some(43),
            "r1-hash",
            &[],
            None,
            vec![GenericIdentification::new(
                " \t ",
                Some(SchemeName::Bban),
                None,
            )],
        ),
    ];

    // When reconciling
    let report = reconcile_session_accounts(&prev, &ren);

    // Then pair 0 matches via AccountId, and whitespace-only entries are ignored cleanly
    assert_eq!(report.matched.len(), 1);
    assert_eq!(
        report.matched[0].strategy,
        ReconciliationStrategy::AccountId
    );
    assert_eq!(report.matched[0].previous, &prev[0]);
    assert_eq!(report.matched[0].renewed, &ren[0]);
    assert_eq!(report.unmatched_previous, vec![&prev[1]]);
    assert_eq!(report.newly_added, vec![&ren[1]]);
    assert!(report.ambiguous.is_empty());
}

#[test]
fn reconcile_zero_account_ids_leaves_accounts_unmatched() {
    // Given previous and renewed accounts with distinct hashes and zero account IDs
    let prev = [make_account(Some(50), "prev-only-hash", &[], None, vec![])];
    let ren = [make_account(Some(51), "ren-only-hash", &[], None, vec![])];

    // When reconciling
    let report = reconcile_session_accounts(&prev, &ren);

    // Then shares_account_id returns false and both remain unmatched / newly_added
    assert!(report.matched.is_empty());
    assert!(report.ambiguous.is_empty());
    assert_eq!(report.unmatched_previous, vec![&prev[0]]);
    assert_eq!(report.newly_added, vec![&ren[0]]);
}

// ============================================================================
// B. Client, ClientBuilder, & PaginationOptions
// ============================================================================

#[tokio::test]
async fn client_builder_clock_drives_retry_after_http_date_and_pending_auth_timestamp() {
    // Given a client with a deterministic FixedClock
    let fixed_now: Timestamp = "2026-12-28T12:00:00Z".parse().unwrap();
    let server = MockServer::new();
    let client = Client::builder(Arc::new(DummyTokenProvider))
        .transport(Arc::new(server.clone()))
        .clock(Arc::new(FixedClock(fixed_now)))
        .build()
        .unwrap();

    // When the server responds 429 with an RFC 7231 IMF-fixdate 120s after fixed_now
    server.push_forced_response(ForcedResponse {
        status: 429,
        headers: vec![(
            "Retry-After".to_owned(),
            "Mon, 28 Dec 2026 12:02:00 GMT".to_owned(),
        )],
        body: br#"{"error":"ASPSP_RATE_LIMIT_EXCEEDED","message":"Rate limit hit"}"#.to_vec(),
    });
    let err = client.application().await.unwrap_err();

    // Then Error::RateLimited carries retry_after == Some(120s)
    match err {
        Error::RateLimited { retry_after, .. } => {
            assert_eq!(retry_after, Some(Duration::from_secs(120)));
        }
        other => panic!("expected Error::RateLimited, got {other:?}"),
    }

    // And when starting authorization, pending.created_at is stamped with fixed_now
    let auth_req = sample_start_auth_request("https://app.example.test/callback", false);
    let started = client.start_authorization(&auth_req).await.unwrap();
    assert_eq!(started.pending.created_at, fixed_now);
}

#[test]
fn client_builder_rejects_invalid_base_urls() {
    let server = MockServer::new();

    for bad_url in [
        "://bad",
        "ftp://api.example.com",
        "https://",
        "mailto:user@example.com",
        "file:///no-host",
    ] {
        let builder = Client::builder(Arc::new(DummyTokenProvider))
            .transport(Arc::new(server.clone()))
            .base_url(bad_url);
        let debug_repr = format!("{builder:?}");
        assert!(debug_repr.contains("ClientBuilder"));

        let err = builder.build().unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "expected InvalidConfig for base_url '{bad_url}', got {err:?}"
        );
    }
}

#[cfg(feature = "http")]
#[test]
fn client_new_constructs_default_http_client() {
    // Given a token provider with the `http` feature enabled
    // When calling Client::new
    let client = Client::new(Arc::new(DummyTokenProvider)).unwrap();

    // Then a working Client targeting DEFAULT_BASE_URL is constructed
    let debug_repr = format!("{client:?}");
    assert!(debug_repr.contains(rs_enablebanking::DEFAULT_BASE_URL));
}

#[cfg(not(feature = "http"))]
#[test]
fn client_builder_without_transport_fails_when_http_feature_disabled() {
    // Given the `http` feature is disabled and no custom transport is supplied
    // When building a Client
    let err = Client::builder(Arc::new(DummyTokenProvider))
        .build()
        .unwrap_err();

    // Then build() returns Error::InvalidConfig
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[tokio::test]
async fn start_authorization_enforces_and_overrides_insecure_redirect_urls() {
    let server = MockServer::new();

    // Given a StartAuthRequest with allow_insecure_redirect_url == false mutated to http://
    let mut http_req = sample_start_auth_request("https://app.example.test/callback", false);
    http_req.redirect_url = "http://127.0.0.1:8080/callback".to_owned();

    // When sent via default Client (allow_insecure_redirect_urls == false)
    let strict_client = test_client(&server);
    let err = strict_client
        .start_authorization(&http_req)
        .await
        .unwrap_err();

    // Then it is rejected pre-flight with InvalidConfig and no transport request is sent
    assert!(matches!(err, Error::InvalidConfig(_)));
    assert!(server.recorded_requests().is_empty());

    // When sent via Client with allow_insecure_redirect_urls_for_tests(true)
    let fixed_now: Timestamp = "2026-12-28T12:00:00Z".parse().unwrap();
    let permissive_client = Client::builder(Arc::new(DummyTokenProvider))
        .transport(Arc::new(server.clone()))
        .clock(Arc::new(FixedClock(fixed_now)))
        .allow_insecure_redirect_urls_for_tests(true)
        .build()
        .unwrap();
    let started = permissive_client
        .start_authorization(&http_req)
        .await
        .unwrap();
    assert_eq!(
        started.pending.redirect_url,
        "http://127.0.0.1:8080/callback"
    );
    assert_eq!(server.recorded_requests().len(), 1);

    // Even with allow_insecure_redirect_urls_for_tests(true), custom app:// schemes are rejected
    let mut custom_scheme_req =
        sample_start_auth_request("https://app.example.test/callback", false);
    custom_scheme_req.redirect_url = "app://myapp/callback".to_owned();
    let custom_err = permissive_client
        .start_authorization(&custom_scheme_req)
        .await
        .unwrap_err();
    assert!(matches!(custom_err, Error::InvalidConfig(_)));
    assert_eq!(server.recorded_requests().len(), 1);
}

#[tokio::test]
async fn start_authorization_rejects_past_or_current_valid_until_pre_flight() {
    let fixed_now: Timestamp = "2026-12-28T12:00:00Z".parse().unwrap();
    let server = MockServer::new();
    // Use FailingTokenProvider so any attempt to obtain a JWT before validation would fail
    // with Error::AuthToken instead of Error::InvalidConfig.
    let client = Client::builder(Arc::new(FailingTokenProvider))
        .transport(Arc::new(server.clone()))
        .clock(Arc::new(FixedClock(fixed_now)))
        .build()
        .unwrap();

    for invalid_ts in [fixed_now, fixed_now - SignedDuration::from_secs(1)] {
        let req = StartAuthRequest::builder(
            sample_aspsp_ref(),
            "https://app.example.test/callback",
            invalid_ts,
        )
        .build()
        .unwrap();

        let err = client.start_authorization(&req).await.unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(ref msg) if msg.contains("valid_until")),
            "expected InvalidConfig mentioning valid_until for {invalid_ts}, got {err:?}"
        );
    }

    assert!(server.recorded_requests().is_empty());
}

#[tokio::test]
async fn revoke_session_maps_bare_404_to_already_ended_and_preserves_coded_404_403_500() {
    let server = MockServer::new();
    let client = test_client(&server);
    let sid = SessionId::new("sess-revoke-edge").unwrap();
    let psu = PsuHeaders::background();

    // 1. Bare HTTP 404 with non-JSON body (no ErrorCode) -> AlreadyEnded(NotFound)
    server.push_forced_response(ForcedResponse {
        status: 404,
        headers: vec![],
        body: b"Not Found".to_vec(),
    });
    let bare_404 = client.revoke_session(&sid, &psu).await.unwrap();
    assert_eq!(
        bare_404,
        RevocationOutcome::AlreadyEnded(SessionEndReason::NotFound)
    );

    // 2. HTTP 404 WITH error: "ACCOUNT_DOES_NOT_EXIST" (error_code().is_some()) -> preserved Err
    server.push_forced_response(ForcedResponse {
        status: 404,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: br#"{"error":"ACCOUNT_DOES_NOT_EXIST","message":"Account missing"}"#.to_vec(),
    });
    let coded_404 = client.revoke_session(&sid, &psu).await.unwrap_err();
    match coded_404 {
        Error::ResourceNotFound { api } => {
            assert_eq!(api.status(), 404);
            assert_eq!(api.error_code(), Some(&ErrorCode::AccountDoesNotExist));
        }
        other => panic!("expected Error::ResourceNotFound, got {other:?}"),
    }

    // 3. HTTP 403 -> preserved Err(ApplicationAuth)
    server.push_forced_response(ForcedResponse {
        status: 403,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: br#"{"error":"ACCESS_DENIED","message":"Forbidden"}"#.to_vec(),
    });
    assert!(matches!(
        client.revoke_session(&sid, &psu).await,
        Err(Error::ApplicationAuth { .. })
    ));

    // 4. HTTP 500 -> preserved Err(AspspTransient)
    server.push_forced_response(ForcedResponse {
        status: 500,
        headers: vec![],
        body: b"Internal Server Error".to_vec(),
    });
    assert!(matches!(
        client.revoke_session(&sid, &psu).await,
        Err(Error::AspspTransient { .. })
    ));
}

#[tokio::test]
async fn transactions_all_rejects_zero_max_pages_via_validate_without_sending_request() {
    let server = MockServer::new();
    let client = test_client(&server);
    let uid = test_account_uid(100);

    // Constructor rejects 0
    assert!(matches!(
        PaginationOptions::with_max_pages(0),
        Err(Error::InvalidConfig(_))
    ));

    // Mutated options with max_pages = 0 are caught by PaginationOptions::validate()
    let mut invalid_opts = PaginationOptions::default();
    invalid_opts.max_pages = 0;
    let err = client
        .transactions_all(
            &uid,
            &TransactionsQuery::default(),
            invalid_opts,
            &PsuHeaders::background(),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, Error::InvalidConfig(_)));
    assert!(server.recorded_requests().is_empty());
}

#[tokio::test]
async fn transactions_all_returns_err_directly_when_page_1_fails() {
    let server = MockServer::new();
    let client = test_client(&server);
    let uid = test_account_uid(101);

    // Given page 1 fails with HTTP 503
    server.push_forced_response(ForcedResponse {
        status: 503,
        headers: vec![],
        body: b"Service Unavailable".to_vec(),
    });

    // When calling transactions_all
    let result = client
        .transactions_all(
            &uid,
            &TransactionsQuery::default(),
            PaginationOptions::default(),
            &PsuHeaders::background(),
        )
        .await;

    // Then it returns Err directly rather than Ok(PartialFailure)
    assert!(matches!(result, Err(Error::AspspTransient { .. })));
    assert_eq!(server.recorded_requests().len(), 1);
}

#[tokio::test]
async fn transactions_page_omits_whitespace_only_continuation_key_and_trims_valid_key() {
    let server = MockServer::new();
    let client = test_client(&server);
    let uid = test_account_uid(102);

    // Given a 200 OK empty transactions page
    server.push_forced_response(ForcedResponse {
        status: 200,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: br#"{"transactions":[],"continuation_key":null}"#.to_vec(),
    });

    // When requesting transactions_page with whitespace-only continuation_key
    let page = client
        .transactions_page(
            &uid,
            &TransactionsQuery::default(),
            Some("   \t "),
            &PsuHeaders::background(),
        )
        .await
        .unwrap();
    assert!(page.transactions.is_empty());
    assert!(page.continuation_key.is_none());

    // Then continuation_key is omitted from the recorded query string
    let recorded = server.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert!(
        !recorded[0]
            .query
            .iter()
            .any(|(k, _)| k == "continuation_key")
    );

    // And a padded non-empty continuation_key is trimmed and forwarded
    server.push_forced_response(ForcedResponse {
        status: 200,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: br#"{"transactions":[],"continuation_key":null}"#.to_vec(),
    });
    client
        .transactions_page(
            &uid,
            &TransactionsQuery::default(),
            Some("  cursor-42  "),
            &PsuHeaders::background(),
        )
        .await
        .unwrap();
    let recorded_after = server.recorded_requests();
    assert_eq!(recorded_after.len(), 2);
    assert!(
        recorded_after[1]
            .query
            .contains(&("continuation_key".to_owned(), "cursor-42".to_owned()))
    );
}

#[tokio::test]
async fn failing_token_provider_propagates_auth_token_error_before_transport() {
    // Given a Client whose TokenProvider fails
    let server = MockServer::new();
    let client = Client::builder(Arc::new(FailingTokenProvider))
        .transport(Arc::new(server.clone()))
        .build()
        .unwrap();

    // When making any API request
    let err = client.application().await.unwrap_err();

    // Then Error::AuthToken is returned and no transport request is sent
    match err {
        Error::AuthToken(AuthTokenError::Provider(msg)) => {
            assert!(msg.contains("kms unavailable"));
        }
        other => panic!("expected Error::AuthToken(Provider), got {other:?}"),
    }
    assert!(server.recorded_requests().is_empty());
}

#[tokio::test]
async fn decode_json_returns_invalid_response_for_non_json_and_wrong_schema_200_bodies() {
    let server = MockServer::new();
    let client = test_client(&server);

    // 1. 200 OK with non-JSON HTML body -> Error::InvalidResponse
    server.push_forced_response(ForcedResponse {
        status: 200,
        headers: vec![("Content-Type".to_owned(), "text/html".to_owned())],
        body: b"<html>not json</html>".to_vec(),
    });
    let non_json_err = client.application().await.unwrap_err();
    assert!(matches!(non_json_err, Error::InvalidResponse(_)));

    // 2. 200 OK with valid JSON matching wrong schema -> Error::InvalidResponse
    server.push_forced_response(ForcedResponse {
        status: 200,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: br#"{"unexpected": 123}"#.to_vec(),
    });
    let wrong_schema_err = client.application().await.unwrap_err();
    assert!(matches!(wrong_schema_err, Error::InvalidResponse(_)));
}
