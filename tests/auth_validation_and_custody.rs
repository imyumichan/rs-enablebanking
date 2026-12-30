//! Integration tests for `StartAuthRequestBuilder` / `AuthorizeSessionResponse`,
//! `PendingAuth` & OAuth callback validation, secret wrapper invariants, and
//! pure-Rust `LocalRsaTokenProvider` key custody (`feature = "local-jwt"`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};

use jiff::{SignedDuration, Timestamp};
use rs_enablebanking::{
    AccountIdentification, AspspData, AspspRef, AuthCallbackOutcome, AuthCode, AuthorizationId,
    AuthorizeSessionResponse, BearerToken, CountryCode, Error, GenericIdentification, Iban,
    PENDING_AUTH_FORMAT, PendingAuth, PsuType, SESSION_RECORD_FORMAT, SchemeName, SessionId,
    StartAuthRequest, parse_auth_callback,
};
use serde_json::json;

fn sample_aspsp_ref() -> AspspRef {
    AspspRef::new("Test Bank AG", CountryCode::new("DE").unwrap()).unwrap()
}

fn sample_aspsp_data() -> AspspData {
    serde_json::from_value(json!({
        "name": "Test Bank AG",
        "country": "DE",
        "psu_types": ["personal"],
        "auth_methods": [
            {
                "name": "REDIRECT_APP",
                "title": "App Redirect",
                "psu_type": "personal",
                "credentials": [],
                "approach": "REDIRECT",
                "hidden_method": false
            },
            {
                "name": "EMBEDDED_PIN",
                "title": "Embedded PIN",
                "psu_type": "personal",
                "credentials": [],
                "approach": "EMBEDDED",
                "hidden_method": false
            }
        ],
        "maximum_consent_validity": 7_776_000,
        "beta": false,
        "required_psu_headers": []
    }))
    .unwrap()
}

fn base_time() -> Timestamp {
    "2026-12-28T10:00:00Z".parse().unwrap()
}

fn future_valid_until() -> Timestamp {
    "2027-02-01T10:00:00Z".parse().unwrap()
}

// ============================================================================
// A. StartAuthRequestBuilder & AuthorizeSessionResponse (src/models/session.rs)
// ============================================================================

#[test]
fn start_auth_builder_populates_and_trims_all_optional_setters() {
    // Given
    let iban = Iban::new("DE89370400440532013000").unwrap();
    let other = GenericIdentification::new("1234567890", Some(SchemeName::Bban), None);
    let accounts = vec![
        AccountIdentification::from_iban(iban.clone()),
        AccountIdentification::from_other(other.clone()),
    ];
    let mut creds = BTreeMap::new();
    creds.insert("username".to_owned(), "psu-user".to_owned());

    let builder = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "  https://app.example.test/callback  ",
        future_valid_until(),
    )
    .state("  explicit-csrf-state-123  ")
    .psu_type(PsuType::Personal)
    .balances(true)
    .transactions(true)
    .transactions_extended_history(true)
    .accounts(accounts.clone())
    .auth_method("  EMBEDDED_PIN  ")
    .credentials(creds.clone())
    .credentials_autosubmit(true)
    .language("  de  ")
    .psu_id("  psu-anon-42  ");

    // Exercise builder Debug redaction
    let builder_dbg = format!("{builder:?}");
    assert!(builder_dbg.contains("StartAuthRequestBuilder"));
    assert!(builder_dbg.contains("has_credentials: true"));

    // When
    let req = builder.build().unwrap();

    // Then
    assert_eq!(req.redirect_url, "https://app.example.test/callback");
    assert_eq!(req.state, "explicit-csrf-state-123");
    assert_eq!(req.psu_type, Some(PsuType::Personal));
    assert_eq!(req.access.balances, Some(true));
    assert_eq!(req.access.transactions, Some(true));
    assert_eq!(req.access.transactions_extended_history, Some(true));
    assert_eq!(req.access.accounts, accounts);
    assert_eq!(req.auth_method.as_deref(), Some("EMBEDDED_PIN"));
    assert_eq!(req.credentials, Some(creds));
    assert_eq!(req.credentials_autosubmit, Some(true));
    assert_eq!(req.language.as_deref(), Some("de"));
    assert_eq!(req.psu_id.as_deref(), Some("psu-anon-42"));

    // Also verify transactions_extended_history(false) is preserved
    let req_no_ext = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "https://app.example.test/callback",
        future_valid_until(),
    )
    .transactions_extended_history(false)
    .build()
    .unwrap();
    assert_eq!(req_no_ext.access.transactions_extended_history, Some(false));
}

#[test]
fn start_auth_builder_rejects_invalid_state_and_auth_method() {
    for bad_state in ["", "   \t  ", "bad\nstate", "bad\rstate", "bad\x7fstate"] {
        let err = StartAuthRequest::builder(
            sample_aspsp_ref(),
            "https://app.example.test/callback",
            future_valid_until(),
        )
        .state(bad_state)
        .build()
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "expected InvalidConfig for state {bad_state:?}, got {err:?}"
        );
    }

    for bad_method in ["", "   ", "REDIRECT\nAPP", "REDIRECT\x7fAPP"] {
        let err = StartAuthRequest::builder(
            sample_aspsp_ref(),
            "https://app.example.test/callback",
            future_valid_until(),
        )
        .auth_method(bad_method)
        .build()
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "expected InvalidConfig for auth_method {bad_method:?}, got {err:?}"
        );
    }
}

#[test]
fn start_auth_builder_credentials_validation_rules() {
    // Empty credentials map normalizes to None and does NOT require auth_method
    let with_empty = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "https://app.example.test/callback",
        future_valid_until(),
    )
    .credentials(BTreeMap::new())
    .build()
    .unwrap();
    assert_eq!(with_empty.credentials, None);
    assert_eq!(with_empty.auth_method, None);

    // Non-empty credentials without auth_method is rejected
    let mut non_empty = BTreeMap::new();
    non_empty.insert("login".to_owned(), "alice".to_owned());
    let err = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "https://app.example.test/callback",
        future_valid_until(),
    )
    .credentials(non_empty.clone())
    .build()
    .unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)));

    // Non-empty credentials with auth_method is accepted
    let with_method = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "https://app.example.test/callback",
        future_valid_until(),
    )
    .auth_method("EMBEDDED_PIN")
    .credentials(non_empty.clone())
    .build()
    .unwrap();
    assert_eq!(with_method.credentials, Some(non_empty));
}

#[test]
fn start_auth_builder_optional_language_and_psu_id_trim_blank_and_reject_control_chars() {
    // Blank / whitespace-only values collapse to None
    let blank = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "https://app.example.test/callback",
        future_valid_until(),
    )
    .language("   \t ")
    .psu_id("")
    .build()
    .unwrap();
    assert_eq!(blank.language, None);
    assert_eq!(blank.psu_id, None);

    // Control characters in language rejected
    for bad_lang in ["d\ne", "en\x7f", "fr\0"] {
        let err = StartAuthRequest::builder(
            sample_aspsp_ref(),
            "https://app.example.test/callback",
            future_valid_until(),
        )
        .language(bad_lang)
        .build()
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "expected InvalidConfig for language {bad_lang:?}, got {err:?}"
        );
    }

    // Control characters in psu_id rejected
    for bad_psu in ["psu\nid", "psu\x7fid", "psu\x1fid"] {
        let err = StartAuthRequest::builder(
            sample_aspsp_ref(),
            "https://app.example.test/callback",
            future_valid_until(),
        )
        .psu_id(bad_psu)
        .build()
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "expected InvalidConfig for psu_id {bad_psu:?}, got {err:?}"
        );
    }
}

#[test]
fn start_auth_builder_validate_redirect_url_rules() {
    let always_rejected = [
        "",
        "   ",
        "https://app.example.test/cb\nfoo",
        "https://app.example.test/cb\x7f",
        "not-a-valid-url",
        "/relative/callback",
        "app://custom",
        "ftp://app.example.test/cb",
    ];

    for raw in always_rejected {
        let err_default =
            StartAuthRequest::builder(sample_aspsp_ref(), raw, future_valid_until()).build();
        assert!(
            matches!(err_default, Err(Error::InvalidConfig(_))),
            "default build should reject redirect_url {raw:?}, got {err_default:?}"
        );

        let err_insecure = StartAuthRequest::builder(sample_aspsp_ref(), raw, future_valid_until())
            .allow_insecure_redirect_url_for_tests(true)
            .build();
        assert!(
            matches!(err_insecure, Err(Error::InvalidConfig(_))),
            "insecure-test override should still reject redirect_url {raw:?}, got {err_insecure:?}"
        );
    }

    // http://localhost/cb rejected by default, accepted with test override
    let http_default = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "http://localhost/cb",
        future_valid_until(),
    )
    .build();
    assert!(matches!(http_default, Err(Error::InvalidConfig(_))));

    let http_allowed = StartAuthRequest::builder(
        sample_aspsp_ref(),
        "http://localhost/cb",
        future_valid_until(),
    )
    .allow_insecure_redirect_url_for_tests(true)
    .build()
    .unwrap();
    assert_eq!(http_allowed.redirect_url, "http://localhost/cb");
}

#[test]
fn start_auth_builder_validate_against_aspsp_at_checks_all_invariants() {
    let aspsp = sample_aspsp_data();
    let now = base_time();
    let within_max = now + SignedDuration::from_secs(aspsp.maximum_consent_validity);

    // Happy path at exact maximum_consent_validity boundary with known auth_method & supported psu_type
    let ok = StartAuthRequest::builder(
        aspsp.aspsp_ref(),
        "https://app.example.test/callback",
        within_max,
    )
    .psu_type(PsuType::Personal)
    .auth_method("REDIRECT_APP")
    .validate_against_aspsp_at(&aspsp, now)
    .unwrap()
    .build()
    .unwrap();
    assert_eq!(ok.auth_method.as_deref(), Some("REDIRECT_APP"));

    // ASPSP name mismatch
    let wrong_name = AspspRef::new("Other Bank AG", CountryCode::new("DE").unwrap()).unwrap();
    let err_name = StartAuthRequest::builder(
        wrong_name,
        "https://app.example.test/callback",
        now + SignedDuration::from_secs(3600),
    )
    .validate_against_aspsp_at(&aspsp, now)
    .unwrap_err();
    assert!(matches!(err_name, Error::InvalidConfig(_)));

    // ASPSP country mismatch
    let wrong_country = AspspRef::new("Test Bank AG", CountryCode::new("FR").unwrap()).unwrap();
    let err_country = StartAuthRequest::builder(
        wrong_country,
        "https://app.example.test/callback",
        now + SignedDuration::from_secs(3600),
    )
    .validate_against_aspsp_at(&aspsp, now)
    .unwrap_err();
    assert!(matches!(err_country, Error::InvalidConfig(_)));

    // Unsupported psu_type
    let err_psu = StartAuthRequest::builder(
        aspsp.aspsp_ref(),
        "https://app.example.test/callback",
        now + SignedDuration::from_secs(3600),
    )
    .psu_type(PsuType::Business)
    .validate_against_aspsp_at(&aspsp, now)
    .unwrap_err();
    assert!(matches!(err_psu, Error::InvalidConfig(_)));

    // valid_until == now and valid_until < now
    for invalid_ts in [now, now - SignedDuration::from_secs(1)] {
        let err_past = StartAuthRequest::builder(
            aspsp.aspsp_ref(),
            "https://app.example.test/callback",
            invalid_ts,
        )
        .validate_against_aspsp_at(&aspsp, now)
        .unwrap_err();
        assert!(
            matches!(err_past, Error::InvalidConfig(_)),
            "expected InvalidConfig for valid_until={invalid_ts}, got {err_past:?}"
        );
    }

    // valid_until > now + maximum_consent_validity (by 1 second)
    let over_max = within_max + SignedDuration::from_secs(1);
    let err_over = StartAuthRequest::builder(
        aspsp.aspsp_ref(),
        "https://app.example.test/callback",
        over_max,
    )
    .validate_against_aspsp_at(&aspsp, now)
    .unwrap_err();
    assert!(matches!(err_over, Error::InvalidConfig(_)));

    // Unknown auth_method rejected
    let err_method = StartAuthRequest::builder(
        aspsp.aspsp_ref(),
        "https://app.example.test/callback",
        now + SignedDuration::from_secs(3600),
    )
    .auth_method("NON_EXISTENT_METHOD")
    .validate_against_aspsp_at(&aspsp, now)
    .unwrap_err();
    assert!(matches!(err_method, Error::InvalidConfig(_)));
}

#[test]
fn start_auth_builder_validate_against_aspsp_system_clock_wrapper() {
    let aspsp = sample_aspsp_data();
    let valid_future = Timestamp::now() + SignedDuration::from_secs(3600);

    let req = StartAuthRequest::builder(
        aspsp.aspsp_ref(),
        "https://app.example.test/callback",
        valid_future,
    )
    .psu_type(PsuType::Personal)
    .auth_method("REDIRECT_APP")
    .validate_against_aspsp(&aspsp)
    .unwrap()
    .build()
    .unwrap();
    assert_eq!(req.aspsp, aspsp.aspsp_ref());

    let past = Timestamp::now() - SignedDuration::from_secs(60);
    let err =
        StartAuthRequest::builder(aspsp.aspsp_ref(), "https://app.example.test/callback", past)
            .validate_against_aspsp(&aspsp)
            .unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn authorize_session_response_to_session_record_borrows_and_matches_into_session_record() {
    // Given
    let created_at = base_time();
    let response: AuthorizeSessionResponse = serde_json::from_value(json!({
        "session_id": "sess-borrow-check-001",
        "accounts": [
            {
                "uid": "aaaa0001-0000-4000-8000-000000000001",
                "account_id": { "iban": "DE89370400440532013000" },
                "currency": "EUR",
                "identification_hash": "hash-acct-1",
                "identification_hashes": ["hash-acct-1", "hash-acct-1-alt"]
            }
        ],
        "aspsp": { "name": "Test Bank AG", "country": "DE" },
        "psu_type": "personal",
        "access": {
            "balances": true,
            "transactions": true,
            "valid_until": "2027-02-01T10:00:00Z"
        },
        "psu_id_hash": "psu-hash-secret"
    }))
    .unwrap();

    // When: borrow via to_session_record without consuming response
    let borrowed = response.to_session_record(created_at);

    // Then: response is still accessible and produces identical record on consume
    assert_eq!(response.session_id.as_str(), "sess-borrow-check-001");
    assert_eq!(borrowed.format, SESSION_RECORD_FORMAT);
    assert_eq!(borrowed.session_id.as_str(), "sess-borrow-check-001");
    assert_eq!(borrowed.aspsp, response.aspsp);
    assert_eq!(borrowed.psu_type, PsuType::Personal);
    assert_eq!(borrowed.accounts.len(), 1);
    assert_eq!(borrowed.created_at, created_at);
    assert_eq!(borrowed.authorized_at, Some(created_at));

    let consumed = response.into_session_record(created_at);
    assert_eq!(borrowed, consumed);
}

// ============================================================================
// B. PendingAuth & parse_auth_callback (src/callback.rs)
// ============================================================================

#[test]
fn pending_auth_new_and_from_json_reject_invalid_fields() {
    let created = base_time();
    let valid_until = future_valid_until();
    let auth_id = AuthorizationId::new("auth-valid-1").unwrap();
    let aspsp = sample_aspsp_ref();

    // PendingAuth::new rejects empty, whitespace, and control-char state
    for bad_state in ["", "   \t ", "state\nline", "state\x7fdel"] {
        let err = PendingAuth::new(
            bad_state,
            auth_id.clone(),
            aspsp.clone(),
            Some(PsuType::Personal),
            "https://app.example.test/callback",
            valid_until,
            None,
            created,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "PendingAuth::new should reject state {bad_state:?}, got {err:?}"
        );
    }

    // PendingAuth::new rejects empty, whitespace, and control-char redirect_url
    for bad_url in [
        "",
        "   ",
        "https://app.example.test/cb\r\n",
        "https://app.example.test/cb\x7f",
    ] {
        let err = PendingAuth::new(
            "valid-state-0123456789abcdef",
            auth_id.clone(),
            aspsp.clone(),
            None,
            bad_url,
            valid_until,
            None,
            created,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "PendingAuth::new should reject redirect_url {bad_url:?}, got {err:?}"
        );
    }

    // Build a valid base JSON value to mutate field-by-field for PendingAuth::from_json
    let valid = PendingAuth::new(
        "valid-state-0123456789abcdef",
        auth_id,
        aspsp,
        Some(PsuType::Personal),
        "https://app.example.test/callback",
        valid_until,
        None,
        created,
    )
    .unwrap();
    let base_json: serde_json::Value = serde_json::from_str(&valid.to_json().unwrap()).unwrap();

    // Wrong format tag
    let mut bad_format = base_json.clone();
    bad_format["format"] = json!("rs-enablebanking-pending-auth/2");
    assert!(matches!(
        PendingAuth::from_json(&bad_format.to_string()),
        Err(Error::InvalidConfig(_))
    ));

    // Empty / whitespace / control-char state in JSON
    for bad_state in ["", "   ", "bad\nstate", "bad\x7fstate"] {
        let mut mutated = base_json.clone();
        mutated["state"] = json!(bad_state);
        assert!(matches!(
            PendingAuth::from_json(&mutated.to_string()),
            Err(Error::InvalidConfig(_))
        ));
    }

    // Empty / whitespace / control-char redirect_url in JSON
    for bad_url in [
        "",
        "   ",
        "https://app.example/cb\n",
        "https://app.example/cb\x7f",
    ] {
        let mut mutated = base_json.clone();
        mutated["redirect_url"] = json!(bad_url);
        assert!(matches!(
            PendingAuth::from_json(&mutated.to_string()),
            Err(Error::InvalidConfig(_))
        ));
    }

    // Invalid JSON syntax
    assert!(matches!(
        PendingAuth::from_json("{not valid json"),
        Err(Error::InvalidConfig(_))
    ));

    // Unknown field rejected via deny_unknown_fields
    let mut with_extra = base_json;
    with_extra["extra_field"] = json!("unexpected");
    assert!(matches!(
        PendingAuth::from_json(&with_extra.to_string()),
        Err(Error::InvalidConfig(_))
    ));

    // Mutating format before to_json also fails validation
    let mut tampered = valid;
    tampered.format = format!("{PENDING_AUTH_FORMAT}-tampered");
    assert!(matches!(tampered.to_json(), Err(Error::InvalidConfig(_))));
}

#[test]
fn parse_auth_callback_rejects_bad_expected_state_and_empty_input() {
    for bad_expected in ["", "   \t ", "state\n1", "state\x7f"] {
        let err = parse_auth_callback(
            "https://app.example.test/cb?code=abc&state=valid",
            bad_expected,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig(_)),
            "expected InvalidConfig for expected_state {bad_expected:?}, got {err:?}"
        );
    }

    for empty_cb in ["", "   ", "\r\n\t  "] {
        let err = parse_auth_callback(empty_cb, "expected-state-123").unwrap_err();
        assert!(
            matches!(err, Error::CallbackInvalid(_)),
            "expected CallbackInvalid for raw_callback {empty_cb:?}, got {err:?}"
        );
    }
}

#[test]
fn parse_auth_callback_guards_duplicates_missing_state_and_error_edge_cases() {
    let expected = "state-guard-0123456789";

    // Duplicate code, state, and error parameters rejected
    let duplicate_cases = [
        format!("https://app.example.test/cb?code=a&code=b&state={expected}"),
        format!("https://app.example.test/cb?code=a&state={expected}&state={expected}"),
        format!(
            "https://app.example.test/cb?error=access_denied&error=server_error&state={expected}"
        ),
    ];
    for raw in &duplicate_cases {
        let err = parse_auth_callback(raw, expected).unwrap_err();
        assert!(
            matches!(err, Error::CallbackInvalid(_)),
            "duplicate param should return CallbackInvalid for {raw:?}, got {err:?}"
        );
    }

    // Missing state rejected
    let missing_state =
        parse_auth_callback("https://app.example.test/cb?code=abc", expected).unwrap_err();
    assert!(matches!(missing_state, Error::CallbackInvalid(_)));

    // Empty and whitespace-only error values rejected
    for empty_err in [
        format!("https://app.example.test/cb?error=&state={expected}"),
        format!("https://app.example.test/cb?error=%20%20&state={expected}"),
    ] {
        let err = parse_auth_callback(&empty_err, expected).unwrap_err();
        assert!(matches!(err, Error::CallbackInvalid(_)));
    }

    // Empty code rejected
    let empty_code = parse_auth_callback(
        &format!("https://app.example.test/cb?code=%20%20&state={expected}"),
        expected,
    )
    .unwrap_err();
    assert!(matches!(empty_code, Error::CallbackInvalid(_)));

    // Neither code nor error rejected
    let neither = parse_auth_callback(
        &format!("https://app.example.test/cb?state={expected}"),
        expected,
    )
    .unwrap_err();
    assert!(matches!(neither, Error::CallbackInvalid(_)));

    // Blank error_description normalizes to None
    let blank_desc = parse_auth_callback(
        &format!(
            "https://app.example.test/cb?error=server_error&error_description=%20%20&state={expected}"
        ),
        expected,
    )
    .unwrap();
    assert_eq!(
        blank_desc,
        AuthCallbackOutcome::Denied {
            error: "server_error".into(),
            description: None,
        }
    );

    // Duplicate error_description keeps the first value
    let dup_desc = parse_auth_callback(
        &format!(
            "https://app.example.test/cb?error=access_denied&error_description=first+reason&error_description=second+reason&state={expected}"
        ),
        expected,
    )
    .unwrap();
    assert_eq!(
        dup_desc,
        AuthCallbackOutcome::Denied {
            error: "access_denied".into(),
            description: Some("first reason".into()),
        }
    );
}

#[test]
fn auth_callback_outcome_is_access_denied_semantics() {
    let expected = "state-denied-check";

    let lower = parse_auth_callback(
        &format!("https://app.example.test/cb?error=access_denied&state={expected}"),
        expected,
    )
    .unwrap();
    assert!(lower.is_access_denied());

    let upper = parse_auth_callback(
        &format!("https://app.example.test/cb?error=ACCESS_DENIED&state={expected}"),
        expected,
    )
    .unwrap();
    assert!(upper.is_access_denied());

    let other_error = parse_auth_callback(
        &format!("https://app.example.test/cb?error=temporarily_unavailable&state={expected}"),
        expected,
    )
    .unwrap();
    assert!(!other_error.is_access_denied());

    let authorized = parse_auth_callback(
        &format!("https://app.example.test/cb?code=ok-code&state={expected}"),
        expected,
    )
    .unwrap();
    assert!(!authorized.is_access_denied());
}

#[test]
fn parse_auth_callback_extract_params_url_fragment_and_bare_edge_cases() {
    let expected = "state-extract-012345";

    // URL with neither query nor fragment -> CallbackInvalid
    let no_params = parse_auth_callback("https://app.example.test/cb", expected).unwrap_err();
    assert!(matches!(no_params, Error::CallbackInvalid(_)));

    // URL with empty query `?` and no fragment -> CallbackInvalid
    let empty_q = parse_auth_callback("https://app.example.test/cb?", expected).unwrap_err();
    assert!(matches!(empty_q, Error::CallbackInvalid(_)));

    // URL with `#?` empty fragment -> CallbackInvalid
    let empty_hash_q = parse_auth_callback("https://app.example.test/cb#?", expected).unwrap_err();
    assert!(matches!(empty_hash_q, Error::CallbackInvalid(_)));

    // URL with `#` empty fragment -> CallbackInvalid
    let empty_hash = parse_auth_callback("https://app.example.test/cb#", expected).unwrap_err();
    assert!(matches!(empty_hash, Error::CallbackInvalid(_)));

    // URL with `#?code=...&state=...` -> Authorized
    let hash_query = parse_auth_callback(
        &format!("https://app.example.test/cb#?code=hash-q-code&state={expected}"),
        expected,
    )
    .unwrap();
    assert!(matches!(
        hash_query,
        AuthCallbackOutcome::Authorized { code } if code.expose() == "hash-q-code"
    ));

    // Bare `#code=...&state=...` -> Authorized
    let bare_hash =
        parse_auth_callback(&format!("#code=bare-hash-code&state={expected}"), expected).unwrap();
    assert!(matches!(
        bare_hash,
        AuthCallbackOutcome::Authorized { code } if code.expose() == "bare-hash-code"
    ));

    // Non-URL without `=` -> CallbackInvalid
    for non_url in ["not-a-query-or-url", "?", "#"] {
        let err = parse_auth_callback(non_url, expected).unwrap_err();
        assert!(
            matches!(err, Error::CallbackInvalid(_)),
            "expected CallbackInvalid for {non_url:?}, got {err:?}"
        );
    }
}

// ============================================================================
// C. Secret Wrappers (src/secret.rs)
// ============================================================================

#[test]
fn bearer_token_validation_and_redaction() {
    // Reject empty & whitespace-only
    for empty in ["", "   \t "] {
        assert!(matches!(
            BearerToken::new(empty),
            Err(Error::InvalidConfig(_))
        ));
    }

    // Reject ASCII control characters
    for ctrl in ["tok\nen", "tok\ren", "tok\x7fen", "tok\0en", "tok\x1fen"] {
        assert!(matches!(
            BearerToken::new(ctrl),
            Err(Error::InvalidConfig(_))
        ));
    }

    // Reject accidental leading "Bearer " / "bearer " prefix (case-insensitive)
    for prefixed in [
        "Bearer eyJ.eyJ.sig",
        "bearer eyJ.eyJ.sig",
        "BeArEr eyJ.eyJ.sig",
    ] {
        assert!(matches!(
            BearerToken::new(prefixed),
            Err(Error::InvalidConfig(_))
        ));
    }

    // Valid tokens expose cleanly and redact in Debug/Display
    let tok = BearerToken::new("eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJlYiJ9.sig").unwrap();
    assert_eq!(tok.expose(), "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJlYiJ9.sig");
    assert_eq!(format!("{tok:?}"), "BearerToken(****)");
    assert_eq!(format!("{tok}"), "****");

    // Token starting with "Bearer" without trailing space is valid
    let no_space = BearerToken::new("BearerLikeOpaqueToken").unwrap();
    assert_eq!(no_space.expose(), "BearerLikeOpaqueToken");
}

#[test]
fn auth_code_validation_trimming_and_redaction() {
    // Reject empty & whitespace-only
    for empty in ["", "   \t\r\n "] {
        assert!(matches!(AuthCode::new(empty), Err(Error::InvalidConfig(_))));
    }

    // Reject interior ASCII control characters
    for ctrl in ["code\n1", "code\r1", "code\x7f1", "code\x00x"] {
        assert!(matches!(AuthCode::new(ctrl), Err(Error::InvalidConfig(_))));
    }

    // Surrounding whitespace is trimmed
    let code = AuthCode::new("  auth-code-trimmed-99  ").unwrap();
    assert_eq!(code.expose(), "auth-code-trimmed-99");
    assert_eq!(format!("{code:?}"), "AuthCode(****)");
    assert_eq!(format!("{code}"), "****");
}

#[test]
fn session_id_validation_trimming_serde_and_hash_eq_consistency() {
    // Reject empty & whitespace-only
    for empty in ["", "   \t "] {
        assert!(matches!(
            SessionId::new(empty),
            Err(Error::InvalidConfig(_))
        ));
    }

    // Reject interior ASCII control characters
    for ctrl in ["sid\n1", "sid\x7f1", "sid\x00x"] {
        assert!(matches!(SessionId::new(ctrl), Err(Error::InvalidConfig(_))));
    }

    // Surrounding whitespace is trimmed
    let s1 = SessionId::new("  sess-alpha  ").unwrap();
    let s1_clean = SessionId::new("sess-alpha").unwrap();
    let s2 = SessionId::new("sess-beta").unwrap();
    assert_eq!(s1.as_str(), "sess-alpha");
    assert_eq!(s1, s1_clean);
    assert_eq!(format!("{s1:?}"), "SessionId(****)");
    assert_eq!(format!("{s1}"), "****");

    // Serde roundtrip and rejection of invalid strings
    let serialized = serde_json::to_string(&s1).unwrap();
    assert_eq!(serialized, "\"sess-alpha\"");
    let deserialized: SessionId = serde_json::from_str("\"  sess-alpha  \"").unwrap();
    assert_eq!(deserialized, s1);

    for bad_json in ["\"\"", "\"   \"", "\"bad\\nsid\"", "\"bad\\u007fsid\""] {
        let parsed: std::result::Result<SessionId, _> = serde_json::from_str(bad_json);
        assert!(
            parsed.is_err(),
            "SessionId Deserialize should reject {bad_json}"
        );
    }

    // Hash + Eq consistency inside a HashSet
    let mut set = HashSet::new();
    assert!(set.insert(s1));
    assert!(!set.insert(s1_clean.clone()));
    assert!(set.insert(s2.clone()));
    assert_eq!(set.len(), 2);
    assert!(set.contains(&s1_clean));
    assert!(set.contains(&s2));
}

// ============================================================================
// D. Local RSA Key Custody (#[cfg(feature = "local-jwt")], src/auth.rs)
// ============================================================================

#[cfg(feature = "local-jwt")]
mod local_rsa_custody_tests {
    use std::convert::Infallible;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jiff::{SignedDuration, Timestamp};
    use rand::RngCore;
    use rs_enablebanking::{
        ApplicationId, AuthTokenError, Clock, LocalRsaTokenProvider, TokenProvider,
    };
    use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::rand_core::{TryCryptoRng, TryRng};
    use rsa::sha2::Sha256;
    use rsa::{Generate, PrivateKey};

    /// Adapter bridging `rand 0.9`'s `rand::rng()` to `rsa 0.10`'s `rand_core 0.10` traits.
    struct TestCryptoRng;

    impl TryRng for TestCryptoRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
            Ok(rand::rng().next_u32())
        }

        fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
            Ok(rand::rng().next_u64())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
            rand::rng().fill_bytes(dst);
            Ok(())
        }
    }

    impl TryCryptoRng for TestCryptoRng {}

    struct GeneratedKeypair {
        key: PrivateKey,
        pkcs8_pem: String,
        pkcs1_pem: String,
    }

    fn strong_keypair() -> &'static GeneratedKeypair {
        static STRONG: OnceLock<GeneratedKeypair> = OnceLock::new();
        STRONG.get_or_init(|| {
            let key = PrivateKey::generate();
            let pkcs8_pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .expect("encode 3072-bit PKCS#8 PEM")
                .to_string();
            let pkcs1_pem = key
                .to_pkcs1_pem(LineEnding::LF)
                .expect("encode 3072-bit PKCS#1 PEM")
                .to_string();
            GeneratedKeypair {
                key,
                pkcs8_pem,
                pkcs1_pem,
            }
        })
    }

    fn weak_1024_keypair() -> &'static GeneratedKeypair {
        static WEAK: OnceLock<GeneratedKeypair> = OnceLock::new();
        WEAK.get_or_init(|| {
            let mut rng = TestCryptoRng;
            let key = PrivateKey::new(&mut rng, 1024).expect("generate weak 1024-bit RSA key");
            let pkcs8_pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .expect("encode 1024-bit PKCS#8 PEM")
                .to_string();
            let pkcs1_pem = key
                .to_pkcs1_pem(LineEnding::LF)
                .expect("encode 1024-bit PKCS#1 PEM")
                .to_string();
            GeneratedKeypair {
                key,
                pkcs8_pem,
                pkcs1_pem,
            }
        })
    }

    /// RAII temporary file in `std::env::temp_dir()` cleaned up automatically on `Drop`.
    struct TempPemFile {
        path: PathBuf,
    }

    impl TempPemFile {
        fn unique_path(tag: &str) -> PathBuf {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            std::env::temp_dir().join(format!("rs-eb-test-{tag}-{pid}-{n}.pem"))
        }

        fn create(tag: &str, contents: &[u8]) -> Self {
            let path = Self::unique_path(tag);
            fs::write(&path, contents).expect("write temp PEM file");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempPemFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    struct DeterministicClock(Mutex<Timestamp>);

    impl DeterministicClock {
        fn new(ts: Timestamp) -> Self {
            Self(Mutex::new(ts))
        }

        fn advance(&self, delta: SignedDuration) {
            let mut guard = self.0.lock().unwrap();
            *guard += delta;
        }
    }

    impl Clock for DeterministicClock {
        fn now(&self) -> Timestamp {
            *self.0.lock().unwrap()
        }
    }

    fn sample_app_id() -> ApplicationId {
        ApplicationId::new("22222222-3333-4444-8555-666666666666").unwrap()
    }

    fn verify_rs256_jwt(token: &str, key: &PrivateKey) -> (serde_json::Value, serde_json::Value) {
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated segments");
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        key.as_public_key()
            .pkcs1v15_verify::<Sha256>(signing_input.as_bytes(), &sig)
            .expect("RS256 signature verification must succeed");
        (header, claims)
    }

    #[tokio::test]
    async fn from_pem_bytes_and_builder_from_pem_bytes_handle_pkcs8_pkcs1_and_invalid_utf8() {
        let kp = strong_keypair();
        let app_id = sample_app_id();

        // Valid PKCS#8 bytes via from_pem_bytes
        let provider_p8 =
            LocalRsaTokenProvider::from_pem_bytes(app_id.clone(), kp.pkcs8_pem.as_bytes()).unwrap();
        assert_eq!(provider_p8.app_id(), &app_id);
        let tok_p8 = provider_p8.bearer_token().await.unwrap();
        let (hdr_p8, _) = verify_rs256_jwt(tok_p8.expose(), &kp.key);
        assert_eq!(hdr_p8["kid"], app_id.as_str());

        // Valid PKCS#1 bytes via from_pem_bytes
        let provider_p1 =
            LocalRsaTokenProvider::from_pem_bytes(app_id.clone(), kp.pkcs1_pem.as_bytes()).unwrap();
        assert_eq!(provider_p1.app_id(), &app_id);
        let tok_p1 = provider_p1.bearer_token().await.unwrap();
        verify_rs256_jwt(tok_p1.expose(), &kp.key);

        // builder_from_pem_bytes with valid bytes & Debug redaction check
        let builder =
            LocalRsaTokenProvider::builder_from_pem_bytes(app_id.clone(), kp.pkcs8_pem.as_bytes())
                .unwrap()
                .ttl(Duration::from_secs(120))
                .renewal_margin(Duration::from_secs(30));
        let builder_dbg = format!("{builder:?}");
        assert!(builder_dbg.contains("****"));
        assert!(!builder_dbg.contains("BEGIN PRIVATE KEY"));

        let built = builder.build().unwrap();
        let built_dbg = format!("{built:?}");
        assert!(built_dbg.contains("****"));
        assert_eq!(built.app_id(), &app_id);

        // Invalid UTF-8 bytes rejected by both constructors
        let invalid_utf8: &[u8] = &[0xFF, 0xFE, 0x80, 0x00];
        let err_direct = LocalRsaTokenProvider::from_pem_bytes(app_id.clone(), invalid_utf8);
        assert!(matches!(err_direct, Err(AuthTokenError::InvalidKey(_))));

        let err_builder = LocalRsaTokenProvider::builder_from_pem_bytes(app_id, invalid_utf8);
        assert!(matches!(err_builder, Err(AuthTokenError::InvalidKey(_))));
    }

    #[tokio::test]
    async fn from_pem_file_and_builder_from_pem_file_handle_valid_directory_and_missing_paths() {
        let kp = strong_keypair();
        let app_id = sample_app_id();

        // Valid temp PKCS#8 file via from_pem_file
        let pkcs8_file = TempPemFile::create("pkcs8", kp.pkcs8_pem.as_bytes());
        let provider =
            LocalRsaTokenProvider::from_pem_file(app_id.clone(), pkcs8_file.path()).unwrap();
        assert_eq!(provider.app_id(), &app_id);
        let tok = provider.bearer_token().await.unwrap();
        verify_rs256_jwt(tok.expose(), &kp.key);

        // Valid temp PKCS#1 file via builder_from_pem_file
        let pkcs1_file = TempPemFile::create("pkcs1", kp.pkcs1_pem.as_bytes());
        let built = LocalRsaTokenProvider::builder_from_pem_file(app_id.clone(), pkcs1_file.path())
            .unwrap()
            .ttl(Duration::from_secs(600))
            .renewal_margin(Duration::from_secs(60))
            .build()
            .unwrap();
        assert_eq!(built.app_id(), &app_id);
        let tok2 = built.bearer_token().await.unwrap();
        verify_rs256_jwt(tok2.expose(), &kp.key);

        // Directory path rejected with InvalidKey
        let dir_path = std::env::temp_dir();
        assert!(matches!(
            LocalRsaTokenProvider::from_pem_file(app_id.clone(), &dir_path),
            Err(AuthTokenError::InvalidKey(msg)) if msg.contains("directory")
        ));
        assert!(matches!(
            LocalRsaTokenProvider::builder_from_pem_file(app_id.clone(), &dir_path),
            Err(AuthTokenError::InvalidKey(msg)) if msg.contains("directory")
        ));

        // Nonexistent path rejected with InvalidKey
        let missing = TempPemFile::unique_path("does-not-exist");
        assert!(!missing.exists());
        assert!(matches!(
            LocalRsaTokenProvider::from_pem_file(app_id.clone(), &missing),
            Err(AuthTokenError::InvalidKey(_))
        ));
        assert!(matches!(
            LocalRsaTokenProvider::builder_from_pem_file(app_id, &missing),
            Err(AuthTokenError::InvalidKey(_))
        ));
    }

    #[test]
    fn parse_rsa_pem_rejects_empty_garbage_and_weak_1024_bit_keys() {
        let app_id = sample_app_id();

        // Empty and whitespace-only PEM
        for empty in ["", "   \n\t  "] {
            assert!(matches!(
                LocalRsaTokenProvider::from_pem_str(app_id.clone(), empty),
                Err(AuthTokenError::InvalidKey(msg)) if msg.contains("empty")
            ));
        }

        // Garbage / malformed PEM
        for garbage in [
            "not a pem",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
        ] {
            assert!(matches!(
                LocalRsaTokenProvider::from_pem_str(app_id.clone(), garbage),
                Err(AuthTokenError::InvalidKey(_))
            ));
        }

        // Dynamically generated 1024-bit RSA key rejected with message mentioning 2048 bits
        let weak = weak_1024_keypair();
        for pem in [&weak.pkcs8_pem, &weak.pkcs1_pem] {
            let err = LocalRsaTokenProvider::from_pem_str(app_id.clone(), pem).unwrap_err();
            assert!(
                matches!(err, AuthTokenError::InvalidKey(ref msg) if msg.contains("2048") && msg.contains("1024")),
                "weak 1024-bit key must fail with InvalidKey mentioning 2048 bits, got {err:?}"
            );
        }
    }

    #[test]
    fn builder_enforces_ttl_and_renewal_margin_boundaries() {
        let kp = strong_keypair();
        let app_id = sample_app_id();

        // ttl < MIN_TTL (60s) rejected
        for too_short in [Duration::ZERO, Duration::from_secs(59)] {
            let err = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
                .unwrap()
                .ttl(too_short)
                .renewal_margin(Duration::ZERO)
                .build();
            assert!(matches!(err, Err(AuthTokenError::InvalidKey(_))));
        }

        // ttl > MAX_TTL (86_400s) rejected
        let err_over = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
            .unwrap()
            .ttl(Duration::from_secs(86_401))
            .build();
        assert!(matches!(err_over, Err(AuthTokenError::InvalidKey(_))));

        // renewal_margin == ttl and renewal_margin > ttl rejected
        for bad_margin in [Duration::from_secs(120), Duration::from_secs(121)] {
            let err = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
                .unwrap()
                .ttl(Duration::from_secs(120))
                .renewal_margin(bad_margin)
                .build();
            assert!(matches!(err, Err(AuthTokenError::InvalidKey(_))));
        }

        // Exact MIN_TTL (60s) and MAX_TTL (86_400s) boundaries accepted
        let min_ok = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
            .unwrap()
            .ttl(Duration::from_secs(60))
            .renewal_margin(Duration::from_secs(10))
            .build();
        assert!(min_ok.is_ok());

        let max_ok = LocalRsaTokenProvider::builder_from_pem_str(app_id, &kp.pkcs8_pem)
            .unwrap()
            .ttl(Duration::from_secs(86_400))
            .build();
        assert!(max_ok.is_ok());
    }

    #[tokio::test]
    async fn cache_reuses_token_one_second_before_margin_and_remints_at_exact_boundary() {
        // Given: ttl = 600s, renewal_margin = 60s -> expires_at = t0 + 600s, boundary at t0 + 540s
        let kp = strong_keypair();
        let app_id = sample_app_id();
        let t0: Timestamp = "2026-12-28T12:00:00Z".parse().unwrap();
        let clock = Arc::new(DeterministicClock::new(t0));

        let provider = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
            .unwrap()
            .ttl(Duration::from_secs(600))
            .renewal_margin(Duration::from_secs(60))
            .clock(clock.clone())
            .build()
            .unwrap();

        // Mint initial token at t0
        let tok_initial = provider.bearer_token().await.unwrap();
        let (_, claims_initial) = verify_rs256_jwt(tok_initial.expose(), &kp.key);
        assert_eq!(claims_initial["iat"], t0.as_second());
        assert_eq!(claims_initial["exp"], t0.as_second() + 600);

        // When: now = t0 + 539s -> now + renewal_margin (t0 + 599s) < expires_at (t0 + 600s)
        clock.advance(SignedDuration::from_secs(539));
        let tok_before_boundary = provider.bearer_token().await.unwrap();

        // Then: exact cached token is reused
        assert_eq!(tok_before_boundary.expose(), tok_initial.expose());

        // When: advance 1s to t0 + 540s -> now + renewal_margin == expires_at
        clock.advance(SignedDuration::from_secs(1));
        let tok_at_boundary = provider.bearer_token().await.unwrap();

        // Then: token is freshly re-minted with updated iat/exp
        assert_ne!(tok_at_boundary.expose(), tok_initial.expose());
        let (header_new, claims_new) = verify_rs256_jwt(tok_at_boundary.expose(), &kp.key);
        assert_eq!(header_new["kid"], app_id.as_str());
        assert_eq!(claims_new["iat"], t0.as_second() + 540);
        assert_eq!(claims_new["exp"], t0.as_second() + 1140);

        // And subsequent request 1s later reuses the newly cached token
        clock.advance(SignedDuration::from_secs(1));
        let tok_reused_new = provider.bearer_token().await.unwrap();
        assert_eq!(tok_reused_new.expose(), tok_at_boundary.expose());
    }
}
