//! Tests for all 43 Enable Banking `ErrorCode`s, strict `ErrorCode`-first classification,
//! defensive `Retry-After` parsing, HTTP redirect blocking, canary PII/secret redaction,
//! and `proptest` zero-panic fuzzing.

use std::str::FromStr;
use std::time::Duration;

use jiff::Timestamp;
use proptest::prelude::*;
use rs_enablebanking::{
    AccountResource, Amount, ApiError, ApplicationId, AuthCode, BalanceResource, BearerToken,
    Currency, EntryReference, Error, ErrorCode, Iban, IdentificationHash, PendingAuth, PsuHeaders,
    SessionEndReason, SessionId, Transaction, TransactionHandle, classify_api_error,
    describe_payload_shape, parse_auth_callback, parse_retry_after,
};
use rust_decimal::Decimal;
use serde_json::{Value, json};

#[test]
fn all_43_error_codes_and_unknown_roundtrip_losslessly() {
    let all_codes = [
        ("EXPIRED_SESSION", ErrorCode::ExpiredSession),
        ("REVOKED_SESSION", ErrorCode::RevokedSession),
        ("CLOSED_SESSION", ErrorCode::ClosedSession),
        ("SESSION_DOES_NOT_EXIST", ErrorCode::SessionDoesNotExist),
        ("WRONG_SESSION_STATUS", ErrorCode::WrongSessionStatus),
        (
            "ASPSP_RATE_LIMIT_EXCEEDED",
            ErrorCode::AspspRateLimitExceeded,
        ),
        ("PSU_HEADER_NOT_PROVIDED", ErrorCode::PsuHeaderNotProvided),
        ("PSU_HEADER_INVALID", ErrorCode::PsuHeaderInvalid),
        ("DATE_FROM_IN_FUTURE", ErrorCode::DateFromInFuture),
        (
            "DATE_TO_WITHOUT_DATE_FROM",
            ErrorCode::DateToWithoutDateFrom,
        ),
        ("WRONG_DATE_INTERVAL", ErrorCode::WrongDateInterval),
        (
            "WRONG_TRANSACTIONS_PERIOD",
            ErrorCode::WrongTransactionsPeriod,
        ),
        (
            "EXPIRED_AUTHORIZATION_CODE",
            ErrorCode::ExpiredAuthorizationCode,
        ),
        (
            "WRONG_AUTHORIZATION_CODE",
            ErrorCode::WrongAuthorizationCode,
        ),
        ("ALREADY_AUTHORIZED", ErrorCode::AlreadyAuthorized),
        (
            "ASPSP_PSU_ACTION_REQUIRED",
            ErrorCode::AspspPsuActionRequired,
        ),
        ("ACCESS_DENIED", ErrorCode::AccessDenied),
        (
            "AUTHORIZATION_NOT_PROVIDED",
            ErrorCode::AuthorizationNotProvided,
        ),
        ("UNAUTHORIZED_ACCESS", ErrorCode::UnauthorizedAccess),
        ("UNAUTHORIZED_IP", ErrorCode::UnauthorizedIp),
        ("INVALID_HOST", ErrorCode::InvalidHost),
        ("REDIRECT_URI_NOT_ALLOWED", ErrorCode::RedirectUriNotAllowed),
        ("NO_ACCOUNTS_ADDED", ErrorCode::NoAccountsAdded),
        ("ACCOUNT_DOES_NOT_EXIST", ErrorCode::AccountDoesNotExist),
        (
            "ASPSP_ACCOUNT_NOT_ACCESSIBLE",
            ErrorCode::AspspAccountNotAccessible,
        ),
        ("INVALID_ACCOUNT_ID", ErrorCode::InvalidAccountId),
        (
            "TRANSACTION_DOES_NOT_EXIST",
            ErrorCode::TransactionDoesNotExist,
        ),
        ("ASPSP_ERROR", ErrorCode::AspspError),
        ("ASPSP_TIMEOUT", ErrorCode::AspspTimeout),
        ("WRONG_ASPSP_PROVIDED", ErrorCode::WrongAspspProvided),
        ("WRONG_CONTINUATION_KEY", ErrorCode::WrongContinuationKey),
        (
            "WRONG_CREDENTIALS_PROVIDED",
            ErrorCode::WrongCredentialsProvided,
        ),
        (
            "WRONG_REQUEST_PARAMETERS",
            ErrorCode::WrongRequestParameters,
        ),
        (
            "ASPSP_PAYMENT_NOT_ACCESSIBLE",
            ErrorCode::AspspPaymentNotAccessible,
        ),
        ("INVALID_PAYMENT", ErrorCode::InvalidPayment),
        ("PAYMENT_LIMIT_EXCEEDED", ErrorCode::PaymentLimitExceeded),
        ("PAYMENT_NOT_AUTHORIZED", ErrorCode::PaymentNotAuthorized),
        ("PAYMENT_NOT_FINALIZED", ErrorCode::PaymentNotFinalized),
        ("PAYMENT_NOT_FOUND", ErrorCode::PaymentNotFound),
        (
            "PAYMENT_SUBMISSION_NOT_DEFERRED",
            ErrorCode::PaymentSubmissionNotDeferred,
        ),
        (
            "PAYMENT_SUBMISSION_NOT_SUPPORTED",
            ErrorCode::PaymentSubmissionNotSupported,
        ),
        ("UNTRUSTED_PAYMENT_PARTY", ErrorCode::UntrustedPaymentParty),
        ("WEBHOOK_URI_NOT_ALLOWED", ErrorCode::WebhookUriNotAllowed),
    ];
    assert_eq!(all_codes.len(), 43);

    for (wire, expected) in all_codes {
        let parsed = ErrorCode::from_str(wire).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(parsed.as_str(), wire);
        let json_str = serde_json::to_string(&parsed).unwrap();
        let roundtripped: ErrorCode = serde_json::from_str(&json_str).unwrap();
        assert_eq!(roundtripped, expected);
    }

    let future = ErrorCode::from_str("BRAND_NEW_2027_CODE").unwrap();
    assert_eq!(future, ErrorCode::Unknown("BRAND_NEW_2027_CODE".into()));
    assert_eq!(future.as_str(), "BRAND_NEW_2027_CODE");
}

#[test]
fn strict_error_classification_never_misclassifies_429_consented_multiplicity_as_expired() {
    let now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();

    // Q3: 429 with "exceeding the consented multiplicity per day / session expired" in detail
    let body_429 = serde_json::to_vec(&json!({
        "code": 429,
        "message": "consent session expired multiplicity limit",
        "error": "ASPSP_RATE_LIMIT_EXCEEDED",
        "detail": "exceeding the consented multiplicity per day; session expired"
    }))
    .unwrap();
    let err_429 = classify_api_error(429, &body_429, Some("7200"), now);
    match err_429 {
        Error::RateLimited { retry_after, api } => {
            assert_eq!(retry_after, Some(Duration::from_secs(7200)));
            assert_eq!(api.error_code(), Some(&ErrorCode::AspspRateLimitExceeded));
        }
        other => panic!("429 MUST be RateLimited, got {other:?}"),
    }

    // 401 EXPIRED_SESSION vs 401 UNAUTHORIZED_ACCESS
    let body_exp = serde_json::to_vec(&json!({
        "code": 401,
        "message": "Expired",
        "error": "EXPIRED_SESSION"
    }))
    .unwrap();
    assert!(matches!(
        classify_api_error(401, &body_exp, None, now),
        Error::SessionInvalid {
            reason: SessionEndReason::Expired,
            ..
        }
    ));

    let body_unauth = serde_json::to_vec(&json!({
        "code": 401,
        "message": "Bad JWT",
        "error": "UNAUTHORIZED_ACCESS"
    }))
    .unwrap();
    assert!(matches!(
        classify_api_error(401, &body_unauth, None, now),
        Error::ApplicationAuth { .. }
    ));

    // Non-JSON 502 HTML gateway error
    let html_502 = b"<html><body>502 Bad Gateway CANARY-RAW-HTML</body></html>";
    let err_502 = classify_api_error(502, html_502, None, now);
    assert!(matches!(err_502, Error::AspspTransient { .. }));
    assert!(!err_502.to_string().contains("CANARY-RAW-HTML"));
}

#[test]
fn parse_retry_after_handles_seconds_clamping_http_date_and_garbage() {
    let now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();

    assert_eq!(
        parse_retry_after("120", now),
        Some(Duration::from_secs(120))
    );
    assert_eq!(parse_retry_after("  0  ", now), Some(Duration::ZERO));

    // Oversized delta-seconds clamped to 7 days
    let seven_days = Duration::from_secs(7 * 86_400);
    assert_eq!(parse_retry_after("999999999999999", now), Some(seven_days));

    // RFC 7231 future HTTP-date (10 minutes ahead)
    assert_eq!(
        parse_retry_after("Sun, 27 Dec 2026 12:10:00 GMT", now),
        Some(Duration::from_secs(600))
    );

    // RFC 7231 past HTTP-date -> 0s
    assert_eq!(
        parse_retry_after("Sun, 27 Dec 2026 11:00:00 GMT", now),
        Some(Duration::ZERO)
    );

    // Garbage / negative values yield None without panicking
    assert_eq!(parse_retry_after("-50", now), None);
    assert_eq!(parse_retry_after("not-a-date", now), None);
    assert_eq!(parse_retry_after("", now), None);
}

#[test]
fn canary_zero_leak_redaction_across_debug_display_errors_and_shape() {
    const CANARY_JWT: &str = "CANARY_JWT_SECRET_999";
    const CANARY_CODE: &str = "CANARY_OAUTH_CODE_888";
    const CANARY_SID: &str = "CANARY_SESSION_ID_777";
    const CANARY_IBAN: &str = "XX99CANARYIBAN0000001";
    const CANARY_HASH: &str = "CANARY_ID_HASH_666";
    const CANARY_REF: &str = "CANARY_ENTRY_REF_555";
    const CANARY_TXH: &str = "CANARY_TX_HANDLE_444";
    const CANARY_NAME: &str = "CANARY_HOLDER_NAME_333";
    const CANARY_ADDR: &str = "CANARY_STREET_ADDR_222";
    const CANARY_AMT: &str = "87654.32";
    const CANARY_REM: &str = "CANARY_REMITTANCE_111";
    const CANARY_STATE: &str = "CANARY_CSRF_STATE_000";
    const CANARY_IP: &str = "203.0.113.254";
    const CANARY_DETAIL: &str = "CANARY_BANK_DETAIL_PII";

    let jwt = BearerToken::new(CANARY_JWT).unwrap();
    let code = AuthCode::new(CANARY_CODE).unwrap();
    let sid = SessionId::new(CANARY_SID).unwrap();
    let iban = Iban::new(CANARY_IBAN).unwrap();
    let id_hash = IdentificationHash::new(CANARY_HASH).unwrap();
    let entry_ref = EntryReference::new(CANARY_REF).unwrap();
    let tx_handle = TransactionHandle::new(CANARY_TXH).unwrap();
    let amount = Amount::new(
        Decimal::from_str(CANARY_AMT).unwrap(),
        Currency::new("EUR").unwrap(),
    );
    let psu = PsuHeaders::new()
        .ip_address(CANARY_IP)
        .unwrap()
        .user_agent("CANARY_USER_AGENT")
        .unwrap();
    let api_err = ApiError::new(
        429,
        Some(ErrorCode::AspspRateLimitExceeded),
        "Rate limit exceeded",
        Some(json!({ "bank_detail": CANARY_DETAIL })),
    );

    let account_json = json!({
        "uid": "aaaa0001-0000-4000-8000-000000000001",
        "account_id": { "iban": CANARY_IBAN },
        "name": CANARY_NAME,
        "details": CANARY_NAME,
        "currency": "EUR",
        "credit_limit": { "amount": CANARY_AMT, "currency": "EUR" },
        "postal_address": { "street_name": CANARY_ADDR, "address_line": [CANARY_ADDR] },
        "identification_hash": CANARY_HASH,
        "identification_hashes": [CANARY_HASH]
    });
    let account: AccountResource = serde_json::from_value(account_json.clone()).unwrap();

    let balance_json = json!({
        "name": CANARY_NAME,
        "balance_amount": { "amount": CANARY_AMT, "currency": "EUR" },
        "balance_type": "CLBD",
        "last_committed_transaction": CANARY_REF
    });
    let balance: BalanceResource = serde_json::from_value(balance_json.clone()).unwrap();

    let tx_json = json!({
        "entry_reference": CANARY_REF,
        "transaction_id": CANARY_TXH,
        "transaction_amount": { "amount": CANARY_AMT, "currency": "EUR" },
        "credit_debit_indicator": "DBIT",
        "status": "BOOK",
        "debtor": { "name": CANARY_NAME, "postal_address": { "address_line": [CANARY_ADDR] } },
        "creditor": { "name": CANARY_NAME, "postal_address": { "address_line": [CANARY_ADDR] } },
        "debtor_account": { "iban": CANARY_IBAN },
        "creditor_account": { "iban": CANARY_IBAN },
        "remittance_information": [CANARY_REM],
        "note": CANARY_REM
    });
    let tx: Transaction = serde_json::from_value(tx_json.clone()).unwrap();

    let pending = PendingAuth::new(
        CANARY_STATE,
        rs_enablebanking::AuthorizationId::new("auth-1").unwrap(),
        rs_enablebanking::AspspRef::new(
            "Dummy Bank",
            rs_enablebanking::CountryCode::new("DE").unwrap(),
        )
        .unwrap(),
        None,
        "https://app.example.test/cb?secret=CANARY_QUERY",
        "2027-03-27T00:00:00Z".parse().unwrap(),
        Some(CANARY_HASH.into()),
        "2026-12-27T00:00:00Z".parse().unwrap(),
    )
    .unwrap();

    let combined_output = format!(
        "{jwt:?} {jwt} {code:?} {code} {sid:?} {sid} {iban:?} {id_hash:?} {entry_ref:?} {tx_handle:?} \
         {amount:?} {psu:?} {api_err:?} {api_err} {account:?} {balance:?} {tx:?} {pending:?} \
         {} {} {}",
        describe_payload_shape(&account_json),
        describe_payload_shape(&balance_json),
        describe_payload_shape(&tx_json),
    );

    let canaries = [
        CANARY_JWT,
        CANARY_CODE,
        CANARY_SID,
        CANARY_IBAN,
        CANARY_HASH,
        CANARY_REF,
        CANARY_TXH,
        CANARY_NAME,
        CANARY_ADDR,
        CANARY_AMT,
        CANARY_REM,
        CANARY_STATE,
        CANARY_IP,
        "CANARY_USER_AGENT",
        CANARY_DETAIL,
        "CANARY_QUERY",
    ];

    for canary in canaries {
        assert!(
            !combined_output.contains(canary),
            "CANARY LEAKED: '{canary}' appeared in redacted output!"
        );
    }
}

#[test]
fn canary_zero_leak_in_captured_tracing_events_on_request_and_decode_failure() {
    use std::sync::{Arc, Mutex};

    use mockserver::{ForcedResponse, MockServer};
    use rs_enablebanking::{AuthTokenError, BoxFuture, Client, PsuHeaders, TokenProvider};
    use tracing::field::{Field, Visit};
    use tracing::{Event, Id, Metadata, Subscriber};

    const TRACE_CANARY_JWT: &str = "TRACE_CANARY_JWT_SECRET";
    const TRACE_CANARY_IBAN: &str = "XX99TRACECANARYIBAN01";
    const TRACE_CANARY_NAME: &str = "TRACE_CANARY_HOLDER_NAME";
    const TRACE_CANARY_IP: &str = "198.51.100.222";

    struct CapturingSubscriber {
        captured: Arc<Mutex<Vec<String>>>,
    }

    struct StringVisitor(String);

    impl Visit for StringVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write;
            let _ = write!(&mut self.0, "{}={value:?} ", field.name());
        }
    }

    impl Subscriber for CapturingSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _span: &Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut visitor = StringVisitor(String::new());
            event.record(&mut visitor);
            self.captured.lock().unwrap().push(visitor.0);
        }
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    struct CanaryJwtProvider;
    impl TokenProvider for CanaryJwtProvider {
        fn bearer_token<'a>(
            &'a self,
        ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
            Box::pin(async {
                BearerToken::new(TRACE_CANARY_JWT)
                    .map_err(|e| AuthTokenError::Provider(e.to_string()))
            })
        }
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber = CapturingSubscriber {
        captured: captured.clone(),
    };
    let dispatch = tracing::Dispatch::new(subscriber);

    let server = MockServer::new();
    // Force a malformed-schema JSON payload containing PII canaries so decode_json logs
    // its structural shape via tracing::debug!
    server.push_forced_response(ForcedResponse {
        status: 200,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::to_vec(&json!({
            "unexpected_iban": TRACE_CANARY_IBAN,
            "unexpected_name": TRACE_CANARY_NAME
        }))
        .unwrap(),
    });

    let client = Client::builder(Arc::new(CanaryJwtProvider))
        .transport(Arc::new(server))
        .build()
        .unwrap();
    let psu = PsuHeaders::new().ip_address(TRACE_CANARY_IP).unwrap();
    let uid = rs_enablebanking::AccountUid::new("aaaa0001-0000-4000-8000-000000000001").unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let result = tracing::dispatcher::with_default(&dispatch, || {
        rt.block_on(client.account_details(&uid, &psu))
    });
    assert!(matches!(result, Err(Error::InvalidResponse(_))));

    let logs = captured.lock().unwrap().join("\n");
    assert!(
        logs.contains("unexpected_iban: str"),
        "expected structural shape log, got: {logs}"
    );
    for canary in [
        TRACE_CANARY_JWT,
        TRACE_CANARY_IBAN,
        TRACE_CANARY_NAME,
        TRACE_CANARY_IP,
    ] {
        assert!(
            !logs.contains(canary),
            "CANARY LEAKED IN TRACING LOGS: '{canary}' in {logs}"
        );
    }
}

#[cfg(feature = "http")]
#[tokio::test]
async fn http_transport_blocks_insecure_remote_urls_and_307_redirects() {
    use std::sync::Arc;

    use mockserver::MockServer;
    use rs_enablebanking::{
        AuthTokenError, BoxFuture, Client, HttpMethod, HttpRequest, HttpTransport, TokenProvider,
        Transport, TransportErrorKind,
    };

    // 1. Non-HTTPS remote URL rejected before any network I/O
    let transport = HttpTransport::new().unwrap();
    let err = transport
        .send(HttpRequest {
            method: HttpMethod::Get,
            url: "http://api.enablebanking.com/application".into(),
            authorization: Some(BearerToken::new("jwt-secret").unwrap()),
            headers: Vec::new(),
            body: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind, TransportErrorKind::InsecureUrl);

    // 2. 307 redirect on loopback HTTP is blocked and never followed
    let server = MockServer::new();
    server.push_redirect_307("https://attacker.example/steal-jwt");
    let running = server.spawn_http().await.unwrap();

    struct StaticJwt;
    impl TokenProvider for StaticJwt {
        fn bearer_token<'a>(
            &'a self,
        ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
            Box::pin(async {
                BearerToken::new("jwt-never-redirected")
                    .map_err(|e| AuthTokenError::Provider(e.to_string()))
            })
        }
    }

    let loopback_transport = Arc::new(
        HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap(),
    );
    let client = Client::builder(Arc::new(StaticJwt))
        .transport(loopback_transport)
        .base_url(running.base_url())
        .build()
        .unwrap();

    let result = client.application().await;
    match result {
        Err(Error::Transport(te)) => {
            assert_eq!(te.kind, TransportErrorKind::RedirectBlocked(307));
        }
        other => panic!("expected RedirectBlocked(307), got {other:?}"),
    }
    // Confirm only the single initial request was ever made (redirect was NOT followed)
    assert_eq!(server.recorded_requests().len(), 1);

    // 3. Oversized response body is rejected with ResponseSizeExceeded
    let tiny_transport = HttpTransport::builder()
        .allow_insecure_loopback_for_tests(true)
        .max_response_bytes(32)
        .build()
        .unwrap();
    let oversized_err = tiny_transport
        .send(HttpRequest {
            method: HttpMethod::Get,
            url: format!("{}/application", running.base_url()),
            authorization: Some(BearerToken::new("jwt-size-test").unwrap()),
            headers: Vec::new(),
            body: None,
        })
        .await
        .unwrap_err();
    assert_eq!(oversized_err.kind, TransportErrorKind::ResponseSizeExceeded);
}

proptest! {
    #[test]
    fn parsers_never_panic_on_arbitrary_inputs(
        raw in "\\PC{0,128}",
        state in "[a-zA-Z0-9_-]{1,32}"
    ) {
        let _ = parse_auth_callback(&raw, &state);
        let now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let _ = parse_retry_after(&raw, now);
        let _ = ApplicationId::new(&raw);
        let _ = Iban::new(&raw);
        let _ = Currency::new(&raw);
        let _ = PsuHeaders::new().geo_location_raw(&raw);
    }

    #[test]
    fn describe_payload_shape_never_leaks_scalar_string_values(
        secret_val in "[A-Z]{8,24}[0-9]{4,8}"
    ) {
        let payload: Value = json!({
            "sensitive": secret_val,
            "nested": [{ "inner": secret_val }]
        });
        let shape = describe_payload_shape(&payload);
        prop_assert!(!shape.contains(&secret_val));
        prop_assert!(shape.contains("sensitive: str"));
    }
}
