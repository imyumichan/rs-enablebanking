//! Comprehensive tests for the API error classification matrix, display/sanitization
//! helpers (`src/error.rs`), resilient wire serde codecs, `define_wire_enum!`, and
//! zero-PII JSON structural shape rendering (`src/wire.rs`).

#![forbid(unsafe_code)]

use std::str::FromStr;
use std::time::Duration;

use jiff::Timestamp;
use jiff::civil::Date;
use rs_enablebanking::wire::{
    null_as_default, one_or_many, opt_decimal_str_or_num, opt_empty_str_as_none, opt_flexible_date,
    opt_string_or_int,
};
use rs_enablebanking::{
    ApiError, AuthTokenError, CreditDebitIndicator, Error, ErrorCode, SchemeName, SessionEndReason,
    TransportError, TransportErrorKind, classify_api_error, describe_payload_shape,
    parse_retry_after,
};
use rust_decimal::Decimal;
use serde::Deserialize;
use serde::de::{Deserializer, Visitor};
use serde_json::{Map, Value, json};

// ---------------------------------------------------------------------------
// Local test helpers
// ---------------------------------------------------------------------------

/// Custom `Deserializer` whose `deserialize_any` dispatches directly to
/// `visit_none` or `visit_some`, exercising option-aware visitor arms that
/// `serde_json` alone does not emit (since JSON `null` emits `visit_unit`).
struct OptionAnyDeserializer(Option<Value>);

impl<'de> Deserializer<'de> for OptionAnyDeserializer {
    type Error = serde_json::Error;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self.0 {
            None => visitor.visit_none(),
            Some(inner) => visitor.visit_some(inner),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

/// Strictly uppercase ASCII code used to exercise `opt_empty_str_as_none`
/// including both the happy path and the `TryFrom<String>` error branch.
#[derive(Debug, PartialEq, Eq)]
struct UpperAsciiCode(String);

impl TryFrom<String> for UpperAsciiCode {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.bytes().all(|b| b.is_ascii_uppercase()) {
            Ok(Self(value))
        } else {
            Err("expected uppercase ASCII letters")
        }
    }
}

fn fixed_now() -> Timestamp {
    "2026-12-28T12:00:00Z".parse().unwrap()
}

fn error_json(code: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "error": code,
        "message": message,
        "detail": { "upstream": "bank" }
    }))
    .unwrap()
}

// ===========================================================================
// A. Error Classification & Display (`src/error.rs`)
// ===========================================================================

#[test]
fn session_end_reason_display_formats_all_five_variants() {
    let cases = [
        (SessionEndReason::Expired, "expired"),
        (SessionEndReason::Closed, "closed"),
        (SessionEndReason::Revoked, "revoked"),
        (SessionEndReason::NotFound, "not found"),
        (SessionEndReason::InvalidStatus, "invalid status"),
    ];

    for (reason, expected) in cases {
        assert_eq!(reason.to_string(), expected);
    }
}

#[test]
fn transport_error_kind_display_formats_all_nine_variants_and_transport_error() {
    let cases = [
        (TransportErrorKind::Connect, "connection error"),
        (TransportErrorKind::Timeout, "request timed out"),
        (TransportErrorKind::Tls, "TLS error"),
        (
            TransportErrorKind::RedirectBlocked(302),
            "HTTP redirect 302 blocked",
        ),
        (
            TransportErrorKind::InsecureUrl,
            "insecure non-HTTPS URL rejected",
        ),
        (
            TransportErrorKind::ResponseSizeExceeded,
            "response size limit exceeded",
        ),
        (TransportErrorKind::InvalidRequest, "invalid HTTP request"),
        (TransportErrorKind::Io, "I/O error"),
        (TransportErrorKind::Other, "transport error"),
    ];

    for (kind, expected) in cases {
        assert_eq!(kind.to_string(), expected);
        let err = TransportError::new(kind.clone(), "details");
        assert_eq!(err.kind, kind);
        assert_eq!(err.message, "details");
        assert_eq!(err.to_string(), format!("{expected}: details"));
    }
}

#[test]
fn api_error_accessors_display_and_debug_with_and_without_error_code() {
    // With ErrorCode and detail
    let detail = json!({ "sensitive": "iban-placeholder" });
    let with_code = ApiError::new(
        429,
        Some(ErrorCode::AspspRateLimitExceeded),
        "slow down",
        Some(detail.clone()),
    );
    assert_eq!(with_code.status(), 429);
    assert_eq!(
        with_code.error_code(),
        Some(&ErrorCode::AspspRateLimitExceeded)
    );
    assert_eq!(with_code.message(), "slow down");
    assert_eq!(with_code.detail(), Some(&detail));
    assert_eq!(
        with_code.to_string(),
        "HTTP 429 (ASPSP_RATE_LIMIT_EXCEEDED): slow down"
    );
    let debug_with = format!("{with_code:?}");
    assert!(debug_with.contains("<redacted>"));
    assert!(!debug_with.contains("iban-placeholder"));

    // Without ErrorCode and without detail
    let without_code = ApiError::new(502, None, "bad gateway", None);
    assert_eq!(without_code.status(), 502);
    assert_eq!(without_code.error_code(), None);
    assert_eq!(without_code.message(), "bad gateway");
    assert_eq!(without_code.detail(), None);
    assert_eq!(without_code.to_string(), "HTTP 502: bad gateway");
    let debug_without = format!("{without_code:?}");
    assert!(debug_without.contains("detail: None"));
}

#[test]
fn error_display_formats_representative_variants() {
    let api = Box::new(ApiError::new(
        400,
        Some(ErrorCode::WrongRequestParameters),
        "bad param",
        None,
    ));

    let cases: Vec<(Error, &str)> = vec![
        (
            Error::SessionInvalid {
                reason: SessionEndReason::Expired,
                api: api.clone(),
            },
            "session invalid (expired): HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::RateLimited {
                retry_after: Some(Duration::from_secs(30)),
                api: api.clone(),
            },
            "rate limited: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::PsuHeader { api: api.clone() },
            "PSU header error: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::InvalidDatePeriod { api: api.clone() },
            "invalid transaction date period: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::AuthCode { api: api.clone() },
            "authorization code error: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::PsuActionRequired { api: api.clone() },
            "PSU action required at ASPSP: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::AspspTransient { api: api.clone() },
            "transient ASPSP error: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::ApplicationAuth { api: api.clone() },
            "application authentication error: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::ResourceNotFound { api: api.clone() },
            "resource not found: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::Api(api),
            "API error: HTTP 400 (WRONG_REQUEST_PARAMETERS): bad param",
        ),
        (
            Error::from(TransportError::new(TransportErrorKind::Timeout, "deadline")),
            "transport error: request timed out: deadline",
        ),
        (
            Error::from(AuthTokenError::Provider("kms down".into())),
            "auth token error: token provider failed: kms down",
        ),
        (
            Error::InvalidConfig("bad url".into()),
            "invalid configuration: bad url",
        ),
        (
            Error::InvalidResponse("bad json".into()),
            "invalid API response: bad json",
        ),
        (
            Error::CallbackStateMismatch,
            "authorization callback state mismatch",
        ),
        (
            Error::CallbackInvalid("missing code".into()),
            "invalid authorization callback: missing code",
        ),
        (
            Error::MissingRequiredPsuHeaders {
                missing: vec!["Psu-Ip-Address".into(), "Psu-User-Agent".into()],
            },
            "missing required PSU headers: Psu-Ip-Address, Psu-User-Agent",
        ),
        (
            Error::PaginationCycle { pages_fetched: 3 },
            "pagination cycle detected after 3 pages",
        ),
        (
            Error::PaginationLimitExceeded { max_pages: 10 },
            "pagination limit exceeded after 10 pages",
        ),
        (
            Error::ReadOnlyViolation {
                method: "POST".into(),
                path: "/payments".into(),
            },
            "route POST /payments is not permitted in read-only mode",
        ),
    ];

    for (err, expected) in cases {
        assert_eq!(err.to_string(), expected);
    }
}

#[test]
fn classify_api_error_covers_all_ten_priority_tiers() {
    let now = fixed_now();

    // Priority 1: Session / consent end codes (all 5)
    let session_cases = [
        ("EXPIRED_SESSION", SessionEndReason::Expired),
        ("CLOSED_SESSION", SessionEndReason::Closed),
        ("REVOKED_SESSION", SessionEndReason::Revoked),
        ("SESSION_DOES_NOT_EXIST", SessionEndReason::NotFound),
        ("WRONG_SESSION_STATUS", SessionEndReason::InvalidStatus),
    ];
    for (code, expected_reason) in session_cases {
        let body = error_json(code, "session ended");
        let err = classify_api_error(401, &body, None, now);
        match err {
            Error::SessionInvalid { reason, api } => {
                assert_eq!(reason, expected_reason, "code {code}");
                assert_eq!(api.error_code().map(ErrorCode::as_str), Some(code));
            }
            other => panic!("expected SessionInvalid for {code}, got {other:?}"),
        }
    }

    // Priority 2: AspspRateLimitExceeded (with delta-seconds, with IMF-fixdate, invalid, and without)
    let rl_body = error_json("ASPSP_RATE_LIMIT_EXCEEDED", "too many calls");
    match classify_api_error(429, &rl_body, Some("90"), now) {
        Error::RateLimited { retry_after, api } => {
            assert_eq!(retry_after, Some(Duration::from_secs(90)));
            assert_eq!(api.error_code(), Some(&ErrorCode::AspspRateLimitExceeded));
        }
        other => panic!("expected RateLimited with seconds, got {other:?}"),
    }
    match classify_api_error(429, &rl_body, Some("Mon, 28 Dec 2026 12:05:00 GMT"), now) {
        Error::RateLimited { retry_after, .. } => {
            assert_eq!(retry_after, Some(Duration::from_secs(300)));
        }
        other => panic!("expected RateLimited with HTTP-date, got {other:?}"),
    }
    match classify_api_error(429, &rl_body, None, now) {
        Error::RateLimited { retry_after, .. } => assert_eq!(retry_after, None),
        other => panic!("expected RateLimited without Retry-After, got {other:?}"),
    }
    match classify_api_error(429, &rl_body, Some("garbage"), now) {
        Error::RateLimited { retry_after, .. } => assert_eq!(retry_after, None),
        other => panic!("expected RateLimited with malformed Retry-After, got {other:?}"),
    }

    // Priority 3: PSU header validation errors (all 2)
    for code in ["PSU_HEADER_NOT_PROVIDED", "PSU_HEADER_INVALID"] {
        let err = classify_api_error(400, &error_json(code, "psu header"), None, now);
        assert!(
            matches!(err, Error::PsuHeader { .. }),
            "expected PsuHeader for {code}, got {err:?}"
        );
    }

    // Priority 4: Date / period validation errors (all 4)
    for code in [
        "DATE_FROM_IN_FUTURE",
        "DATE_TO_WITHOUT_DATE_FROM",
        "WRONG_DATE_INTERVAL",
        "WRONG_TRANSACTIONS_PERIOD",
    ] {
        let err = classify_api_error(422, &error_json(code, "bad dates"), None, now);
        assert!(
            matches!(err, Error::InvalidDatePeriod { .. }),
            "expected InvalidDatePeriod for {code}, got {err:?}"
        );
    }

    // Priority 5: OAuth authorization code errors (all 3)
    for code in [
        "EXPIRED_AUTHORIZATION_CODE",
        "WRONG_AUTHORIZATION_CODE",
        "ALREADY_AUTHORIZED",
    ] {
        let err = classify_api_error(400, &error_json(code, "auth code"), None, now);
        assert!(
            matches!(err, Error::AuthCode { .. }),
            "expected AuthCode for {code}, got {err:?}"
        );
    }

    // Priority 6: Out-of-band PSU action required
    let err = classify_api_error(
        403,
        &error_json("ASPSP_PSU_ACTION_REQUIRED", "unlock bank app"),
        None,
        now,
    );
    assert!(matches!(err, Error::PsuActionRequired { .. }));

    // Priority 7: ASPSP transient errors (all 2)
    for code in ["ASPSP_ERROR", "ASPSP_TIMEOUT"] {
        let err = classify_api_error(502, &error_json(code, "upstream"), None, now);
        assert!(
            matches!(err, Error::AspspTransient { .. }),
            "expected AspspTransient for {code}, got {err:?}"
        );
    }

    // Priority 8: Application / access auth errors (all 7)
    for code in [
        "UNAUTHORIZED_ACCESS",
        "AUTHORIZATION_NOT_PROVIDED",
        "UNAUTHORIZED_IP",
        "ACCESS_DENIED",
        "INVALID_HOST",
        "REDIRECT_URI_NOT_ALLOWED",
        "NO_ACCOUNTS_ADDED",
    ] {
        let err = classify_api_error(403, &error_json(code, "app auth"), None, now);
        assert!(
            matches!(err, Error::ApplicationAuth { .. }),
            "expected ApplicationAuth for {code}, got {err:?}"
        );
    }

    // Priority 9: Account / transaction resource lookup errors (all 4)
    for code in [
        "ACCOUNT_DOES_NOT_EXIST",
        "ASPSP_ACCOUNT_NOT_ACCESSIBLE",
        "INVALID_ACCOUNT_ID",
        "TRANSACTION_DOES_NOT_EXIST",
    ] {
        let err = classify_api_error(404, &error_json(code, "missing"), None, now);
        assert!(
            matches!(err, Error::ResourceNotFound { .. }),
            "expected ResourceNotFound for {code}, got {err:?}"
        );
    }

    // Priority 10: Unrecognized ErrorCode::Unknown on 400 and 422 -> Error::Api
    for status in [400_u16, 422] {
        let body = error_json("FUTURE_CODE", "future error");
        let err = classify_api_error(status, &body, None, now);
        match err {
            Error::Api(api) => {
                assert_eq!(api.status(), status);
                assert_eq!(
                    api.error_code(),
                    Some(&ErrorCode::Unknown("FUTURE_CODE".into()))
                );
            }
            other => panic!("expected Error::Api for FUTURE_CODE on {status}, got {other:?}"),
        }
    }
}

#[test]
fn classify_api_error_enforces_error_code_priority_over_http_status() {
    let now = fixed_now();

    // Priority 1 (ExpiredSession) beats HTTP 429 even when Retry-After is present
    let exp_on_429 = classify_api_error(
        429,
        &error_json("EXPIRED_SESSION", "expired"),
        Some("120"),
        now,
    );
    assert!(matches!(
        exp_on_429,
        Error::SessionInvalid {
            reason: SessionEndReason::Expired,
            ..
        }
    ));

    // Priority 2 (AspspRateLimitExceeded) beats HTTP 500
    let rl_on_500 = classify_api_error(
        500,
        &error_json("ASPSP_RATE_LIMIT_EXCEEDED", "quota"),
        Some("45"),
        now,
    );
    assert!(matches!(
        rl_on_500,
        Error::RateLimited {
            retry_after: Some(d),
            ..
        } if d == Duration::from_secs(45)
    ));

    // Priority 3 (PsuHeaderNotProvided) beats HTTP 401
    let psu_on_401 = classify_api_error(
        401,
        &error_json("PSU_HEADER_NOT_PROVIDED", "missing psu"),
        None,
        now,
    );
    assert!(matches!(psu_on_401, Error::PsuHeader { .. }));

    // Priority 7 (AspspError) beats HTTP 400
    let transient_on_400 =
        classify_api_error(400, &error_json("ASPSP_ERROR", "upstream"), None, now);
    assert!(matches!(transient_on_400, Error::AspspTransient { .. }));

    // Priority 9 (AccountDoesNotExist) beats HTTP 400
    let not_found_on_400 = classify_api_error(
        400,
        &error_json("ACCOUNT_DOES_NOT_EXIST", "no account"),
        None,
        now,
    );
    assert!(matches!(not_found_on_400, Error::ResourceNotFound { .. }));

    // Unrecognized ErrorCode::Unknown still falls back to HTTP status tier (503 -> AspspTransient)
    let unknown_on_503 =
        classify_api_error(503, &error_json("FUTURE_CODE", "unavailable"), None, now);
    assert!(matches!(unknown_on_503, Error::AspspTransient { .. }));
}

#[test]
fn classify_api_error_http_status_fallbacks_without_error_code_and_non_object_json() {
    let now = fixed_now();

    let bodies: [&[u8]; 5] = [
        br#"{"message":"plain json without error code"}"#,
        br#"{"error":"","message":"blank error code"}"#,
        b"<html>502 gateway</html>",
        b"[]",
        br#""str""#,
    ];

    for body in bodies {
        // 429 with and without Retry-After
        match classify_api_error(429, body, Some("60"), now) {
            Error::RateLimited { retry_after, api } => {
                assert_eq!(retry_after, Some(Duration::from_secs(60)));
                assert_eq!(api.error_code(), None);
            }
            other => panic!("expected RateLimited for 429, got {other:?}"),
        }
        match classify_api_error(429, body, None, now) {
            Error::RateLimited { retry_after, .. } => assert_eq!(retry_after, None),
            other => panic!("expected RateLimited for 429 without header, got {other:?}"),
        }

        // 408, 500, 502, 503, 504 -> AspspTransient
        for status in [408_u16, 500, 502, 503, 504] {
            let err = classify_api_error(status, body, None, now);
            assert!(
                matches!(err, Error::AspspTransient { .. }),
                "expected AspspTransient for {status}, got {err:?}"
            );
        }

        // 401, 403 -> ApplicationAuth
        for status in [401_u16, 403] {
            let err = classify_api_error(status, body, None, now);
            assert!(
                matches!(err, Error::ApplicationAuth { .. }),
                "expected ApplicationAuth for {status}, got {err:?}"
            );
        }

        // 404 -> ResourceNotFound
        let err_404 = classify_api_error(404, body, None, now);
        assert!(matches!(err_404, Error::ResourceNotFound { .. }));

        // 400, 422 -> Api
        for status in [400_u16, 422] {
            let err = classify_api_error(status, body, None, now);
            assert!(
                matches!(err, Error::Api(_)),
                "expected Api for {status}, got {err:?}"
            );
        }
    }

    // Verify non-JSON and non-object JSON bodies produce the safe synthetic message
    for raw in [
        b"<html>bad</html>".as_slice(),
        b"[]".as_slice(),
        br#""str""#.as_slice(),
        br#"{"message": 123}"#.as_slice(),
    ] {
        match classify_api_error(400, raw, None, now) {
            Error::Api(api) => {
                assert_eq!(api.message(), "non-JSON HTTP 400 error response");
                assert_eq!(api.error_code(), None);
                assert_eq!(api.detail(), None);
            }
            other => panic!("expected Error::Api, got {other:?}"),
        }
    }
}

#[test]
fn parse_api_error_falls_back_when_message_is_missing_or_whitespace_only() {
    let now = fixed_now();

    let cases: &[(&[u8], u16)] = &[
        (br#"{"error":"WRONG_REQUEST_PARAMETERS"}"#, 400),
        (
            br#"{"error":"WRONG_REQUEST_PARAMETERS","message":null}"#,
            422,
        ),
        (br#"{"error":"WRONG_REQUEST_PARAMETERS","message":""}"#, 400),
        (
            br#"{"error":"WRONG_REQUEST_PARAMETERS","message":"  \t\r\n  "}"#,
            422,
        ),
    ];

    for &(body, status) in cases {
        match classify_api_error(status, body, None, now) {
            Error::Api(api) => {
                assert_eq!(api.message(), format!("HTTP {status} error"));
                assert_eq!(api.error_code(), Some(&ErrorCode::WrongRequestParameters));
            }
            other => panic!("expected Error::Api, got {other:?}"),
        }
    }
}

#[test]
fn sanitize_error_message_normalizes_whitespace_strips_controls_trims_and_truncates() {
    // \r, \n, \t -> space; other ASCII controls (\x00, \x07, \x1b, \x7f) stripped; surrounding trimmed
    let raw = "  \t\r\nhello\rworld\nfoo\tbar\x00\x07\x1b[31m\x7fbaz  \n ";
    let err = ApiError::new(400, None, raw, None);
    assert_eq!(err.message(), "hello world foo bar[31mbaz");

    // Truncation at exactly 512 chars for ASCII
    let long_ascii = "a".repeat(600);
    let ascii_err = ApiError::new(400, None, long_ascii, None);
    assert_eq!(ascii_err.message().chars().count(), 512);
    assert_eq!(ascii_err.message(), "a".repeat(512));

    // Truncation at exactly 512 Unicode scalar values for multibyte chars
    let long_unicode = "é".repeat(600);
    let unicode_err = ApiError::new(400, None, long_unicode, None);
    assert_eq!(unicode_err.message().chars().count(), 512);
    assert_eq!(unicode_err.message(), "é".repeat(512));

    // Verify sanitization also runs through classify_api_error
    let body = serde_json::to_vec(&json!({
        "message": "\n\tline1\r\nline2\x00\x1b\t"
    }))
    .unwrap();
    match classify_api_error(400, &body, None, fixed_now()) {
        Error::Api(api) => assert_eq!(api.message(), "line1  line2"),
        other => panic!("expected Error::Api, got {other:?}"),
    }
}

#[test]
fn parse_retry_after_handles_boundary_dates_and_integer_overflow() {
    let now = fixed_now();

    // Past IMF-fixdate (delta < 0) -> Some(Duration::ZERO)
    assert_eq!(
        parse_retry_after("Mon, 28 Dec 2026 11:00:00 GMT", now),
        Some(Duration::ZERO)
    );

    // Exact `now` IMF-fixdate (delta == 0) -> Some(Duration::ZERO)
    assert_eq!(
        parse_retry_after("Mon, 28 Dec 2026 12:00:00 GMT", now),
        Some(Duration::ZERO)
    );

    // Future IMF-fixdate > 7 days -> clamped to 7 days
    let seven_days = Duration::from_secs(7 * 86_400);
    assert_eq!(
        parse_retry_after("Tue, 28 Dec 2027 12:00:00 GMT", now),
        Some(seven_days)
    );

    // All-digits string exceeding u64::MAX -> None
    assert_eq!(
        parse_retry_after("999999999999999999999999999999999999", now),
        None
    );

    // Whitespace-only -> None
    assert_eq!(parse_retry_after("   \t  ", now), None);
}

// ===========================================================================
// B. Wire Codecs & Shape Renderer (`src/wire.rs`)
// ===========================================================================

#[test]
fn null_as_default_deserializes_null_missing_and_present_values() {
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Holder {
        #[serde(default, deserialize_with = "null_as_default")]
        items: Vec<String>,
        #[serde(default, deserialize_with = "null_as_default")]
        flag: bool,
    }

    let from_null: Holder = serde_json::from_str(r#"{"items":null,"flag":null}"#).unwrap();
    assert_eq!(
        from_null,
        Holder {
            items: Vec::new(),
            flag: false,
        }
    );

    let from_missing: Holder = serde_json::from_str(r#"{}"#).unwrap();
    assert_eq!(
        from_missing,
        Holder {
            items: Vec::new(),
            flag: false,
        }
    );

    let from_present: Holder = serde_json::from_str(r#"{"items":["x"],"flag":true}"#).unwrap();
    assert_eq!(
        from_present,
        Holder {
            items: vec!["x".into()],
            flag: true,
        }
    );
}

#[test]
fn opt_empty_str_as_none_handles_null_empty_whitespace_padded_and_try_from_error() {
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct CodeHolder {
        #[serde(default, deserialize_with = "opt_empty_str_as_none")]
        code: Option<UpperAsciiCode>,
    }

    // null -> None
    let h_null: CodeHolder = serde_json::from_str(r#"{"code":null}"#).unwrap();
    assert_eq!(h_null.code, None);

    // "" -> None
    let h_empty: CodeHolder = serde_json::from_str(r#"{"code":""}"#).unwrap();
    assert_eq!(h_empty.code, None);

    // "   " -> None
    let h_blank: CodeHolder = serde_json::from_str(r#"{"code":"   \t\n  "}"#).unwrap();
    assert_eq!(h_blank.code, None);

    // Exact unpadded string -> Some (zero-copy branch)
    let h_exact: CodeHolder = serde_json::from_str(r#"{"code":"ABC"}"#).unwrap();
    assert_eq!(h_exact.code, Some(UpperAsciiCode("ABC".into())));

    // Padded string -> Some (trimmed branch)
    let h_padded: CodeHolder = serde_json::from_str(r#"{"code":"  ABC  "}"#).unwrap();
    assert_eq!(h_padded.code, Some(UpperAsciiCode("ABC".into())));

    // TryFrom failure propagates error message
    let err = serde_json::from_str::<CodeHolder>(r#"{"code":"  abc123  "}"#).unwrap_err();
    assert!(
        err.to_string().contains("expected uppercase ASCII letters"),
        "unexpected error: {err}"
    );
}

#[test]
fn opt_flexible_date_handles_null_empty_dates_timestamps_naive_separators_and_errors() {
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct DateHolder {
        #[serde(default, deserialize_with = "opt_flexible_date")]
        date: Option<Date>,
    }

    let expected = Some(Date::constant(2026, 12, 28));

    // None cases
    for raw in [
        r#"{"date":null}"#,
        r#"{"date":""}"#,
        r#"{"date":"   "}"#,
        r#"{}"#,
    ] {
        let parsed: DateHolder = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.date, None, "input {raw}");
    }

    // Valid date, RFC 3339 timestamps, and naive datetimes with 'T', 't', and ' ' separators
    for raw in [
        r#"{"date":"2026-12-28"}"#,
        r#"{"date":"  2026-12-28  "}"#,
        r#"{"date":"2026-12-28T15:04:05Z"}"#,
        r#"{"date":"2026-12-28T15:04:05+02:00"}"#,
        r#"{"date":"2026-12-28T15:04:05"}"#,
        r#"{"date":"2026-12-28t15:04:05"}"#,
        r#"{"date":"2026-12-28 15:04:05"}"#,
    ] {
        let parsed: DateHolder = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.date, expected, "input {raw}");
    }

    // Invalid date/datetime error paths
    for invalid in [
        r#"{"date":"not-a-date"}"#,
        r#"{"date":"2026-02-30"}"#,
        r#"{"date":"2026-12-28T99:99:99Z"}"#,
        r#"{"date":"2026-12-28X15:04:05"}"#,
        r#"{"date":"2026-12-28T"}"#,
    ] {
        let err = serde_json::from_str::<DateHolder>(invalid).unwrap_err();
        assert!(
            err.to_string()
                .contains("expected YYYY-MM-DD date or ISO datetime"),
            "unexpected error for {invalid}: {err}"
        );
    }
}

#[test]
fn opt_string_or_int_handles_str_value_option_deserializer_ints_and_invalid_types() {
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Holder {
        #[serde(default, deserialize_with = "opt_string_or_int")]
        value: Option<String>,
    }

    // 1. Missing field
    let missing: Holder = serde_json::from_str(r#"{}"#).unwrap();
    assert_eq!(missing.value, None);

    // 2. Both from_str (visit_str) and from_value (visit_string) across null, empty, blank, str, i64, u64
    let valid_cases: Vec<(Value, Option<&str>)> = vec![
        (json!(null), None),
        (json!(""), None),
        (json!("   "), None),
        (json!("member-abc"), Some("member-abc")),
        (json!(-42), Some("-42")),
        (json!(20368), Some("20368")),
    ];

    for (val, expected) in valid_cases {
        let obj = json!({ "value": val });
        let raw = serde_json::to_string(&obj).unwrap();

        let from_str_res: Holder = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            from_str_res.value.as_deref(),
            expected,
            "from_str for {raw}"
        );

        let from_val_res: Holder = serde_json::from_value(obj).unwrap();
        assert_eq!(
            from_val_res.value.as_deref(),
            expected,
            "from_value for {raw}"
        );
    }

    // 3. Invalid types exercise `expecting` in both from_str and from_value
    for invalid in [json!(true), json!({ "nested": 1 })] {
        let obj = json!({ "value": invalid });
        let raw = serde_json::to_string(&obj).unwrap();

        let err_str = serde_json::from_str::<Holder>(&raw).unwrap_err();
        assert!(
            err_str.to_string().contains("a string, integer, or null"),
            "unexpected from_str error: {err_str}"
        );

        let err_val = serde_json::from_value::<Holder>(obj).unwrap_err();
        assert!(
            err_val.to_string().contains("a string, integer, or null"),
            "unexpected from_value error: {err_val}"
        );
    }

    // 4. Custom OptionAnyDeserializer exercises visit_none and visit_some
    assert_eq!(
        opt_string_or_int(OptionAnyDeserializer(None)).unwrap(),
        None
    );
    assert_eq!(
        opt_string_or_int(OptionAnyDeserializer(Some(json!("wrapped")))).unwrap(),
        Some("wrapped".into())
    );
    assert_eq!(
        opt_string_or_int(OptionAnyDeserializer(Some(json!("   ")))).unwrap(),
        None
    );
    assert_eq!(
        opt_string_or_int(OptionAnyDeserializer(Some(json!(9001)))).unwrap(),
        Some("9001".into())
    );
}

#[test]
fn one_or_many_handles_all_visitor_variants_and_rejects_float() {
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct StrList {
        #[serde(default, deserialize_with = "one_or_many")]
        items: Vec<String>,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Obj {
        k: String,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct ObjList {
        #[serde(default, deserialize_with = "one_or_many")]
        items: Vec<Obj>,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct BoolList {
        #[serde(default, deserialize_with = "one_or_many")]
        items: Vec<bool>,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct I64List {
        #[serde(default, deserialize_with = "one_or_many")]
        items: Vec<i64>,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct U64List {
        #[serde(default, deserialize_with = "one_or_many")]
        items: Vec<u64>,
    }

    // null -> empty Vec (visit_unit) via both from_str and from_value
    assert!(
        serde_json::from_str::<StrList>(r#"{"items":null}"#)
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        serde_json::from_value::<StrList>(json!({"items": null}))
            .unwrap()
            .items
            .is_empty()
    );

    // visit_none via OptionAnyDeserializer
    let none_items: Vec<String> = one_or_many(OptionAnyDeserializer(None)).unwrap();
    assert!(none_items.is_empty());

    // Array (visit_seq)
    let seq_str: StrList = serde_json::from_str(r#"{"items":["a","b"]}"#).unwrap();
    assert_eq!(seq_str.items, vec!["a", "b"]);
    let seq_val: StrList = serde_json::from_value(json!({"items": ["a", "b"]})).unwrap();
    assert_eq!(seq_val.items, vec!["a", "b"]);

    // Single object (visit_map)
    let map_str: ObjList = serde_json::from_str(r#"{"items":{"k":"v"}}"#).unwrap();
    assert_eq!(map_str.items, vec![Obj { k: "v".into() }]);
    let map_val: ObjList = serde_json::from_value(json!({"items": {"k": "v"}})).unwrap();
    assert_eq!(map_val.items, vec![Obj { k: "v".into() }]);

    // Single &str (visit_str via from_str) and owned String (visit_string via from_value)
    let s_str: StrList = serde_json::from_str(r#"{"items":"solo"}"#).unwrap();
    assert_eq!(s_str.items, vec!["solo"]);
    let s_val: StrList = serde_json::from_value(json!({"items": "solo"})).unwrap();
    assert_eq!(s_val.items, vec!["solo"]);

    // Single bool (visit_bool)
    let b_str: BoolList = serde_json::from_str(r#"{"items":true}"#).unwrap();
    assert_eq!(b_str.items, vec![true]);
    let b_val: BoolList = serde_json::from_value(json!({"items": false})).unwrap();
    assert_eq!(b_val.items, vec![false]);

    // Single negative i64 (visit_i64)
    let i_str: I64List = serde_json::from_str(r#"{"items":-7}"#).unwrap();
    assert_eq!(i_str.items, vec![-7]);
    let i_val: I64List = serde_json::from_value(json!({"items": -7})).unwrap();
    assert_eq!(i_val.items, vec![-7]);

    // Single positive u64 (visit_u64)
    let u_str: U64List = serde_json::from_str(r#"{"items":42}"#).unwrap();
    assert_eq!(u_str.items, vec![42]);
    let u_val: U64List = serde_json::from_value(json!({"items": 42})).unwrap();
    assert_eq!(u_val.items, vec![42]);

    // Invalid f64 exercises `expecting`
    let err_str = serde_json::from_str::<StrList>(r#"{"items":1.5}"#).unwrap_err();
    assert!(
        err_str
            .to_string()
            .contains("a sequence, a single value, or null"),
        "unexpected error: {err_str}"
    );
    let err_val = serde_json::from_value::<StrList>(json!({"items": 1.5})).unwrap_err();
    assert!(
        err_val
            .to_string()
            .contains("a sequence, a single value, or null"),
        "unexpected error: {err_val}"
    );
}

#[test]
fn opt_decimal_str_or_num_handles_str_value_option_deserializer_numbers_and_errors() {
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct DecHolder {
        #[serde(default, deserialize_with = "opt_decimal_str_or_num")]
        rate: Option<Decimal>,
    }

    let valid_cases: Vec<(Value, Option<Decimal>)> = vec![
        (json!(null), None),
        (json!(""), None),
        (json!("   "), None),
        (json!("123.45"), Some(Decimal::from_str("123.45").unwrap())),
        (
            json!("  -0.005  "),
            Some(Decimal::from_str("-0.005").unwrap()),
        ),
        (json!(-42), Some(Decimal::from(-42))),
        (json!(99), Some(Decimal::from(99))),
        (json!(1.085), Some(Decimal::from_str("1.085").unwrap())),
        (json!(-3.25), Some(Decimal::from_str("-3.25").unwrap())),
    ];

    for (val, expected) in valid_cases {
        let obj = json!({ "rate": val });
        let raw = serde_json::to_string(&obj).unwrap();

        let from_str_res: DecHolder = serde_json::from_str(&raw).unwrap();
        assert_eq!(from_str_res.rate, expected, "from_str for {raw}");

        let from_val_res: DecHolder = serde_json::from_value(obj).unwrap();
        assert_eq!(from_val_res.rate, expected, "from_value for {raw}");
    }

    // Invalid decimal string -> error in both from_str and from_value
    assert!(serde_json::from_str::<DecHolder>(r#"{"rate":"not-a-decimal"}"#).is_err());
    assert!(serde_json::from_value::<DecHolder>(json!({"rate": "not-a-decimal"})).is_err());

    // Invalid bool exercises `expecting` in both from_str and from_value
    let err_str = serde_json::from_str::<DecHolder>(r#"{"rate":true}"#).unwrap_err();
    assert!(
        err_str
            .to_string()
            .contains("a decimal string, number, or null"),
        "unexpected from_str error: {err_str}"
    );
    let err_val = serde_json::from_value::<DecHolder>(json!({"rate": true})).unwrap_err();
    assert!(
        err_val
            .to_string()
            .contains("a decimal string, number, or null"),
        "unexpected from_value error: {err_val}"
    );

    // Custom OptionAnyDeserializer exercises visit_none and visit_some
    assert_eq!(
        opt_decimal_str_or_num(OptionAnyDeserializer(None)).unwrap(),
        None
    );
    assert_eq!(
        opt_decimal_str_or_num(OptionAnyDeserializer(Some(json!("42.50")))).unwrap(),
        Some(Decimal::from_str("42.50").unwrap())
    );
}

#[test]
fn define_wire_enum_from_string_handles_known_alias_and_unknown() {
    // CreditDebitIndicator has known variants, "DRBT" alias, and Unknown(String)
    assert_eq!(
        CreditDebitIndicator::from(String::from("CRDT")),
        CreditDebitIndicator::Credit
    );
    assert_eq!(
        CreditDebitIndicator::from(String::from("DBIT")),
        CreditDebitIndicator::Debit
    );
    assert_eq!(
        CreditDebitIndicator::from(String::from("DRBT")),
        CreditDebitIndicator::Debit
    );
    let unknown_cd = CreditDebitIndicator::from(String::from("FUTURE_DIR"));
    assert_eq!(
        unknown_cd,
        CreditDebitIndicator::Unknown("FUTURE_DIR".into())
    );
    assert_eq!(unknown_cd.as_str(), "FUTURE_DIR");
    assert_eq!(unknown_cd.to_string(), "FUTURE_DIR");
    assert_eq!(
        CreditDebitIndicator::from_str("DRBT").unwrap(),
        CreditDebitIndicator::Debit
    );
    assert_eq!(
        serde_json::to_string(&unknown_cd).unwrap(),
        r#""FUTURE_DIR""#
    );
    assert_eq!(
        serde_json::from_str::<CreditDebitIndicator>(r#""DRBT""#).unwrap(),
        CreditDebitIndicator::Debit
    );

    // ErrorCode From<String> for known and Unknown
    assert_eq!(
        ErrorCode::from(String::from("EXPIRED_SESSION")),
        ErrorCode::ExpiredSession
    );
    assert_eq!(
        ErrorCode::from(String::from("FUTURE_CODE")),
        ErrorCode::Unknown("FUTURE_CODE".into())
    );
    assert_eq!(ErrorCode::ExpiredSession.to_string(), "EXPIRED_SESSION");

    // SchemeName From<String> for known and Unknown
    assert_eq!(SchemeName::from(String::from("BBAN")), SchemeName::Bban);
    assert_eq!(
        SchemeName::from(String::from("CUSTOM_SCHEME")),
        SchemeName::Unknown("CUSTOM_SCHEME".into())
    );
}

#[test]
fn describe_payload_shape_renders_primitives_arrays_depth_caps_and_key_truncation() {
    // 1. Root primitives
    assert_eq!(describe_payload_shape(&json!(null)), "null");
    assert_eq!(describe_payload_shape(&json!(true)), "bool");
    assert_eq!(describe_payload_shape(&json!(42)), "num");
    assert_eq!(describe_payload_shape(&json!(12.5)), "num");
    assert_eq!(describe_payload_shape(&json!("sensitive")), "str");

    // 2. Empty, 1-element, and heterogeneous arrays
    assert_eq!(describe_payload_shape(&json!([])), "[]");
    assert_eq!(describe_payload_shape(&json!(["only"])), "[str]");
    assert_eq!(
        describe_payload_shape(&json!([true, null, 1, "secret"])),
        "[bool|null|num|str x 4]"
    );
    assert_eq!(describe_payload_shape(&json!([{"a": 1}])), "[{a: num}]");
    assert_eq!(
        describe_payload_shape(&json!([{"a": 1, "b": "x"}, {"a": null}])),
        "[{a: null|num, b: str} x 2]"
    );

    // 3. Deeply nested JSON (>16 levels) hits `render_shape` depth cap ("...")
    let mut deep_obj = json!("leaf_secret");
    for _ in 0..18 {
        deep_obj = json!({ "n": deep_obj });
    }
    let deep_shape = describe_payload_shape(&deep_obj);
    assert!(
        deep_shape.contains("..."),
        "expected '...' depth cap in {deep_shape}"
    );
    assert!(!deep_shape.contains("leaf_secret"));

    // 4. Array of objects sitting right at depth MAX_SHAPE_DEPTH (16) hits
    // `render_merged_objects_shape` depth cap ("{...}"):
    // 15 outer objects (depths 0..=14) -> array at depth 15 -> render_array_shape(..., 16)
    // -> render_merged_objects_shape(..., 16) -> "{...}" -> "[{...} x 2]".
    let mut deep_obj_array = json!([
        { "secret_a": "val1" },
        { "secret_b": "val2" }
    ]);
    for _ in 0..15 {
        deep_obj_array = json!({ "d": deep_obj_array });
    }
    let deep_arr_shape = describe_payload_shape(&deep_obj_array);
    assert!(
        deep_arr_shape.contains("[{...} x 2]"),
        "expected '[{{...}} x 2]' merged-object depth cap in {deep_arr_shape}"
    );
    assert!(!deep_arr_shape.contains("secret_a"));
    assert!(!deep_arr_shape.contains("val1"));

    // 5. Large object with 66 keys exercises "+2 more" in `render_object_shape`
    let mut large_map = Map::new();
    for idx in 0..66 {
        large_map.insert(format!("k{idx:02}"), json!(idx));
    }
    let large_obj_shape = describe_payload_shape(&Value::Object(large_map));
    assert!(large_obj_shape.contains("k00: num"));
    assert!(large_obj_shape.contains("k63: num"));
    assert!(!large_obj_shape.contains("k64"));
    assert!(!large_obj_shape.contains("k65"));
    assert!(
        large_obj_shape.ends_with("+2 more}"),
        "expected '+2 more}}' suffix in {large_obj_shape}"
    );

    // 6. Array of objects with 66 merged keys exercises "+2 more" in `render_merged_objects_shape`
    let mut first_half = Map::new();
    for idx in 0..33 {
        first_half.insert(format!("k{idx:02}"), json!(idx));
    }
    let mut second_half = Map::new();
    for idx in 33..66 {
        second_half.insert(format!("k{idx:02}"), json!(idx));
    }
    let merged_array = Value::Array(vec![Value::Object(first_half), Value::Object(second_half)]);
    let merged_shape = describe_payload_shape(&merged_array);
    assert!(merged_shape.contains("k00: num"));
    assert!(merged_shape.contains("k63: num"));
    assert!(!merged_shape.contains("k64"));
    assert!(!merged_shape.contains("k65"));
    assert!(
        merged_shape.ends_with("+2 more} x 2]"),
        "expected '+2 more}} x 2]' suffix in {merged_shape}"
    );
}
