//! Semantic error taxonomy, all 43 Enable Banking `ErrorCode`s, strict `ErrorCode`-first
//! classification, and defensive HTTP `Retry-After` parsing.
//!
//! # Strict Classification Rule
//!
//! [`classify_api_error`] branches strictly on Enable Banking's structured [`ErrorCode`]
//! first and HTTP status code second — **never** by substring or regex matching bank
//! `detail` or `message` text. Consequently, HTTP `429` responses whose `detail` text
//! mentions `"consented multiplicity"` are always classified as [`Error::RateLimited`] and
//! never misclassified as [`Error::SessionInvalid`].

use std::fmt;
use std::time::Duration;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use crate::auth::AuthTokenError;
use crate::wire::{define_wire_enum, opt_empty_str_as_none};

/// Convenience result alias for `rs-enablebanking` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Maximum `Retry-After` delay accepted by [`parse_retry_after`] (7 days).
const MAX_RETRY_AFTER: Duration = Duration::from_secs(7 * 86_400);

/// Maximum character length retained for sanitized API error messages.
const MAX_ERROR_MESSAGE_CHARS: usize = 512;

define_wire_enum! {
    /// Complete Enable Banking `ErrorCode` enumeration (all 43 documented values plus
    /// lossless [`ErrorCode::Unknown`]).
    pub enum ErrorCode {
        // --- Session / Consent (5) ---
        /// Session has expired and requires re-authorization.
        ExpiredSession => "EXPIRED_SESSION",
        /// Session was revoked by the PSU or ASPSP.
        RevokedSession => "REVOKED_SESSION",
        /// Session was explicitly closed.
        ClosedSession => "CLOSED_SESSION",
        /// Session identifier does not exist.
        SessionDoesNotExist => "SESSION_DOES_NOT_EXIST",
        /// Session is in an invalid status for the requested operation.
        WrongSessionStatus => "WRONG_SESSION_STATUS",

        // --- Rate Limit (1) ---
        /// ASPSP rate limit (including PSD2 background multiplicity quota) was exceeded.
        AspspRateLimitExceeded => "ASPSP_RATE_LIMIT_EXCEEDED",

        // --- PSU Headers (2) ---
        /// One or more required `Psu-*` headers were omitted in online mode.
        PsuHeaderNotProvided => "PSU_HEADER_NOT_PROVIDED",
        /// One or more `Psu-*` header values were rejected as invalid.
        PsuHeaderInvalid => "PSU_HEADER_INVALID",

        // --- Date / Period (4) ---
        /// Requested `date_from` lies in the future.
        DateFromInFuture => "DATE_FROM_IN_FUTURE",
        /// Requested `date_to` without providing `date_from`.
        DateToWithoutDateFrom => "DATE_TO_WITHOUT_DATE_FROM",
        /// Requested date interval is invalid for the ASPSP.
        WrongDateInterval => "WRONG_DATE_INTERVAL",
        /// Requested transactions history period exceeds the ASPSP's allowed window.
        WrongTransactionsPeriod => "WRONG_TRANSACTIONS_PERIOD",

        // --- Authorization Code / Flow (4) ---
        /// OAuth authorization code expired before `POST /sessions`.
        ExpiredAuthorizationCode => "EXPIRED_AUTHORIZATION_CODE",
        /// OAuth authorization code is invalid or already consumed.
        WrongAuthorizationCode => "WRONG_AUTHORIZATION_CODE",
        /// Authorization session has already been completed.
        AlreadyAuthorized => "ALREADY_AUTHORIZED",
        /// PSU must perform an out-of-band action with the bank (e.g., KYC or app unlock).
        AspspPsuActionRequired => "ASPSP_PSU_ACTION_REQUIRED",

        // --- Application / Access Auth (7) ---
        /// Access was denied (e.g., inactive application or insufficient permissions).
        AccessDenied => "ACCESS_DENIED",
        /// `Authorization` header was not provided.
        AuthorizationNotProvided => "AUTHORIZATION_NOT_PROVIDED",
        /// Application JWT authentication failed or was unauthorized.
        UnauthorizedAccess => "UNAUTHORIZED_ACCESS",
        /// Caller IP address is not in the application's IP allowlist.
        UnauthorizedIp => "UNAUTHORIZED_IP",
        /// Request `Host` header is invalid.
        InvalidHost => "INVALID_HOST",
        /// Supplied `redirect_url` is not registered for the application.
        RedirectUriNotAllowed => "REDIRECT_URI_NOT_ALLOWED",
        /// No linked accounts are configured for the application in restricted mode.
        NoAccountsAdded => "NO_ACCOUNTS_ADDED",

        // --- Account / Resource Lookup (4) ---
        /// Requested account UID does not exist.
        AccountDoesNotExist => "ACCOUNT_DOES_NOT_EXIST",
        /// Account is no longer accessible at the ASPSP.
        AspspAccountNotAccessible => "ASPSP_ACCOUNT_NOT_ACCESSIBLE",
        /// Supplied account identifier is invalid.
        InvalidAccountId => "INVALID_ACCOUNT_ID",
        /// Requested transaction identifier does not exist.
        TransactionDoesNotExist => "TRANSACTION_DOES_NOT_EXIST",

        // --- ASPSP Transient / Upstream (2) ---
        /// Upstream ASPSP returned a transient error.
        AspspError => "ASPSP_ERROR",
        /// Upstream ASPSP timed out.
        AspspTimeout => "ASPSP_TIMEOUT",

        // --- Request Validation (4) ---
        /// Supplied ASPSP `(name, country)` is unknown or unsupported.
        WrongAspspProvided => "WRONG_ASPSP_PROVIDED",
        /// Supplied pagination `continuation_key` is invalid or expired.
        WrongContinuationKey => "WRONG_CONTINUATION_KEY",
        /// Supplied pre-auth credentials are invalid.
        WrongCredentialsProvided => "WRONG_CREDENTIALS_PROVIDED",
        /// Request parameters failed Enable Banking validation.
        WrongRequestParameters => "WRONG_REQUEST_PARAMETERS",

        // --- Payments / Webhooks (10) ---
        /// Payment is not accessible at the ASPSP.
        AspspPaymentNotAccessible => "ASPSP_PAYMENT_NOT_ACCESSIBLE",
        /// Payment request payload is invalid.
        InvalidPayment => "INVALID_PAYMENT",
        /// Payment exceeds configured or ASPSP limits.
        PaymentLimitExceeded => "PAYMENT_LIMIT_EXCEEDED",
        /// Payment has not been authorized by the PSU.
        PaymentNotAuthorized => "PAYMENT_NOT_AUTHORIZED",
        /// Payment has not reached a final state.
        PaymentNotFinalized => "PAYMENT_NOT_FINALIZED",
        /// Payment identifier was not found.
        PaymentNotFound => "PAYMENT_NOT_FOUND",
        /// Payment submission is not configured as deferred.
        PaymentSubmissionNotDeferred => "PAYMENT_SUBMISSION_NOT_DEFERRED",
        /// ASPSP does not support explicit payment submission.
        PaymentSubmissionNotSupported => "PAYMENT_SUBMISSION_NOT_SUPPORTED",
        /// Payment counterparty is not trusted.
        UntrustedPaymentParty => "UNTRUSTED_PAYMENT_PARTY",
        /// Webhook URI is not allowed for the application.
        WebhookUriNotAllowed => "WEBHOOK_URI_NOT_ALLOWED",
    }
}

/// Reason why an Enable Banking session is no longer active.
///
/// Shared between [`Error::SessionInvalid`] and idempotent session revocation outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionEndReason {
    /// Session reached or exceeded its validity (`EXPIRED_SESSION`).
    Expired,
    /// Session was explicitly closed (`CLOSED_SESSION`).
    Closed,
    /// Session was revoked by the PSU or ASPSP (`REVOKED_SESSION`).
    Revoked,
    /// Session does not exist (`SESSION_DOES_NOT_EXIST` or bare HTTP `404` on revocation).
    NotFound,
    /// Session is in an invalid status (`WRONG_SESSION_STATUS`).
    InvalidStatus,
}

impl fmt::Display for SessionEndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Expired => "expired",
            Self::Closed => "closed",
            Self::Revoked => "revoked",
            Self::NotFound => "not found",
            Self::InvalidStatus => "invalid status",
        };
        f.write_str(label)
    }
}

/// Structured Enable Banking HTTP error response.
///
/// `detail` is redacted in [`fmt::Debug`] (`Some("<redacted>")`) and excluded from
/// [`fmt::Display`] so upstream bank error details never leak account or PSU PII into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiError {
    status: u16,
    error_code: Option<ErrorCode>,
    message: String,
    detail: Option<Value>,
}

impl ApiError {
    /// Construct an [`ApiError`], sanitizing and bounding `message`.
    #[must_use]
    pub fn new(
        status: u16,
        error_code: Option<ErrorCode>,
        message: impl Into<String>,
        detail: Option<Value>,
    ) -> Self {
        Self {
            status,
            error_code,
            message: sanitize_error_message(&message.into()),
            detail,
        }
    }

    /// HTTP status code returned by Enable Banking or an upstream gateway.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Parsed Enable Banking [`ErrorCode`], if present in a JSON error response.
    #[must_use]
    pub fn error_code(&self) -> Option<&ErrorCode> {
        self.error_code.as_ref()
    }

    /// Bounded, control-character-sanitized error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Optional raw `detail` JSON payload from Enable Banking (not emitted by `Debug`/`Display`).
    #[must_use]
    pub fn detail(&self) -> Option<&Value> {
        self.detail.as_ref()
    }
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_detail = self.detail.as_ref().map(|_| "<redacted>");
        f.debug_struct("ApiError")
            .field("status", &self.status)
            .field("error_code", &self.error_code)
            .field("message", &self.message)
            .field("detail", &redacted_detail)
            .finish()
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.error_code {
            Some(code) => write!(f, "HTTP {} ({code}): {}", self.status, self.message),
            None => write!(f, "HTTP {}: {}", self.status, self.message),
        }
    }
}

/// Classification of transport-layer failures.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportErrorKind {
    /// TCP connection or DNS resolution failure.
    Connect,
    /// Request or response timed out.
    Timeout,
    /// TLS handshake or certificate validation failed.
    Tls,
    /// Server responded with an HTTP `3xx` redirect, which is blocked to protect Bearer JWTs.
    RedirectBlocked(u16),
    /// Target URL does not use `https://` (and is not an opted-in loopback test URL).
    InsecureUrl,
    /// Response body exceeded the configured maximum byte limit.
    ResponseSizeExceeded,
    /// Request could not be constructed (invalid URL, method, or header value).
    InvalidRequest,
    /// Underlying I/O error while reading or writing HTTP streams.
    Io,
    /// Uncategorized transport failure.
    Other,
}

impl fmt::Display for TransportErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => f.write_str("connection error"),
            Self::Timeout => f.write_str("request timed out"),
            Self::Tls => f.write_str("TLS error"),
            Self::RedirectBlocked(code) => write!(f, "HTTP redirect {code} blocked"),
            Self::InsecureUrl => f.write_str("insecure non-HTTPS URL rejected"),
            Self::ResponseSizeExceeded => f.write_str("response size limit exceeded"),
            Self::InvalidRequest => f.write_str("invalid HTTP request"),
            Self::Io => f.write_str("I/O error"),
            Self::Other => f.write_str("transport error"),
        }
    }
}

/// Error returned by a transport implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind}: {message}")]
pub struct TransportError {
    /// Structured transport failure category.
    pub kind: TransportErrorKind,
    /// Human-readable diagnostic message (must never contain secrets or PII).
    pub message: String,
}

impl TransportError {
    /// Construct a new [`TransportError`] with the given kind and message.
    #[must_use]
    pub fn new(kind: TransportErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Top-level error type for all `rs-enablebanking` operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Session or consent is no longer valid and requires a new authorization flow.
    #[error("session invalid ({reason}): {api}")]
    SessionInvalid {
        /// Specific reason the session ended.
        reason: SessionEndReason,
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// ASPSP or gateway rate limit exceeded; the consent itself remains valid.
    #[error("rate limited: {api}")]
    RateLimited {
        /// Parsed and clamped `Retry-After` delay, if provided by the server.
        retry_after: Option<Duration>,
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// `Psu-*` header set was incomplete or invalid for the target ASPSP.
    #[error("PSU header error: {api}")]
    PsuHeader {
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// Requested transaction date window was rejected by the ASPSP.
    #[error("invalid transaction date period: {api}")]
    InvalidDatePeriod {
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// OAuth authorization code was expired, invalid, or already redeemed.
    #[error("authorization code error: {api}")]
    AuthCode {
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// User must complete an out-of-band action with their bank before retrying.
    #[error("PSU action required at ASPSP: {api}")]
    PsuActionRequired {
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// Upstream ASPSP or gateway encountered a transient failure.
    #[error("transient ASPSP error: {api}")]
    AspspTransient {
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// Application-level authentication, IP allowlist, redirect URI, or account-linking failure.
    #[error("application authentication error: {api}")]
    ApplicationAuth {
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// Requested account or transaction resource was not found or is inaccessible.
    #[error("resource not found: {api}")]
    ResourceNotFound {
        /// Underlying API error details.
        api: Box<ApiError>,
    },

    /// Other structured Enable Banking HTTP error response.
    #[error("API error: {0}")]
    Api(Box<ApiError>),

    /// Transport-layer failure while communicating with Enable Banking.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    /// Authentication token provider failed to produce a valid Bearer JWT.
    #[error("auth token error: {0}")]
    AuthToken(#[from] AuthTokenError),

    /// Caller supplied invalid configuration, identifier, or request parameter.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Enable Banking returned a malformed or unparseable response payload.
    #[error("invalid API response: {0}")]
    InvalidResponse(String),

    /// Redirect callback `state` did not match the expected CSRF token.
    #[error("authorization callback state mismatch")]
    CallbackStateMismatch,

    /// Redirect callback URL/query was malformed or missing required parameters.
    #[error("invalid authorization callback: {0}")]
    CallbackInvalid(String),

    /// Online-mode `PsuHeaders` omitted one or more headers required by the ASPSP.
    #[error("missing required PSU headers: {}", missing.join(", "))]
    MissingRequiredPsuHeaders {
        /// Header names required by `AspspData.required_psu_headers` that were absent.
        missing: Vec<String>,
    },

    /// Paginator detected a repeated `continuation_key` cycle.
    #[error("pagination cycle detected after {pages_fetched} pages")]
    PaginationCycle {
        /// Number of pages successfully fetched before the cycle was detected.
        pages_fetched: usize,
    },

    /// Paginator reached the configured `max_pages` ceiling while more pages remained.
    #[error("pagination limit exceeded after {max_pages} pages")]
    PaginationLimitExceeded {
        /// Configured maximum page count.
        max_pages: usize,
    },

    /// Defense-in-depth read-only route allowlist blocked a disallowed request.
    #[error("route {method} {path} is not permitted in read-only mode")]
    ReadOnlyViolation {
        /// Disallowed HTTP method.
        method: String,
        /// Disallowed route template or path.
        path: String,
    },
}

#[derive(Deserialize)]
struct WireErrorResponse {
    #[serde(default, deserialize_with = "opt_empty_str_as_none")]
    error: Option<ErrorCode>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    detail: Option<Value>,
}

/// Classify a non-2xx HTTP response strictly by [`ErrorCode`] first, then HTTP status code.
///
/// Never inspects `message` or `detail` text. Non-JSON bodies (such as HTML gateway `502`
/// or `504` pages) are wrapped safely without leaking raw response bodies.
#[must_use]
pub fn classify_api_error(
    status: u16,
    body: &[u8],
    retry_after_header: Option<&str>,
    now: Timestamp,
) -> Error {
    let api = parse_api_error(status, body);

    if let Some(code) = api.error_code() {
        // Priority 1: Session / consent end codes.
        if let Some(reason) = session_end_reason(code) {
            return Error::SessionInvalid {
                reason,
                api: Box::new(api),
            };
        }

        // Priority 2: Explicit rate limit ErrorCode.
        if *code == ErrorCode::AspspRateLimitExceeded {
            return Error::RateLimited {
                retry_after: retry_after_header.and_then(|h| parse_retry_after(h, now)),
                api: Box::new(api),
            };
        }

        // Priority 3: PSU header validation errors.
        if matches!(
            code,
            ErrorCode::PsuHeaderNotProvided | ErrorCode::PsuHeaderInvalid
        ) {
            return Error::PsuHeader { api: Box::new(api) };
        }

        // Priority 4: Date / period validation errors.
        if matches!(
            code,
            ErrorCode::DateFromInFuture
                | ErrorCode::DateToWithoutDateFrom
                | ErrorCode::WrongDateInterval
                | ErrorCode::WrongTransactionsPeriod
        ) {
            return Error::InvalidDatePeriod { api: Box::new(api) };
        }

        // Priority 5: OAuth authorization code errors.
        if matches!(
            code,
            ErrorCode::ExpiredAuthorizationCode
                | ErrorCode::WrongAuthorizationCode
                | ErrorCode::AlreadyAuthorized
        ) {
            return Error::AuthCode { api: Box::new(api) };
        }

        // Priority 6: Out-of-band PSU action required.
        if *code == ErrorCode::AspspPsuActionRequired {
            return Error::PsuActionRequired { api: Box::new(api) };
        }

        // Priority 7: ASPSP transient errors.
        if matches!(code, ErrorCode::AspspError | ErrorCode::AspspTimeout) {
            return Error::AspspTransient { api: Box::new(api) };
        }

        // Priority 8: Application / access auth errors.
        if matches!(
            code,
            ErrorCode::UnauthorizedAccess
                | ErrorCode::AuthorizationNotProvided
                | ErrorCode::UnauthorizedIp
                | ErrorCode::AccessDenied
                | ErrorCode::InvalidHost
                | ErrorCode::RedirectUriNotAllowed
                | ErrorCode::NoAccountsAdded
        ) {
            return Error::ApplicationAuth { api: Box::new(api) };
        }

        // Priority 9: Account / transaction resource lookup errors.
        if matches!(
            code,
            ErrorCode::AccountDoesNotExist
                | ErrorCode::AspspAccountNotAccessible
                | ErrorCode::InvalidAccountId
                | ErrorCode::TransactionDoesNotExist
        ) {
            return Error::ResourceNotFound { api: Box::new(api) };
        }
    }

    // Status-code fallbacks preserving the exact priority order (2, 7, 8, 9, 10).
    if status == 429 {
        return Error::RateLimited {
            retry_after: retry_after_header.and_then(|h| parse_retry_after(h, now)),
            api: Box::new(api),
        };
    }

    if matches!(status, 408 | 500 | 502 | 503 | 504) {
        return Error::AspspTransient { api: Box::new(api) };
    }

    if matches!(status, 401 | 403) {
        return Error::ApplicationAuth { api: Box::new(api) };
    }

    if status == 404 {
        return Error::ResourceNotFound { api: Box::new(api) };
    }

    // Priority 10: All other 4xx / unclassified errors.
    Error::Api(Box::new(api))
}

fn session_end_reason(code: &ErrorCode) -> Option<SessionEndReason> {
    match code {
        ErrorCode::ExpiredSession => Some(SessionEndReason::Expired),
        ErrorCode::ClosedSession => Some(SessionEndReason::Closed),
        ErrorCode::RevokedSession => Some(SessionEndReason::Revoked),
        ErrorCode::SessionDoesNotExist => Some(SessionEndReason::NotFound),
        ErrorCode::WrongSessionStatus => Some(SessionEndReason::InvalidStatus),
        _ => None,
    }
}

fn parse_api_error(status: u16, body: &[u8]) -> ApiError {
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body)
        && let Ok(parsed) = serde_json::from_value::<WireErrorResponse>(Value::Object(map))
    {
        let message = parsed
            .message
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| format!("HTTP {status} error"));
        return ApiError::new(status, parsed.error, message, parsed.detail);
    }

    ApiError::new(
        status,
        None,
        format!("non-JSON HTTP {status} error response"),
        None,
    )
}

fn sanitize_error_message(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_ERROR_MESSAGE_CHARS));
    for ch in raw.chars().take(MAX_ERROR_MESSAGE_CHARS) {
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Defensively parse an HTTP `Retry-After` header value relative to `now`.
///
/// Supports both integer delta-seconds (clamped to 7 days) and RFC 7231 IMF-fixdate
/// timestamps (past timestamps return `Some(Duration::ZERO)`; future timestamps are clamped
/// to 7 days). Negative, malformed, or empty values return `None` without panicking.
#[must_use]
pub fn parse_retry_after(header: &str, now: Timestamp) -> Option<Duration> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Branch 1: non-negative integer delta-seconds.
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed
            .parse::<u64>()
            .ok()
            .map(|secs| Duration::from_secs(secs).min(MAX_RETRY_AFTER));
    }

    // Branch 2: RFC 7231 IMF-fixdate / RFC 2822 HTTP-date.
    let target = jiff::fmt::rfc2822::parse(trimmed).ok()?.timestamp();
    let delta = target.duration_since(now);
    if delta.is_negative() || delta.is_zero() {
        return Some(Duration::ZERO);
    }
    let duration = Duration::try_from(delta).unwrap_or(MAX_RETRY_AFTER);
    Some(duration.min(MAX_RETRY_AFTER))
}
