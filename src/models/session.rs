//! Authorization and session lifecycle wire models (`POST /auth`, `POST /sessions`,
//! `GET /sessions/{session_id}`).

use std::collections::BTreeMap;
use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::callback::{PendingAuth, generate_csrf_state};
use crate::error::{Error, Result};
use crate::models::account::{AccountIdentification, AccountResource};
use crate::models::aspsp::{AspspData, PsuType};
use crate::secret::SessionId;
use crate::session::SessionRecord;
use crate::transport::sanitize_url_for_debug;
use crate::types::{AccountUid, AspspRef, AuthorizationId, IdentificationHash};
use crate::wire::{define_wire_enum, null_as_default, opt_empty_str_as_none};

define_wire_enum! {
    /// Enable Banking session lifecycle status (all 8 documented values plus
    /// lossless [`SessionStatus::Unknown`]).
    pub enum SessionStatus {
        /// Session is active and authorized for AIS queries (`AUTHORIZED`).
        Authorized => "AUTHORIZED",
        /// Authorization was cancelled (`CANCELLED`).
        Cancelled => "CANCELLED",
        /// Session was explicitly closed (`CLOSED`).
        Closed => "CLOSED",
        /// Session consent has expired (`EXPIRED`).
        Expired => "EXPIRED",
        /// Session is invalid (`INVALID`).
        Invalid => "INVALID",
        /// Waiting for PSU to complete SCA (`PENDING_AUTHORIZATION`).
        PendingAuthorization => "PENDING_AUTHORIZATION",
        /// PSU returned from bank; awaiting `POST /sessions` exchange (`RETURNED_FROM_BANK`).
        ReturnedFromBank => "RETURNED_FROM_BANK",
        /// Session was revoked by PSU or ASPSP (`REVOKED`).
        Revoked => "REVOKED",
    }
}

/// Requested or granted AIS access scope on a consent session.
///
/// Omits all `None` and empty fields during serialization so outbound `POST /auth`
/// requests contain zero JSON `null` values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Access {
    /// Optional explicit list of target accounts to request access for.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub accounts: Vec<AccountIdentification>,
    /// Whether balance access is requested/granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balances: Option<bool>,
    /// Whether transaction history access is requested/granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transactions: Option<bool>,
    /// Whether extended (>90 days) transaction history is requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transactions_extended_history: Option<bool>,
    /// RFC 3339 UTC timestamp until which the consent session remains valid.
    pub valid_until: Timestamp,
}

impl Access {
    /// Construct an [`Access`] descriptor with the given UTC `valid_until` expiration.
    #[must_use]
    pub fn new(valid_until: Timestamp) -> Self {
        Self {
            accounts: Vec::new(),
            balances: None,
            transactions: None,
            transactions_extended_history: None,
            valid_until,
        }
    }
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Access")
            .field("accounts_count", &self.accounts.len())
            .field("balances", &self.balances)
            .field("transactions", &self.transactions)
            .field(
                "transactions_extended_history",
                &self.transactions_extended_history,
            )
            .field("valid_until", &self.valid_until)
            .finish()
    }
}

/// Outbound `POST /auth` request payload constructed via [`StartAuthRequest::builder`].
///
/// Serializes strictly without JSON `null` fields and redacts `state`, `credentials`,
/// `psu_id`, and `redirect_url` query strings in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct StartAuthRequest {
    /// Requested AIS consent scope and UTC expiration.
    pub access: Access,
    /// Target ASPSP `(name, country)` identity.
    pub aspsp: AspspRef,
    /// Opaque CSRF state token echoed back on the OAuth redirect callback.
    pub state: String,
    /// Whitelisted OAuth redirect URL (`https://` required unless test override enabled).
    pub redirect_url: String,
    /// Optional PSU type (`personal` or `business`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psu_type: Option<PsuType>,
    /// Optional explicit ASPSP authentication method name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    /// Optional pre-filled ASPSP credentials (requires `auth_method`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<BTreeMap<String, String>>,
    /// Whether Enable Banking should auto-submit pre-filled credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials_autosubmit: Option<bool>,
    /// Optional preferred UI language code (e.g., `"de"`, `"en"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Optional caller-supplied pseudonymous PSU identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psu_id: Option<String>,
    #[serde(skip)]
    pub(crate) allow_insecure_redirect_url: bool,
}

impl StartAuthRequest {
    /// Start building a validated [`StartAuthRequest`].
    #[must_use]
    pub fn builder(
        aspsp: AspspRef,
        redirect_url: impl Into<String>,
        valid_until: Timestamp,
    ) -> StartAuthRequestBuilder {
        StartAuthRequestBuilder {
            aspsp,
            redirect_url: redirect_url.into(),
            access: Access::new(valid_until),
            state: None,
            psu_type: None,
            auth_method: None,
            credentials: None,
            credentials_autosubmit: None,
            language: None,
            psu_id: None,
            allow_insecure_redirect_url: false,
        }
    }
}

impl fmt::Debug for StartAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sanitized_redirect = sanitize_url_for_debug(&self.redirect_url);
        f.debug_struct("StartAuthRequest")
            .field("access", &self.access)
            .field("aspsp", &self.aspsp)
            .field("state", &"****")
            .field("redirect_url", &sanitized_redirect)
            .field("psu_type", &self.psu_type)
            .field("auth_method", &self.auth_method)
            .field("has_credentials", &self.credentials.is_some())
            .field("credentials_autosubmit", &self.credentials_autosubmit)
            .field("language", &self.language)
            .field("has_psu_id", &self.psu_id.is_some())
            .finish()
    }
}

/// Validating builder for [`StartAuthRequest`].
pub struct StartAuthRequestBuilder {
    aspsp: AspspRef,
    redirect_url: String,
    access: Access,
    state: Option<String>,
    psu_type: Option<PsuType>,
    auth_method: Option<String>,
    credentials: Option<BTreeMap<String, String>>,
    credentials_autosubmit: Option<bool>,
    language: Option<String>,
    psu_id: Option<String>,
    allow_insecure_redirect_url: bool,
}

impl StartAuthRequestBuilder {
    /// Provide an explicit CSRF `state` token (if omitted, a fresh 128-bit CSPRNG token is
    /// generated automatically on [`Self::build`]).
    #[must_use]
    pub fn state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }

    /// Set the requested PSU type (`personal` or `business`).
    #[must_use]
    pub fn psu_type(mut self, psu_type: PsuType) -> Self {
        self.psu_type = Some(psu_type);
        self
    }

    /// Request balance access.
    #[must_use]
    pub fn balances(mut self, enabled: bool) -> Self {
        self.access.balances = Some(enabled);
        self
    }

    /// Request transaction history access.
    #[must_use]
    pub fn transactions(mut self, enabled: bool) -> Self {
        self.access.transactions = Some(enabled);
        self
    }

    /// Control whether extended (>90 day) transaction history is requested.
    #[must_use]
    pub fn transactions_extended_history(mut self, enabled: bool) -> Self {
        self.access.transactions_extended_history = Some(enabled);
        self
    }

    /// Request access scoped to specific pre-identified accounts.
    #[must_use]
    pub fn accounts(mut self, accounts: Vec<AccountIdentification>) -> Self {
        self.access.accounts = accounts;
        self
    }

    /// Select a specific ASPSP authentication method name.
    #[must_use]
    pub fn auth_method(mut self, auth_method: impl Into<String>) -> Self {
        self.auth_method = Some(auth_method.into());
        self
    }

    /// Supply pre-filled ASPSP credentials (requires [`Self::auth_method`] to be set).
    #[must_use]
    pub fn credentials(mut self, credentials: BTreeMap<String, String>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Control automatic submission of pre-filled credentials.
    #[must_use]
    pub fn credentials_autosubmit(mut self, autosubmit: bool) -> Self {
        self.credentials_autosubmit = Some(autosubmit);
        self
    }

    /// Set preferred consent-screen language code.
    #[must_use]
    pub fn language(mut self, language: impl Into<String>) -> Self {
        self.language = Some(language.into());
        self
    }

    /// Set pseudonymous PSU identifier (`psu_id`).
    #[must_use]
    pub fn psu_id(mut self, psu_id: impl Into<String>) -> Self {
        self.psu_id = Some(psu_id.into());
        self
    }

    /// Allow non-`https://` redirect URLs for local test harnesses only (default: `false`).
    #[must_use]
    pub fn allow_insecure_redirect_url_for_tests(mut self, allow: bool) -> Self {
        self.allow_insecure_redirect_url = allow;
        self
    }

    /// Validate requested `psu_type`, `auth_method`, and `valid_until` against discovered
    /// [`AspspData`] using the current system UTC clock.
    pub fn validate_against_aspsp(self, aspsp: &AspspData) -> Result<Self> {
        self.validate_against_aspsp_at(aspsp, Timestamp::now())
    }

    /// Validate requested `psu_type`, `auth_method`, and `valid_until` against discovered
    /// [`AspspData`] at an explicit UTC timestamp `now` (deterministic for tests).
    pub fn validate_against_aspsp_at(self, aspsp: &AspspData, now: Timestamp) -> Result<Self> {
        if self.aspsp.name != aspsp.name || self.aspsp.country != aspsp.country {
            return Err(Error::InvalidConfig(format!(
                "StartAuthRequest ASPSP ({}, {}) does not match discovered ASPSP ({}, {})",
                self.aspsp.name, self.aspsp.country, aspsp.name, aspsp.country
            )));
        }

        if let Some(requested_psu) = &self.psu_type
            && !aspsp.psu_types.is_empty()
            && !aspsp.supports_psu_type(requested_psu)
        {
            return Err(Error::InvalidConfig(format!(
                "ASPSP '{}' ({}) does not support psu_type '{}'",
                aspsp.name, aspsp.country, requested_psu
            )));
        }

        if self.access.valid_until <= now {
            return Err(Error::InvalidConfig(
                "access.valid_until must be in the future".into(),
            ));
        }

        if aspsp.maximum_consent_validity > 0 {
            let max_valid_until = now + SignedDuration::from_secs(aspsp.maximum_consent_validity);
            if self.access.valid_until > max_valid_until {
                return Err(Error::InvalidConfig(format!(
                    "access.valid_until exceeds ASPSP maximum_consent_validity ({}s)",
                    aspsp.maximum_consent_validity
                )));
            }
        }

        if let Some(method_name) = &self.auth_method
            && !aspsp.auth_methods.is_empty()
            && !aspsp
                .auth_methods
                .iter()
                .any(|m| m.name.as_deref() == Some(method_name.as_str()))
        {
            return Err(Error::InvalidConfig(format!(
                "auth_method '{method_name}' is not listed for ASPSP '{}'",
                aspsp.name
            )));
        }

        Ok(self)
    }

    /// Validate all invariants and finalize the [`StartAuthRequest`].
    pub fn build(self) -> Result<StartAuthRequest> {
        let redirect_url = self.redirect_url.trim().to_owned();
        validate_redirect_url(&redirect_url, self.allow_insecure_redirect_url)?;

        let state = match self.state {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() || contains_control(trimmed) {
                    return Err(Error::InvalidConfig(
                        "authorization state must be non-empty without ASCII control characters"
                            .into(),
                    ));
                }
                trimmed.to_owned()
            }
            None => generate_csrf_state(),
        };

        let auth_method = match self.auth_method {
            Some(m) => {
                let trimmed = m.trim();
                if trimmed.is_empty() || contains_control(trimmed) {
                    return Err(Error::InvalidConfig(
                        "auth_method must be non-empty without ASCII control characters".into(),
                    ));
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };

        let credentials = match self.credentials {
            Some(map) if !map.is_empty() => {
                if auth_method.is_none() {
                    return Err(Error::InvalidConfig(
                        "credentials cannot be supplied without setting auth_method".into(),
                    ));
                }
                Some(map)
            }
            _ => None,
        };

        let language = sanitize_optional_field(self.language, "language")?;
        let psu_id = sanitize_optional_field(self.psu_id, "psu_id")?;

        Ok(StartAuthRequest {
            access: self.access,
            aspsp: self.aspsp,
            state,
            redirect_url,
            psu_type: self.psu_type,
            auth_method,
            credentials,
            credentials_autosubmit: self.credentials_autosubmit,
            language,
            psu_id,
            allow_insecure_redirect_url: self.allow_insecure_redirect_url,
        })
    }
}

impl fmt::Debug for StartAuthRequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartAuthRequestBuilder")
            .field("aspsp", &self.aspsp)
            .field("redirect_url", &sanitize_url_for_debug(&self.redirect_url))
            .field("access", &self.access)
            .field("psu_type", &self.psu_type)
            .field("auth_method", &self.auth_method)
            .field("has_credentials", &self.credentials.is_some())
            .finish()
    }
}

pub(crate) fn validate_redirect_url(raw: &str, allow_insecure: bool) -> Result<()> {
    if raw.is_empty() || contains_control(raw) {
        return Err(Error::InvalidConfig(
            "redirect_url must be non-empty without ASCII control characters".into(),
        ));
    }
    let parsed = Url::parse(raw)
        .map_err(|_| Error::InvalidConfig("redirect_url is not a valid absolute URL".into()))?;

    let valid_scheme = match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" if allow_insecure => parsed.host_str().is_some(),
        _ => false,
    };

    if !valid_scheme {
        return Err(Error::InvalidConfig(
            "Enable Banking redirect_url must use https:// (custom schemes such as app:// are rejected)".into(),
        ));
    }
    Ok(())
}

fn contains_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn sanitize_optional_field(value: Option<String>, label: &str) -> Result<Option<String>> {
    match value {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if contains_control(trimmed) {
                return Err(Error::InvalidConfig(format!(
                    "{label} must not contain ASCII control characters"
                )));
            }
            Ok(Some(trimmed.to_owned()))
        }
    }
}

/// Raw wire response returned by `POST /auth`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StartAuthResponse {
    /// Enable Banking authorization URL to open in the user's system browser.
    pub url: String,
    /// Enable Banking authorization identifier.
    pub authorization_id: AuthorizationId,
    /// Optional pseudonymous PSU hash echoed by Enable Banking.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub psu_id_hash: Option<String>,
}

impl fmt::Debug for StartAuthResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartAuthResponse")
            .field("url", &sanitize_url_for_debug(&self.url))
            .field("authorization_id", &self.authorization_id)
            .field("psu_id_hash", &self.psu_id_hash.as_ref().map(|_| "****"))
            .finish()
    }
}

/// Combined outcome of [`crate::Client::start_authorization`], pairing the browser redirect
/// response with a portable, secret-free [`PendingAuth`] for cross-process persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StartedAuthorization {
    /// Enable Banking `POST /auth` response containing the redirect `url`.
    pub response: StartAuthResponse,
    /// Portable state record to persist before opening the system browser.
    pub pending: PendingAuth,
}

/// Wire response returned by `POST /sessions` when exchanging an OAuth [`crate::AuthCode`].
///
/// Preserves the full one-time [`AccountResource`] list; convert into a portable
/// [`SessionRecord`] via [`Self::into_session_record`] or [`Self::to_session_record`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuthorizeSessionResponse {
    /// Newly created Enable Banking session identifier.
    pub session_id: SessionId,
    /// Full one-time account list authorized by the PSU (`null` → empty `Vec`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub accounts: Vec<AccountResource>,
    /// Target ASPSP `(name, country)` identity.
    pub aspsp: AspspRef,
    /// Authorized PSU type (`personal` or `business`).
    pub psu_type: PsuType,
    /// Granted consent access scope and expiration.
    pub access: Access,
    /// Optional pseudonymous PSU hash.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub psu_id_hash: Option<String>,
}

impl fmt::Debug for AuthorizeSessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizeSessionResponse")
            .field("session_id", &self.session_id)
            .field("accounts", &self.accounts)
            .field("aspsp", &self.aspsp)
            .field("psu_type", &self.psu_type)
            .field("access", &self.access)
            .field("psu_id_hash", &self.psu_id_hash.as_ref().map(|_| "****"))
            .finish()
    }
}

impl AuthorizeSessionResponse {
    /// Consume this response into a portable, versioned [`SessionRecord`].
    #[must_use]
    pub fn into_session_record(self, created_at: Timestamp) -> SessionRecord {
        SessionRecord::new(
            self.session_id,
            self.aspsp,
            self.psu_type,
            self.access,
            self.accounts,
            created_at,
            Some(created_at),
        )
    }

    /// Borrow this response to build a portable, versioned [`SessionRecord`].
    #[must_use]
    pub fn to_session_record(&self, created_at: Timestamp) -> SessionRecord {
        SessionRecord::new(
            self.session_id.clone(),
            self.aspsp.clone(),
            self.psu_type.clone(),
            self.access.clone(),
            self.accounts.clone(),
            created_at,
            Some(created_at),
        )
    }
}

/// Account summary returned inside `GET /sessions/{session_id}` (`accounts_data`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SessionAccount {
    /// Session-scoped account UUID.
    ///
    /// May be `None` when an account is closed or blocked at the ASPSP
    /// (matching [`AccountResource::uid`]).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub uid: Option<AccountUid>,
    /// Primary cross-session identification hash.
    pub identification_hash: IdentificationHash,
    /// All cross-session identification hashes derived for this account.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub identification_hashes: Vec<IdentificationHash>,
}

/// Wire response returned by `GET /sessions/{session_id}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetSessionResponse {
    /// Current session lifecycle status.
    pub status: SessionStatus,
    /// Session-scoped account UUIDs (`null` → empty `Vec`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub accounts: Vec<AccountUid>,
    /// Account hash summaries (`null` → empty `Vec`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub accounts_data: Vec<SessionAccount>,
    /// Target ASPSP `(name, country)` identity.
    pub aspsp: AspspRef,
    /// Authorized PSU type.
    pub psu_type: PsuType,
    /// Granted consent access scope and expiration.
    pub access: Access,
    /// Optional UTC timestamp when the session was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<Timestamp>,
    /// Optional UTC timestamp when the PSU completed authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized: Option<Timestamp>,
    /// Optional UTC timestamp when the session was closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<Timestamp>,
    /// Optional pseudonymous PSU hash (omitted in some official API examples).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub psu_id_hash: Option<String>,
}

impl fmt::Debug for GetSessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetSessionResponse")
            .field("status", &self.status)
            .field("accounts", &self.accounts)
            .field("accounts_data", &self.accounts_data)
            .field("aspsp", &self.aspsp)
            .field("psu_type", &self.psu_type)
            .field("access", &self.access)
            .field("created", &self.created)
            .field("authorized", &self.authorized)
            .field("closed", &self.closed)
            .field("psu_id_hash", &self.psu_id_hash.as_ref().map(|_| "****"))
            .finish()
    }
}
