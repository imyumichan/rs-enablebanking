//! Cross-process [`PendingAuth`] persistence, CSPRNG CSRF state generation, and
//! constant-time OAuth 2.0 redirect callback verification.

use std::fmt;

use jiff::Timestamp;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{Error, Result};
use crate::models::aspsp::PsuType;
use crate::secret::AuthCode;
use crate::transport::sanitize_url_for_debug;
use crate::types::{AspspRef, AuthorizationId};

/// Versioned schema identifier for persisted [`PendingAuth`] JSON payloads.
pub const PENDING_AUTH_FORMAT: &str = "rs-enablebanking-pending-auth/1";

/// Portable, secret-free state captured when starting a browser consent flow (`POST /auth`).
///
/// Persist via [`PendingAuth::to_json`] before launching the system browser and restore via
/// [`PendingAuth::from_json`] when the redirect callback arrives (even after mobile OS
/// process termination). Redacts `state` and `psu_id_hash` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PendingAuth {
    /// Versioned format tag (must equal [`PENDING_AUTH_FORMAT`]).
    pub format: String,
    /// Opaque CSRF `state` token sent in `POST /auth` and verified on redirect callback.
    pub state: String,
    /// Enable Banking `authorization_id` returned by `POST /auth`.
    pub authorization_id: AuthorizationId,
    /// Target ASPSP `(name, country)` identity.
    pub aspsp: AspspRef,
    /// Optional PSU type (`personal` / `business`) requested during authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psu_type: Option<PsuType>,
    /// Redirect URI supplied to `POST /auth`.
    pub redirect_url: String,
    /// Requested UTC consent expiration (`access.valid_until`).
    pub requested_valid_until: Timestamp,
    /// Optional caller-provided pseudonymous PSU hash (`psu_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psu_id_hash: Option<String>,
    /// UTC timestamp when the authorization flow was initiated.
    pub created_at: Timestamp,
}

impl PendingAuth {
    /// Construct a validated [`PendingAuth`] record tagged with [`PENDING_AUTH_FORMAT`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state: impl Into<String>,
        authorization_id: AuthorizationId,
        aspsp: AspspRef,
        psu_type: Option<PsuType>,
        redirect_url: impl Into<String>,
        requested_valid_until: Timestamp,
        psu_id_hash: Option<String>,
        created_at: Timestamp,
    ) -> Result<Self> {
        let state = state.into();
        let redirect_url = redirect_url.into();
        let record = Self {
            format: PENDING_AUTH_FORMAT.to_owned(),
            state,
            authorization_id,
            aspsp,
            psu_type,
            redirect_url,
            requested_valid_until,
            psu_id_hash,
            created_at,
        };
        record.validate()?;
        Ok(record)
    }

    /// Serialize this [`PendingAuth`] into a versioned JSON string.
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string(self)
            .map_err(|e| Error::InvalidConfig(format!("failed to serialize PendingAuth: {e}")))
    }

    /// Deserialize and validate a [`PendingAuth`] from JSON.
    ///
    /// Rejects unknown fields, mismatched `format` tags, and empty or control-character
    /// `state` or `redirect_url` values.
    pub fn from_json(json: &str) -> Result<Self> {
        let parsed: Self = serde_json::from_str(json)
            .map_err(|e| Error::InvalidConfig(format!("invalid PendingAuth JSON: {e}")))?;
        parsed.validate()?;
        Ok(parsed)
    }

    fn validate(&self) -> Result<()> {
        if self.format != PENDING_AUTH_FORMAT {
            return Err(Error::InvalidConfig(format!(
                "unsupported PendingAuth format '{}', expected '{PENDING_AUTH_FORMAT}'",
                self.format
            )));
        }
        if self.state.trim().is_empty() || self.state.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(Error::InvalidConfig(
                "PendingAuth state must be non-empty without ASCII control characters".into(),
            ));
        }
        if self.redirect_url.trim().is_empty()
            || self.redirect_url.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(Error::InvalidConfig(
                "PendingAuth redirect_url must be non-empty without ASCII control characters"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for PendingAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_psu = self.psu_id_hash.as_ref().map(|_| "****");
        let sanitized_redirect = sanitize_url_for_debug(&self.redirect_url);
        f.debug_struct("PendingAuth")
            .field("format", &self.format)
            .field("state", &"****")
            .field("authorization_id", &self.authorization_id)
            .field("aspsp", &self.aspsp)
            .field("psu_type", &self.psu_type)
            .field("redirect_url", &sanitized_redirect)
            .field("requested_valid_until", &self.requested_valid_until)
            .field("psu_id_hash", &redacted_psu)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Generate a fresh 128-bit cryptographically random CSRF `state` token encoded as 32
/// lowercase hexadecimal characters.
#[must_use]
pub fn generate_csrf_state() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(32);
    for byte in bytes {
        let hi = HEX_LOWER[(byte >> 4) as usize];
        let lo = HEX_LOWER[(byte & 0x0F) as usize];
        hex.push(hi as char);
        hex.push(lo as char);
    }
    hex
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Verified outcome of an Enable Banking OAuth 2.0 redirect callback.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthCallbackOutcome {
    /// PSU authorized the consent; exchange `code` via `POST /sessions`.
    Authorized {
        /// Single-use OAuth authorization code.
        code: AuthCode,
    },
    /// PSU or ASPSP declined or failed the authorization redirect.
    Denied {
        /// OAuth `error` code (e.g., `"access_denied"`).
        error: String,
        /// Optional human-readable `error_description` from the redirect.
        description: Option<String>,
    },
}

impl AuthCallbackOutcome {
    /// Return `true` when the redirect indicates the user explicitly declined consent
    /// (`error=access_denied`).
    #[must_use]
    pub fn is_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Denied { error, .. } if error.eq_ignore_ascii_case("access_denied")
        )
    }
}

/// Parse and verify an Enable Banking OAuth 2.0 redirect callback against `expected_state`.
///
/// Accepts:
/// - Full callback URLs with query parameters (`https://app.example/cb?code=...&state=...`)
/// - Full callback URLs with `#fragment` parameters when the query string is empty
/// - Bare query strings (`?code=...&state=...` or `code=...&state=...`)
/// - Surrounding whitespace or pasted newlines
///
/// Enforces duplicate-parameter rejection for `code`, `state`, and `error` (parameter
/// pollution guard) and constant-time CSRF `state` verification.
///
/// # Errors
/// - [`Error::InvalidConfig`] if `expected_state` is empty or contains ASCII control bytes.
/// - [`Error::CallbackStateMismatch`] if the callback's `state` does not match `expected_state`.
/// - [`Error::CallbackInvalid`] if the input is malformed, contains duplicate `code`/`state`/`error`
///   parameters, omits `state`, or contains neither `code` nor `error`.
///
/// # Examples
/// ```
/// use rs_enablebanking::{AuthCallbackOutcome, parse_auth_callback};
///
/// let denied = parse_auth_callback(
///     "https://app.example.test/cb?error=access_denied&state=csrf123",
///     "csrf123",
/// )?;
/// assert!(denied.is_access_denied());
/// # Ok::<(), rs_enablebanking::Error>(())
/// ```
pub fn parse_auth_callback(
    raw_callback: &str,
    expected_state: &str,
) -> Result<AuthCallbackOutcome> {
    if expected_state.trim().is_empty() || expected_state.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(Error::InvalidConfig(
            "expected CSRF state must be non-empty without ASCII control characters".into(),
        ));
    }

    let trimmed = raw_callback.trim();
    if trimmed.is_empty() {
        return Err(Error::CallbackInvalid(
            "authorization callback input is empty".into(),
        ));
    }

    let raw_query = extract_callback_params(trimmed)?;

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut error: Option<String> = None;
    let mut error_description: Option<String> = None;

    for (key, value) in url::form_urlencoded::parse(raw_query.as_bytes()) {
        match key.as_ref() {
            "code" => {
                if code.is_some() {
                    return Err(Error::CallbackInvalid(
                        "duplicate 'code' parameter in callback".into(),
                    ));
                }
                code = Some(value.into_owned());
            }
            "state" => {
                if state.is_some() {
                    return Err(Error::CallbackInvalid(
                        "duplicate 'state' parameter in callback".into(),
                    ));
                }
                state = Some(value.into_owned());
            }
            "error" => {
                if error.is_some() {
                    return Err(Error::CallbackInvalid(
                        "duplicate 'error' parameter in callback".into(),
                    ));
                }
                error = Some(value.into_owned());
            }
            "error_description" if error_description.is_none() => {
                error_description = Some(value.into_owned());
            }
            _ => {}
        }
    }

    let Some(received_state) = state else {
        return Err(Error::CallbackInvalid(
            "missing 'state' parameter in callback".into(),
        ));
    };

    if !ct_eq(received_state.as_bytes(), expected_state.as_bytes()) {
        return Err(Error::CallbackStateMismatch);
    }

    if let Some(raw_error) = error {
        let cleaned_error = raw_error.trim().to_owned();
        if cleaned_error.is_empty() {
            return Err(Error::CallbackInvalid(
                "empty 'error' parameter in callback".into(),
            ));
        }
        let description = error_description
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty());
        return Ok(AuthCallbackOutcome::Denied {
            error: cleaned_error,
            description,
        });
    }

    if let Some(raw_code) = code {
        let auth_code =
            AuthCode::new(raw_code).map_err(|e| Error::CallbackInvalid(e.to_string()))?;
        return Ok(AuthCallbackOutcome::Authorized { code: auth_code });
    }

    Err(Error::CallbackInvalid(
        "callback contains neither 'code' nor 'error' parameter".into(),
    ))
}

fn extract_callback_params(trimmed: &str) -> Result<String> {
    if let Ok(parsed) = Url::parse(trimmed) {
        if let Some(query) = parsed.query()
            && !query.is_empty()
        {
            return Ok(query.to_owned());
        }
        if let Some(fragment) = parsed.fragment()
            && !fragment.is_empty()
        {
            let cleaned = fragment.strip_prefix('?').unwrap_or(fragment);
            if !cleaned.is_empty() {
                return Ok(cleaned.to_owned());
            }
        }
        return Err(Error::CallbackInvalid(
            "callback URL contains neither query nor fragment parameters".into(),
        ));
    }

    let bare = trimmed
        .strip_prefix('?')
        .or_else(|| trimmed.strip_prefix('#'))
        .unwrap_or(trimmed);

    if bare.is_empty() || !bare.contains('=') {
        return Err(Error::CallbackInvalid(
            "callback input is neither a valid URL nor a query string".into(),
        ));
    }

    Ok(bare.to_owned())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    let mut diff: u8 = 0;
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ba ^ bb;
    }
    len_diff == 0 && diff == 0
}
