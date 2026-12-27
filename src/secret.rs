//! Zeroized, redacted secret wrappers for Enable Banking tokens, authorization codes,
//! and session identifiers.
//!
//! All types in this module enforce memory wiping via [`zeroize::Zeroizing`] and redact
//! their values in both [`fmt::Debug`] and [`fmt::Display`]. [`BearerToken`] and
//! [`AuthCode`] intentionally do **not** implement [`serde::Serialize`] so short-lived
//! credentials cannot be accidentally persisted into JSON state files.

use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

fn contains_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Short-lived RS256 Bearer JWT supplied by a token provider for Enable Banking requests.
///
/// `BearerToken` is wiped from memory on drop, redacts its value in [`fmt::Debug`] and
/// [`fmt::Display`], and intentionally does **not** implement [`serde::Serialize`].
#[derive(Clone, PartialEq, Eq)]
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    /// Construct a validated [`BearerToken`].
    ///
    /// Rejects empty/whitespace-only strings, ASCII control characters (`< 0x20` or `0x7F`),
    /// and accidental leading `"Bearer "` prefixes (case-insensitive) to prevent double-prefix
    /// authorization header bugs.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let raw = Zeroizing::new(value.into());
        if raw.trim().is_empty() {
            return Err(Error::InvalidConfig(
                "bearer token must not be empty".into(),
            ));
        }
        if contains_ascii_control(&raw) {
            return Err(Error::InvalidConfig(
                "bearer token must not contain ASCII control characters".into(),
            ));
        }
        if raw
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        {
            return Err(Error::InvalidConfig(
                "bearer token must not include a leading 'Bearer ' prefix".into(),
            ));
        }
        Ok(Self(raw))
    }

    /// Expose the raw JWT string slice for setting the `Authorization` header.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken(****)")
    }
}

impl fmt::Display for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("****")
    }
}

/// Single-use OAuth 2.0 authorization `code` returned by Enable Banking's redirect callback.
///
/// `AuthCode` is wiped from memory on drop, redacts its value in [`fmt::Debug`] and
/// [`fmt::Display`], and intentionally does **not** implement [`serde::Serialize`].
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCode(Zeroizing<String>);

impl AuthCode {
    /// Construct a validated [`AuthCode`], trimming surrounding whitespace.
    ///
    /// Rejects empty strings and ASCII control characters (`< 0x20` or `0x7F`).
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let raw = Zeroizing::new(value.into());
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidConfig(
                "authorization code must not be empty".into(),
            ));
        }
        if contains_ascii_control(trimmed) {
            return Err(Error::InvalidConfig(
                "authorization code must not contain ASCII control characters".into(),
            ));
        }
        let cleaned = Zeroizing::new(trimmed.to_owned());
        Ok(Self(cleaned))
    }

    /// Expose the raw authorization code for the `POST /sessions` exchange.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for AuthCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthCode(****)")
    }
}

impl fmt::Display for AuthCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("****")
    }
}

/// Enable Banking `session_id` identifying an authorized AIS consent session.
///
/// `SessionId` is wiped from memory on drop and redacts its value in [`fmt::Debug`] and
/// [`fmt::Display`]. Unlike [`BearerToken`] and [`AuthCode`], `SessionId` implements
/// [`Serialize`] and [`Deserialize`] so host applications can persist session records
/// across restarts.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct SessionId(Zeroizing<String>);

impl SessionId {
    /// Construct a validated [`SessionId`], trimming surrounding whitespace.
    ///
    /// Rejects empty strings and ASCII control characters (`< 0x20` or `0x7F`).
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let raw = Zeroizing::new(value.into());
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidConfig("session ID must not be empty".into()));
        }
        if contains_ascii_control(trimmed) {
            return Err(Error::InvalidConfig(
                "session ID must not contain ASCII control characters".into(),
            ));
        }
        let cleaned = Zeroizing::new(trimmed.to_owned());
        Ok(Self(cleaned))
    }

    /// Borrow the underlying session identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Hash for SessionId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl Serialize for SessionId {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl TryFrom<String> for SessionId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(****)")
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("****")
    }
}
