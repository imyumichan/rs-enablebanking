//! Compile-time distinct identity newtypes and validated financial domain primitives.
//!
//! Separating [`AccountUid`] from [`IdentificationHash`], and [`EntryReference`] from
//! [`TransactionHandle`], eliminates accidental identifier swaps at compile time.
//! PII-bearing types ([`IdentificationHash`], [`EntryReference`], [`TransactionHandle`],
//! [`Iban`], and [`Amount`]) redact sensitive values in [`fmt::Debug`].

use std::fmt;
use std::str::FromStr;

use jiff::civil::Date;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

fn contains_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn parse_canonical_uuid(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return Err(Error::InvalidConfig(format!(
            "{label} must be a 36-character hyphenated UUID, got length {}",
            bytes.len()
        )));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash_pos {
            if b != b'-' {
                return Err(Error::InvalidConfig(format!(
                    "{label} must be a canonical hyphenated UUID"
                )));
            }
        } else if !b.is_ascii_hexdigit() {
            return Err(Error::InvalidConfig(format!(
                "{label} must contain only hexadecimal digits and hyphens"
            )));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn parse_non_empty_trimmed(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidConfig(format!("{label} must not be empty")));
    }
    if contains_ascii_control(trimmed) {
        return Err(Error::InvalidConfig(format!(
            "{label} must not contain ASCII control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validated Enable Banking Application ID (`kid` UUID).
///
/// Trims surrounding whitespace and normalizes to a canonical lowercase 36-character
/// hyphenated UUID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ApplicationId(String);

impl ApplicationId {
    /// Construct and validate an [`ApplicationId`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        parse_canonical_uuid(value.as_ref(), "application ID").map(Self)
    }

    /// Borrow the canonical lowercase UUID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ApplicationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ApplicationId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for ApplicationId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<ApplicationId> for String {
    fn from(value: ApplicationId) -> Self {
        value.0
    }
}

/// Enable Banking `authorization_id` returned by `POST /auth`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AuthorizationId(String);

impl AuthorizationId {
    /// Construct and validate a non-empty [`AuthorizationId`], trimming surrounding whitespace.
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        parse_non_empty_trimmed(value.as_ref(), "authorization ID").map(Self)
    }

    /// Borrow the authorization identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AuthorizationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AuthorizationId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for AuthorizationId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<AuthorizationId> for String {
    fn from(value: AuthorizationId) -> Self {
        value.0
    }
}

/// Session-scoped Enable Banking account UUID required by `/accounts/{uid}/...` endpoints.
///
/// Intentionally distinct from [`IdentificationHash`] at compile time: `AccountUid` is
/// regenerated upon consent renewal and is only valid within a single session, whereas
/// [`IdentificationHash`] persists across renewals for account reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AccountUid(String);

impl AccountUid {
    /// Construct and validate an [`AccountUid`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        parse_canonical_uuid(value.as_ref(), "account UID").map(Self)
    }

    /// Borrow the canonical lowercase UUID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AccountUid {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for AccountUid {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<AccountUid> for String {
    fn from(value: AccountUid) -> Self {
        value.0
    }
}

/// Cross-session stable account identification hash (`AccountResource.identification_hash`).
///
/// Redacts its value in [`fmt::Debug`]. Intentionally distinct from [`AccountUid`].
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IdentificationHash(String);

impl IdentificationHash {
    /// Construct and validate a non-empty [`IdentificationHash`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        parse_non_empty_trimmed(value.as_ref(), "identification hash").map(Self)
    }

    /// Borrow the raw identification hash string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for IdentificationHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentificationHash(****)")
    }
}

impl FromStr for IdentificationHash {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for IdentificationHash {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<IdentificationHash> for String {
    fn from(value: IdentificationHash) -> Self {
        value.0
    }
}

/// Account-scoped transaction reference (`Transaction.entry_reference`).
///
/// Redacts its value in [`fmt::Debug`]. Empty or whitespace-only wire values normalize to
/// `None` when deserialized via [`crate::wire::opt_empty_str_as_none`].
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EntryReference(String);

impl EntryReference {
    /// Construct and validate a non-empty [`EntryReference`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        parse_non_empty_trimmed(value.as_ref(), "entry reference").map(Self)
    }

    /// Borrow the underlying entry reference string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EntryReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EntryReference(****)")
    }
}

impl FromStr for EntryReference {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for EntryReference {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<EntryReference> for String {
    fn from(value: EntryReference) -> Self {
        value.0
    }
}

/// Ephemeral, mutable handle strictly for `GET /accounts/{uid}/transactions/{transaction_id}`.
///
/// Intentionally distinct from [`EntryReference`] and not suitable as a persistent
/// deduplication key across fetches. Redacts its value in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TransactionHandle(String);

impl TransactionHandle {
    /// Construct and validate a non-empty [`TransactionHandle`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        parse_non_empty_trimmed(value.as_ref(), "transaction handle").map(Self)
    }

    /// Borrow the underlying transaction handle string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TransactionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransactionHandle(****)")
    }
}

impl FromStr for TransactionHandle {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for TransactionHandle {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<TransactionHandle> for String {
    fn from(value: TransactionHandle) -> Self {
        value.0
    }
}

/// ISO 4217 3-letter ASCII uppercase currency code.
///
/// Explicitly supports [`Currency::XXX`] for unknown or multi-currency accounts reported
/// by Enable Banking.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Currency(String);

impl Currency {
    /// ISO 4217 code indicating unknown or multi-currency accounts.
    pub const XXX: &'static str = "XXX";

    /// Construct and validate a 3-letter ASCII currency code (normalized to uppercase).
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let normalized = value.as_ref().trim().to_ascii_uppercase();
        if normalized.len() != 3 || !normalized.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(Error::InvalidConfig(format!(
                "currency must be 3 ASCII letters, got length {}",
                normalized.len()
            )));
        }
        Ok(Self(normalized))
    }

    /// Construct [`Currency`] representing [`Self::XXX`].
    #[must_use]
    pub fn xxx() -> Self {
        Self(Self::XXX.to_owned())
    }

    /// Borrow the 3-letter uppercase currency code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return `true` if this currency is [`Self::XXX`] (unknown or multi-currency).
    #[must_use]
    pub fn is_unknown_or_multi(&self) -> bool {
        self.0 == Self::XXX
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Currency {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for Currency {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<Currency> for String {
    fn from(value: Currency) -> Self {
        value.0
    }
}

/// Exact monetary figure serialized with a string decimal representation (never `f64`).
///
/// Redacts the numeric amount in [`fmt::Debug`] so balances and transaction values do not
/// leak into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Amount {
    /// Exact decimal monetary figure.
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    /// ISO 4217 currency code (including [`Currency::XXX`]).
    pub currency: Currency,
}

impl Amount {
    /// Construct an [`Amount`] from an exact [`Decimal`] and [`Currency`].
    #[must_use]
    pub fn new(amount: Decimal, currency: Currency) -> Self {
        Self { amount, currency }
    }
}

impl fmt::Debug for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Amount")
            .field("amount", &"****")
            .field("currency", &self.currency)
            .finish()
    }
}

/// Two-letter ASCII uppercase ISO 3166-1 alpha-2 country code.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CountryCode(String);

impl CountryCode {
    /// Construct and validate a 2-letter ASCII country code (normalized to uppercase).
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let normalized = value.as_ref().trim().to_ascii_uppercase();
        if normalized.len() != 2 || !normalized.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(Error::InvalidConfig(format!(
                "country code must be 2 ASCII letters, got length {}",
                normalized.len()
            )));
        }
        Ok(Self(normalized))
    }

    /// Borrow the 2-letter uppercase country code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CountryCode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for CountryCode {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<CountryCode> for String {
    fn from(value: CountryCode) -> Self {
        value.0
    }
}

/// Canonical Enable Banking ASPSP identity: `(name, country)`.
///
/// Enable Banking does not assign static ASPSP UUIDs and BIC codes are not unique across
/// brands or subsidiaries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AspspRef {
    /// Exact ASPSP display name as returned by `GET /aspsps`.
    pub name: String,
    /// Two-letter ISO 3166-1 alpha-2 country code.
    pub country: CountryCode,
}

impl AspspRef {
    /// Construct a validated [`AspspRef`], rejecting empty names or ASCII control characters.
    pub fn new(name: impl Into<String>, country: CountryCode) -> Result<Self> {
        let name = parse_non_empty_trimmed(&name.into(), "ASPSP name")?;
        Ok(Self { name, country })
    }
}

/// Normalized International Bank Account Number (IBAN).
///
/// Strips ASCII whitespace, normalizes letters to ASCII uppercase, and redacts its value
/// in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Iban(String);

impl Iban {
    /// Construct and validate an [`Iban`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let normalized: String = value
            .as_ref()
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();

        if !(15..=34).contains(&normalized.len()) {
            return Err(Error::InvalidConfig(format!(
                "IBAN length must be between 15 and 34 characters, got {}",
                normalized.len()
            )));
        }

        let bytes = normalized.as_bytes();
        let valid_prefix = bytes[0].is_ascii_uppercase()
            && bytes[1].is_ascii_uppercase()
            && bytes[2].is_ascii_digit()
            && bytes[3].is_ascii_digit();
        let valid_body = bytes[4..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());

        if !valid_prefix || !valid_body {
            return Err(Error::InvalidConfig(
                "IBAN must start with 2 letters, 2 digits, followed by ASCII alphanumerics".into(),
            ));
        }

        Ok(Self(normalized))
    }

    /// Borrow the normalized uppercase IBAN string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Iban {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Iban(****)")
    }
}

impl FromStr for Iban {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for Iban {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<Iban> for String {
    fn from(value: Iban) -> Self {
        value.0
    }
}

/// Type-safe inclusive UTC civil date window for `GET /accounts/{uid}/transactions`.
///
/// By disallowing `to` without `from`, `DateRange` makes Enable Banking's
/// `422 DATE_TO_WITHOUT_DATE_FROM` impossible to represent at compile time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DateRange {
    /// Do not send `date_from` or `date_to` (uses ASPSP default history window).
    #[default]
    All,
    /// Send `date_from` only (open upper bound).
    From(Date),
    /// Send both `date_from` and `date_to` with invariant `from <= to`.
    Between {
        /// Inclusive start date (`date_from`).
        from: Date,
        /// Inclusive end date (`date_to`).
        to: Date,
    },
}

impl DateRange {
    /// Construct a bounded [`DateRange::Between`], rejecting `from > to`.
    pub fn between(from: Date, to: Date) -> Result<Self> {
        if from > to {
            return Err(Error::InvalidConfig(format!(
                "date range start ({from}) must not be after end ({to})"
            )));
        }
        Ok(Self::Between { from, to })
    }

    /// Return the inclusive start date (`date_from`), if specified.
    #[must_use]
    pub fn from_date(&self) -> Option<Date> {
        match *self {
            Self::All => None,
            Self::From(from) | Self::Between { from, .. } => Some(from),
        }
    }

    /// Return the inclusive end date (`date_to`), if specified.
    #[must_use]
    pub fn to_date(&self) -> Option<Date> {
        match *self {
            Self::All | Self::From(_) => None,
            Self::Between { to, .. } => Some(to),
        }
    }
}
