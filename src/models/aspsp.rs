//! ASPSP discovery models (`GET /aspsps`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::models::application::Service;
use crate::types::{AspspRef, CountryCode};
use crate::wire::{define_wire_enum, null_as_default};

define_wire_enum! {
    /// Payment Services User (PSU) account category supported by an ASPSP.
    pub enum PsuType {
        /// Personal / retail banking account.
        Personal => "personal",
        /// Business / corporate banking account.
        Business => "business",
    }
}

define_wire_enum! {
    /// PSD2 Strong Customer Authentication (SCA) interaction approach.
    pub enum AuthenticationApproach {
        /// Browser redirect to the ASPSP's authorization portal.
        Redirect => "REDIRECT",
        /// Out-of-band / decoupled approval in the user's banking app.
        Decoupled => "DECOUPLED",
        /// Embedded credential flow within Enable Banking's authorization UI.
        Embedded => "EMBEDDED",
    }
}

/// Optional credential field required before starting an ASPSP authentication method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Credential {
    /// Machine-readable credential key submitted in `POST /auth` `credentials`.
    pub name: String,
    /// User-facing label for the credential field.
    pub title: String,
    /// Whether this credential must be supplied.
    #[serde(default, deserialize_with = "null_as_default")]
    pub required: bool,
    /// Optional explanatory description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional regular expression or input format template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

/// Authentication method supported by an ASPSP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuthMethod {
    /// Machine-readable method name supplied in `POST /auth` `auth_method`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional human-readable method title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// PSU type (`personal` or `business`) to which this method applies.
    pub psu_type: PsuType,
    /// Pre-authentication credentials accepted by this method.
    #[serde(default, deserialize_with = "null_as_default")]
    pub credentials: Vec<Credential>,
    /// SCA interaction approach (`REDIRECT`, `DECOUPLED`, `EMBEDDED`).
    pub approach: AuthenticationApproach,
    /// Whether this method is hidden from standard UI selectors.
    #[serde(default, deserialize_with = "null_as_default")]
    pub hidden_method: bool,
}

/// Banking group branding metadata attached to an ASPSP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AspspGroup {
    /// Group display name.
    pub name: String,
    /// Optional group logo URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
}

/// Sandbox test user credentials advertised by an ASPSP in sandbox environments.
///
/// Redacts credential values in [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SandboxUser {
    /// Sandbox test username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Sandbox test password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Sandbox test one-time passcode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
}

impl fmt::Debug for SandboxUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxUser")
            .field("has_username", &self.username.is_some())
            .field("has_password", &self.password.is_some())
            .field("has_otp", &self.otp.is_some())
            .finish()
    }
}

/// Sandbox metadata returned on `AspspData` for sandbox-capable ASPSPs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SandboxInfo {
    /// Pre-configured sandbox test users.
    #[serde(default, deserialize_with = "null_as_default")]
    pub users: Vec<SandboxUser>,
}

/// ASPSP capability descriptor returned by `GET /aspsps`.
///
/// Enable Banking identifies ASPSPs uniquely by `(name, country)` via [`Self::aspsp_ref`] —
/// `bic` is informational and not guaranteed unique across brands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AspspData {
    /// Exact ASPSP display name.
    pub name: String,
    /// Two-letter ISO 3166-1 alpha-2 country code.
    pub country: CountryCode,
    /// Optional ASPSP logo URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    /// Supported PSU types (`personal`, `business`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub psu_types: Vec<PsuType>,
    /// Supported SCA authentication methods.
    #[serde(default, deserialize_with = "null_as_default")]
    pub auth_methods: Vec<AuthMethod>,
    /// Maximum allowed consent validity in seconds (typically 90–180 days).
    #[serde(default, deserialize_with = "null_as_default")]
    pub maximum_consent_validity: i64,
    /// Whether this ASPSP integration is currently marked beta.
    #[serde(default, deserialize_with = "null_as_default")]
    pub beta: bool,
    /// Optional informational BIC (not a unique identifier).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bic: Option<String>,
    /// `Psu-*` HTTP header names required whenever online-mode PSU headers are sent.
    #[serde(default, deserialize_with = "null_as_default")]
    pub required_psu_headers: Vec<String>,
    /// Optional banking group metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<AspspGroup>,
    /// Optional sandbox credentials metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxInfo>,
}

impl AspspData {
    /// Build the canonical [`AspspRef`] `(name, country)` identity for this ASPSP.
    #[must_use]
    pub fn aspsp_ref(&self) -> AspspRef {
        AspspRef {
            name: self.name.clone(),
            country: self.country.clone(),
        }
    }

    /// Return `true` if this ASPSP advertises support for `psu_type`.
    #[must_use]
    pub fn supports_psu_type(&self, psu_type: &PsuType) -> bool {
        self.psu_types.iter().any(|supported| supported == psu_type)
    }
}

/// Wire envelope returned by `GET /aspsps`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct GetAspspsResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) aspsps: Vec<AspspData>,
}

/// Query filter for `GET /aspsps`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AspspsFilter {
    /// Filter by ISO 3166-1 alpha-2 country code.
    pub country: Option<CountryCode>,
    /// Filter by PSU type (`personal` or `business`).
    pub psu_type: Option<PsuType>,
    /// Filter by PSD2 service (`AIS` or `PIS`).
    pub service: Option<Service>,
    /// Optional payment type filter string.
    pub payment_type: Option<String>,
}

impl AspspsFilter {
    /// Create an empty filter returning all ASPSPs available to the application.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filter by country code.
    #[must_use]
    pub fn country(mut self, country: CountryCode) -> Self {
        self.country = Some(country);
        self
    }

    /// Filter by PSU type.
    #[must_use]
    pub fn psu_type(mut self, psu_type: PsuType) -> Self {
        self.psu_type = Some(psu_type);
        self
    }

    /// Filter by PSD2 service.
    #[must_use]
    pub fn service(mut self, service: Service) -> Self {
        self.service = Some(service);
        self
    }

    /// Filter by payment type code.
    #[must_use]
    pub fn payment_type(mut self, payment_type: impl Into<String>) -> Self {
        self.payment_type = Some(payment_type.into());
        self
    }

    /// Encode set filter fields as ordered query `(key, value)` pairs.
    #[must_use]
    pub(crate) fn to_query_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(country) = &self.country {
            pairs.push(("country", country.as_str().to_owned()));
        }
        if let Some(psu_type) = &self.psu_type {
            pairs.push(("psu_type", psu_type.as_str().to_owned()));
        }
        if let Some(service) = &self.service {
            pairs.push(("service", service.as_str().to_owned()));
        }
        if let Some(payment_type) = &self.payment_type
            && !payment_type.trim().is_empty()
        {
            pairs.push(("payment_type", payment_type.trim().to_owned()));
        }
        pairs
    }
}
