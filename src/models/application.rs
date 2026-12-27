//! Application metadata models (`GET /application`).

use serde::{Deserialize, Serialize};

use crate::types::{ApplicationId, CountryCode};
use crate::wire::{define_wire_enum, null_as_default};

define_wire_enum! {
    /// Enable Banking application deployment environment.
    pub enum Environment {
        /// Production environment (restricted Linked-Accounts or commercial).
        Production => "PRODUCTION",
        /// Free sandbox environment (Mock ASPSP and bank sandboxes).
        Sandbox => "SANDBOX",
    }
}

define_wire_enum! {
    /// PSD2 service enabled for an Enable Banking application or ASPSP filter.
    pub enum Service {
        /// Account Information Services (read-only AIS).
        Ais => "AIS",
        /// Payment Initiation Services (PIS).
        Pis => "PIS",
    }
}

/// Registered Enable Banking application metadata returned by `GET /application`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApplicationInfo {
    /// Registered application display name.
    pub name: String,
    /// Optional application description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Application identifier (`kid` UUID used in RS256 JWT headers).
    pub kid: ApplicationId,
    /// Application environment (`SANDBOX` or `PRODUCTION`).
    pub environment: Environment,
    /// Whitelisted OAuth redirect URLs registered in the Enable Banking Control Panel.
    #[serde(default, deserialize_with = "null_as_default")]
    pub redirect_urls: Vec<String>,
    /// Whether the application is currently active.
    #[serde(default, deserialize_with = "null_as_default")]
    pub active: bool,
    /// Countries enabled for this application.
    #[serde(default, deserialize_with = "null_as_default")]
    pub countries: Vec<CountryCode>,
    /// Services enabled for this application (`AIS`, `PIS`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub services: Vec<Service>,
}
