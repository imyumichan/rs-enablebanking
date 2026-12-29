//! Enable Banking AIS wire models and common ISO 20022 structures.
//!
//! All public wire and query structs/enums (excluding opaque builders such as
//! [`session::StartAuthRequestBuilder`]) are marked `#[non_exhaustive]` so additive Enable
//! Banking OpenAPI schema updates remain semver-compatible. Every wire enum also preserves
//! unrecognized values losslessly in `Unknown(String)` — callers matching on wire enums
//! should always handle `Unknown(raw)` or include a wildcard `_ => ...` arm. PII-bearing
//! structures redact personal details (names, addresses, contact details, IBANs, amounts,
//! remittance text) in [`fmt::Debug`].

pub mod account;
pub mod application;
pub mod aspsp;
pub mod balance;
pub mod session;
pub mod transaction;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::models::account::GenericIdentification;
use crate::wire::{define_wire_enum, null_as_default, opt_string_or_int};

define_wire_enum! {
    /// ISO 20022 / Enable Banking postal address type.
    pub enum AddressType {
        /// Business address (`Business` / `BIZZ`).
        Business => "Business" | "BIZZ",
        /// Correspondence address (`Correspondence` / `CORR`).
        Correspondence => "Correspondence" | "CORR",
        /// Delivery address (`DeliveryTo` / `DLVY`).
        DeliveryTo => "DeliveryTo" | "DLVY",
        /// Mail-to address (`MailTo` / `MLTO`).
        MailTo => "MailTo" | "MLTO",
        /// Post-office box (`POBox` / `PBOX`).
        POBox => "POBox" | "PBOX",
        /// General postal address (`Postal` / `ADDR`).
        Postal => "Postal" | "ADDR",
        /// Residential address (`Residential` / `HOME`).
        Residential => "Residential" | "HOME",
        /// Statement delivery address (`Statement` / `STMT`).
        Statement => "Statement" | "STMT",
    }
}

/// ISO 20022 postal address returned on accounts and transaction parties.
///
/// Preserves unstructured `address_line` entries (important for ASPSPs such as Polish BLIK
/// gateways where the real merchant name appears in `address_line`). Redacts all address
/// fields in [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PostalAddress {
    /// Optional address type classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_type: Option<AddressType>,
    /// Optional department within an organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    /// Optional sub-department within an organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_department: Option<String>,
    /// Street name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub street_name: Option<String>,
    /// Building or house number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub building_number: Option<String>,
    /// Postal code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_code: Option<String>,
    /// City or town name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub town_name: Option<String>,
    /// State, province, or region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_sub_division: Option<String>,
    /// Two-letter ISO 3166-1 alpha-2 country code (kept as raw string for wire resilience).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Free-form address lines (`null` deserializes as empty `Vec`).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub address_line: Vec<String>,
}

impl fmt::Debug for PostalAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostalAddress")
            .field("address_type", &self.address_type)
            .field("address_line_count", &self.address_line.len())
            .field("details", &"****")
            .finish()
    }
}

/// Optional party contact details. Redacted in [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ContactDetails {
    /// Email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_address: Option<String>,
    /// Phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,
}

impl fmt::Debug for ContactDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactDetails")
            .field("has_email", &self.email_address.is_some())
            .field("has_phone", &self.phone_number.is_some())
            .finish()
    }
}

/// Clearing system member identification for a financial institution.
///
/// Uses [`opt_string_or_int`] on `member_id` because Enable Banking's official examples
/// emit integers (e.g., `20368`) while the OpenAPI table specifies `string`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClearingSystemMemberIdentification {
    /// Clearing system identifier (e.g., `DEBLZ`, `GBDSC`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearing_system_id: Option<String>,
    /// Member identifier within the clearing system (string or integer on wire).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_string_or_int"
    )]
    pub member_id: Option<String>,
}

/// Financial institution identification (account servicer or debtor/creditor agent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FinancialInstitutionIdentification {
    /// Business Identifier Code (BIC / SWIFT).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bic_fi: Option<String>,
    /// National clearing system member identification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearing_system_member_id: Option<ClearingSystemMemberIdentification>,
    /// Financial institution display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// ISO 20022 party identification (`debtor` or `creditor` on a transaction).
///
/// Redacts `name`, `postal_address`, identifiers, and `contact_details` in [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PartyIdentification {
    /// Party display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional postal address (including `address_line`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_address: Option<PostalAddress>,
    /// Optional organization-level identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation_id: Option<GenericIdentification>,
    /// Optional private individual identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_id: Option<GenericIdentification>,
    /// Optional contact details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_details: Option<ContactDetails>,
}

impl fmt::Debug for PartyIdentification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartyIdentification")
            .field("name", &self.name.as_ref().map(|_| "****"))
            .field("postal_address", &self.postal_address)
            .field("organisation_id", &self.organisation_id)
            .field("private_id", &self.private_id)
            .field("contact_details", &self.contact_details)
            .finish()
    }
}
