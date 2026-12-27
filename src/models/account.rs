//! Account identification and account detail models (`POST /sessions`,
//! `GET /accounts/{uid}/details`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::models::{FinancialInstitutionIdentification, PostalAddress};
use crate::types::{AccountUid, Amount, Currency, Iban, IdentificationHash};
use crate::wire::{define_wire_enum, null_as_default, opt_empty_str_as_none};

define_wire_enum! {
    /// ISO 20022 identification scheme name (all 25 Enable Banking documented values plus
    /// lossless [`SchemeName::Unknown`]).
    pub enum SchemeName {
        /// Alien registration number (`ARNU`).
        Arnu => "ARNU",
        /// Bank party identification (`BANK`).
        Bank => "BANK",
        /// Basic Bank Account Number (`BBAN`).
        Bban => "BBAN",
        /// Swedish Bankgiro number (`BGNR`).
        Bgnr => "BGNR",
        /// Business Identifier Code (`BIC`).
        Bic => "BIC",
        /// Business identification (`BOID`).
        Boid => "BOID",
        /// Passport number (`CCPT`).
        Ccpt => "CCPT",
        /// Clearing house identifier (`CHID`).
        Chid => "CHID",
        /// Company identification number (`CINC`).
        Cinc => "CINC",
        /// Country identification code (`COID`).
        Coid => "COID",
        /// Card Primary Account Number (`CPAN`).
        Cpan => "CPAN",
        /// Customer number (`CUST`).
        Cust => "CUST",
        /// Driver's license number (`DRLC`).
        Drlc => "DRLC",
        /// Data Universal Numbering System (`DUNS`).
        Duns => "DUNS",
        /// Employer identification number (`EMPL`).
        Empl => "EMPL",
        /// GS1 Global Location Number (`GS1G`).
        Gs1g => "GS1G",
        /// International Bank Account Number (`IBAN`).
        Iban => "IBAN",
        /// National identity number (`NIDN`).
        Nidn => "NIDN",
        /// OAuth / proprietary external identifier (`OAUT`).
        Oaut => "OAUT",
        /// Other identification scheme (`OTHR`).
        Othr => "OTHR",
        /// Swedish Plusgiro number (`PGNR`).
        Pgnr => "PGNR",
        /// Social security number (`SOSE`).
        Sose => "SOSE",
        /// SIREN company number (`SREN`).
        Sren => "SREN",
        /// SIRET establishment number (`SRET`).
        Sret => "SRET",
        /// Tax identification number (`TXID`).
        Txid => "TXID",
    }
}

define_wire_enum! {
    /// ISO 20022 cash account type.
    pub enum CashAccountType {
        /// Current / checking account (`CACC`).
        Cacc => "CACC",
        /// Payment card account (`CARD`).
        Card => "CARD",
        /// Cash payment account (`CASH`).
        Cash => "CASH",
        /// Loan account (`LOAN`).
        Loan => "LOAN",
        /// Other account type (`OTHR`).
        Othr => "OTHR",
        /// Savings account (`SVGS`).
        Svgs => "SVGS",
    }
}

define_wire_enum! {
    /// Account usage classification (`ORGA` business vs. `PRIV` private).
    pub enum Usage {
        /// Organizational / business account (`ORGA`).
        Orga => "ORGA",
        /// Private / personal account (`PRIV`).
        Priv => "PRIV",
    }
}

/// Generic ISO 20022 account or party identifier (BBAN, CPAN, masked PAN, etc.).
///
/// Redacts `identification` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GenericIdentification {
    /// Raw account or party identifier value.
    pub identification: String,
    /// Optional identification scheme code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme_name: Option<SchemeName>,
    /// Optional issuer name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

impl GenericIdentification {
    /// Construct a [`GenericIdentification`] from an identifier string and optional scheme.
    #[must_use]
    pub fn new(
        identification: impl Into<String>,
        scheme_name: Option<SchemeName>,
        issuer: Option<String>,
    ) -> Self {
        Self {
            identification: identification.into(),
            scheme_name,
            issuer,
        }
    }
}

impl fmt::Debug for GenericIdentification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericIdentification")
            .field("identification", &"****")
            .field("scheme_name", &self.scheme_name)
            .field("issuer", &self.issuer)
            .finish()
    }
}

/// Primary account identification (`iban` and/or `other`).
///
/// Redacts account numbers in [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccountIdentification {
    /// Normalized IBAN, when available.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub iban: Option<Iban>,
    /// Alternative account identifier (e.g., BBAN, CPAN, masked card number).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<GenericIdentification>,
}

impl AccountIdentification {
    /// Construct an [`AccountIdentification`] from an [`Iban`].
    #[must_use]
    pub fn from_iban(iban: Iban) -> Self {
        Self {
            iban: Some(iban),
            other: None,
        }
    }

    /// Construct an [`AccountIdentification`] from a [`GenericIdentification`].
    #[must_use]
    pub fn from_other(other: GenericIdentification) -> Self {
        Self {
            iban: None,
            other: Some(other),
        }
    }
}

impl fmt::Debug for AccountIdentification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountIdentification")
            .field("iban", &self.iban)
            .field("other", &self.other)
            .finish()
    }
}

/// Full Enable Banking account resource returned by `POST /sessions` and
/// `GET /accounts/{uid}/details`.
///
/// Note: Enable Banking documents that some fields returned by `POST /sessions` are only
/// provided once and are not repeated by `GET /sessions/{id}`. Persist the returned
/// [`AccountResource`] list inside [`crate::SessionRecord`].
///
/// Redacts PII fields (`name`, `details`, `account_id`, `all_account_ids`, `credit_limit`,
/// `postal_address`, `identification_hash`, `identification_hashes`) in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccountResource {
    /// Session-scoped account UUID required for `/accounts/{uid}/...` calls.
    ///
    /// May be `None` when an account is closed or blocked at the ASPSP.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub uid: Option<AccountUid>,
    /// Primary account identification (`iban` or `other`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountIdentification>,
    /// Additional account identifiers (IBAN, BBAN, CPAN, etc.).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub all_account_ids: Vec<GenericIdentification>,
    /// Financial institution servicing this account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_servicer: Option<FinancialInstitutionIdentification>,
    /// Account holder or account display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional human-readable account description/nickname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Private (`PRIV`) vs. business (`ORGA`) usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// Account type (`CACC`, `CARD`, `SVGS`, `LOAN`, `CASH`, `OTHR`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cash_account_type: Option<CashAccountType>,
    /// ASPSP-specific product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// ISO 4217 currency code (including [`Currency::XXX`] for multi-currency/unknown).
    pub currency: Currency,
    /// Optional PSU status string at the ASPSP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psu_status: Option<String>,
    /// Optional credit limit (explicitly separated from account balance figures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_limit: Option<Amount>,
    /// Optional legal-age indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_age: Option<bool>,
    /// Optional account holder postal address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_address: Option<PostalAddress>,
    /// Primary cross-session stable identification hash.
    pub identification_hash: IdentificationHash,
    /// All cross-session stable identification hashes derived for this account.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub identification_hashes: Vec<IdentificationHash>,
}

impl fmt::Debug for AccountResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountResource")
            .field("uid", &self.uid)
            .field("account_id", &self.account_id)
            .field("all_account_ids_count", &self.all_account_ids.len())
            .field("account_servicer", &self.account_servicer)
            .field("name", &self.name.as_ref().map(|_| "****"))
            .field("details", &self.details.as_ref().map(|_| "****"))
            .field("usage", &self.usage)
            .field("cash_account_type", &self.cash_account_type)
            .field("product", &self.product)
            .field("currency", &self.currency)
            .field("has_credit_limit", &self.credit_limit.is_some())
            .field("identification_hash", &self.identification_hash)
            .field(
                "identification_hashes_count",
                &self.identification_hashes.len(),
            )
            .finish()
    }
}
