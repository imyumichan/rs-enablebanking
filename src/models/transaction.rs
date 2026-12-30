//! Transaction models (`GET /accounts/{uid}/transactions` and
//! `GET /accounts/{uid}/transactions/{transaction_id}`).

use std::fmt;

use jiff::civil::Date;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::models::account::{AccountIdentification, GenericIdentification};
use crate::models::{FinancialInstitutionIdentification, PartyIdentification};
use crate::types::{Amount, Currency, EntryReference, TransactionHandle};
use crate::wire::{
    define_wire_enum, null_as_default, one_or_many, opt_decimal_str_or_num, opt_empty_str_as_none,
    opt_flexible_date,
};

define_wire_enum! {
    /// Transaction direction indicator.
    ///
    /// Accepts both `"DBIT"` and Enable Banking's documented `"DRBT"` typo as [`Self::Debit`],
    /// preserving any other unrecognized value in [`Self::Unknown`].
    pub enum CreditDebitIndicator {
        /// Incoming credit (`CRDT`).
        Credit => "CRDT",
        /// Outgoing debit (`DBIT` or legacy alias `DRBT`).
        Debit => "DBIT" | "DRBT",
    }
}

define_wire_enum! {
    /// ISO 20022 transaction status (all 7 Enable Banking documented values plus
    /// lossless [`TransactionStatus::Unknown`]).
    pub enum TransactionStatus {
        /// Booked / settled transaction (`BOOK`).
        Book => "BOOK",
        /// Cancelled transaction (`CNCL`).
        Cncl => "CNCL",
        /// Hold / card authorization (`HOLD`).
        Hold => "HOLD",
        /// Other status (`OTHR`).
        Othr => "OTHR",
        /// Pending / unbooked transaction (`PDNG`).
        Pdng => "PDNG",
        /// Rejected transaction (`RJCT`).
        Rjct => "RJCT",
        /// Scheduled future transaction (`SCHD`).
        Schd => "SCHD",
    }
}

define_wire_enum! {
    /// Enable Banking transaction fetch strategy query parameter (`strategy`).
    pub enum TransactionsFetchStrategy {
        /// Standard strategy (`default`); fails with `422 WRONG_TRANSACTIONS_PERIOD` if the
        /// requested window exceeds the ASPSP's allowed period.
        Default => "default",
        /// Probes backward for the longest history the ASPSP allows (`longest`), ignoring
        /// `date_to` and consuming additional ASPSP calls.
        Longest => "longest",
    }
}

define_wire_enum! {
    /// Foreign-exchange rate type on a transaction.
    pub enum RateType {
        /// Agreed rate (`AGRD`).
        Agrd => "AGRD",
        /// Sale rate (`SALE`).
        Sale => "SALE",
        /// Spot rate (`SPOT`).
        Spot => "SPOT",
    }
}

define_wire_enum! {
    /// Structured payment reference number scheme.
    pub enum ReferenceNumberScheme {
        /// Belgian structured reference (`BERF`).
        Berf => "BERF",
        /// Finnish reference (`FIRF`).
        Firf => "FIRF",
        /// ISO 11649 RF Creditor Reference (`INTL`).
        Intl => "INTL",
        /// Norwegian KID reference (`NORF`).
        Norf => "NORF",
        /// SEPA Direct Debit mandate (`SDDM`).
        Sddm => "SDDM",
        /// Swedish Bankgiro/OCR reference (`SEBG`).
        Sebg => "SEBG",
    }
}

/// ISO 20022 bank transaction code descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BankTransactionCode {
    /// Human-readable description of the bank transaction code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Primary bank transaction code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Optional sub-code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_code: Option<String>,
}

/// Currency exchange details attached to a cross-currency transaction.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExchangeRate {
    /// Unit currency of the exchange rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_currency: Option<Currency>,
    /// Exact exchange rate factor.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_decimal_str_or_num"
    )]
    pub exchange_rate: Option<Decimal>,
    /// Rate type (`AGRD`, `SALE`, `SPOT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_type: Option<RateType>,
    /// Optional FX contract identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_identification: Option<String>,
    /// Original instructed amount in the foreign currency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructed_amount: Option<Amount>,
}

impl fmt::Debug for ExchangeRate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangeRate")
            .field("unit_currency", &self.unit_currency)
            .field("has_exchange_rate", &self.exchange_rate.is_some())
            .field("rate_type", &self.rate_type)
            .field(
                "has_contract_identification",
                &self.contract_identification.is_some(),
            )
            .field("instructed_amount", &self.instructed_amount)
            .finish()
    }
}

/// Single Enable Banking transaction record.
///
/// Preserves raw wire fields losslessly (including negative debit wire amounts, epoch
/// `1970-01-01` placeholder booking dates, and all ISO 20022 party/address fields).
/// Use the quirk-safe helpers [`Transaction::signed_amount`],
/// [`Transaction::has_sign_contradiction`], [`Transaction::effective_date`],
/// [`Transaction::counterparty`], and [`crate::fingerprint_transactions`] for normalized
/// financial processing.
///
/// Redacts amounts, counterparty PII, account IDs, reference numbers, remittance lines,
/// and notes in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Transaction {
    /// Account-scoped entry reference (`""` and whitespace normalize to `None`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub entry_reference: Option<EntryReference>,
    /// Optional 4-digit ISO 18245 merchant category code (MCC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant_category_code: Option<String>,
    /// Exact raw monetary amount as emitted on the wire (see [`Transaction::signed_amount`]).
    pub transaction_amount: Amount,
    /// Direction indicator (`CRDT` vs. `DBIT`/`DRBT`).
    pub credit_debit_indicator: CreditDebitIndicator,
    /// Transaction booking status (`BOOK`, `PDNG`, `HOLD`, etc.).
    pub status: TransactionStatus,
    /// Raw booking date (may be `1970-01-01` on certain ASPSPs; see [`Transaction::effective_date`]).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_flexible_date"
    )]
    pub booking_date: Option<Date>,
    /// Raw value date.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_flexible_date"
    )]
    pub value_date: Option<Date>,
    /// Raw transaction / execution date.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_flexible_date"
    )]
    pub transaction_date: Option<Date>,
    /// Optional running balance immediately following this transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance_after_transaction: Option<Amount>,
    /// Optional structured payment reference number.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub reference_number: Option<String>,
    /// Scheme describing `reference_number`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_number_schema: Option<ReferenceNumberScheme>,
    /// Debtor party details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debtor: Option<PartyIdentification>,
    /// Debtor account identification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debtor_account: Option<AccountIdentification>,
    /// Debtor financial institution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debtor_agent: Option<FinancialInstitutionIdentification>,
    /// Additional debtor account identifiers (tolerates array, single object, or `null`).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "one_or_many"
    )]
    pub debtor_account_additional_identification: Vec<GenericIdentification>,
    /// Creditor party details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creditor: Option<PartyIdentification>,
    /// Creditor account identification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creditor_account: Option<AccountIdentification>,
    /// Creditor financial institution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creditor_agent: Option<FinancialInstitutionIdentification>,
    /// Additional creditor account identifiers (tolerates array, single object, or `null`).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "one_or_many"
    )]
    pub creditor_account_additional_identification: Vec<GenericIdentification>,
    /// Optional ISO 20022 bank transaction code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank_transaction_code: Option<BankTransactionCode>,
    /// Unstructured remittance / payment purpose lines (`null` deserializes as empty `Vec`).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub remittance_information: Vec<String>,
    /// Optional ASPSP note field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Ephemeral, mutable handle strictly for `GET /accounts/{uid}/transactions/{transaction_id}`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub transaction_id: Option<TransactionHandle>,
    /// Optional currency exchange details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange_rate: Option<ExchangeRate>,
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("status", &self.status)
            .field("credit_debit_indicator", &self.credit_debit_indicator)
            .field("currency", &self.transaction_amount.currency)
            .field("booking_date", &self.booking_date)
            .field("value_date", &self.value_date)
            .field("transaction_date", &self.transaction_date)
            .field("has_entry_reference", &self.entry_reference.is_some())
            .field("has_transaction_id", &self.transaction_id.is_some())
            .field("remittance_count", &self.remittance_information.len())
            .field("has_note", &self.note.is_some())
            .finish()
    }
}

/// Wire envelope returned by `GET /accounts/{uid}/transactions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HalTransactions {
    /// Page of transactions (`null` deserializes as empty `Vec`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub transactions: Vec<Transaction>,
    /// Opaque pagination cursor (`null` or `""` normalizes to `None`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub continuation_key: Option<String>,
}
