//! Account balance models (`GET /accounts/{uid}/balances`).

use std::fmt;

use jiff::Timestamp;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};

use crate::types::Amount;
use crate::wire::{define_wire_enum, null_as_default, opt_empty_str_as_none, opt_flexible_date};

define_wire_enum! {
    /// ISO 20022 balance type code (all 12 Enable Banking documented values plus
    /// lossless [`BalanceStatus::Unknown`]).
    pub enum BalanceStatus {
        /// Closing available (`CLAV`).
        Clav => "CLAV",
        /// Closing booked (`CLBD`).
        Clbd => "CLBD",
        /// Forward available (`FWAV`).
        Fwav => "FWAV",
        /// Information (`INFO`).
        Info => "INFO",
        /// Interim available (`ITAV`) — often the sole balance returned by neobanks such as Revolut.
        Itav => "ITAV",
        /// Interim booked (`ITBD`).
        Itbd => "ITBD",
        /// Opening available (`OPAV`).
        Opav => "OPAV",
        /// Opening booked (`OPBD`).
        Opbd => "OPBD",
        /// Other balance type (`OTHR`).
        Othr => "OTHR",
        /// Previously closed booked (`PRCD`).
        Prcd => "PRCD",
        /// Value-dated balance (`VALU`).
        Valu => "VALU",
        /// Expected balance (`XPCD`).
        Xpcd => "XPCD",
    }
}

/// Single balance record returned by `GET /accounts/{uid}/balances`.
///
/// Redacts `name`, `balance_amount`, and `last_committed_transaction` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BalanceResource {
    /// Optional human-readable balance label from the ASPSP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Exact signed balance monetary figure (never `f64`).
    pub balance_amount: Amount,
    /// ISO 20022 balance classification (`CLBD`, `ITAV`, `CLAV`, etc.).
    pub balance_type: BalanceStatus,
    /// Optional UTC timestamp when this balance was last updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_change_date_time: Option<Timestamp>,
    /// Optional civil reference date for this balance.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_flexible_date"
    )]
    pub reference_date: Option<Date>,
    /// Optional reference of the last transaction included in this balance.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "opt_empty_str_as_none"
    )]
    pub last_committed_transaction: Option<String>,
}

impl fmt::Debug for BalanceResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BalanceResource")
            .field("name", &self.name.as_ref().map(|_| "****"))
            .field("balance_amount", &self.balance_amount)
            .field("balance_type", &self.balance_type)
            .field("last_change_date_time", &self.last_change_date_time)
            .field("reference_date", &self.reference_date)
            .field(
                "has_last_committed_transaction",
                &self.last_committed_transaction.is_some(),
            )
            .finish()
    }
}

/// Wire envelope returned by `GET /accounts/{uid}/balances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HalBalances {
    /// List of balances reported for the account (`null` deserializes as empty `Vec`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub balances: Vec<BalanceResource>,
}
