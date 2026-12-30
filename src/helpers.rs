//! Pure, lossless helpers guarding against recurring real-world European ASPSP quirks.
//!
//! Every helper leaves raw wire fields untouched while offering deterministic, well-tested
//! normalization for:
//! - Multi-type balance selection including `ITAV`-only neobanks ([`select_balance`])
//! - Contradictory debit/credit wire signs ([`Transaction::signed_amount`],
//!   [`Transaction::has_sign_contradiction`])
//! - Unix-epoch placeholder booking dates (`1970-01-01`, [`Transaction::effective_date`])
//! - Directional counterparty resolution with Polish BLIK `address_line` fallback
//!   ([`Transaction::counterparty`], [`CounterpartyView::display_name`])
//! - Versioned SHA-256 deterministic transaction fingerprinting
//!   ([`fingerprint_transactions`])

use std::collections::HashMap;
use std::fmt;

use jiff::civil::Date;
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};

use crate::models::account::{AccountIdentification, GenericIdentification};
use crate::models::balance::{BalanceResource, BalanceStatus};
use crate::models::transaction::{CreditDebitIndicator, Transaction};
use crate::models::{FinancialInstitutionIdentification, PartyIdentification};

/// Unix epoch placeholder date (`1970-01-01`) emitted by some ASPSPs in `booking_date`.
const EPOCH_PLACEHOLDER_DATE: Date = Date::constant(1970, 1, 1);

/// Version prefix for [`TransactionFingerprint`] digests.
const FINGERPRINT_HASH_PREFIX: &[u8] = b"eb-fp/1\0";

/// Priority strategy for selecting a primary account balance via [`select_balance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BalancePreference<'a> {
    /// Prefer booked balances (`CLBD → ITBD → PRCD → OPBD → CLAV → ITAV → XPCD → first remaining`).
    ///
    /// Includes `ITAV` so `ITAV`-only ASPSPs (e.g., Revolut) are never silently dropped.
    BookedFirst,
    /// Prefer available balances (`ITAV → CLAV → XPCD → CLBD → ITBD → first remaining`).
    AvailableFirst,
    /// Caller-specified priority list; falls back to the first returned balance if none match.
    Custom(&'a [BalanceStatus]),
}

/// Select the best matching primary balance from `balances` according to `preference`.
///
/// Returns `None` only when `balances` is empty. Built-in strategies always include
/// [`BalanceStatus::Itav`] in their fallback chain so `ITAV`-only accounts are never omitted.
///
/// # Examples
/// ```
/// use rs_enablebanking::{BalancePreference, BalanceResource, BalanceStatus, select_balance};
///
/// let itav_only: Vec<BalanceResource> = serde_json::from_str(
///     r#"[{"balance_amount":{"amount":"412.75","currency":"EUR"},"balance_type":"ITAV"}]"#,
/// )
/// .unwrap();
/// let primary = select_balance(&itav_only, BalancePreference::BookedFirst).unwrap();
/// assert_eq!(primary.balance_type, BalanceStatus::Itav);
/// ```
#[must_use]
pub fn select_balance<'a>(
    balances: &'a [BalanceResource],
    preference: BalancePreference<'_>,
) -> Option<&'a BalanceResource> {
    if balances.is_empty() {
        return None;
    }

    const BOOKED_ORDER: &[BalanceStatus] = &[
        BalanceStatus::Clbd,
        BalanceStatus::Itbd,
        BalanceStatus::Prcd,
        BalanceStatus::Opbd,
        BalanceStatus::Clav,
        BalanceStatus::Itav,
        BalanceStatus::Xpcd,
    ];

    const AVAILABLE_ORDER: &[BalanceStatus] = &[
        BalanceStatus::Itav,
        BalanceStatus::Clav,
        BalanceStatus::Xpcd,
        BalanceStatus::Clbd,
        BalanceStatus::Itbd,
    ];

    let order = match preference {
        BalancePreference::BookedFirst => BOOKED_ORDER,
        BalancePreference::AvailableFirst => AVAILABLE_ORDER,
        BalancePreference::Custom(custom) => custom,
    };

    for desired in order {
        if let Some(found) = balances.iter().find(|b| &b.balance_type == desired) {
            return Some(found);
        }
    }

    balances.first()
}

/// Directional view of the external counterparty on a [`Transaction`].
///
/// Never falls back to the account holder's own side (e.g., `debtor` on a `DBIT` card
/// purchase when `creditor` is `null`), preventing self-as-payee bugs.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CounterpartyView<'a> {
    /// External party identification (`creditor` on `Debit`, `debtor` on `Credit`).
    pub party: Option<&'a PartyIdentification>,
    /// External party account identification.
    pub account: Option<&'a AccountIdentification>,
    /// External party financial institution.
    pub agent: Option<&'a FinancialInstitutionIdentification>,
    /// Additional external party account identifiers.
    pub additional_identification: &'a [GenericIdentification],
}

impl<'a> CounterpartyView<'a> {
    /// Resolve the best human-readable counterparty display name.
    ///
    /// Returns trimmed non-empty `party.name`, falling back to the first trimmed non-empty
    /// line in `party.postal_address.address_line` (handling ASPSPs such as Polish BLIK /
    /// PayPro / PayU gateways that place merchant names in `address_line`).
    #[must_use]
    pub fn display_name(&self) -> Option<&'a str> {
        let party = self.party?;
        if let Some(name) = party
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(name);
        }
        party.postal_address.as_ref().and_then(|addr| {
            addr.address_line
                .iter()
                .map(|line| line.trim())
                .find(|line| !line.is_empty())
        })
    }
}

impl fmt::Debug for CounterpartyView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CounterpartyView")
            .field("has_party", &self.party.is_some())
            .field("has_account", &self.account.is_some())
            .field("agent", &self.agent)
            .field(
                "additional_identification_count",
                &self.additional_identification.len(),
            )
            .finish()
    }
}

impl Transaction {
    /// Compute the exact signed monetary amount for this transaction.
    ///
    /// - [`CreditDebitIndicator::Debit`]: always returns `-amount.abs()`, preventing double
    ///   negation on ASPSPs (e.g., Trade Republic) that emit `"-70.000000"` alongside `DBIT`.
    /// - [`CreditDebitIndicator::Credit`]: preserves the bank's wire sign so negative credit
    ///   reversals (`"-5.00"` + `CRDT`) are never silently flipped into positive income
    ///   (inspect [`Self::has_sign_contradiction`] to flag such entries).
    /// - [`CreditDebitIndicator::Unknown`]: preserves the raw wire amount.
    ///
    /// # Examples
    /// ```
    /// use rust_decimal::Decimal;
    /// use rs_enablebanking::Transaction;
    ///
    /// let tx: Transaction = serde_json::from_str(r#"{
    ///     "transaction_amount": {"amount": "-70.000000", "currency": "EUR"},
    ///     "credit_debit_indicator": "DBIT",
    ///     "status": "BOOK",
    ///     "booking_date": "1970-01-01T05:00:00Z",
    ///     "value_date": "2026-12-20"
    /// }"#).unwrap();
    ///
    /// assert_eq!(tx.signed_amount(), Decimal::new(-70, 0));
    /// assert!(tx.has_negative_debit_wire_amount());
    /// assert_eq!(tx.effective_date(), Some(jiff::civil::Date::constant(2026, 12, 20)));
    /// ```
    #[must_use]
    pub fn signed_amount(&self) -> Decimal {
        match self.credit_debit_indicator {
            CreditDebitIndicator::Debit => -self.transaction_amount.amount.abs(),
            CreditDebitIndicator::Credit | CreditDebitIndicator::Unknown(_) => {
                self.transaction_amount.amount
            }
        }
    }

    /// Return `true` if this transaction carries a negative wire amount alongside
    /// [`CreditDebitIndicator::Credit`] (e.g., a credit reversal or adjustment).
    #[must_use]
    pub fn has_sign_contradiction(&self) -> bool {
        matches!(self.credit_debit_indicator, CreditDebitIndicator::Credit)
            && self.transaction_amount.amount.is_sign_negative()
            && !self.transaction_amount.amount.is_zero()
    }

    /// Return `true` if this transaction is a [`CreditDebitIndicator::Debit`] whose raw wire
    /// amount already included a negative sign (e.g., Trade Republic `-70.000000` + `DBIT`).
    #[must_use]
    pub fn has_negative_debit_wire_amount(&self) -> bool {
        matches!(self.credit_debit_indicator, CreditDebitIndicator::Debit)
            && self.transaction_amount.amount.is_sign_negative()
            && !self.transaction_amount.amount.is_zero()
    }

    /// Select the most reliable civil date (`booking_date → value_date → transaction_date`),
    /// skipping Unix-epoch placeholder dates (`<= 1970-01-01`) emitted by some ASPSPs.
    ///
    /// Raw date fields on [`Transaction`] remain preserved verbatim.
    #[must_use]
    pub fn effective_date(&self) -> Option<Date> {
        [self.booking_date, self.value_date, self.transaction_date]
            .into_iter()
            .flatten()
            .find(|&date| date > EPOCH_PLACEHOLDER_DATE)
    }

    /// Return a directional view of the external counterparty for this transaction.
    ///
    /// - [`CreditDebitIndicator::Debit`] inspects `creditor*` fields only.
    /// - [`CreditDebitIndicator::Credit`] inspects `debtor*` fields only.
    /// - [`CreditDebitIndicator::Unknown`] returns `None`.
    ///
    /// Returns `None` if all counterparty fields on the external side are absent — **never**
    /// falling back to the account holder's own side.
    #[must_use]
    pub fn counterparty(&self) -> Option<CounterpartyView<'_>> {
        let view = match self.credit_debit_indicator {
            CreditDebitIndicator::Debit => CounterpartyView {
                party: self.creditor.as_ref(),
                account: self.creditor_account.as_ref(),
                agent: self.creditor_agent.as_ref(),
                additional_identification: &self.creditor_account_additional_identification,
            },
            CreditDebitIndicator::Credit => CounterpartyView {
                party: self.debtor.as_ref(),
                account: self.debtor_account.as_ref(),
                agent: self.debtor_agent.as_ref(),
                additional_identification: &self.debtor_account_additional_identification,
            },
            CreditDebitIndicator::Unknown(_) => return None,
        };

        if view.party.is_none()
            && view.account.is_none()
            && view.agent.is_none()
            && view.additional_identification.is_empty()
        {
            None
        } else {
            Some(view)
        }
    }
}

/// Versioned deterministic SHA-256 content fingerprint (`"eb-fp1:<hex>"`) produced by
/// [`fingerprint_transactions`].
///
/// # Deduplication Guidance
/// When `Transaction.entry_reference` is present, prefer keying deduplication on
/// `(account_identification_hash, entry_reference, signed_amount, currency)` rather than
/// `entry_reference` alone so partial refunds sharing an `entry_reference` are not dropped.
/// Use [`fingerprint_transactions`] as an opt-in fallback when `entry_reference` is absent
/// or unstable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TransactionFingerprint(String);

impl TransactionFingerprint {
    /// Borrow the formatted fingerprint string (`"eb-fp1:<64 lowercase hex chars>"`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TransactionFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Compute deterministic, versioned SHA-256 content fingerprints for a complete transaction
/// slice, disambiguating identical same-day purchases via per-slice occurrence numbering.
///
/// The `eb-fp1` digest hashes the following length-prefixed transaction fields (plus the
/// per-slice occurrence index):
/// - `booking_date`, `value_date`, `transaction_date`
/// - normalized [`Transaction::signed_amount`], `transaction_amount.currency`,
///   `credit_debit_indicator`, `status`
/// - directional counterparty [`CounterpartyView::display_name`] and account identifier
///   (`iban` or `other.identification`)
/// - `reference_number`
/// - trimmed non-empty `remittance_information` lines (joined with `'\n'`)
/// - normalized `balance_after_transaction` (`amount:currency`)
/// - trimmed non-empty `note`
/// - trimmed non-empty `bank_transaction_code` fields (`description`, `code`, `sub_code`)
///
/// Returns one [`TransactionFingerprint`] per input transaction in matching order.
///
/// # Examples
/// ```
/// use rs_enablebanking::{Transaction, fingerprint_transactions};
///
/// let coffee: Transaction = serde_json::from_str(r#"{
///     "transaction_amount": {"amount": "4.50", "currency": "EUR"},
///     "credit_debit_indicator": "DBIT",
///     "status": "BOOK",
///     "booking_date": "2026-12-20"
/// }"#).unwrap();
///
/// let fps = fingerprint_transactions(&[coffee.clone(), coffee]);
/// assert_eq!(fps.len(), 2);
/// assert!(fps[0].as_str().starts_with("eb-fp1:"));
/// assert_ne!(fps[0], fps[1]); // identical same-day purchases stay distinct
/// ```
#[must_use]
pub fn fingerprint_transactions(transactions: &[Transaction]) -> Vec<TransactionFingerprint> {
    let mut occurrence_counts: HashMap<[u8; 32], u32> = HashMap::with_capacity(transactions.len());
    let mut results = Vec::with_capacity(transactions.len());

    for tx in transactions {
        let base_digest = compute_base_digest(tx);
        let counter = occurrence_counts.entry(base_digest).or_insert(0);
        let occurrence_index = *counter;
        *counter = counter.saturating_add(1);

        let mut final_hasher = Sha256::new();
        final_hasher.update(FINGERPRINT_HASH_PREFIX);
        final_hasher.update(base_digest);
        final_hasher.update(occurrence_index.to_be_bytes());
        let final_digest = final_hasher.finalize();

        results.push(TransactionFingerprint(format!(
            "eb-fp1:{}",
            encode_hex_lower(&final_digest)
        )));
    }

    results
}

fn compute_base_digest(tx: &Transaction) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_HASH_PREFIX);

    update_opt_str(
        &mut hasher,
        tx.booking_date.map(|d| d.to_string()).as_deref(),
    );
    update_opt_str(&mut hasher, tx.value_date.map(|d| d.to_string()).as_deref());
    update_opt_str(
        &mut hasher,
        tx.transaction_date.map(|d| d.to_string()).as_deref(),
    );
    update_str(&mut hasher, &tx.signed_amount().normalize().to_string());
    update_str(&mut hasher, tx.transaction_amount.currency.as_str());
    update_str(&mut hasher, tx.credit_debit_indicator.as_str());
    update_str(&mut hasher, tx.status.as_str());

    let counterparty = tx.counterparty();
    let cp_name = counterparty
        .as_ref()
        .and_then(CounterpartyView::display_name);
    update_opt_str(&mut hasher, cp_name);

    let cp_account_id = counterparty.as_ref().and_then(|cp| {
        cp.account.and_then(|acct| {
            acct.iban
                .as_ref()
                .map(|i| i.as_str())
                .or_else(|| acct.other.as_ref().map(|o| o.identification.as_str()))
        })
    });
    update_opt_str(&mut hasher, cp_account_id);

    update_opt_str(&mut hasher, tx.reference_number.as_deref());

    let joined_remittance = tx
        .remittance_information
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    update_str(&mut hasher, &joined_remittance);

    let balance_after = tx
        .balance_after_transaction
        .as_ref()
        .map(|bal| format!("{}:{}", bal.amount.normalize(), bal.currency.as_str()));
    update_opt_str(&mut hasher, balance_after.as_deref());

    update_opt_str(&mut hasher, trim_non_empty(tx.note.as_deref()));
    update_opt_str(
        &mut hasher,
        trim_non_empty(
            tx.bank_transaction_code
                .as_ref()
                .and_then(|b| b.description.as_deref()),
        ),
    );
    update_opt_str(
        &mut hasher,
        trim_non_empty(
            tx.bank_transaction_code
                .as_ref()
                .and_then(|b| b.code.as_deref()),
        ),
    );
    update_opt_str(
        &mut hasher,
        trim_non_empty(
            tx.bank_transaction_code
                .as_ref()
                .and_then(|b| b.sub_code.as_deref()),
        ),
    );

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn trim_non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn update_str(hasher: &mut Sha256, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(value.as_bytes());
}

fn update_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update([1u8]);
            update_str(hasher, v);
        }
        None => {
            hasher.update([0u8]);
        }
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
