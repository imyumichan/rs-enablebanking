//! Transaction query construction and bounded, cycle-safe, partial-result-preserving
//! pagination types (`GET /accounts/{uid}/transactions`).

use crate::error::{Error, Result};
use crate::models::transaction::{Transaction, TransactionStatus, TransactionsFetchStrategy};
use crate::types::DateRange;

/// Default maximum number of pages fetched by [`crate::Client::transactions_all`].
pub const DEFAULT_MAX_PAGES: usize = 100;

/// Immutable query parameters for `GET /accounts/{uid}/transactions`.
///
/// Snapshotted and replayed verbatim on every paginated `continuation_key` request so
/// strict ASPSPs (e.g., Djurslands Bank, Trade Republic, Alior Bank) never reject page 2
/// with `422 WRONG_REQUEST_PARAMETERS`.
///
/// # Per-ASPSP Date-Window Guidance
/// - Banks that pin today's date inside `continuation_key` when `date_to` is omitted
///   (e.g., Alior Bank PL) work best with [`DateRange::between`].
/// - Banks that reject `date_to` with `400 ASPSP_ERROR` (e.g., VDK Bank BE) work best
///   with [`DateRange::From`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransactionsQuery {
    /// Inclusive UTC civil date range (`All`, `From`, or `Between`).
    pub date_range: DateRange,
    /// Optional status filter (`BOOK`, `PDNG`, etc.).
    pub transaction_status: Option<TransactionStatus>,
    /// Optional Enable Banking fetch strategy (`default` or `longest`).
    pub strategy: Option<TransactionsFetchStrategy>,
}

impl TransactionsQuery {
    /// Construct a [`TransactionsQuery`] for the given [`DateRange`].
    #[must_use]
    pub fn new(date_range: DateRange) -> Self {
        Self {
            date_range,
            transaction_status: None,
            strategy: None,
        }
    }

    /// Filter returned transactions by [`TransactionStatus`] (e.g., `TransactionStatus::Book`).
    #[must_use]
    pub fn transaction_status(mut self, status: TransactionStatus) -> Self {
        self.transaction_status = Some(status);
        self
    }

    /// Configure Enable Banking's `strategy` parameter (`default` or `longest`).
    #[must_use]
    pub fn strategy(mut self, strategy: TransactionsFetchStrategy) -> Self {
        self.strategy = Some(strategy);
        self
    }

    /// Encode this query (plus optional `continuation_key`) into deterministic ordered
    /// `(key, value)` query parameter pairs.
    #[must_use]
    pub(crate) fn to_query_pairs(
        &self,
        continuation_key: Option<&str>,
    ) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(from) = self.date_range.from_date() {
            pairs.push(("date_from", from.to_string()));
        }
        if let Some(to) = self.date_range.to_date() {
            pairs.push(("date_to", to.to_string()));
        }
        if let Some(status) = &self.transaction_status {
            pairs.push(("transaction_status", status.as_str().to_owned()));
        }
        if let Some(strategy) = &self.strategy {
            pairs.push(("strategy", strategy.as_str().to_owned()));
        }
        if let Some(key) = continuation_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                pairs.push(("continuation_key", trimmed.to_owned()));
            }
        }
        pairs
    }
}

/// Bounds controlling multi-page fetching in [`crate::Client::transactions_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PaginationOptions {
    /// Maximum number of pages to fetch before halting with [`Error::PaginationLimitExceeded`].
    ///
    /// Defaults to [`DEFAULT_MAX_PAGES`] (`100`). Must be `>= 1`.
    pub max_pages: usize,
}

impl Default for PaginationOptions {
    fn default() -> Self {
        Self {
            max_pages: DEFAULT_MAX_PAGES,
        }
    }
}

impl PaginationOptions {
    /// Construct [`PaginationOptions`] with a custom `max_pages` ceiling (`>= 1`).
    pub fn with_max_pages(max_pages: usize) -> Result<Self> {
        if max_pages == 0 {
            return Err(Error::InvalidConfig(
                "PaginationOptions.max_pages must be at least 1".into(),
            ));
        }
        Ok(Self { max_pages })
    }

    pub(crate) fn validate(self) -> Result<()> {
        if self.max_pages == 0 {
            return Err(Error::InvalidConfig(
                "PaginationOptions.max_pages must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// Single page returned by [`crate::Client::transactions_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransactionPage {
    /// Transactions on this page (may be legitimately empty while `continuation_key` is `Some`).
    pub transactions: Vec<Transaction>,
    /// Next pagination cursor, if more pages remain (`""` and `null` normalize to `None`).
    pub continuation_key: Option<String>,
}

/// Completeness indicator for a multi-page transaction fetch.
///
/// # Examples
/// ```no_run
/// use rs_enablebanking::{
///     AccountUid, Client, DateRange, FetchCompleteness, PaginationOptions, PsuHeaders,
///     TransactionsQuery,
/// };
///
/// async fn fetch_with_resumption(
///     client: &Client,
///     uid: &AccountUid,
/// ) -> rs_enablebanking::Result<()> {
///     let query = TransactionsQuery::new(DateRange::All);
///     let psu = PsuHeaders::background();
///     let set = client
///         .transactions_all(uid, &query, PaginationOptions::default(), &psu)
///         .await?;
///
///     // Always safe to persist `set.transactions` (pages 1..=pages_fetched).
///     match set.completeness {
///         FetchCompleteness::Complete => {}
///         FetchCompleteness::PartialFailure {
///             last_continuation_key: Some(cursor),
///             error,
///         } => {
///             // Later, resume from `cursor` with the exact same `query` and `psu`:
///             let _next = client
///                 .transactions_page(uid, &query, Some(&cursor), &psu)
///                 .await?;
///             let _ = error;
///         }
///         FetchCompleteness::PartialFailure { .. } | _ => {}
///     }
///     Ok(())
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum FetchCompleteness {
    /// All pages were fetched until `continuation_key` became `None`.
    Complete,
    /// Pagination stopped before completion (page-`k` error, cycle, or `max_pages` cap).
    ///
    /// All transactions from pages `1..=k-1` are preserved intact in
    /// [`TransactionPageSet::transactions`].
    PartialFailure {
        /// Last `continuation_key` received before pagination halted, allowing resumption.
        last_continuation_key: Option<String>,
        /// Structured error explaining why pagination halted.
        error: Box<Error>,
    },
}

impl FetchCompleteness {
    /// Return `true` when pagination completed with zero errors or truncation.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// Aggregated result returned by [`crate::Client::transactions_all`].
///
/// Always preserves already-fetched pages when a failure, cycle, or page cap occurs on
/// page `k > 1`, pairing them with [`FetchCompleteness::PartialFailure`].
#[derive(Debug)]
#[non_exhaustive]
pub struct TransactionPageSet {
    /// All transactions accumulated across fetched pages in wire order.
    pub transactions: Vec<Transaction>,
    /// Number of pages successfully fetched.
    pub pages_fetched: usize,
    /// Whether the returned list represents the complete history for the query or a partial fetch.
    pub completeness: FetchCompleteness,
}
