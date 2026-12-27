//! Pure-Rust Enable Banking (PSD2 AIS) client library with pluggable key custody
//! and ASPSP quirk resilience.
//!
//! `rs-enablebanking` provides a sans-I/O domain engine for Enable Banking's read-only
//! Account Information Services (AIS) API, with strict secret redaction and zeroization,
//! exact `rust_decimal::Decimal` monetary values, forward-compatible wire codecs, and
//! strict [`ErrorCode`]-first error classification.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

pub mod auth;
pub mod callback;
pub mod client;
pub mod clock;
pub mod error;
pub mod helpers;
pub mod models;
pub mod pagination;
pub mod psu;
pub mod secret;
pub mod session;
pub mod transport;
pub mod types;
pub mod wire;

pub use crate::auth::{AuthTokenError, TokenProvider};
#[cfg(feature = "local-jwt")]
pub use crate::auth::{LocalRsaTokenProvider, LocalRsaTokenProviderBuilder};
pub use crate::callback::{
    AuthCallbackOutcome, PENDING_AUTH_FORMAT, PendingAuth, generate_csrf_state, parse_auth_callback,
};
pub use crate::client::{Client, ClientBuilder, DEFAULT_BASE_URL};
pub use crate::clock::{Clock, SystemClock};
pub use crate::error::{
    ApiError, Error, ErrorCode, Result, SessionEndReason, TransportError, TransportErrorKind,
    classify_api_error, parse_retry_after,
};
pub use crate::helpers::{
    BalancePreference, CounterpartyView, TransactionFingerprint, fingerprint_transactions,
    select_balance,
};
pub use crate::models::account::{
    AccountIdentification, AccountResource, CashAccountType, GenericIdentification, SchemeName,
    Usage,
};
pub use crate::models::application::{ApplicationInfo, Environment, Service};
pub use crate::models::aspsp::{
    AspspData, AspspGroup, AspspsFilter, AuthMethod, AuthenticationApproach, Credential, PsuType,
    SandboxInfo, SandboxUser,
};
pub use crate::models::balance::{BalanceResource, BalanceStatus, HalBalances};
pub use crate::models::session::{
    Access, AuthorizeSessionResponse, GetSessionResponse, SessionAccount, SessionStatus,
    StartAuthRequest, StartAuthRequestBuilder, StartAuthResponse, StartedAuthorization,
};
pub use crate::models::transaction::{
    BankTransactionCode, CreditDebitIndicator, ExchangeRate, HalTransactions, RateType,
    ReferenceNumberScheme, Transaction, TransactionStatus, TransactionsFetchStrategy,
};
pub use crate::models::{
    AddressType, ClearingSystemMemberIdentification, ContactDetails,
    FinancialInstitutionIdentification, PartyIdentification, PostalAddress,
};
pub use crate::pagination::{
    DEFAULT_MAX_PAGES, FetchCompleteness, PaginationOptions, TransactionPage, TransactionPageSet,
    TransactionsQuery,
};
pub use crate::psu::{
    PSU_ACCEPT, PSU_ACCEPT_CHARSET, PSU_ACCEPT_ENCODING, PSU_ACCEPT_LANGUAGE, PSU_GEO_LOCATION,
    PSU_IP_ADDRESS, PSU_REFERER, PSU_USER_AGENT, PsuHeaders, PsuMode,
};
pub use crate::secret::{AuthCode, BearerToken, SessionId};
pub use crate::session::{
    AccountMatch, ReconciliationReport, ReconciliationStrategy, RevocationOutcome,
    SESSION_RECORD_FORMAT, SessionRecord, compute_valid_until, reconcile_session_accounts,
};
pub use crate::transport::{BoxFuture, HttpMethod, HttpRequest, HttpResponse, Transport};
#[cfg(feature = "http")]
pub use crate::transport::{HttpTransport, HttpTransportBuilder};
pub use crate::types::{
    AccountUid, Amount, ApplicationId, AspspRef, AuthorizationId, CountryCode, Currency, DateRange,
    EntryReference, Iban, IdentificationHash, TransactionHandle,
};
pub use crate::wire::describe_payload_shape;

#[cfg(all(doctest, feature = "http", feature = "local-jwt"))]
#[doc = include_str!("../docs/getting-started.md")]
mod getting_started_doctest {}
