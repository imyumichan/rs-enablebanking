//! Pure-Rust Enable Banking (PSD2 AIS) client library with pluggable key custody
//! and European ASPSP quirk resilience.
//!
//! `rs-enablebanking` provides a sans-I/O domain engine for Enable Banking's read-only
//! Account Information Services (AIS) API, with pluggable async [`TokenProvider`] key
//! custody, a pluggable async [`Transport`], exact `rust_decimal::Decimal` monetary
//! arithmetic, forward-compatible `#[non_exhaustive]` wire models, strict secret
//! redaction and zeroization, and strict [`ErrorCode`]-first error classification.
//!
//! # Features
//!
//! - **All 10 read-only AIS & discovery endpoints** ([`Client`]): `GET /application`,
//!   `GET /aspsps`, `POST /auth`, `POST /sessions`, `GET /sessions/{session_id}`,
//!   `DELETE /sessions/{session_id}`, and `GET /accounts/{uid}/{details,balances,transactions,transactions/{tx_id}}`.
//! - **Pluggable async key custody** ([`TokenProvider`]): decouples RS256 Bearer JWT
//!   issuance from HTTP transport so personal/self-hosted deployments (`local-jwt` feature),
//!   Cloud KMS / HSM SaaS signers, and remote signing brokers share one API with zero
//!   process-global state.
//! - **Non-blocking consent & session lifecycle**: DST-proof UTC [`compute_valid_until`],
//!   cross-process [`PendingAuth`] and [`SessionRecord`] persistence, constant-time
//!   [`parse_auth_callback`], idempotent [`Client::revoke_session`] ([`RevocationOutcome`]),
//!   and 3-tier [`reconcile_session_accounts`] across 90/180-day consent renewals.
//! - **Bounded, cycle-safe pagination** ([`Client::transactions_all`]): verbatim query and
//!   [`PsuHeaders`] replay, empty-page continuation, full `HashSet` cycle detection,
//!   configurable [`PaginationOptions::max_pages`], and partial-result preservation in
//!   [`FetchCompleteness::PartialFailure`].
//! - **Real-world European ASPSP quirk guards**: type-safe [`DateRange`], distinct
//!   compile-time [`AccountUid`] vs. [`IdentificationHash`] and [`EntryReference`] vs.
//!   [`TransactionHandle`], ISO 4217 [`Currency::XXX`] support, `"DRBT"` debit alias,
//!   [`select_balance`] (including `ITAV`-only neobanks), [`Transaction::signed_amount`] +
//!   [`Transaction::has_sign_contradiction`], [`Transaction::effective_date`] (skipping
//!   `1970-01-01` placeholders), directional [`Transaction::counterparty`] (with Polish
//!   BLIK `address_line` fallback), and versioned SHA-256 [`fingerprint_transactions`].
//!
//! # Prerequisites: Enable Banking Application & Key Custody
//!
//! Enable Banking serves both `SANDBOX` and `PRODUCTION` through a single base URL
//! ([`DEFAULT_BASE_URL`], `https://api.enablebanking.com`), authenticating each request
//! with a short-lived RS256 application JWT (`kid` = [`ApplicationId`], max TTL 24 hours).
//!
//! - Register an application in the Enable Banking Control Panel and configure at least
//!   one `https://` redirect URI.
//! - Free restricted Production ("Linked Accounts") applications only return accounts
//!   explicitly pre-linked in the Control Panel; commercial multi-user access requires an
//!   agreement with Enable Banking.
//! - **Never embed an application RSA private key in distributed mobile or desktop
//!   binaries.** Compile without `local-jwt` and supply a custom async [`TokenProvider`]
//!   backed by a signing broker or Cloud KMS / HSM.
//!
//! # Typical Workflow
//!
//! 1. Construct a [`TokenProvider`] (for example `LocalRsaTokenProvider` with `local-jwt`,
//!    or a custom KMS/broker implementation) and build a [`Client`] via [`Client::builder`].
//! 2. Discover target banks with [`Client::aspsps`] and compute a DST-proof UTC consent
//!    expiry via [`compute_valid_until`].
//! 3. Start browser consent with [`StartAuthRequest::builder`] and
//!    [`Client::start_authorization`], persist [`StartedAuthorization::pending`] across
//!    redirects/process restarts, and open [`StartAuthResponse::url`] in the system browser.
//! 4. Verify the OAuth redirect callback with [`parse_auth_callback`] (constant-time CSRF
//!    `state` verification) to obtain a single-use [`AuthCode`].
//! 5. Exchange the code with [`Client::create_session`] and convert the response via
//!    [`AuthorizeSessionResponse::into_session_record`] to preserve one-time
//!    [`AccountResource`] metadata.
//! 6. Query [`Client::balances`] and [`Client::transactions_all`] per queryable
//!    [`AccountUid`] (with [`PsuHeaders::background`] or validated online [`PsuHeaders`]),
//!    and close consents idempotently with [`Client::revoke_session`].
//!
//! # Quick Start
//!
//! ## Validating Inputs, Callbacks, and Persisted Auth State (Sans-I/O)
//!
//! ```
//! use jiff::civil::Date;
//! use rs_enablebanking::{
//!     ApplicationId, AuthCallbackOutcome, CountryCode, Currency, DateRange, Iban,
//!     PsuHeaders, generate_csrf_state, parse_auth_callback,
//! };
//!
//! let app_id = ApplicationId::new("11111111-2222-4333-8444-555555555555")?;
//! assert_eq!(app_id.as_str(), "11111111-2222-4333-8444-555555555555");
//!
//! let country = CountryCode::new("de")?;
//! assert_eq!(country.as_str(), "DE");
//!
//! let iban = Iban::new("de89 3704 0044 0532 0130 00")?;
//! assert_eq!(iban.as_str(), "DE89370400440532013000");
//! assert!(Currency::xxx().is_unknown_or_multi());
//!
//! // Compile-time guard against `422 DATE_TO_WITHOUT_DATE_FROM`:
//! let range = DateRange::between(
//!     Date::constant(2026, 12, 1),
//!     Date::constant(2026, 12, 27),
//! )?;
//! assert_eq!(range.from_date(), Some(Date::constant(2026, 12, 1)));
//!
//! // Constant-time CSRF state check on OAuth redirect callbacks:
//! let state = generate_csrf_state();
//! let cb = format!("https://app.example.test/callback?code=demo-code&state={state}");
//! let outcome = parse_auth_callback(&cb, &state)?;
//! assert!(matches!(outcome, AuthCallbackOutcome::Authorized { .. }));
//!
//! // Empty PSU headers = unattended background mode (all-or-nothing PSD2 rule):
//! assert!(PsuHeaders::background().is_empty());
//! # Ok::<(), rs_enablebanking::Error>(())
//! ```
//!
//! ## End-to-End Async AIS Flow (Pluggable `TokenProvider` & `Transport`)
//!
//! ```no_run
//! use std::sync::Arc;
//! use jiff::civil::Date;
//! use jiff::{SignedDuration, Timestamp};
//! use rs_enablebanking::{
//!     AspspsFilter, AuthCallbackOutcome, BalancePreference, Client, CountryCode, DateRange,
//!     FetchCompleteness, PaginationOptions, PendingAuth, PsuHeaders, PsuType, Service,
//!     StartAuthRequest, TokenProvider, TransactionsQuery, Transport, compute_valid_until,
//!     parse_auth_callback, select_balance,
//! };
//!
//! async fn sync_accounts(
//!     provider: Arc<dyn TokenProvider>,
//!     transport: Arc<dyn Transport>,
//!     callback_url: &str,
//! ) -> rs_enablebanking::Result<()> {
//!     let client = Client::builder(provider).transport(transport).build()?;
//!
//!     let aspsps = client
//!         .aspsps(&AspspsFilter::new().country(CountryCode::new("DE")?).service(Service::Ais))
//!         .await?;
//!     let bank = &aspsps[0];
//!     let valid_until = compute_valid_until(bank, Timestamp::now(), SignedDuration::from_hours(1))?;
//!
//!     let req = StartAuthRequest::builder(bank.aspsp_ref(), "https://app.example.test/callback", valid_until)
//!         .psu_type(PsuType::Personal)
//!         .balances(true)
//!         .transactions(true)
//!         .validate_against_aspsp(bank)?
//!         .build()?;
//!     let started = client.start_authorization(&req).await?;
//!     let pending_json = started.pending.to_json()?;
//!
//!     // After redirecting through the system browser:
//!     let pending = PendingAuth::from_json(&pending_json)?;
//!     let AuthCallbackOutcome::Authorized { code } = parse_auth_callback(callback_url, &pending.state)? else {
//!         return Ok(());
//!     };
//!
//!     let record = client.create_session(&code).await?.into_session_record(Timestamp::now());
//!     let psu = PsuHeaders::background();
//!     let query = TransactionsQuery::new(DateRange::between(
//!         Date::constant(2026, 12, 1),
//!         Date::constant(2026, 12, 27),
//!     )?);
//!
//!     for (uid, _acct) in record.queryable_accounts() {
//!         let balances = client.balances(uid, &psu).await?;
//!         let _primary = select_balance(&balances, BalancePreference::BookedFirst);
//!
//!         let page_set = client
//!             .transactions_all(uid, &query, PaginationOptions::default(), &psu)
//!             .await?;
//!         match &page_set.completeness {
//!             FetchCompleteness::Complete => {}
//!             FetchCompleteness::PartialFailure { last_continuation_key, error } => {
//!                 // Pages 1..=k-1 remain intact in `page_set.transactions`.
//!                 let _ = (last_continuation_key, error);
//!             }
//!             _ => {}
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # Security and Safety Guarantees
//!
//! - **Memory & panic safety:** `#![forbid(unsafe_code)]` and
//!   `#![deny(clippy::unwrap_used, clippy::expect_used)]` across all non-test code.
//! - **Compile-time read-only default:** Default builds compile only the 10 read-only AIS
//!   and discovery endpoints, expose no raw write escape hatches, and enforce an internal
//!   read-only route allowlist ([`Error::ReadOnlyViolation`]).
//! - **Secret hygiene & PII redaction:** [`BearerToken`], [`AuthCode`], and [`SessionId`]
//!   wipe memory on drop via `zeroize`; [`BearerToken`] and [`AuthCode`] intentionally omit
//!   `serde::Serialize`. All secrets and PII-bearing structs (IBANs, names, addresses,
//!   amounts, remittance text, `Psu-*` values, API error `detail`) redact in `Debug`.
//!   [`describe_payload_shape`] renders zero-PII JSON structural shapes for diagnostics.
//! - **Transport hardening (`http` feature):** `HttpTransport` uses `rustls` exclusively
//!   (never OpenSSL or `native-tls`), enforces `https://` for remote hosts, unconditionally
//!   blocks HTTP `3xx` redirects so Bearer JWTs are never forwarded to redirect targets, and
//!   enforces streaming response size limits (default 16 MiB).
//! - **Persistence boundary:** [`PendingAuth`] and [`SessionRecord`] never embed RSA
//!   private keys, Bearer JWTs, or OAuth authorization codes, but [`SessionRecord`] stores
//!   [`SessionId`] and account PII — callers must encrypt persisted records at rest.
//!
//! # Error Handling & Forward Compatibility
//!
//! Every fallible operation returns [`Result<T>`] (`std::result::Result<T, Error>`).
//! [`classify_api_error`] branches strictly on Enable Banking's structured [`ErrorCode`]
//! first and HTTP status second — **never** substring-matching bank `detail` text — so
//! HTTP `429` quota errors mentioning `"consented multiplicity"` are always reported as
//! [`Error::RateLimited`] (consent still valid) rather than [`Error::SessionInvalid`].
//!
//! Public wire structs, query/options structs, and wire enums are marked
//! `#[non_exhaustive]`, and every wire enum preserves unrecognized values losslessly in
//! `Unknown(String)` so additive Enable Banking OpenAPI updates remain non-breaking.
//! Always include a wildcard arm (`_ => ...`) or explicit `Unknown(raw)` handling when
//! matching wire enums.
//!
//! # Cargo Feature Flags
//!
//! | Feature | Default | Description |
//! | --- | :---: | --- |
//! | `http` | Yes | Enables `HttpTransport` (`reqwest 0.12` + `rustls`, zero OpenSSL / `native-tls` / `aws-lc-rs`) |
//! | `local-jwt` | No | Enables 100% pure-Rust `LocalRsaTokenProvider` (`rsa 0.10` + `base64`, zero C/asm) |
//!
//! Builds with `--no-default-features` or `--no-default-features --features local-jwt` are
//! 100% pure Rust with zero C/assembly dependencies.
//!
//! # Module Map
//!
//! - [`client`] — [`Client`], [`ClientBuilder`], [`DEFAULT_BASE_URL`], and all 10 AIS methods
//! - [`auth`] — async [`TokenProvider`], [`AuthTokenError`], and optional `LocalRsaTokenProvider` (`local-jwt`)
//! - [`transport`] — sans-I/O [`Transport`] trait, [`HttpRequest`], [`HttpResponse`], and optional `HttpTransport` (`http`)
//! - [`callback`] — [`PendingAuth`], [`generate_csrf_state`], [`parse_auth_callback`], [`AuthCallbackOutcome`]
//! - [`session`] — [`SessionRecord`], [`RevocationOutcome`], [`compute_valid_until`], [`reconcile_session_accounts`]
//! - [`pagination`] — [`TransactionsQuery`], [`PaginationOptions`], [`TransactionPage`], [`TransactionPageSet`], [`FetchCompleteness`]
//! - [`helpers`] — [`select_balance`], [`CounterpartyView`], [`TransactionFingerprint`], [`fingerprint_transactions`], and `Transaction` quirk methods
//! - [`psu`] — [`PsuHeaders`], [`PsuMode`], and PSD2 `Psu-*` header constants & validation
//! - [`error`] — [`Error`], [`ApiError`], [`ErrorCode`] (43 + `Unknown`), [`SessionEndReason`], [`TransportError`], [`classify_api_error`], [`parse_retry_after`]
//! - [`models`] — wire models for [`models::application`], [`models::aspsp`], [`models::session`], [`models::account`], [`models::balance`], [`models::transaction`]
//! - [`types`] — validated newtypes (`AccountUid`, `IdentificationHash`, `EntryReference`, `TransactionHandle`, `Amount`, `Currency`, `DateRange`, `Iban`, etc.)
//! - [`secret`] — zeroized, redacted [`BearerToken`], [`AuthCode`], and [`SessionId`]
//! - [`wire`] — resilient serde helpers and zero-PII [`describe_payload_shape`]
//! - [`clock`] — injectable [`Clock`] trait and [`SystemClock`]

#![cfg_attr(docsrs, feature(doc_cfg))]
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
#[cfg_attr(docsrs, doc(cfg(feature = "local-jwt")))]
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
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub use crate::transport::{HttpTransport, HttpTransportBuilder};
pub use crate::types::{
    AccountUid, Amount, ApplicationId, AspspRef, AuthorizationId, CountryCode, Currency, DateRange,
    EntryReference, Iban, IdentificationHash, TransactionHandle,
};
pub use crate::wire::describe_payload_shape;

// Compile-check Rust examples in top-level Markdown guides during `cargo test --doc`.
// Feature gates match each guide's snippets (`consent-and-key-custody.md` and
// `troubleshooting.md` are pure sans-I/O; `README.md` and `getting-started.md` use
// `http` + `local-jwt`), so all guides are exercised across CI doctest permutations.
#[cfg(doctest)]
mod external_docs {
    #[cfg(all(feature = "http", feature = "local-jwt"))]
    #[doc = include_str!("../README.md")]
    mod readme {}

    #[cfg(all(feature = "http", feature = "local-jwt"))]
    #[doc = include_str!("../docs/getting-started.md")]
    mod getting_started {}

    #[doc = include_str!("../docs/consent-and-key-custody.md")]
    mod consent_and_key_custody {}

    #[doc = include_str!("../docs/troubleshooting.md")]
    mod troubleshooting {}
}
