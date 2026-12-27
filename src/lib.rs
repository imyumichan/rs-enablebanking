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

pub mod clock;
pub mod error;
pub mod secret;
pub mod types;
pub mod wire;

pub use crate::clock::{Clock, SystemClock};
pub use crate::error::{
    ApiError, Error, ErrorCode, Result, SessionEndReason, TransportError, TransportErrorKind,
    classify_api_error, parse_retry_after,
};
pub use crate::secret::{AuthCode, BearerToken, SessionId};
pub use crate::types::{
    AccountUid, Amount, ApplicationId, AspspRef, AuthorizationId, CountryCode, Currency, DateRange,
    EntryReference, Iban, IdentificationHash, TransactionHandle,
};
pub use crate::wire::describe_payload_shape;
