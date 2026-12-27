//! Injectable wall-clock abstraction for deterministic JWT, expiry, and `Retry-After` logic.

use jiff::Timestamp;

/// Object-safe source of current UTC timestamps.
///
/// Injecting a custom [`Clock`] enables deterministic testing of JWT caching/renewal,
/// consent expiration checks, and HTTP `Retry-After` date calculations without sleeping.
pub trait Clock: Send + Sync {
    /// Return the current UTC [`Timestamp`].
    fn now(&self) -> Timestamp;
}

/// Default [`Clock`] implementation backed by the operating system clock ([`Timestamp::now`]).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}
