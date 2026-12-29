//! Session persistence (`SessionRecord`), DST-proof consent validity computation,
//! idempotent revocation outcomes, and cross-session account reconciliation.

use std::collections::HashSet;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result, SessionEndReason};
use crate::models::account::{AccountResource, SchemeName};
use crate::models::aspsp::{AspspData, PsuType};
use crate::models::session::Access;
use crate::secret::SessionId;
use crate::types::{AccountUid, AspspRef};

/// Versioned schema identifier for persisted [`SessionRecord`] JSON payloads.
pub const SESSION_RECORD_FORMAT: &str = "rs-enablebanking-session/1";

/// Outcome of an idempotent [`crate::Client::revoke_session`] call (`DELETE /sessions/{id}`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationOutcome {
    /// Session was actively revoked (`200 OK`).
    Revoked,
    /// Session had already ended prior to the revocation request (`EXPIRED_SESSION`,
    /// `CLOSED_SESSION`, `REVOKED_SESSION`, `SESSION_DOES_NOT_EXIST`, `WRONG_SESSION_STATUS`,
    /// or bare HTTP `404` without an `ErrorCode`).
    AlreadyEnded(SessionEndReason),
}

/// Portable persisted representation of an authorized Enable Banking session.
///
/// Captures the full one-time [`AccountResource`] list returned by `POST /sessions` along
/// with consent validity metadata so callers can check expiry horizons, iterate over
/// queryable [`AccountUid`]s, and reconcile accounts across 90/180-day consent renewals.
///
/// Free of RSA private keys, Bearer JWTs, and OAuth authorization codes, while holding
/// [`SessionId`] and account PII that callers must encrypt at rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SessionRecord {
    /// Versioned format tag (must equal [`SESSION_RECORD_FORMAT`]).
    pub format: String,
    /// Enable Banking session identifier (redacted in `Debug` / `Display`).
    pub session_id: SessionId,
    /// Target ASPSP `(name, country)` identity.
    pub aspsp: AspspRef,
    /// Authorized PSU type.
    pub psu_type: PsuType,
    /// Granted consent access scope and UTC expiration.
    pub access: Access,
    /// Full account resources captured from `POST /sessions`.
    pub accounts: Vec<AccountResource>,
    /// UTC timestamp when the session record was created.
    pub created_at: Timestamp,
    /// Optional UTC timestamp when the session was authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_at: Option<Timestamp>,
}

impl SessionRecord {
    /// Construct a new [`SessionRecord`] tagged with [`SESSION_RECORD_FORMAT`].
    #[must_use]
    pub fn new(
        session_id: SessionId,
        aspsp: AspspRef,
        psu_type: PsuType,
        access: Access,
        accounts: Vec<AccountResource>,
        created_at: Timestamp,
        authorized_at: Option<Timestamp>,
    ) -> Self {
        Self {
            format: SESSION_RECORD_FORMAT.to_owned(),
            session_id,
            aspsp,
            psu_type,
            access,
            accounts,
            created_at,
            authorized_at,
        }
    }

    /// Serialize this [`SessionRecord`] into a versioned JSON string.
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string(self)
            .map_err(|e| Error::InvalidConfig(format!("failed to serialize SessionRecord: {e}")))
    }

    /// Deserialize and validate a [`SessionRecord`] from JSON.
    ///
    /// Rejects unknown fields and mismatched `format` tags.
    pub fn from_json(json: &str) -> Result<Self> {
        let parsed: Self = serde_json::from_str(json)
            .map_err(|e| Error::InvalidConfig(format!("invalid SessionRecord JSON: {e}")))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Return the UTC consent expiration timestamp (`access.valid_until`).
    #[must_use]
    pub fn valid_until(&self) -> Timestamp {
        self.access.valid_until
    }

    /// Return `true` if the consent has already expired at UTC timestamp `now`.
    #[must_use]
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.access.valid_until
    }

    /// Return `true` if the consent is already expired or will expire within `horizon` of `now`.
    #[must_use]
    pub fn expires_within(&self, now: Timestamp, horizon: SignedDuration) -> bool {
        now + horizon >= self.access.valid_until
    }

    /// Iterate over accounts that have a queryable session-scoped [`AccountUid`].
    ///
    /// Blocked or closed accounts (`uid == None`) are skipped cleanly.
    pub fn queryable_accounts(&self) -> impl Iterator<Item = (&AccountUid, &AccountResource)> {
        self.accounts
            .iter()
            .filter_map(|account| account.uid.as_ref().map(|uid| (uid, account)))
    }

    fn validate(&self) -> Result<()> {
        if self.format != SESSION_RECORD_FORMAT {
            return Err(Error::InvalidConfig(format!(
                "unsupported SessionRecord format '{}', expected '{SESSION_RECORD_FORMAT}'",
                self.format
            )));
        }
        Ok(())
    }
}

/// Compute a DST-proof pure-UTC `valid_until` timestamp from `aspsp.maximum_consent_validity`.
///
/// Always performs pure UTC second arithmetic (`now + maximum_consent_validity - safety_margin`)
/// so autumn daylight-saving transitions never add an extra hour and trigger `422` errors on
/// `POST /auth`.
///
/// # Errors
/// Returns [`Error::InvalidConfig`] if `aspsp.maximum_consent_validity <= 0`,
/// `safety_margin` is negative, or `safety_margin >= maximum_consent_validity`.
pub fn compute_valid_until(
    aspsp: &AspspData,
    now: Timestamp,
    safety_margin: SignedDuration,
) -> Result<Timestamp> {
    if aspsp.maximum_consent_validity <= 0 {
        return Err(Error::InvalidConfig(format!(
            "ASPSP '{}' maximum_consent_validity must be positive, got {}",
            aspsp.name, aspsp.maximum_consent_validity
        )));
    }
    if safety_margin.is_negative() {
        return Err(Error::InvalidConfig(
            "safety_margin must not be negative".into(),
        ));
    }

    let max_duration = SignedDuration::from_secs(aspsp.maximum_consent_validity);
    if safety_margin >= max_duration {
        return Err(Error::InvalidConfig(format!(
            "safety_margin ({}s) must be strictly less than maximum_consent_validity ({}s)",
            safety_margin.as_secs(),
            aspsp.maximum_consent_validity
        )));
    }

    Ok(now + (max_duration - safety_margin))
}

/// Strategy used by [`reconcile_session_accounts`] to match an account across consent renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReconciliationStrategy {
    /// Matched via primary `identification_hash`.
    PrimaryHash,
    /// Matched uniquely via intersecting `identification_hashes`.
    SecondaryHash,
    /// Matched uniquely via normalized IBAN or `(scheme_name, identification)`.
    AccountId,
}

/// Single deterministic account match produced by [`reconcile_session_accounts`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccountMatch<'a> {
    /// Account record from the previous session.
    pub previous: &'a AccountResource,
    /// Matched account record from the renewed session (carrying the new [`AccountUid`]).
    pub renewed: &'a AccountResource,
    /// Matching tier that uniquely paired these accounts.
    pub strategy: ReconciliationStrategy,
}

/// Result of reconciling accounts from a previous session against a renewed session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReconciliationReport<'a> {
    /// Uniquely matched account pairs.
    pub matched: Vec<AccountMatch<'a>>,
    /// Accounts from the previous session that had no match in the renewed session.
    pub unmatched_previous: Vec<&'a AccountResource>,
    /// Accounts in the renewed session that were not present in the previous session.
    pub newly_added: Vec<&'a AccountResource>,
    /// Previous accounts that had multiple equally ranked candidates in the renewed session.
    pub ambiguous: Vec<&'a AccountResource>,
}

/// Reconcile accounts across a 90/180-day consent renewal where Enable Banking issues fresh
/// session-scoped [`AccountUid`]s.
///
/// Uses a 3-tier deterministic strategy (matching each renewed account at most once):
/// 1. Exact `identification_hash` equality ([`ReconciliationStrategy::PrimaryHash`])
/// 2. Unique intersection over `identification_hashes` ([`ReconciliationStrategy::SecondaryHash`])
/// 3. Unique match on normalized IBAN or `(scheme_name, identification)`
///    ([`ReconciliationStrategy::AccountId`])
///
/// Ties (>1 candidate) are never guessed and are reported in [`ReconciliationReport::ambiguous`].
///
/// # Examples
/// ```
/// use rs_enablebanking::{AccountResource, ReconciliationStrategy, reconcile_session_accounts};
///
/// let prev: Vec<AccountResource> = serde_json::from_str(
///     r#"[{"uid":"aaaa0001-0000-4000-8000-000000000001","currency":"EUR","identification_hash":"hash-1"}]"#,
/// ).unwrap();
/// let renewed: Vec<AccountResource> = serde_json::from_str(
///     r#"[{"uid":"bbbb0001-0000-4000-8000-000000000001","currency":"EUR","identification_hash":"hash-1"}]"#,
/// ).unwrap();
///
/// let report = reconcile_session_accounts(&prev, &renewed);
/// assert_eq!(report.matched.len(), 1);
/// assert_eq!(report.matched[0].strategy, ReconciliationStrategy::PrimaryHash);
/// assert!(report.unmatched_previous.is_empty());
/// assert!(report.newly_added.is_empty());
/// ```
#[must_use]
pub fn reconcile_session_accounts<'a>(
    previous: &'a [AccountResource],
    renewed: &'a [AccountResource],
) -> ReconciliationReport<'a> {
    let mut matched = Vec::new();
    let mut matched_prev = vec![false; previous.len()];
    let mut matched_ren = vec![false; renewed.len()];
    let mut ambiguous_prev = vec![false; previous.len()];

    // Tier 1: Primary identification_hash
    run_matching_tier(
        previous,
        renewed,
        &mut matched_prev,
        &mut matched_ren,
        &mut ambiguous_prev,
        &mut matched,
        ReconciliationStrategy::PrimaryHash,
        |p, r| p.identification_hash == r.identification_hash,
    );

    // Tier 2: Secondary identification_hashes intersection
    run_matching_tier(
        previous,
        renewed,
        &mut matched_prev,
        &mut matched_ren,
        &mut ambiguous_prev,
        &mut matched,
        ReconciliationStrategy::SecondaryHash,
        shares_secondary_hash,
    );

    // Tier 3: Normalized IBAN or (scheme_name, identification)
    run_matching_tier(
        previous,
        renewed,
        &mut matched_prev,
        &mut matched_ren,
        &mut ambiguous_prev,
        &mut matched,
        ReconciliationStrategy::AccountId,
        shares_account_id,
    );

    let mut unmatched_previous = Vec::new();
    let mut ambiguous = Vec::new();
    for (idx, account) in previous.iter().enumerate() {
        if matched_prev[idx] {
            continue;
        }
        if ambiguous_prev[idx] {
            ambiguous.push(account);
        } else {
            unmatched_previous.push(account);
        }
    }

    let newly_added = renewed
        .iter()
        .enumerate()
        .filter_map(|(idx, account)| (!matched_ren[idx]).then_some(account))
        .collect();

    ReconciliationReport {
        matched,
        unmatched_previous,
        newly_added,
        ambiguous,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_matching_tier<'a, F>(
    previous: &'a [AccountResource],
    renewed: &'a [AccountResource],
    matched_prev: &mut [bool],
    matched_ren: &mut [bool],
    ambiguous_prev: &mut [bool],
    matched: &mut Vec<AccountMatch<'a>>,
    strategy: ReconciliationStrategy,
    predicate: F,
) where
    F: Fn(&AccountResource, &AccountResource) -> bool,
{
    let mut candidate_pairs: Vec<(usize, Vec<usize>)> = Vec::new();
    let mut renewed_claim_counts = vec![0usize; renewed.len()];

    for (p_idx, prev) in previous.iter().enumerate() {
        if matched_prev[p_idx] || ambiguous_prev[p_idx] {
            continue;
        }
        let candidates: Vec<usize> = renewed
            .iter()
            .enumerate()
            .filter_map(|(r_idx, ren)| {
                (!matched_ren[r_idx] && predicate(prev, ren)).then_some(r_idx)
            })
            .collect();

        if candidates.len() == 1 {
            renewed_claim_counts[candidates[0]] += 1;
            candidate_pairs.push((p_idx, candidates));
        } else if candidates.len() > 1 {
            ambiguous_prev[p_idx] = true;
        }
    }

    for (p_idx, candidates) in candidate_pairs {
        let r_idx = candidates[0];
        if renewed_claim_counts[r_idx] == 1 {
            matched_prev[p_idx] = true;
            matched_ren[r_idx] = true;
            matched.push(AccountMatch {
                previous: &previous[p_idx],
                renewed: &renewed[r_idx],
                strategy,
            });
        } else {
            ambiguous_prev[p_idx] = true;
        }
    }
}

fn shares_secondary_hash(a: &AccountResource, b: &AccountResource) -> bool {
    let mut a_hashes: HashSet<&str> = HashSet::new();
    a_hashes.insert(a.identification_hash.as_str());
    for h in &a.identification_hashes {
        a_hashes.insert(h.as_str());
    }

    if a_hashes.contains(b.identification_hash.as_str()) {
        return true;
    }
    b.identification_hashes
        .iter()
        .any(|h| a_hashes.contains(h.as_str()))
}

fn shares_account_id(a: &AccountResource, b: &AccountResource) -> bool {
    let a_ids = collect_account_id_keys(a);
    if a_ids.is_empty() {
        return false;
    }
    let b_ids = collect_account_id_keys(b);
    a_ids.iter().any(|key| b_ids.contains(key))
}

fn collect_account_id_keys(account: &AccountResource) -> HashSet<(String, String)> {
    let mut keys = HashSet::new();

    if let Some(primary) = &account.account_id {
        if let Some(iban) = &primary.iban {
            keys.insert((
                SchemeName::Iban.as_str().to_owned(),
                iban.as_str().to_owned(),
            ));
        }
        if let Some(other) = &primary.other {
            insert_generic_key(&mut keys, other.scheme_name.as_ref(), &other.identification);
        }
    }

    for entry in &account.all_account_ids {
        insert_generic_key(&mut keys, entry.scheme_name.as_ref(), &entry.identification);
    }

    keys
}

fn insert_generic_key(
    keys: &mut HashSet<(String, String)>,
    scheme: Option<&SchemeName>,
    raw_id: &str,
) {
    let normalized: String = raw_id
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if normalized.is_empty() {
        return;
    }
    let scheme_str = scheme.map_or("OTHER", SchemeName::as_str).to_owned();
    keys.insert((scheme_str, normalized));
}
