//! Read-only Enable Banking AIS [`Client`], [`ClientBuilder`], and defense-in-depth route
//! allowlist covering all 10 AIS and discovery endpoints.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::{debug, trace};
use url::Url;

use crate::auth::TokenProvider;
use crate::callback::PendingAuth;
use crate::clock::{Clock, SystemClock};
use crate::error::{Error, Result, SessionEndReason, classify_api_error};
use crate::models::account::AccountResource;
use crate::models::application::ApplicationInfo;
use crate::models::aspsp::{AspspData, AspspsFilter, GetAspspsResponse};
use crate::models::balance::{BalanceResource, HalBalances};
use crate::models::session::{
    AuthorizeSessionResponse, GetSessionResponse, StartAuthRequest, StartAuthResponse,
    StartedAuthorization, validate_redirect_url,
};
use crate::models::transaction::{HalTransactions, Transaction};
use crate::pagination::{
    FetchCompleteness, PaginationOptions, TransactionPage, TransactionPageSet, TransactionsQuery,
};
use crate::psu::PsuHeaders;
use crate::secret::{AuthCode, SessionId};
use crate::session::RevocationOutcome;
#[cfg(feature = "http")]
use crate::transport::HttpTransport;
use crate::transport::{HttpMethod, HttpRequest, HttpResponse, Transport};
use crate::types::{AccountUid, TransactionHandle};
use crate::wire::describe_payload_shape;

/// Official Enable Banking API base URL (shared across `SANDBOX` and `PRODUCTION`).
pub const DEFAULT_BASE_URL: &str = "https://api.enablebanking.com";

/// Defense-in-depth read-only route allowlist covering all 10 AIS & discovery endpoints.
pub const ALLOWED_AIS_ROUTES: &[(HttpMethod, &str)] = &[
    (HttpMethod::Get, "/application"),
    (HttpMethod::Get, "/aspsps"),
    (HttpMethod::Post, "/auth"),
    (HttpMethod::Post, "/sessions"),
    (HttpMethod::Get, "/sessions/{session_id}"),
    (HttpMethod::Delete, "/sessions/{session_id}"),
    (HttpMethod::Get, "/accounts/{account_id}/details"),
    (HttpMethod::Get, "/accounts/{account_id}/balances"),
    (HttpMethod::Get, "/accounts/{account_id}/transactions"),
    (
        HttpMethod::Get,
        "/accounts/{account_id}/transactions/{transaction_id}",
    ),
];

struct ClientInner {
    token_provider: Arc<dyn TokenProvider>,
    transport: Arc<dyn Transport>,
    base_url: Url,
    clock: Arc<dyn Clock>,
    allow_insecure_redirect_urls: bool,
}

/// Builder for [`Client`].
pub struct ClientBuilder {
    token_provider: Arc<dyn TokenProvider>,
    transport: Option<Arc<dyn Transport>>,
    base_url: String,
    clock: Arc<dyn Clock>,
    allow_insecure_redirect_urls: bool,
}

impl ClientBuilder {
    /// Inject a custom sans-I/O [`Transport`] (shared across multiple [`Client`] instances
    /// for multi-application / multi-tenant isolation).
    #[must_use]
    pub fn transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Override the Enable Banking API base URL (default: [`DEFAULT_BASE_URL`]).
    #[must_use]
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }

    /// Inject a custom [`Clock`] for deterministic timestamps and `Retry-After` parsing.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Allow non-`https://` `redirect_url` values in `start_authorization` for local test
    /// harnesses only (default: `false`).
    #[must_use]
    pub fn allow_insecure_redirect_urls_for_tests(mut self, allow: bool) -> Self {
        self.allow_insecure_redirect_urls = allow;
        self
    }

    /// Validate configuration and construct the [`Client`].
    ///
    /// # Errors
    /// - [`Error::InvalidConfig`] if `base_url` is malformed, uses a non-HTTP(S) scheme,
    ///   lacks a host, or if no custom [`Transport`] was provided when the `http` feature
    ///   is disabled.
    /// - [`Error::Transport`] if initializing the default `HttpTransport` fails.
    pub fn build(self) -> Result<Client> {
        let trimmed_base = self.base_url.trim().trim_end_matches('/');
        let base_url = Url::parse(trimmed_base)
            .map_err(|_| Error::InvalidConfig("invalid Enable Banking base_url".into()))?;
        if !matches!(base_url.scheme(), "https" | "http") || base_url.host_str().is_none() {
            return Err(Error::InvalidConfig(
                "base_url must be a valid http(s) URL with a host".into(),
            ));
        }

        let transport = match self.transport {
            Some(t) => t,
            None => {
                #[cfg(feature = "http")]
                {
                    Arc::new(HttpTransport::new()?)
                }
                #[cfg(not(feature = "http"))]
                {
                    return Err(Error::InvalidConfig(
                        "a custom Transport must be configured when the 'http' feature is disabled"
                            .into(),
                    ));
                }
            }
        };

        Ok(Client {
            inner: Arc::new(ClientInner {
                token_provider: self.token_provider,
                transport,
                base_url,
                clock: self.clock,
                allow_insecure_redirect_urls: self.allow_insecure_redirect_urls,
            }),
        })
    }
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("base_url", &self.base_url)
            .field("has_custom_transport", &self.transport.is_some())
            .field(
                "allow_insecure_redirect_urls",
                &self.allow_insecure_redirect_urls,
            )
            .finish()
    }
}

/// Read-only Enable Banking AIS API client.
///
/// `Client` is cheaply [`Clone`]-able (wrapping an `Arc`), holds zero process-global state,
/// and supports multiple concurrent Enable Banking applications sharing one [`Transport`].
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.inner.base_url.as_str())
            .finish()
    }
}

impl Client {
    /// Start building a [`Client`] with the supplied async [`TokenProvider`].
    #[must_use]
    pub fn builder(token_provider: Arc<dyn TokenProvider>) -> ClientBuilder {
        ClientBuilder {
            token_provider,
            transport: None,
            base_url: DEFAULT_BASE_URL.to_owned(),
            clock: Arc::new(SystemClock),
            allow_insecure_redirect_urls: false,
        }
    }

    /// Construct a [`Client`] with the default hardened [`HttpTransport`] and
    /// [`DEFAULT_BASE_URL`].
    ///
    /// # Errors
    /// Returns [`Error::Transport`] if initializing `rustls` / [`HttpTransport`] fails.
    #[cfg(feature = "http")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http")))]
    pub fn new(token_provider: Arc<dyn TokenProvider>) -> Result<Self> {
        Self::builder(token_provider).build()
    }

    /// Inspect registered Enable Banking application metadata (`GET /application`).
    ///
    /// # Errors
    /// Returns [`Error::AuthToken`], [`Error::Transport`], [`Error::ApplicationAuth`],
    /// [`Error::InvalidResponse`], or another classified API [`Error`].
    pub async fn application(&self) -> Result<ApplicationInfo> {
        let response = self
            .execute_json_request(
                HttpMethod::Get,
                "/application",
                &["application"],
                &[],
                None::<&()>,
                None,
            )
            .await?;
        decode_json(&response.body, "/application")
    }

    /// Discover supported European ASPSPs and their capabilities (`GET /aspsps`).
    ///
    /// # Errors
    /// Returns [`Error::AuthToken`], [`Error::Transport`], [`Error::ApplicationAuth`],
    /// [`Error::InvalidResponse`], or another classified API [`Error`].
    pub async fn aspsps(&self, filter: &AspspsFilter) -> Result<Vec<AspspData>> {
        let query = filter.to_query_pairs();
        let response = self
            .execute_json_request(
                HttpMethod::Get,
                "/aspsps",
                &["aspsps"],
                &query,
                None::<&()>,
                None,
            )
            .await?;
        let envelope: GetAspspsResponse = decode_json(&response.body, "/aspsps")?;
        Ok(envelope.aspsps)
    }

    /// Start a non-blocking browser/SCA consent authorization flow (`POST /auth`).
    ///
    /// Returns both the Enable Banking redirect URL response and a portable, secret-free
    /// [`PendingAuth`] record suitable for persistence across process death.
    ///
    /// # Errors
    /// - [`Error::InvalidConfig`] if `request.redirect_url` is not `https://` (unless test
    ///   override is enabled), if `request.access.valid_until` is not in the future relative
    ///   to the configured [`Clock`], or if request serialization fails.
    /// - [`Error::ApplicationAuth`] if the `redirect_url` is not whitelisted
    ///   (`REDIRECT_URI_NOT_ALLOWED`) or JWT auth fails.
    /// - [`Error::AuthToken`], [`Error::Transport`], [`Error::InvalidResponse`], or another
    ///   classified API [`Error`] (such as `WRONG_ASPSP_PROVIDED` or `WRONG_REQUEST_PARAMETERS`).
    pub async fn start_authorization(
        &self,
        request: &StartAuthRequest,
    ) -> Result<StartedAuthorization> {
        let allow_insecure =
            request.allow_insecure_redirect_url || self.inner.allow_insecure_redirect_urls;
        validate_redirect_url(&request.redirect_url, allow_insecure)?;

        let now = self.inner.clock.now();
        if request.access.valid_until <= now {
            return Err(Error::InvalidConfig(
                "access.valid_until must be in the future".into(),
            ));
        }

        let response = self
            .execute_json_request(
                HttpMethod::Post,
                "/auth",
                &["auth"],
                &[],
                Some(request),
                None,
            )
            .await?;
        let auth_response: StartAuthResponse = decode_json(&response.body, "/auth")?;
        let pending = PendingAuth::new(
            request.state.clone(),
            auth_response.authorization_id.clone(),
            request.aspsp.clone(),
            request.psu_type.clone(),
            request.redirect_url.clone(),
            request.access.valid_until,
            auth_response.psu_id_hash.clone(),
            self.inner.clock.now(),
        )?;

        Ok(StartedAuthorization {
            response: auth_response,
            pending,
        })
    }

    /// Exchange an OAuth redirect [`AuthCode`] for an authorized session (`POST /sessions`).
    ///
    /// Preserves all one-time [`AccountResource`] details returned by Enable Banking; call
    /// [`AuthorizeSessionResponse::into_session_record`] to persist them cleanly.
    ///
    /// # Errors
    /// - [`Error::AuthCode`] if the authorization code is expired, invalid, or already used.
    /// - [`Error::AuthToken`], [`Error::Transport`], [`Error::ApplicationAuth`],
    ///   [`Error::InvalidResponse`], or another classified API [`Error`].
    pub async fn create_session(&self, code: &AuthCode) -> Result<AuthorizeSessionResponse> {
        #[derive(Serialize)]
        struct CreateSessionBody<'a> {
            code: &'a str,
        }

        let body = CreateSessionBody {
            code: code.expose(),
        };
        let response = self
            .execute_json_request(
                HttpMethod::Post,
                "/sessions",
                &["sessions"],
                &[],
                Some(&body),
                None,
            )
            .await?;
        decode_json(&response.body, "/sessions")
    }

    /// Fetch current session status and account summaries (`GET /sessions/{session_id}`).
    ///
    /// # Errors
    /// Returns [`Error::SessionInvalid`], [`Error::ApplicationAuth`], [`Error::ResourceNotFound`],
    /// [`Error::AuthToken`], [`Error::Transport`], or [`Error::InvalidResponse`].
    pub async fn session(&self, session_id: &SessionId) -> Result<GetSessionResponse> {
        let response = self
            .execute_json_request(
                HttpMethod::Get,
                "/sessions/{session_id}",
                &["sessions", session_id.as_str()],
                &[],
                None::<&()>,
                None,
            )
            .await?;
        decode_json(&response.body, "/sessions/{session_id}")
    }

    /// Idempotently revoke/close an Enable Banking session (`DELETE /sessions/{session_id}`).
    ///
    /// - Returns `Ok(RevocationOutcome::Revoked)` on HTTP `2xx`.
    /// - Returns `Ok(RevocationOutcome::AlreadyEnded(reason))` when Enable Banking reports
    ///   `EXPIRED_SESSION`, `CLOSED_SESSION`, `REVOKED_SESSION`, `SESSION_DOES_NOT_EXIST`,
    ///   `WRONG_SESSION_STATUS`, or bare HTTP `404` (without an `ErrorCode`).
    /// - Preserves `Err(...)` on coded `404` responses (such as `ACCOUNT_DOES_NOT_EXIST`),
    ///   `403`, `429`, `5xx`, or transport faults so live consents are never silently dropped
    ///   locally.
    pub async fn revoke_session(
        &self,
        session_id: &SessionId,
        psu: &PsuHeaders,
    ) -> Result<RevocationOutcome> {
        let result = self
            .execute_json_request(
                HttpMethod::Delete,
                "/sessions/{session_id}",
                &["sessions", session_id.as_str()],
                &[],
                None::<&()>,
                Some(psu),
            )
            .await;

        match result {
            Ok(_) => Ok(RevocationOutcome::Revoked),
            Err(Error::SessionInvalid { reason, .. }) => {
                Ok(RevocationOutcome::AlreadyEnded(reason))
            }
            Err(Error::ResourceNotFound { api })
                if api.status() == 404 && api.error_code().is_none() =>
            {
                Ok(RevocationOutcome::AlreadyEnded(SessionEndReason::NotFound))
            }
            Err(other) => Err(other),
        }
    }

    /// Fetch full account details (`GET /accounts/{account_id}/details`).
    ///
    /// # Errors
    /// Returns [`Error::SessionInvalid`], [`Error::RateLimited`], [`Error::PsuHeader`],
    /// [`Error::ResourceNotFound`], [`Error::AspspTransient`], [`Error::AuthToken`],
    /// [`Error::Transport`], or [`Error::InvalidResponse`].
    pub async fn account_details(
        &self,
        account_uid: &AccountUid,
        psu: &PsuHeaders,
    ) -> Result<AccountResource> {
        let response = self
            .execute_json_request(
                HttpMethod::Get,
                "/accounts/{account_id}/details",
                &["accounts", account_uid.as_str(), "details"],
                &[],
                None::<&()>,
                Some(psu),
            )
            .await?;
        decode_json(&response.body, "/accounts/{account_id}/details")
    }

    /// Fetch all balances reported for an account (`GET /accounts/{account_id}/balances`).
    ///
    /// # Errors
    /// Returns [`Error::SessionInvalid`], [`Error::RateLimited`], [`Error::PsuHeader`],
    /// [`Error::ResourceNotFound`], [`Error::AspspTransient`], [`Error::AuthToken`],
    /// [`Error::Transport`], or [`Error::InvalidResponse`].
    pub async fn balances(
        &self,
        account_uid: &AccountUid,
        psu: &PsuHeaders,
    ) -> Result<Vec<BalanceResource>> {
        let response = self
            .execute_json_request(
                HttpMethod::Get,
                "/accounts/{account_id}/balances",
                &["accounts", account_uid.as_str(), "balances"],
                &[],
                None::<&()>,
                Some(psu),
            )
            .await?;
        let envelope: HalBalances = decode_json(&response.body, "/accounts/{account_id}/balances")?;
        Ok(envelope.balances)
    }

    /// Fetch a single page of transactions (`GET /accounts/{account_id}/transactions`).
    ///
    /// # Errors
    /// Returns [`Error::SessionInvalid`], [`Error::RateLimited`], [`Error::PsuHeader`],
    /// [`Error::InvalidDatePeriod`], [`Error::ResourceNotFound`], [`Error::AspspTransient`],
    /// [`Error::AuthToken`], [`Error::Transport`], or [`Error::InvalidResponse`].
    pub async fn transactions_page(
        &self,
        account_uid: &AccountUid,
        query: &TransactionsQuery,
        continuation_key: Option<&str>,
        psu: &PsuHeaders,
    ) -> Result<TransactionPage> {
        let query_pairs = query.to_query_pairs(continuation_key);
        let response = self
            .execute_json_request(
                HttpMethod::Get,
                "/accounts/{account_id}/transactions",
                &["accounts", account_uid.as_str(), "transactions"],
                &query_pairs,
                None::<&()>,
                Some(psu),
            )
            .await?;
        let envelope: HalTransactions =
            decode_json(&response.body, "/accounts/{account_id}/transactions")?;
        Ok(TransactionPage {
            transactions: envelope.transactions,
            continuation_key: envelope.continuation_key,
        })
    }

    /// Fetch all pages of transactions with strict verbatim query & `PsuHeaders` replay,
    /// empty-page continuation, full `HashSet` cycle detection, bounded `max_pages`, and
    /// partial-result preservation on mid-stream faults.
    ///
    /// - If page 1 fails, returns `Err(error)`.
    /// - If page `k > 1` fails, repeats a previously seen `continuation_key`, or hits
    ///   `options.max_pages` while more pages remain, returns `Ok(TransactionPageSet)` with
    ///   pages `1..=k-1` intact and [`FetchCompleteness::PartialFailure`].
    ///
    /// # Errors
    /// - [`Error::InvalidConfig`] if `options.max_pages == 0`.
    /// - Any page-1 error from [`Self::transactions_page`] (page `k > 1` faults are captured
    ///   inside [`FetchCompleteness::PartialFailure`] instead of discarding prior pages).
    pub async fn transactions_all(
        &self,
        account_uid: &AccountUid,
        query: &TransactionsQuery,
        options: PaginationOptions,
        psu: &PsuHeaders,
    ) -> Result<TransactionPageSet> {
        options.validate()?;

        // Snapshot query and PSU headers verbatim for every follow-up page.
        let frozen_query = query.clone();
        let frozen_psu = psu.clone();

        let mut all_transactions = Vec::new();
        let mut pages_fetched: usize = 0;
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut next_key: Option<String> = None;

        loop {
            let page_result = self
                .transactions_page(account_uid, &frozen_query, next_key.as_deref(), &frozen_psu)
                .await;

            let page = match page_result {
                Ok(page) => page,
                Err(err) => {
                    if pages_fetched == 0 {
                        return Err(err);
                    }
                    return Ok(TransactionPageSet {
                        transactions: all_transactions,
                        pages_fetched,
                        completeness: FetchCompleteness::PartialFailure {
                            last_continuation_key: next_key,
                            error: Box::new(err),
                        },
                    });
                }
            };

            pages_fetched += 1;
            all_transactions.extend(page.transactions);

            let Some(returned_key) = page.continuation_key else {
                return Ok(TransactionPageSet {
                    transactions: all_transactions,
                    pages_fetched,
                    completeness: FetchCompleteness::Complete,
                });
            };

            if !seen_keys.insert(returned_key.clone()) {
                return Ok(TransactionPageSet {
                    transactions: all_transactions,
                    pages_fetched,
                    completeness: FetchCompleteness::PartialFailure {
                        last_continuation_key: Some(returned_key),
                        error: Box::new(Error::PaginationCycle { pages_fetched }),
                    },
                });
            }

            if pages_fetched >= options.max_pages {
                return Ok(TransactionPageSet {
                    transactions: all_transactions,
                    pages_fetched,
                    completeness: FetchCompleteness::PartialFailure {
                        last_continuation_key: Some(returned_key),
                        error: Box::new(Error::PaginationLimitExceeded {
                            max_pages: options.max_pages,
                        }),
                    },
                });
            }

            next_key = Some(returned_key);
        }
    }

    /// Fetch full details for a single transaction
    /// (`GET /accounts/{account_id}/transactions/{transaction_id}`).
    ///
    /// # Errors
    /// Returns [`Error::SessionInvalid`], [`Error::RateLimited`], [`Error::PsuHeader`],
    /// [`Error::ResourceNotFound`] (e.g., `TRANSACTION_DOES_NOT_EXIST` if the ephemeral
    /// handle rotated), [`Error::AspspTransient`], [`Error::AuthToken`],
    /// [`Error::Transport`], or [`Error::InvalidResponse`].
    pub async fn transaction_details(
        &self,
        account_uid: &AccountUid,
        transaction_id: &TransactionHandle,
        psu: &PsuHeaders,
    ) -> Result<Transaction> {
        let response = self
            .execute_json_request(
                HttpMethod::Get,
                "/accounts/{account_id}/transactions/{transaction_id}",
                &[
                    "accounts",
                    account_uid.as_str(),
                    "transactions",
                    transaction_id.as_str(),
                ],
                &[],
                None::<&()>,
                Some(psu),
            )
            .await?;
        decode_json(
            &response.body,
            "/accounts/{account_id}/transactions/{transaction_id}",
        )
    }

    async fn execute_json_request<B: Serialize>(
        &self,
        method: HttpMethod,
        route_template: &str,
        path_segments: &[&str],
        query_pairs: &[(&str, String)],
        body: Option<&B>,
        psu: Option<&PsuHeaders>,
    ) -> Result<HttpResponse> {
        enforce_read_only_route(method, route_template)?;

        let url = build_endpoint_url(&self.inner.base_url, path_segments, query_pairs)?;
        let serialized_body = match body {
            Some(payload) => Some(serde_json::to_vec(payload).map_err(|e| {
                Error::InvalidConfig(format!("failed to serialize request body: {e}"))
            })?),
            None => None,
        };

        let headers = psu.map(PsuHeaders::to_header_pairs).unwrap_or_default();
        let token = self.inner.token_provider.bearer_token().await?;

        trace!(
            method = method.as_str(),
            route = route_template,
            query_count = query_pairs.len(),
            psu_header_count = headers.len(),
            "sending Enable Banking AIS request"
        );

        let request = HttpRequest {
            method,
            url,
            authorization: Some(token),
            headers,
            body: serialized_body,
        };

        let response = self.inner.transport.send(request).await?;
        trace!(
            method = method.as_str(),
            route = route_template,
            status = response.status,
            body_bytes = response.body.len(),
            "received Enable Banking AIS response"
        );

        if (200..300).contains(&response.status) {
            return Ok(response);
        }

        let retry_after = response.header_value("retry-after");
        Err(classify_api_error(
            response.status,
            &response.body,
            retry_after,
            self.inner.clock.now(),
        ))
    }
}

pub(crate) fn enforce_read_only_route(method: HttpMethod, route_template: &str) -> Result<()> {
    if ALLOWED_AIS_ROUTES.contains(&(method, route_template)) {
        Ok(())
    } else {
        Err(Error::ReadOnlyViolation {
            method: method.as_str().to_owned(),
            path: route_template.to_owned(),
        })
    }
}

fn build_endpoint_url(
    base_url: &Url,
    path_segments: &[&str],
    query_pairs: &[(&str, String)],
) -> Result<String> {
    let mut url = base_url.clone();
    {
        let mut segments = url.path_segments_mut().map_err(|()| {
            Error::InvalidConfig("base_url cannot be used as a hierarchical HTTP base".into())
        })?;
        segments.pop_if_empty();
        for segment in path_segments {
            segments.push(segment);
        }
    }

    if !query_pairs.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in query_pairs {
            pairs.append_pair(key, value);
        }
    }

    Ok(url.into())
}

fn decode_json<T: DeserializeOwned>(body: &[u8], route_template: &str) -> Result<T> {
    match serde_json::from_slice::<T>(body) {
        Ok(parsed) => Ok(parsed),
        Err(err) => {
            if let Ok(value) = serde_json::from_slice::<Value>(body) {
                let shape = describe_payload_shape(&value);
                debug!(
                    route = route_template,
                    payload_shape = %shape,
                    "failed to deserialize Enable Banking response payload"
                );
            } else {
                debug!(
                    route = route_template,
                    body_bytes = body.len(),
                    "Enable Banking response body was not valid JSON"
                );
            }
            Err(Error::InvalidResponse(format!(
                "failed to decode response for {route_template}: {err}"
            )))
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn read_only_route_allowlist_contains_and_allows_exact_10_ais_routes() {
        let expected_allowed = [
            (HttpMethod::Get, "/application"),
            (HttpMethod::Get, "/aspsps"),
            (HttpMethod::Post, "/auth"),
            (HttpMethod::Post, "/sessions"),
            (HttpMethod::Get, "/sessions/{session_id}"),
            (HttpMethod::Delete, "/sessions/{session_id}"),
            (HttpMethod::Get, "/accounts/{account_id}/details"),
            (HttpMethod::Get, "/accounts/{account_id}/balances"),
            (HttpMethod::Get, "/accounts/{account_id}/transactions"),
            (
                HttpMethod::Get,
                "/accounts/{account_id}/transactions/{transaction_id}",
            ),
        ];

        assert_eq!(ALLOWED_AIS_ROUTES.len(), expected_allowed.len());
        for (method, path) in expected_allowed {
            assert!(ALLOWED_AIS_ROUTES.contains(&(method, path)));
            assert!(enforce_read_only_route(method, path).is_ok());
        }
    }

    #[test]
    fn read_only_route_allowlist_blocks_payment_write_and_wrong_method_routes() {
        for (expected_method, expected_path) in [
            (HttpMethod::Post, "/payments"),
            (HttpMethod::Get, "/payments/{payment_id}"),
            (HttpMethod::Post, "/payments/{payment_id}/submit"),
            (HttpMethod::Delete, "/payments/{payment_id}"),
            (HttpMethod::Post, "/accounts/{account_id}/transactions"),
            (HttpMethod::Delete, "/accounts/{account_id}/details"),
            (HttpMethod::Post, "/accounts/{account_id}/balances"),
            (HttpMethod::Get, "/auth"),
            (HttpMethod::Delete, "/application"),
            (HttpMethod::Post, "/aspsps"),
            (HttpMethod::Get, "/sessions"),
            (HttpMethod::Post, "/sessions/{session_id}"),
        ] {
            let err = enforce_read_only_route(expected_method, expected_path).unwrap_err();
            let Error::ReadOnlyViolation {
                method: actual_method,
                path: actual_path,
            } = err
            else {
                panic!("expected ReadOnlyViolation, got {err:?}");
            };
            assert_eq!(actual_method, expected_method.as_str());
            assert_eq!(actual_path, expected_path);
        }
    }
}
