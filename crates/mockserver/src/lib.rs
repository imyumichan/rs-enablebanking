//! Offline synthetic Enable Banking protocol server for `rs-enablebanking` tests.
//!
//! Implements [`rs_enablebanking::Transport`] directly for in-process sans-I/O testing
//! (working even under `--no-default-features`) AND can bind an ephemeral loopback TCP
//! HTTP/1.1 listener (`127.0.0.1:0`) via [`MockServer::spawn_http`] to exercise
//! `HttpTransport`, JWT header forwarding, `307` redirect blocking, and `Retry-After`
//! parsing over real sockets.

pub mod scenarios;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use rs_enablebanking::{
    BoxFuture, HttpMethod, HttpRequest, HttpResponse, Transport, TransportError,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use url::Url;

use crate::scenarios::{
    DUMMY_TX_HANDLE_1, PaginationScenario, RevocationScenario, dummy_accounts_for_generation,
    dummy_application_json, dummy_aspsps_catalog, dummy_balances_for_uid, dummy_transactions_page1,
    dummy_transactions_page3,
};

/// Custom Bearer JWT verification callback pluggable into [`MockServer`].
pub type JwtVerifier = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Snapshot of a request received by [`MockServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRequest {
    /// HTTP method.
    pub method: HttpMethod,
    /// Normalized URL path (e.g. `"/accounts/.../transactions"`).
    pub path: String,
    /// Sorted query parameters.
    pub query: Vec<(String, String)>,
    /// Received non-Authorization headers.
    pub headers: Vec<(String, String)>,
    /// Whether an `Authorization: Bearer ...` header was present.
    pub has_authorization: bool,
    /// Raw Bearer token string (test inspection only).
    pub authorization_token: Option<String>,
    /// Raw request body bytes.
    pub body: Option<Vec<u8>>,
}

/// One-shot forced HTTP response override for fault-injection tests.
#[derive(Debug, Clone)]
pub struct ForcedResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

struct PendingAuthEntry {
    state: String,
    redirect_url: String,
    aspsp: Value,
    psu_type: String,
    access: Value,
    code: String,
    code_consumed: bool,
}

struct StoredSession {
    status: String,
    aspsp: Value,
    psu_type: String,
    access: Value,
    accounts: Vec<Value>,
}

struct ContinuationBinding {
    query_fingerprint: Vec<(String, String)>,
    psu_fingerprint: Vec<(String, String)>,
}

struct MockState {
    jwt_verifier: Option<JwtVerifier>,
    pagination: PaginationScenario,
    revocation: RevocationScenario,
    empty_accounts_on_session: bool,
    strict_continuation_binding: bool,
    next_auth_seq: u32,
    next_session_seq: u32,
    pending_auths: HashMap<String, PendingAuthEntry>,
    sessions: HashMap<String, StoredSession>,
    uid_to_session: HashMap<String, String>,
    continuation_bindings: HashMap<String, ContinuationBinding>,
    forced_responses: Vec<ForcedResponse>,
    recorded: Vec<RecordedRequest>,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            jwt_verifier: None,
            pagination: PaginationScenario::StandardWithEmptyMiddlePage,
            revocation: RevocationScenario::Stateful,
            empty_accounts_on_session: false,
            strict_continuation_binding: true,
            next_auth_seq: 0,
            next_session_seq: 0,
            pending_auths: HashMap::new(),
            sessions: HashMap::new(),
            uid_to_session: HashMap::new(),
            continuation_bindings: HashMap::new(),
            forced_responses: Vec::new(),
            recorded: Vec::new(),
        }
    }
}

/// Stateful offline Enable Banking mock server supporting both in-process [`Transport`]
/// and loopback HTTP/1.1 execution.
#[derive(Clone, Default)]
pub struct MockServer {
    state: Arc<Mutex<MockState>>,
}

impl MockServer {
    /// Create a new [`MockServer`] with standard dummy-account protocol defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a custom Bearer JWT verifier (e.g., full RS256 cryptographic signature check).
    pub fn set_jwt_verifier(&self, verifier: JwtVerifier) {
        let mut state = self.lock();
        state.jwt_verifier = Some(verifier);
    }

    /// Configure the transaction pagination scenario.
    pub fn set_pagination_scenario(&self, scenario: PaginationScenario) {
        let mut state = self.lock();
        state.pagination = scenario;
    }

    /// Configure the `DELETE /sessions/{id}` revocation scenario.
    pub fn set_revocation_scenario(&self, scenario: RevocationScenario) {
        let mut state = self.lock();
        state.revocation = scenario;
    }

    /// Simulate Enable Banking's restricted production app with no pre-linked accounts
    /// (`POST /sessions` returns `accounts: []`).
    pub fn set_empty_accounts_on_session(&self, enabled: bool) {
        let mut state = self.lock();
        state.empty_accounts_on_session = enabled;
    }

    /// Queue a forced raw HTTP response to be returned by the next request (FIFO).
    pub fn push_forced_response(&self, response: ForcedResponse) {
        let mut state = self.lock();
        state.forced_responses.push(response);
    }

    /// Queue a `307 Temporary Redirect` response to test redirect-blocking security.
    pub fn push_redirect_307(&self, location: &str) {
        self.push_forced_response(ForcedResponse {
            status: 307,
            headers: vec![("Location".to_owned(), location.to_owned())],
            body: Vec::new(),
        });
    }

    /// Return a snapshot of all recorded requests in chronological order.
    #[must_use]
    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.lock().recorded.clone()
    }

    /// Clear recorded request history.
    pub fn clear_recorded_requests(&self) {
        self.lock().recorded.clear();
    }

    /// Mark an existing session as `EXPIRED` to test premature `401 EXPIRED_SESSION` handling.
    pub fn expire_session(&self, session_id: &str) {
        let mut state = self.lock();
        if let Some(session) = state.sessions.get_mut(session_id) {
            session.status = "EXPIRED".to_owned();
        }
    }

    /// Simulate the user approving consent in their browser and returning the callback URL.
    pub fn simulate_browser_approval(&self, authorization_id: &str) -> Result<String, String> {
        let state = self.lock();
        let entry = state
            .pending_auths
            .get(authorization_id)
            .ok_or_else(|| format!("unknown authorization_id '{authorization_id}'"))?;
        let mut url = Url::parse(&entry.redirect_url)
            .map_err(|e| format!("invalid stored redirect_url: {e}"))?;
        url.query_pairs_mut()
            .append_pair("code", &entry.code)
            .append_pair("state", &entry.state);
        Ok(url.into())
    }

    /// Simulate the user declining consent in their browser (`error=access_denied`).
    pub fn simulate_browser_denial(&self, authorization_id: &str) -> Result<String, String> {
        let state = self.lock();
        let entry = state
            .pending_auths
            .get(authorization_id)
            .ok_or_else(|| format!("unknown authorization_id '{authorization_id}'"))?;
        let mut url = Url::parse(&entry.redirect_url)
            .map_err(|e| format!("invalid stored redirect_url: {e}"))?;
        url.query_pairs_mut()
            .append_pair("error", "access_denied")
            .append_pair("error_description", "Denied data sharing consent")
            .append_pair("state", &entry.state);
        Ok(url.into())
    }

    /// Spawn a real loopback HTTP/1.1 listener (`127.0.0.1:0`) backed by this [`MockServer`].
    pub async fn spawn_http(&self) -> Result<RunningHttpMockServer, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("failed to bind loopback mock server: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect loopback address: {e}"))?;
        let base_url = format!("http://127.0.0.1:{}", addr.port());

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let server = self.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let srv = server.clone();
                        tokio::spawn(async move {
                            let _ = handle_tcp_connection(stream, srv).await;
                        });
                    }
                }
            }
        });

        Ok(RunningHttpMockServer {
            base_url,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Process a single [`HttpRequest`] synchronously against the mock state machine.
    #[must_use]
    pub fn handle_request(&self, request: HttpRequest) -> HttpResponse {
        let Ok(parsed_url) = Url::parse(&request.url) else {
            return json_error(400, "WRONG_REQUEST_PARAMETERS", "Malformed request URL");
        };

        let path = parsed_url.path().to_owned();
        let mut query: Vec<(String, String)> = parsed_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        query.sort();

        let auth_token = request
            .authorization
            .as_ref()
            .map(|t| t.expose().to_owned());
        let recorded = RecordedRequest {
            method: request.method,
            path: path.clone(),
            query: query.clone(),
            headers: request.headers.clone(),
            has_authorization: auth_token.is_some(),
            authorization_token: auth_token.clone(),
            body: request.body.clone(),
        };

        let mut state = self.lock();
        state.recorded.push(recorded);

        if !state.forced_responses.is_empty() {
            let forced = state.forced_responses.remove(0);
            return HttpResponse {
                status: forced.status,
                headers: forced.headers,
                body: forced.body,
            };
        }

        // Enforce Authorization: Bearer <JWT>
        let Some(jwt) = auth_token else {
            return json_error(
                401,
                "AUTHORIZATION_NOT_PROVIDED",
                "Missing Authorization header",
            );
        };
        if let Some(verifier) = &state.jwt_verifier
            && let Err(reason) = verifier(&jwt)
        {
            return json_error(401, "UNAUTHORIZED_ACCESS", &reason);
        }

        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (request.method, segments.as_slice()) {
            (HttpMethod::Get, ["application"]) => json_ok(dummy_application_json()),
            (HttpMethod::Get, ["aspsps"]) => handle_get_aspsps(&query),
            (HttpMethod::Post, ["auth"]) => handle_post_auth(&mut state, request.body.as_deref()),
            (HttpMethod::Post, ["sessions"]) => {
                handle_post_sessions(&mut state, request.body.as_deref())
            }
            (HttpMethod::Get, ["sessions", session_id]) => handle_get_session(&state, session_id),
            (HttpMethod::Delete, ["sessions", session_id]) => {
                handle_delete_session(&mut state, session_id)
            }
            (HttpMethod::Get, ["accounts", uid, "details"]) => {
                handle_account_details(&state, uid, &request.headers)
            }
            (HttpMethod::Get, ["accounts", uid, "balances"]) => {
                handle_account_balances(&state, uid, &request.headers)
            }
            (HttpMethod::Get, ["accounts", uid, "transactions"]) => {
                handle_account_transactions(&mut state, uid, &query, &request.headers)
            }
            (HttpMethod::Get, ["accounts", uid, "transactions", tx_id]) => {
                handle_transaction_details(&state, uid, tx_id, &request.headers)
            }
            _ => json_error(404, "WRONG_REQUEST_PARAMETERS", "Unknown mock endpoint"),
        }
    }
}

impl Transport for MockServer {
    fn send<'a>(
        &'a self,
        request: HttpRequest,
    ) -> BoxFuture<'a, std::result::Result<HttpResponse, TransportError>> {
        let server = self.clone();
        Box::pin(async move { Ok(server.handle_request(request)) })
    }
}

/// Handle to a running loopback HTTP/1.1 mock server. Stops automatically when dropped.
pub struct RunningHttpMockServer {
    base_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningHttpMockServer {
    /// Loopback HTTP base URL (`http://127.0.0.1:<port>`).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl Drop for RunningHttpMockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn handle_get_aspsps(query: &[(String, String)]) -> HttpResponse {
    let country = find_query(query, "country");
    let psu_type = find_query(query, "psu_type");

    let filtered: Vec<Value> = dummy_aspsps_catalog()
        .into_iter()
        .filter(|aspsp| {
            let country_ok = country.is_none_or(|c| {
                aspsp
                    .get("country")
                    .and_then(Value::as_str)
                    .is_some_and(|ac| ac.eq_ignore_ascii_case(c))
            });
            let psu_ok = psu_type.is_none_or(|p| {
                aspsp
                    .get("psu_types")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .any(|sp| sp.eq_ignore_ascii_case(p))
                    })
            });
            country_ok && psu_ok
        })
        .collect();

    json_ok(json!({ "aspsps": filtered }))
}

fn handle_post_auth(state: &mut MockState, body: Option<&[u8]>) -> HttpResponse {
    let Some(raw) = body else {
        return json_error(422, "WRONG_REQUEST_PARAMETERS", "Missing POST /auth body");
    };
    let Ok(payload) = serde_json::from_slice::<Value>(raw) else {
        return json_error(400, "WRONG_REQUEST_PARAMETERS", "Invalid JSON body");
    };

    // Enforce zero-null outbound rule on POST /auth
    if contains_json_null(&payload) {
        return json_error(
            422,
            "WRONG_REQUEST_PARAMETERS",
            "Outbound POST /auth payload must not contain null fields",
        );
    }

    let Some(aspsp) = payload.get("aspsp").cloned() else {
        return json_error(422, "WRONG_ASPSP_PROVIDED", "Missing aspsp");
    };
    let Some(state_param) = payload.get("state").and_then(Value::as_str) else {
        return json_error(422, "WRONG_REQUEST_PARAMETERS", "Missing state");
    };
    let Some(redirect_url) = payload.get("redirect_url").and_then(Value::as_str) else {
        return json_error(422, "REDIRECT_URI_NOT_ALLOWED", "Missing redirect_url");
    };
    let Some(access) = payload.get("access").cloned() else {
        return json_error(422, "WRONG_REQUEST_PARAMETERS", "Missing access");
    };
    let psu_type = payload
        .get("psu_type")
        .and_then(Value::as_str)
        .unwrap_or("personal")
        .to_owned();

    // Validate ASPSP exists in catalog
    let aspsp_name = aspsp.get("name").and_then(Value::as_str).unwrap_or("");
    let aspsp_country = aspsp.get("country").and_then(Value::as_str).unwrap_or("");
    let known = dummy_aspsps_catalog().into_iter().any(|item| {
        item.get("name").and_then(Value::as_str) == Some(aspsp_name)
            && item.get("country").and_then(Value::as_str) == Some(aspsp_country)
    });
    if !known {
        return json_error(422, "WRONG_ASPSP_PROVIDED", "ASPSP not found in catalog");
    }

    state.next_auth_seq += 1;
    let auth_id = format!("auth-dummy-{:04}", state.next_auth_seq);
    let code = format!("code-dummy-{:04}", state.next_auth_seq);

    state.pending_auths.insert(
        auth_id.clone(),
        PendingAuthEntry {
            state: state_param.to_owned(),
            redirect_url: redirect_url.to_owned(),
            aspsp,
            psu_type,
            access,
            code,
            code_consumed: false,
        },
    );

    json_ok(json!({
        "url": format!("https://auth.example.test/ais/start?authorization_id={auth_id}"),
        "authorization_id": auth_id,
        "psu_id_hash": "psu-hash-dummy"
    }))
}

fn handle_post_sessions(state: &mut MockState, body: Option<&[u8]>) -> HttpResponse {
    let Some(raw) = body else {
        return json_error(422, "WRONG_REQUEST_PARAMETERS", "Missing body");
    };
    let Ok(payload) = serde_json::from_slice::<Value>(raw) else {
        return json_error(400, "WRONG_REQUEST_PARAMETERS", "Invalid JSON");
    };
    let Some(code) = payload.get("code").and_then(Value::as_str) else {
        return json_error(422, "WRONG_AUTHORIZATION_CODE", "Missing code");
    };

    let matched_key = state
        .pending_auths
        .iter()
        .find(|(_, entry)| entry.code == code)
        .map(|(k, _)| k.clone());

    let Some(auth_key) = matched_key else {
        return json_error(
            400,
            "WRONG_AUTHORIZATION_CODE",
            "Unknown authorization code",
        );
    };

    let Some(entry) = state.pending_auths.get_mut(&auth_key) else {
        return json_error(
            400,
            "WRONG_AUTHORIZATION_CODE",
            "Unknown authorization code",
        );
    };
    if entry.code_consumed {
        return json_error(
            400,
            "ALREADY_AUTHORIZED",
            "Authorization code already redeemed",
        );
    }
    entry.code_consumed = true;
    let aspsp = entry.aspsp.clone();
    let psu_type = entry.psu_type.clone();
    let access = entry.access.clone();

    state.next_session_seq += 1;
    let generation = state.next_session_seq;
    let session_id = format!("sess-dummy-{generation:04}");
    let accounts = if state.empty_accounts_on_session {
        Vec::new()
    } else {
        dummy_accounts_for_generation(generation)
    };

    for acct in &accounts {
        if let Some(uid) = acct.get("uid").and_then(Value::as_str) {
            state
                .uid_to_session
                .insert(uid.to_owned(), session_id.clone());
        }
    }

    state.sessions.insert(
        session_id.clone(),
        StoredSession {
            status: "AUTHORIZED".to_owned(),
            aspsp: aspsp.clone(),
            psu_type: psu_type.clone(),
            access: access.clone(),
            accounts: accounts.clone(),
        },
    );

    json_ok(json!({
        "session_id": session_id,
        "accounts": accounts,
        "aspsp": aspsp,
        "psu_type": psu_type,
        "access": access,
        "psu_id_hash": "psu-hash-dummy"
    }))
}

fn handle_get_session(state: &MockState, session_id: &str) -> HttpResponse {
    let Some(session) = state.sessions.get(session_id) else {
        return json_error(404, "SESSION_DOES_NOT_EXIST", "Session not found");
    };

    let account_uids: Vec<Value> = session
        .accounts
        .iter()
        .filter_map(|a| a.get("uid").and_then(Value::as_str).map(|u| json!(u)))
        .collect();

    let accounts_data: Vec<Value> = session
        .accounts
        .iter()
        .filter_map(|a| {
            let uid = a.get("uid").and_then(Value::as_str)?;
            Some(json!({
                "uid": uid,
                "identification_hash": a.get("identification_hash").cloned().unwrap_or_else(|| json!("")),
                "identification_hashes": a.get("identification_hashes").cloned().unwrap_or_else(|| json!([]))
            }))
        })
        .collect();

    // Deliberately omit `psu_id_hash` to match Enable Banking's official GET /sessions example.
    json_ok(json!({
        "status": session.status,
        "accounts": account_uids,
        "accounts_data": accounts_data,
        "aspsp": session.aspsp,
        "psu_type": session.psu_type,
        "access": session.access,
        "created": "2026-12-27T09:00:00Z",
        "authorized": "2026-12-27T09:01:00Z"
    }))
}

fn handle_delete_session(state: &mut MockState, session_id: &str) -> HttpResponse {
    match state.revocation {
        RevocationScenario::ExpiredSession401 => {
            return json_error(401, "EXPIRED_SESSION", "Session has expired");
        }
        RevocationScenario::RevokedSession401 => {
            return json_error(401, "REVOKED_SESSION", "Session was already revoked");
        }
        RevocationScenario::NotFound404 => {
            return json_error(404, "SESSION_DOES_NOT_EXIST", "Session does not exist");
        }
        RevocationScenario::InactiveApp403 => {
            return json_error(403, "ACCESS_DENIED", "Application is not active");
        }
        RevocationScenario::ServerError500 => {
            return json_error(500, "ASPSP_ERROR", "Upstream bank unavailable");
        }
        RevocationScenario::Stateful => {}
    }

    let Some(session) = state.sessions.get_mut(session_id) else {
        return json_error(404, "SESSION_DOES_NOT_EXIST", "Session does not exist");
    };

    if session.status == "CLOSED" {
        return json_error(401, "CLOSED_SESSION", "Session is already closed");
    }
    if session.status == "EXPIRED" {
        return json_error(401, "EXPIRED_SESSION", "Session has expired");
    }

    session.status = "CLOSED".to_owned();
    json_ok(json!({ "message": "OK" }))
}

fn check_account_access<'a>(
    state: &'a MockState,
    uid: &str,
    headers: &[(String, String)],
) -> Result<&'a Value, HttpResponse> {
    let Some(session_id) = state.uid_to_session.get(uid) else {
        return Err(json_error(
            404,
            "ACCOUNT_DOES_NOT_EXIST",
            "Unknown account UID",
        ));
    };
    let Some(session) = state.sessions.get(session_id) else {
        return Err(json_error(401, "SESSION_DOES_NOT_EXIST", "Session missing"));
    };
    if session.status == "EXPIRED" {
        return Err(json_error(401, "EXPIRED_SESSION", "Session expired"));
    }
    if session.status == "CLOSED" {
        return Err(json_error(401, "CLOSED_SESSION", "Session closed"));
    }
    if session.status != "AUTHORIZED" {
        return Err(json_error(
            401,
            "WRONG_SESSION_STATUS",
            "Session not authorized",
        ));
    }

    // Enforce Enable Banking's all-or-nothing PSU header rule for Dummy Bank AG.
    let psu_headers = extract_psu_headers(headers);
    if !psu_headers.is_empty() {
        let aspsp_name = session
            .aspsp
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(catalog_entry) = dummy_aspsps_catalog()
            .into_iter()
            .find(|a| a.get("name").and_then(Value::as_str) == Some(aspsp_name))
            && let Some(req_arr) = catalog_entry
                .get("required_psu_headers")
                .and_then(Value::as_array)
        {
            for req in req_arr.iter().filter_map(Value::as_str) {
                let present = psu_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(req));
                if !present {
                    return Err(json_error(
                        422,
                        "PSU_HEADER_NOT_PROVIDED",
                        &format!("Missing required PSU header '{req}'"),
                    ));
                }
            }
        }
    }

    session
        .accounts
        .iter()
        .find(|acct| acct.get("uid").and_then(Value::as_str) == Some(uid))
        .ok_or_else(|| json_error(404, "ACCOUNT_DOES_NOT_EXIST", "Account UID not in session"))
}

fn handle_account_details(
    state: &MockState,
    uid: &str,
    headers: &[(String, String)],
) -> HttpResponse {
    match check_account_access(state, uid, headers) {
        Ok(account) => json_ok(account.clone()),
        Err(resp) => resp,
    }
}

fn handle_account_balances(
    state: &MockState,
    uid: &str,
    headers: &[(String, String)],
) -> HttpResponse {
    if let Err(resp) = check_account_access(state, uid, headers) {
        return resp;
    }
    json_ok(dummy_balances_for_uid(uid))
}

fn handle_account_transactions(
    state: &mut MockState,
    uid: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
) -> HttpResponse {
    if let Err(resp) = check_account_access(state, uid, headers) {
        return resp;
    }

    let date_from = find_query(query, "date_from");
    let date_to = find_query(query, "date_to");
    if date_to.is_some() && date_from.is_none() {
        return json_error(
            422,
            "DATE_TO_WITHOUT_DATE_FROM",
            "date_to requires date_from",
        );
    }

    let continuation_key = find_query(query, "continuation_key").map(str::to_owned);
    let query_without_cursor: Vec<(String, String)> = query
        .iter()
        .filter(|(k, _)| k != "continuation_key")
        .cloned()
        .collect();
    let psu_fingerprint = extract_psu_headers(headers);

    if let Some(ref key) = continuation_key
        && state.strict_continuation_binding
    {
        let Some(binding) = state.continuation_bindings.get(key) else {
            return json_error(422, "WRONG_CONTINUATION_KEY", "Unknown continuation_key");
        };
        if binding.query_fingerprint != query_without_cursor
            || binding.psu_fingerprint != psu_fingerprint
        {
            return json_error(
                422,
                "WRONG_REQUEST_PARAMETERS",
                "Query parameters or PSU headers differ from continuation_key snapshot",
            );
        }
    }

    let scenario = state.pagination.clone();
    let mut register_next = |next_key: &str| {
        state.continuation_bindings.insert(
            next_key.to_owned(),
            ContinuationBinding {
                query_fingerprint: query_without_cursor.clone(),
                psu_fingerprint: psu_fingerprint.clone(),
            },
        );
    };

    match scenario {
        PaginationScenario::StandardWithEmptyMiddlePage => match continuation_key.as_deref() {
            None => {
                register_next("k-page-2");
                json_ok(json!({
                    "transactions": dummy_transactions_page1(),
                    "continuation_key": "k-page-2"
                }))
            }
            Some("k-page-2") => {
                register_next("k-page-3");
                // Legitimate empty intermediate page with active continuation_key!
                json_ok(json!({
                    "transactions": [],
                    "continuation_key": "k-page-3"
                }))
            }
            Some("k-page-3") => json_ok(json!({
                "transactions": dummy_transactions_page3(),
                "continuation_key": ""
            })),
            Some(_) => json_error(422, "WRONG_CONTINUATION_KEY", "Invalid continuation_key"),
        },
        PaginationScenario::ImmediateCycle => {
            register_next("k-loop");
            json_ok(json!({
                "transactions": dummy_transactions_page1(),
                "continuation_key": "k-loop"
            }))
        }
        PaginationScenario::MultiStepCycle => match continuation_key.as_deref() {
            None => {
                register_next("k-a");
                json_ok(json!({
                    "transactions": dummy_transactions_page1(),
                    "continuation_key": "k-a"
                }))
            }
            Some("k-a") => {
                register_next("k-b");
                json_ok(json!({
                    "transactions": [],
                    "continuation_key": "k-b"
                }))
            }
            Some("k-b") => {
                register_next("k-a");
                json_ok(json!({
                    "transactions": dummy_transactions_page3(),
                    "continuation_key": "k-a"
                }))
            }
            Some(_) => json_error(422, "WRONG_CONTINUATION_KEY", "Invalid key"),
        },
        PaginationScenario::InfiniteUniquePages => {
            let page_num: usize = continuation_key
                .as_deref()
                .and_then(|k| k.strip_prefix("k-inf-"))
                .and_then(|n| n.parse().ok())
                .unwrap_or(1);
            let next_key = format!("k-inf-{}", page_num + 1);
            register_next(&next_key);
            json_ok(json!({
                "transactions": [dummy_transactions_page1()[0].clone()],
                "continuation_key": next_key
            }))
        }
        PaginationScenario::Page2RateLimited429 => match continuation_key.as_deref() {
            None => {
                register_next("k-429-next");
                json_ok(json!({
                    "transactions": dummy_transactions_page1(),
                    "continuation_key": "k-429-next"
                }))
            }
            Some("k-429-next") => HttpResponse {
                status: 429,
                headers: vec![
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                    ("Retry-After".to_owned(), "3600".to_owned()),
                ],
                body: serde_json::to_vec(&json!({
                    "code": 429,
                    "message": "Rate limit exceeded",
                    "error": "ASPSP_RATE_LIMIT_EXCEEDED",
                    "detail": "exceeding the consented multiplicity per day"
                }))
                .unwrap_or_default(),
            },
            Some(_) => json_error(422, "WRONG_CONTINUATION_KEY", "Invalid key"),
        },
        PaginationScenario::Page2Gateway502Html => match continuation_key.as_deref() {
            None => {
                register_next("k-502-next");
                json_ok(json!({
                    "transactions": dummy_transactions_page1(),
                    "continuation_key": "k-502-next"
                }))
            }
            Some("k-502-next") => HttpResponse {
                status: 502,
                headers: vec![("Content-Type".to_owned(), "text/html".to_owned())],
                body: b"<html><body>502 Bad Gateway</body></html>".to_vec(),
            },
            Some(_) => json_error(422, "WRONG_CONTINUATION_KEY", "Invalid key"),
        },
    }
}

fn handle_transaction_details(
    state: &MockState,
    uid: &str,
    tx_id: &str,
    headers: &[(String, String)],
) -> HttpResponse {
    if let Err(resp) = check_account_access(state, uid, headers) {
        return resp;
    }
    if tx_id == DUMMY_TX_HANDLE_1 {
        json_ok(dummy_transactions_page1()[0].clone())
    } else {
        json_error(404, "TRANSACTION_DOES_NOT_EXIST", "Transaction not found")
    }
}

fn extract_psu_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        if k.len() >= 4 && k[..4].eq_ignore_ascii_case("psu-") {
            map.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    map.into_iter().collect()
}

fn find_query<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn contains_json_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(contains_json_null),
        Value::Object(map) => map.values().any(contains_json_null),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

fn json_ok(value: Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&value).unwrap_or_default(),
    }
}

fn json_error(status: u16, code: &str, message: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&json!({
            "code": status,
            "message": message,
            "error": code
        }))
        .unwrap_or_default(),
    }
}

async fn handle_tcp_connection(mut stream: TcpStream, server: MockServer) -> Result<(), String> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(pos) = find_header_end(&buffer) {
            break pos;
        }
        if buffer.len() > 1024 * 1024 {
            return Err("request headers too large".into());
        }
    };

    let header_text =
        std::str::from_utf8(&buffer[..header_end]).map_err(|_| "non-UTF-8 HTTP headers")?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or("missing HTTP request line")?;
    let mut req_parts = request_line.split_whitespace();
    let method_str = req_parts.next().ok_or("missing HTTP method")?;
    let target = req_parts.next().ok_or("missing HTTP target")?.to_owned();

    let method = match method_str {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "DELETE" => HttpMethod::Delete,
        _ => {
            write_http_response(
                &mut stream,
                &json_error(405, "WRONG_REQUEST_PARAMETERS", "Method not allowed"),
            )
            .await?;
            return Ok(());
        }
    };

    let mut headers = Vec::new();
    let mut authorization = None;
    let mut content_length: usize = 0;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("authorization") {
                let raw_tok = val
                    .strip_prefix("Bearer ")
                    .or_else(|| val.strip_prefix("bearer "))
                    .unwrap_or(val);
                authorization = rs_enablebanking::BearerToken::new(raw_tok.to_owned()).ok();
            } else {
                headers.push((name.to_owned(), val.to_owned()));
            }
        }
    }

    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("body read error: {e}"))?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }

    let body = if content_length > 0 {
        let end = (body_start + content_length).min(buffer.len());
        Some(buffer[body_start..end].to_vec())
    } else {
        None
    };

    let url = format!("http://127.0.0.1{target}");
    let response = server.handle_request(HttpRequest {
        method,
        url,
        authorization,
        headers,
        body,
    });

    write_http_response(&mut stream, &response).await
}

async fn write_http_response(
    stream: &mut TcpStream,
    response: &HttpResponse,
) -> Result<(), String> {
    let reason = match response.status {
        200 => "OK",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Response",
    };

    let mut wire = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.body.len()
    );
    for (k, v) in &response.headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    wire.push_str("\r\n");

    stream
        .write_all(wire.as_bytes())
        .await
        .map_err(|e| format!("write header error: {e}"))?;
    stream
        .write_all(&response.body)
        .await
        .map_err(|e| format!("write body error: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush error: {e}"))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctest {}
