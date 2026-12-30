//! Sans-I/O async [`Transport`] abstraction and optional hardened `HttpTransport`.
//!
//! All network I/O flows through the object-safe [`Transport`] trait so consumers can
//! plug in custom mobile/WASM/proxy stacks or in-process test doubles. When the default
//! `http` Cargo feature is enabled, `HttpTransport` provides a `reqwest` + `rustls`
//! HTTPS client with redirects unconditionally blocked, HTTPS enforcement, configurable
//! timeouts, and streaming response-size caps.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use url::Url;

use crate::error::TransportError;
use crate::secret::BearerToken;

/// Boxed `Send` future returned by object-safe async traits in `rs-enablebanking`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// HTTP methods used by Enable Banking AIS endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `DELETE`.
    Delete,
}

impl HttpMethod {
    /// Return the uppercase HTTP method verb.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outbound HTTP request passed to [`Transport::send`].
///
/// `authorization` is stored separately from `headers` so redacted [`fmt::Debug`] output
/// and diagnostics never leak Bearer JWTs, `Psu-*` values, query parameters, or JSON bodies.
#[derive(Clone)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: HttpMethod,
    /// Full request URL including query string.
    pub url: String,
    /// Optional Bearer JWT sent via `Authorization: Bearer <token>`.
    pub authorization: Option<BearerToken>,
    /// Additional HTTP headers (e.g., `Accept`, `Content-Type`, `Psu-*`). Must not contain
    /// `Authorization`.
    pub headers: Vec<(String, String)>,
    /// Optional UTF-8 JSON request body bytes.
    pub body: Option<Vec<u8>>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sanitized_url = sanitize_url_for_debug(&self.url);
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &sanitized_url)
            .field("has_authorization", &self.authorization.is_some())
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.as_ref().map_or(0, Vec::len))
            .finish()
    }
}

/// Raw HTTP response returned by [`Transport::send`].
///
/// Redacts headers and body bytes in [`fmt::Debug`] so PII and tokens never leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Look up the first response header matching `name` case-insensitively.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Object-safe asynchronous HTTP transport used by the Enable Banking client.
pub trait Transport: Send + Sync {
    /// Execute a single HTTP request and return the raw response.
    fn send<'a>(
        &'a self,
        request: HttpRequest,
    ) -> BoxFuture<'a, std::result::Result<HttpResponse, TransportError>>;
}

pub(crate) fn sanitize_url_for_debug(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(parsed) => {
            let host = parsed.host_str().unwrap_or("<no-host>");
            match parsed.port() {
                Some(port) => format!("{}://{host}:{port}{}", parsed.scheme(), parsed.path()),
                None => format!("{}://{host}{}", parsed.scheme(), parsed.path()),
            }
        }
        Err(_) => "<invalid-url>".to_owned(),
    }
}

#[cfg(feature = "http")]
mod http_impl {
    use std::error::Error as StdError;
    use std::time::Duration;

    use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
    use reqwest::{Client, Method, redirect};
    use url::Url;
    use zeroize::Zeroizing;

    use super::{BoxFuture, HttpMethod, HttpRequest, HttpResponse, Transport};
    use crate::error::{TransportError, TransportErrorKind};

    /// Default TCP/TLS connection timeout (15 seconds).
    const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

    /// Default overall per-request timeout (60 seconds).
    const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

    /// Default maximum response body size (16 MiB).
    const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

    /// Builder for [`HttpTransport`].
    #[derive(Debug, Clone)]
    pub struct HttpTransportBuilder {
        connect_timeout: Duration,
        timeout: Duration,
        max_response_bytes: usize,
        allow_insecure_loopback: bool,
    }

    impl Default for HttpTransportBuilder {
        fn default() -> Self {
            Self {
                connect_timeout: DEFAULT_CONNECT_TIMEOUT,
                timeout: DEFAULT_TIMEOUT,
                max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
                allow_insecure_loopback: false,
            }
        }
    }

    impl HttpTransportBuilder {
        /// Create a new [`HttpTransportBuilder`] with hardened defaults.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Set the TCP/TLS connection timeout (default: 15 seconds).
        #[must_use]
        pub fn connect_timeout(mut self, timeout: Duration) -> Self {
            self.connect_timeout = timeout;
            self
        }

        /// Set the overall request timeout (default: 60 seconds).
        #[must_use]
        pub fn timeout(mut self, timeout: Duration) -> Self {
            self.timeout = timeout;
            self
        }

        /// Set the maximum allowed response body size in bytes (default: 16 MiB).
        #[must_use]
        pub fn max_response_bytes(mut self, max_bytes: usize) -> Self {
            self.max_response_bytes = max_bytes;
            self
        }

        /// Permit plaintext `http://` requests targeting loopback hosts (`127.0.0.1`,
        /// `[::1]`, `localhost`) for local integration tests.
        ///
        /// Non-loopback `http://` URLs and all non-HTTP(S) schemes remain unconditionally
        /// rejected with [`TransportErrorKind::InsecureUrl`].
        #[must_use]
        pub fn allow_insecure_loopback_for_tests(mut self, allow: bool) -> Self {
            self.allow_insecure_loopback = allow;
            self
        }

        /// Build the configured [`HttpTransport`].
        pub fn build(self) -> std::result::Result<HttpTransport, TransportError> {
            if self.connect_timeout.is_zero() {
                return Err(TransportError::new(
                    TransportErrorKind::InvalidRequest,
                    "connect_timeout must be greater than zero",
                ));
            }
            if self.timeout.is_zero() {
                return Err(TransportError::new(
                    TransportErrorKind::InvalidRequest,
                    "timeout must be greater than zero",
                ));
            }
            if self.max_response_bytes == 0 {
                return Err(TransportError::new(
                    TransportErrorKind::InvalidRequest,
                    "max_response_bytes must be greater than zero",
                ));
            }

            let client = Client::builder()
                .use_rustls_tls()
                .redirect(redirect::Policy::none())
                .connect_timeout(self.connect_timeout)
                .timeout(self.timeout)
                .build()
                .map_err(|err| {
                    TransportError::new(
                        TransportErrorKind::Other,
                        format!(
                            "failed to initialize rustls HTTP client: {}",
                            err.without_url()
                        ),
                    )
                })?;

            Ok(HttpTransport {
                client,
                max_response_bytes: self.max_response_bytes,
                allow_insecure_loopback: self.allow_insecure_loopback,
            })
        }
    }

    /// Hardened Enable Banking HTTPS transport backed by `reqwest` and `rustls`.
    ///
    /// Security invariants:
    /// - Uses `rustls` exclusively (zero OpenSSL or `native-tls`).
    /// - Unconditionally disables HTTP redirects (`redirect::Policy::none()`) and rejects
    ///   any `3xx` status with [`TransportErrorKind::RedirectBlocked`] so Bearer JWTs are
    ///   never replayed to a redirect target.
    /// - Enforces `https://` for all remote hosts; plaintext `http://` is allowed only for
    ///   loopback hosts (`127.0.0.1`, `[::1]`, `localhost`) when opted in via
    ///   [`HttpTransportBuilder::allow_insecure_loopback_for_tests`] or
    ///   [`HttpTransport::allow_insecure_loopback_for_tests`].
    /// - Streams response chunks while enforcing `max_response_bytes` (default: 16 MiB).
    #[derive(Debug, Clone)]
    pub struct HttpTransport {
        client: Client,
        max_response_bytes: usize,
        allow_insecure_loopback: bool,
    }

    impl HttpTransport {
        /// Create an [`HttpTransport`] with default timeouts (15s connect, 60s total)
        /// and 16 MiB response size limit.
        pub fn new() -> std::result::Result<Self, TransportError> {
            HttpTransportBuilder::new().build()
        }

        /// Return a new [`HttpTransportBuilder`] for customizing timeouts, size limits,
        /// or loopback test settings.
        #[must_use]
        pub fn builder() -> HttpTransportBuilder {
            HttpTransportBuilder::new()
        }

        /// Explicitly permit plaintext `http://` URLs targeting loopback hosts
        /// (`127.0.0.1`, `[::1]`, `localhost`) for local integration tests.
        #[must_use]
        pub fn allow_insecure_loopback_for_tests(mut self, allow: bool) -> Self {
            self.allow_insecure_loopback = allow;
            self
        }

        fn validate_url(&self, raw_url: &str) -> std::result::Result<Url, TransportError> {
            let parsed = Url::parse(raw_url).map_err(|_| {
                TransportError::new(TransportErrorKind::InvalidRequest, "invalid request URL")
            })?;

            match parsed.scheme() {
                "https" if parsed.host_str().is_some() => Ok(parsed),
                "http" if self.allow_insecure_loopback && is_loopback_host(parsed.host_str()) => {
                    Ok(parsed)
                }
                _ => Err(TransportError::new(
                    TransportErrorKind::InsecureUrl,
                    "Enable Banking endpoint URL must use https://",
                )),
            }
        }
    }

    impl Transport for HttpTransport {
        fn send<'a>(
            &'a self,
            request: HttpRequest,
        ) -> BoxFuture<'a, std::result::Result<HttpResponse, TransportError>> {
            Box::pin(async move {
                let parsed_url = self.validate_url(&request.url)?;
                let method = match request.method {
                    HttpMethod::Get => Method::GET,
                    HttpMethod::Post => Method::POST,
                    HttpMethod::Delete => Method::DELETE,
                };

                let mut builder = self.client.request(method, parsed_url);

                let has_accept = request
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("accept"));
                if !has_accept {
                    builder = builder.header(ACCEPT, "application/json");
                }

                let has_content_type = request
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
                if request.body.is_some() && !has_content_type {
                    builder = builder.header(CONTENT_TYPE, "application/json");
                }

                for (name, value) in &request.headers {
                    if name.eq_ignore_ascii_case("authorization") {
                        return Err(TransportError::new(
                            TransportErrorKind::InvalidRequest,
                            "Authorization header must be supplied via HttpRequest.authorization",
                        ));
                    }
                    let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                        TransportError::new(
                            TransportErrorKind::InvalidRequest,
                            format!("invalid HTTP header name '{name}'"),
                        )
                    })?;
                    let header_value = HeaderValue::from_str(value).map_err(|_| {
                        TransportError::new(
                            TransportErrorKind::InvalidRequest,
                            format!("invalid HTTP header value for '{name}'"),
                        )
                    })?;
                    builder = builder.header(header_name, header_value);
                }

                if let Some(token) = request.authorization {
                    let bearer = Zeroizing::new(format!("Bearer {}", token.expose()));
                    let header_value = HeaderValue::from_str(&bearer).map_err(|_| {
                        TransportError::new(
                            TransportErrorKind::InvalidRequest,
                            "invalid Bearer token header value",
                        )
                    })?;
                    drop(bearer);
                    builder = builder.header(AUTHORIZATION, header_value);
                }

                if let Some(body) = request.body {
                    builder = builder.body(body);
                }

                let mut response = builder.send().await.map_err(classify_reqwest_error)?;
                let status = response.status();

                if status.is_redirection() {
                    return Err(TransportError::new(
                        TransportErrorKind::RedirectBlocked(status.as_u16()),
                        format!(
                            "HTTP {} redirect blocked to protect Bearer JWT",
                            status.as_u16()
                        ),
                    ));
                }

                if let Some(content_len) = response.content_length()
                    && content_len > self.max_response_bytes as u64
                {
                    return Err(TransportError::new(
                        TransportErrorKind::ResponseSizeExceeded,
                        format!(
                            "response Content-Length ({content_len} bytes) exceeds limit of {} bytes",
                            self.max_response_bytes
                        ),
                    ));
                }

                let headers = response
                    .headers()
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_str().to_owned(),
                            String::from_utf8_lossy(v.as_bytes()).into_owned(),
                        )
                    })
                    .collect();

                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(classify_reqwest_error)? {
                    if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                        return Err(TransportError::new(
                            TransportErrorKind::ResponseSizeExceeded,
                            format!(
                                "response body exceeded limit of {} bytes",
                                self.max_response_bytes
                            ),
                        ));
                    }
                    body.extend_from_slice(&chunk);
                }

                Ok(HttpResponse {
                    status: status.as_u16(),
                    headers,
                    body,
                })
            })
        }
    }

    fn is_loopback_host(host: Option<&str>) -> bool {
        match host {
            Some("127.0.0.1" | "[::1]") => true,
            Some(h) if h.eq_ignore_ascii_case("localhost") => true,
            _ => false,
        }
    }

    fn classify_reqwest_error(err: reqwest::Error) -> TransportError {
        let kind = if err.is_timeout() {
            TransportErrorKind::Timeout
        } else if source_chain_contains(
            &err,
            &[
                "tls",
                "rustls",
                "certificate",
                "handshake",
                "webpki",
                "ssl",
                "unknown issuer",
                "invalid peer",
            ],
        ) {
            TransportErrorKind::Tls
        } else if err.is_connect()
            || source_chain_contains(
                &err,
                &[
                    "dns",
                    "failed to lookup address",
                    "nodename nor servname",
                    "name or service not known",
                    "no such host",
                    "temporary failure in name resolution",
                ],
            )
        {
            TransportErrorKind::Connect
        } else if err.is_body() || err.is_decode() {
            TransportErrorKind::Io
        } else {
            TransportErrorKind::Other
        };

        TransportError::new(kind, err.without_url().to_string())
    }

    fn source_chain_contains(err: &dyn StdError, needles: &[&str]) -> bool {
        let mut current: Option<&dyn StdError> = Some(err);
        while let Some(e) = current {
            let lower = e.to_string().to_ascii_lowercase();
            if needles.iter().any(|needle| lower.contains(needle)) {
                return true;
            }
            current = e.source();
        }
        false
    }

    #[cfg(test)]
    mod unit_tests {
        use std::error::Error as StdError;
        use std::fmt;

        use super::{HttpTransport, is_loopback_host, source_chain_contains};
        use crate::error::TransportErrorKind;

        #[derive(Debug)]
        struct ChainError {
            message: &'static str,
            source: Option<Box<dyn StdError + Send + Sync>>,
        }

        impl ChainError {
            fn leaf(message: &'static str) -> Self {
                Self {
                    message,
                    source: None,
                }
            }

            fn wrap(message: &'static str, inner: ChainError) -> Self {
                Self {
                    message,
                    source: Some(Box::new(inner)),
                }
            }
        }

        impl fmt::Display for ChainError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.message)
            }
        }

        impl StdError for ChainError {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                self.source
                    .as_deref()
                    .map(|err| err as &(dyn StdError + 'static))
            }
        }

        #[test]
        fn is_loopback_host_accepts_only_exact_loopback_hosts() {
            assert!(is_loopback_host(Some("127.0.0.1")));
            assert!(is_loopback_host(Some("[::1]")));
            assert!(is_loopback_host(Some("localhost")));
            assert!(is_loopback_host(Some("LOCALHOST")));

            assert!(!is_loopback_host(Some("127.0.0.2")));
            assert!(!is_loopback_host(Some("example.com")));
            assert!(!is_loopback_host(None));
        }

        #[test]
        fn validate_url_rejects_invalid_url() {
            let transport = HttpTransport::new().unwrap();
            let err = transport.validate_url("not a url").unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
        }

        #[test]
        fn validate_url_accepts_https_remote_url() {
            let transport = HttpTransport::new().unwrap();
            let parsed = transport
                .validate_url("https://api.enablebanking.com/x")
                .unwrap();
            assert_eq!(parsed.scheme(), "https");
            assert_eq!(parsed.host_str(), Some("api.enablebanking.com"));
        }

        #[test]
        fn validate_url_enforces_loopback_opt_in_for_ipv4_ipv6_and_localhost() {
            let strict = HttpTransport::new().unwrap();
            let loopback = HttpTransport::new()
                .unwrap()
                .allow_insecure_loopback_for_tests(true);

            for url in [
                "http://127.0.0.1:8080/x",
                "http://[::1]:8080/x",
                "http://localhost:8080/x",
            ] {
                let err = strict.validate_url(url).unwrap_err();
                assert_eq!(err.kind, TransportErrorKind::InsecureUrl);

                let ok = loopback.validate_url(url).unwrap();
                assert_eq!(ok.scheme(), "http");
            }
        }

        #[test]
        fn validate_url_rejects_non_loopback_http_and_non_http_schemes_even_with_loopback_opt_in() {
            let loopback = HttpTransport::new()
                .unwrap()
                .allow_insecure_loopback_for_tests(true);

            for url in [
                "http://example.com/x",
                "http://127.0.0.2/x",
                "ftp://127.0.0.1/x",
            ] {
                let err = loopback.validate_url(url).unwrap_err();
                assert_eq!(err.kind, TransportErrorKind::InsecureUrl);
            }
        }

        #[test]
        fn source_chain_contains_matches_direct_nested_case_insensitive_and_misses() {
            let direct = ChainError::leaf("tls handshake failure");
            assert!(source_chain_contains(&direct, &["handshake"]));

            let nested = ChainError::wrap(
                "request failed",
                ChainError::wrap(
                    "connector error",
                    ChainError::leaf("peer cert rejected: unknown issuer"),
                ),
            );
            assert!(source_chain_contains(&nested, &["unknown issuer"]));

            let mixed_case = ChainError::wrap(
                "outer",
                ChainError::leaf("RUSTLS Certificate Validation Error"),
            );
            assert!(source_chain_contains(&mixed_case, &["certificate"]));

            let unrelated = ChainError::wrap("outer", ChainError::leaf("connection reset by peer"));
            assert!(!source_chain_contains(
                &unrelated,
                &["tls", "handshake", "dns"]
            ));
        }
    }
}

#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub use http_impl::{HttpTransport, HttpTransportBuilder};

#[cfg(test)]
mod unit_tests {
    use super::sanitize_url_for_debug;

    #[test]
    fn sanitize_url_for_debug_preserves_explicit_port_and_strips_query() {
        assert_eq!(
            sanitize_url_for_debug("https://host:8443/path?secret=1"),
            "https://host:8443/path"
        );
    }

    #[test]
    fn sanitize_url_for_debug_handles_invalid_url() {
        assert_eq!(sanitize_url_for_debug("not a url"), "<invalid-url>");
    }

    #[test]
    fn sanitize_url_for_debug_handles_no_host_url_without_leaking_query() {
        let sanitized = sanitize_url_for_debug("data:text/plain,abc?secret=canary-payload");
        assert!(sanitized.contains("<no-host>"));
        assert!(!sanitized.contains("canary-payload"));

        let plain_data = sanitize_url_for_debug("data:text/plain,abc");
        assert!(plain_data.contains("<no-host>"));
    }
}
