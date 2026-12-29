//! Pluggable async [`TokenProvider`] key custody and optional pure-Rust RS256 local signer.
//!
//! Every Enable Banking API request authenticates with a short-lived RS256 Bearer JWT.
//! Implementing [`TokenProvider`] allows host applications to source JWTs from:
//! - `LocalRsaTokenProvider` (with `feature = "local-jwt"`) for personal or self-hosted
//!   deployments using a pure-Rust `rsa 0.10` signer (zero C/CMake/NASM toolchain)
//! - Cloud KMS / HSM signers (AWS KMS, GCP KMS, Azure Key Vault, PKCS#11) for SaaS
//! - Remote signing brokers for distributed mobile or desktop applications

use thiserror::Error;

use crate::secret::BearerToken;
use crate::transport::BoxFuture;

/// Errors raised while loading signing keys or issuing Enable Banking Bearer JWTs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuthTokenError {
    /// Supplied RSA private key PEM or path is invalid, unreadable, or below 2048 bits.
    #[error("invalid RSA private key: {0}")]
    InvalidKey(String),

    /// Local RS256 JWT construction or signing failed.
    #[error("JWT signing failed: {0}")]
    SigningFailed(String),

    /// External or custom [`TokenProvider`] failed to supply a Bearer JWT.
    #[error("token provider failed: {0}")]
    Provider(String),
}

/// Object-safe asynchronous provider of short-lived Enable Banking Bearer JWTs.
pub trait TokenProvider: Send + Sync {
    /// Obtain a valid Enable Banking [`BearerToken`] for an outbound API request.
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>>;
}

#[cfg(feature = "local-jwt")]
mod local_jwt_impl {
    use std::fmt;
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jiff::{SignedDuration, Timestamp};
    use rsa::PrivateKey;
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::sha2::Sha256;
    use rsa::traits::PublicKeyParts;
    use serde::Serialize;
    use zeroize::Zeroizing;

    use super::{AuthTokenError, TokenProvider};
    use crate::clock::{Clock, SystemClock};
    use crate::secret::BearerToken;
    use crate::transport::BoxFuture;
    use crate::types::ApplicationId;

    /// Default JWT lifetime (1 hour).
    const DEFAULT_TTL: Duration = Duration::from_secs(3600);

    /// Minimum permitted JWT lifetime (60 seconds).
    const MIN_TTL: Duration = Duration::from_secs(60);

    /// Maximum permitted JWT lifetime per Enable Banking specification (24 hours).
    const MAX_TTL: Duration = Duration::from_secs(86_400);

    /// Default early renewal margin before token expiration (5 minutes).
    const DEFAULT_RENEWAL_MARGIN: Duration = Duration::from_secs(300);

    /// Minimum permitted RSA modulus size in bits.
    const MIN_RSA_KEY_BITS: u32 = 2048;

    /// Required Enable Banking JWT issuer claim (`iss`).
    const JWT_ISSUER: &str = "enablebanking.com";

    /// Required Enable Banking JWT audience claim (`aud`).
    const JWT_AUDIENCE: &str = "api.enablebanking.com";

    #[derive(Serialize)]
    struct JwtHeader<'a> {
        typ: &'static str,
        alg: &'static str,
        kid: &'a str,
    }

    #[derive(Serialize)]
    struct JwtClaims {
        iss: &'static str,
        aud: &'static str,
        iat: i64,
        exp: i64,
    }

    struct CachedToken {
        token: BearerToken,
        expires_at: Timestamp,
    }

    /// Builder for [`LocalRsaTokenProvider`].
    pub struct LocalRsaTokenProviderBuilder {
        app_id: ApplicationId,
        key: PrivateKey,
        ttl: Duration,
        renewal_margin: Duration,
        clock: Arc<dyn Clock>,
    }

    impl LocalRsaTokenProviderBuilder {
        /// Create a builder by parsing a PKCS#8 or PKCS#1 RSA private key PEM string.
        pub fn from_pem_str(
            app_id: ApplicationId,
            pem: &str,
        ) -> std::result::Result<Self, AuthTokenError> {
            let key = parse_rsa_pem_str(pem)?;
            Ok(Self {
                app_id,
                key,
                ttl: DEFAULT_TTL,
                renewal_margin: DEFAULT_RENEWAL_MARGIN,
                clock: Arc::new(SystemClock),
            })
        }

        /// Create a builder by parsing PKCS#8 or PKCS#1 RSA private key PEM bytes.
        pub fn from_pem_bytes(
            app_id: ApplicationId,
            pem: &[u8],
        ) -> std::result::Result<Self, AuthTokenError> {
            let text = std::str::from_utf8(pem)
                .map_err(|_| AuthTokenError::InvalidKey("PEM bytes are not valid UTF-8".into()))?;
            Self::from_pem_str(app_id, text)
        }

        /// Create a builder by reading a PKCS#8 or PKCS#1 RSA private key PEM file.
        ///
        /// Explicitly rejects directory paths with [`AuthTokenError::InvalidKey`].
        pub fn from_pem_file(
            app_id: ApplicationId,
            path: impl AsRef<Path>,
        ) -> std::result::Result<Self, AuthTokenError> {
            let bytes = read_pem_file(path.as_ref())?;
            Self::from_pem_bytes(app_id, &bytes)
        }

        /// Configure the signed JWT lifetime (`60s..=86_400s`, default: `3600s`).
        #[must_use]
        pub fn ttl(mut self, ttl: Duration) -> Self {
            self.ttl = ttl;
            self
        }

        /// Configure the early renewal margin before expiration (must be `< ttl`, default: `300s`).
        #[must_use]
        pub fn renewal_margin(mut self, margin: Duration) -> Self {
            self.renewal_margin = margin;
            self
        }

        /// Inject a custom [`Clock`] for deterministic token timestamps and cache renewal.
        #[must_use]
        pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
            self.clock = clock;
            self
        }

        /// Validate configuration and build the [`LocalRsaTokenProvider`].
        pub fn build(self) -> std::result::Result<LocalRsaTokenProvider, AuthTokenError> {
            if self.ttl < MIN_TTL || self.ttl > MAX_TTL {
                return Err(AuthTokenError::InvalidKey(format!(
                    "JWT ttl must be between {}s and {}s, got {}s",
                    MIN_TTL.as_secs(),
                    MAX_TTL.as_secs(),
                    self.ttl.as_secs()
                )));
            }
            if self.renewal_margin >= self.ttl {
                return Err(AuthTokenError::InvalidKey(
                    "JWT renewal_margin must be strictly less than ttl".into(),
                ));
            }
            let renewal_margin = SignedDuration::try_from(self.renewal_margin).map_err(|_| {
                AuthTokenError::InvalidKey("JWT renewal_margin out of supported range".into())
            })?;

            Ok(LocalRsaTokenProvider {
                app_id: self.app_id,
                key: self.key,
                ttl_secs: self.ttl.as_secs(),
                renewal_margin,
                clock: self.clock,
                cache: Mutex::new(None),
            })
        }
    }

    impl fmt::Debug for LocalRsaTokenProviderBuilder {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("LocalRsaTokenProviderBuilder")
                .field("app_id", &self.app_id)
                .field("ttl_secs", &self.ttl.as_secs())
                .field("key", &"****")
                .finish()
        }
    }

    /// Pure-Rust local RS256 [`TokenProvider`] backed by `rsa 0.10`.
    ///
    /// Supports both PKCS#8 (`BEGIN PRIVATE KEY`) and PKCS#1 (`BEGIN RSA PRIVATE KEY`)
    /// PEM-encoded keys of at least 2048 bits, caches signed JWTs across requests until
    /// `now + renewal_margin >= expires_at`, wipes private key material and cached tokens
    /// on drop, and redacts key details in [`fmt::Debug`].
    pub struct LocalRsaTokenProvider {
        app_id: ApplicationId,
        key: PrivateKey,
        ttl_secs: u64,
        renewal_margin: SignedDuration,
        clock: Arc<dyn Clock>,
        cache: Mutex<Option<CachedToken>>,
    }

    impl LocalRsaTokenProvider {
        /// Construct a [`LocalRsaTokenProvider`] with default settings from a PEM string.
        pub fn from_pem_str(
            app_id: ApplicationId,
            pem: &str,
        ) -> std::result::Result<Self, AuthTokenError> {
            LocalRsaTokenProviderBuilder::from_pem_str(app_id, pem)?.build()
        }

        /// Construct a [`LocalRsaTokenProvider`] with default settings from PEM bytes.
        pub fn from_pem_bytes(
            app_id: ApplicationId,
            pem: &[u8],
        ) -> std::result::Result<Self, AuthTokenError> {
            LocalRsaTokenProviderBuilder::from_pem_bytes(app_id, pem)?.build()
        }

        /// Construct a [`LocalRsaTokenProvider`] with default settings from a PEM file path.
        ///
        /// Explicitly rejects directory paths with [`AuthTokenError::InvalidKey`].
        pub fn from_pem_file(
            app_id: ApplicationId,
            path: impl AsRef<Path>,
        ) -> std::result::Result<Self, AuthTokenError> {
            LocalRsaTokenProviderBuilder::from_pem_file(app_id, path)?.build()
        }

        /// Start a [`LocalRsaTokenProviderBuilder`] from a PEM string.
        pub fn builder_from_pem_str(
            app_id: ApplicationId,
            pem: &str,
        ) -> std::result::Result<LocalRsaTokenProviderBuilder, AuthTokenError> {
            LocalRsaTokenProviderBuilder::from_pem_str(app_id, pem)
        }

        /// Start a [`LocalRsaTokenProviderBuilder`] from PEM bytes.
        pub fn builder_from_pem_bytes(
            app_id: ApplicationId,
            pem: &[u8],
        ) -> std::result::Result<LocalRsaTokenProviderBuilder, AuthTokenError> {
            LocalRsaTokenProviderBuilder::from_pem_bytes(app_id, pem)
        }

        /// Start a [`LocalRsaTokenProviderBuilder`] from a PEM file path.
        pub fn builder_from_pem_file(
            app_id: ApplicationId,
            path: impl AsRef<Path>,
        ) -> std::result::Result<LocalRsaTokenProviderBuilder, AuthTokenError> {
            LocalRsaTokenProviderBuilder::from_pem_file(app_id, path)
        }

        /// Return the configured Enable Banking [`ApplicationId`].
        #[must_use]
        pub fn app_id(&self) -> &ApplicationId {
            &self.app_id
        }

        fn issue_or_cached(&self) -> std::result::Result<BearerToken, AuthTokenError> {
            let now = self.clock.now();
            let renewal_threshold = now + self.renewal_margin;

            {
                let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(cached) = guard.as_ref()
                    && renewal_threshold < cached.expires_at
                {
                    return Ok(cached.token.clone());
                }
            }

            let ttl_signed =
                SignedDuration::from_secs(i64::try_from(self.ttl_secs).map_err(|_| {
                    AuthTokenError::SigningFailed("JWT ttl overflowed signed seconds".into())
                })?);
            let iat = now.as_second();
            let exp = iat.checked_add(ttl_signed.as_secs()).ok_or_else(|| {
                AuthTokenError::SigningFailed("JWT exp timestamp overflow".into())
            })?;
            let expires_at = now + ttl_signed;

            let header_json = serde_json::to_vec(&JwtHeader {
                typ: "JWT",
                alg: "RS256",
                kid: self.app_id.as_str(),
            })
            .map_err(|e| AuthTokenError::SigningFailed(format!("failed to encode header: {e}")))?;

            let claims_json = serde_json::to_vec(&JwtClaims {
                iss: JWT_ISSUER,
                aud: JWT_AUDIENCE,
                iat,
                exp,
            })
            .map_err(|e| AuthTokenError::SigningFailed(format!("failed to encode claims: {e}")))?;

            let signing_input = Zeroizing::new(format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(&header_json),
                URL_SAFE_NO_PAD.encode(&claims_json)
            ));

            let signature = self
                .key
                .pkcs1v15_sign::<Sha256>(signing_input.as_bytes())
                .map_err(|e| AuthTokenError::SigningFailed(format!("RS256 signing error: {e}")))?;

            let raw_jwt = Zeroizing::new(format!(
                "{}.{}",
                signing_input.as_str(),
                URL_SAFE_NO_PAD.encode(&signature)
            ));

            let token = BearerToken::new(raw_jwt.as_str().to_owned())
                .map_err(|e| AuthTokenError::SigningFailed(e.to_string()))?;

            let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            *guard = Some(CachedToken {
                token: token.clone(),
                expires_at,
            });
            Ok(token)
        }
    }

    impl TokenProvider for LocalRsaTokenProvider {
        fn bearer_token<'a>(
            &'a self,
        ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
            Box::pin(async move { self.issue_or_cached() })
        }
    }

    impl fmt::Debug for LocalRsaTokenProvider {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("LocalRsaTokenProvider")
                .field("app_id", &self.app_id)
                .field("ttl_secs", &self.ttl_secs)
                .field("key", &"****")
                .finish()
        }
    }

    fn read_pem_file(path: &Path) -> std::result::Result<Zeroizing<Vec<u8>>, AuthTokenError> {
        let metadata = fs::metadata(path).map_err(|e| {
            AuthTokenError::InvalidKey(format!("unable to read key path metadata: {e}"))
        })?;
        if metadata.is_dir() {
            return Err(AuthTokenError::InvalidKey("path is a directory".into()));
        }
        fs::read(path)
            .map(Zeroizing::new)
            .map_err(|e| AuthTokenError::InvalidKey(format!("unable to read PEM file: {e}")))
    }

    fn parse_rsa_pem_str(pem: &str) -> std::result::Result<PrivateKey, AuthTokenError> {
        let trimmed = pem.trim();
        if trimmed.is_empty() {
            return Err(AuthTokenError::InvalidKey("PEM content is empty".into()));
        }

        let key = PrivateKey::from_pkcs8_pem(trimmed)
            .or_else(|_| PrivateKey::from_pkcs1_pem(trimmed))
            .map_err(|_| {
                AuthTokenError::InvalidKey(
                    "failed to decode RSA private key (expected PKCS#8 or PKCS#1 PEM)".into(),
                )
            })?;

        let bits = key.n().bit_width();
        if bits < MIN_RSA_KEY_BITS {
            return Err(AuthTokenError::InvalidKey(format!(
                "RSA key size must be at least {MIN_RSA_KEY_BITS} bits, got {bits} bits"
            )));
        }

        Ok(key)
    }
}

#[cfg(feature = "local-jwt")]
#[cfg_attr(docsrs, doc(cfg(feature = "local-jwt")))]
pub use local_jwt_impl::{LocalRsaTokenProvider, LocalRsaTokenProviderBuilder};
