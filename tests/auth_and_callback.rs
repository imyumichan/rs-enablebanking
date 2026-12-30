//! Unit tests for pluggable async `TokenProvider`, pure-Rust RS256 `LocalRsaTokenProvider`,
//! multi-application client isolation, `PendingAuth`, and OAuth 2.0 callback verification.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::{SignedDuration, Timestamp};
use mockserver::MockServer;
use rs_enablebanking::{
    AspspRef, AuthCallbackOutcome, AuthTokenError, AuthorizationId, BearerToken, BoxFuture, Client,
    Clock, CountryCode, Error, PENDING_AUTH_FORMAT, PendingAuth, PsuType, StartAuthRequest,
    TokenProvider, generate_csrf_state, parse_auth_callback,
};

struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

struct StaticTokenProvider {
    token: String,
    calls: AtomicUsize,
}

impl StaticTokenProvider {
    fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TokenProvider for StaticTokenProvider {
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let token = self.token.clone();
        Box::pin(async move {
            BearerToken::new(token).map_err(|e| AuthTokenError::Provider(e.to_string()))
        })
    }
}

#[tokio::test]
async fn multi_app_clients_share_transport_with_isolated_tokens() {
    let server = MockServer::new();
    let shared_transport = Arc::new(server.clone());

    let provider_a = Arc::new(StaticTokenProvider::new("jwt-tenant-alpha"));
    let provider_b = Arc::new(StaticTokenProvider::new("jwt-tenant-beta"));

    let client_a = Client::builder(provider_a.clone())
        .transport(shared_transport.clone())
        .build()
        .unwrap();
    let client_b = Client::builder(provider_b.clone())
        .transport(shared_transport)
        .build()
        .unwrap();

    client_a.application().await.unwrap();
    client_b.application().await.unwrap();

    assert_eq!(provider_a.calls(), 1);
    assert_eq!(provider_b.calls(), 1);

    let recorded = server.recorded_requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[0].authorization_token.as_deref(),
        Some("jwt-tenant-alpha")
    );
    assert_eq!(
        recorded[1].authorization_token.as_deref(),
        Some("jwt-tenant-beta")
    );
}

#[test]
fn pending_auth_roundtrips_json_and_rejects_tampering() {
    let created: Timestamp = "2026-12-27T10:00:00Z".parse().unwrap();
    let valid_until: Timestamp = "2027-03-27T10:00:00Z".parse().unwrap();
    let state = generate_csrf_state();
    assert_eq!(state.len(), 32);

    let pending = PendingAuth::new(
        &state,
        AuthorizationId::new("auth-dummy-1").unwrap(),
        AspspRef::new("Dummy Bank AG", CountryCode::new("DE").unwrap()).unwrap(),
        Some(PsuType::Personal),
        "https://app.example.test/callback",
        valid_until,
        Some("psu-hash-canary".into()),
        created,
    )
    .unwrap();

    assert_eq!(pending.format, PENDING_AUTH_FORMAT);
    let json = pending.to_json().unwrap();
    let restored = PendingAuth::from_json(&json).unwrap();
    assert_eq!(restored, pending);

    // Reject unknown fields (deny_unknown_fields)
    let mut obj: serde_json::Value = serde_json::from_str(&json).unwrap();
    obj.as_object_mut()
        .unwrap()
        .insert("unexpected".into(), serde_json::Value::Bool(true));
    assert!(PendingAuth::from_json(&obj.to_string()).is_err());

    // Reject unsupported format version
    let wrong_fmt = json.replace(PENDING_AUTH_FORMAT, "rs-enablebanking-pending-auth/999");
    assert!(PendingAuth::from_json(&wrong_fmt).is_err());

    // Debug redacts state and psu_id_hash
    let dbg = format!("{pending:?}");
    assert!(!dbg.contains(&state));
    assert!(!dbg.contains("psu-hash-canary"));
}

#[test]
fn pending_auth_psu_type_wire_format_and_lossless_roundtrip() {
    let created: Timestamp = "2026-12-27T10:00:00Z".parse().unwrap();
    let valid_until: Timestamp = "2027-03-27T10:00:00Z".parse().unwrap();
    let auth_id = AuthorizationId::new("auth-psu-wire-1").unwrap();
    let aspsp = AspspRef::new("Dummy Bank AG", CountryCode::new("DE").unwrap()).unwrap();

    for (psu_type, expected_wire) in [
        (Some(PsuType::Personal), Some("personal")),
        (Some(PsuType::Business), Some("business")),
        (
            Some(PsuType::Unknown("corporate_custom".into())),
            Some("corporate_custom"),
        ),
        (None, None),
    ] {
        let pending = PendingAuth::new(
            "state-psu-wire-0123456789abcdef0",
            auth_id.clone(),
            aspsp.clone(),
            psu_type,
            "https://app.example.test/callback",
            valid_until,
            None,
            created,
        )
        .unwrap();
        let json = pending.to_json().unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            val.get("psu_type"),
            expected_wire.map(serde_json::Value::from).as_ref(),
            "unexpected wire psu_type for {expected_wire:?}: {val}"
        );
        assert_eq!(PendingAuth::from_json(&json).unwrap(), pending);

        // Explicit inbound `"psu_type": null` decodes cleanly to `None`.
        if expected_wire.is_none() {
            let mut with_null = val;
            with_null
                .as_object_mut()
                .unwrap()
                .insert("psu_type".into(), serde_json::Value::Null);
            let decoded = PendingAuth::from_json(&with_null.to_string()).unwrap();
            assert_eq!(decoded, pending);
            assert_eq!(decoded.psu_type, None);
        }
    }
}

#[tokio::test]
async fn start_authorization_propagates_psu_type_into_pending_auth() {
    let fixed_now: Timestamp = "2026-12-27T10:00:00Z".parse().unwrap();
    let server = MockServer::new();
    let client = Client::builder(Arc::new(StaticTokenProvider::new("jwt-start-auth")))
        .transport(Arc::new(server))
        .clock(Arc::new(FixedClock(fixed_now)))
        .build()
        .unwrap();

    let aspsp = AspspRef::new("Dummy Bank AG", CountryCode::new("DE").unwrap()).unwrap();
    let valid_until: Timestamp = fixed_now + SignedDuration::from_hours(24);

    for psu_type in [
        Some(PsuType::Personal),
        Some(PsuType::Unknown("corporate_custom".into())),
        None,
    ] {
        let mut builder = StartAuthRequest::builder(
            aspsp.clone(),
            "https://app.example.test/callback",
            valid_until,
        );
        if let Some(pt) = psu_type.clone() {
            builder = builder.psu_type(pt);
        }
        let req = builder.build().unwrap();
        let started = client.start_authorization(&req).await.unwrap();
        assert_eq!(started.pending.psu_type, psu_type);
    }
}

#[test]
fn parse_auth_callback_handles_url_query_fragment_whitespace_denial_and_csrf() {
    let expected_state = "deadbeef0123456789abcdef01234567";

    // Full URL with surrounding pasted whitespace & newlines
    let out = parse_auth_callback(
        "\n  https://app.example.test/callback?code=auth-code-123&state=deadbeef0123456789abcdef01234567 \r\n",
        expected_state,
    )
    .unwrap();
    match out {
        AuthCallbackOutcome::Authorized { code } => assert_eq!(code.expose(), "auth-code-123"),
        other => panic!("expected Authorized, got {other:?}"),
    }

    // Fragment-based callback URL
    let out_frag = parse_auth_callback(
        "https://app.example.test/callback#code=frag-code-456&state=deadbeef0123456789abcdef01234567",
        expected_state,
    )
    .unwrap();
    match out_frag {
        AuthCallbackOutcome::Authorized { code } => assert_eq!(code.expose(), "frag-code-456"),
        other => panic!("expected Authorized, got {other:?}"),
    }

    // Bare query string (with or without leading '?')
    let out_query = parse_auth_callback(
        "?code=bare-code-789&state=deadbeef0123456789abcdef01234567",
        expected_state,
    )
    .unwrap();
    assert!(matches!(out_query, AuthCallbackOutcome::Authorized { .. }));

    let out_bare = parse_auth_callback(
        "code=bare-no-q&state=deadbeef0123456789abcdef01234567",
        expected_state,
    )
    .unwrap();
    assert!(matches!(out_bare, AuthCallbackOutcome::Authorized { .. }));

    // User declined consent (`error=access_denied`)
    let denied = parse_auth_callback(
        "https://app.example.test/callback?error=access_denied&error_description=Cancelled+by+user&state=deadbeef0123456789abcdef01234567",
        expected_state,
    )
    .unwrap();
    assert!(denied.is_access_denied());
    match denied {
        AuthCallbackOutcome::Denied { error, description } => {
            assert_eq!(error, "access_denied");
            assert_eq!(description.as_deref(), Some("Cancelled by user"));
        }
        other => panic!("expected Denied, got {other:?}"),
    }

    // CSRF state mismatch fails closed
    let mismatch = parse_auth_callback(
        "https://app.example.test/callback?code=c1&state=wrong-state",
        expected_state,
    );
    assert!(matches!(mismatch, Err(Error::CallbackStateMismatch)));

    // Missing state fails closed
    let missing_state =
        parse_auth_callback("https://app.example.test/callback?code=c1", expected_state);
    assert!(matches!(missing_state, Err(Error::CallbackInvalid(_))));

    // Duplicate parameter pollution rejected
    let dup_code = parse_auth_callback(
        "https://app.example.test/callback?code=a&code=b&state=deadbeef0123456789abcdef01234567",
        expected_state,
    );
    assert!(matches!(dup_code, Err(Error::CallbackInvalid(_))));

    let dup_state = parse_auth_callback(
        "https://app.example.test/callback?code=a&state=deadbeef0123456789abcdef01234567&state=deadbeef0123456789abcdef01234567",
        expected_state,
    );
    assert!(matches!(dup_state, Err(Error::CallbackInvalid(_))));

    // Neither code nor error
    let empty_outcome = parse_auth_callback(
        "https://app.example.test/callback?state=deadbeef0123456789abcdef01234567",
        expected_state,
    );
    assert!(matches!(empty_outcome, Err(Error::CallbackInvalid(_))));
}

#[cfg(feature = "local-jwt")]
mod local_jwt_tests {
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jiff::{SignedDuration, Timestamp};
    use rs_enablebanking::{
        ApplicationId, AuthTokenError, Clock, LocalRsaTokenProvider, TokenProvider,
    };
    use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::sha2::Sha256;
    use rsa::{Generate, PrivateKey};

    struct FixedClock(Mutex<Timestamp>);

    impl FixedClock {
        fn new(ts: Timestamp) -> Self {
            Self(Mutex::new(ts))
        }

        fn advance(&self, delta: SignedDuration) {
            let mut guard = self.0.lock().unwrap();
            *guard += delta;
        }
    }

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            *self.0.lock().unwrap()
        }
    }

    struct TestRsaKeypair {
        key: PrivateKey,
        pkcs8_pem: String,
        pkcs1_pem: String,
    }

    fn test_keypair() -> &'static TestRsaKeypair {
        static PAIR: OnceLock<TestRsaKeypair> = OnceLock::new();
        PAIR.get_or_init(|| {
            let key = PrivateKey::generate();
            let pkcs8_pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .expect("PKCS#8 PEM encode")
                .to_string();
            let pkcs1_pem = key
                .to_pkcs1_pem(LineEnding::LF)
                .expect("PKCS#1 PEM encode")
                .to_string();
            TestRsaKeypair {
                key,
                pkcs8_pem,
                pkcs1_pem,
            }
        })
    }

    #[tokio::test]
    async fn local_rsa_provider_signs_verifiable_rs256_jwt_from_pkcs8_and_pkcs1_and_caches() {
        let kp = test_keypair();
        let app_id = ApplicationId::new("11111111-2222-4333-8444-555555555555").unwrap();
        let start: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let clock = Arc::new(FixedClock::new(start));

        // Load PKCS#8 with trailing newlines and whitespace
        let padded_pem = format!("\n{}\n\n  ", kp.pkcs8_pem);
        let provider = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &padded_pem)
            .unwrap()
            .ttl(Duration::from_secs(3600))
            .renewal_margin(Duration::from_secs(300))
            .clock(clock.clone())
            .build()
            .unwrap();

        let tok1 = provider.bearer_token().await.unwrap();
        // Verify RS256 JWS header, claims, and cryptographic signature independently
        let parts: Vec<&str> = tok1.expose().split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["kid"], app_id.as_str());

        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "enablebanking.com");
        assert_eq!(claims["aud"], "api.enablebanking.com");
        assert_eq!(claims["iat"], start.as_second());
        assert_eq!(claims["exp"], start.as_second() + 3600);

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        kp.key
            .as_public_key()
            .pkcs1v15_verify::<Sha256>(signing_input.as_bytes(), &sig_bytes)
            .expect("independent RS256 signature verification must succeed");

        // Cache hit before renewal margin (t + 54 min < t + 55 min)
        clock.advance(SignedDuration::from_secs(54 * 60));
        let tok2 = provider.bearer_token().await.unwrap();
        assert_eq!(tok1.expose(), tok2.expose());

        // Cache miss at renewal margin (t + 55 min == exp - 5 min)
        clock.advance(SignedDuration::from_secs(60));
        let tok3 = provider.bearer_token().await.unwrap();
        assert_ne!(tok1.expose(), tok3.expose());

        // PKCS#1 PEM also loads and signs cleanly
        let pkcs1_provider = LocalRsaTokenProvider::from_pem_str(app_id, &kp.pkcs1_pem).unwrap();
        let tok_pkcs1 = pkcs1_provider.bearer_token().await.unwrap();
        let p_parts: Vec<&str> = tok_pkcs1.expose().split('.').collect();
        let p_sig = URL_SAFE_NO_PAD.decode(p_parts[2]).unwrap();
        kp.key
            .as_public_key()
            .pkcs1v15_verify::<Sha256>(format!("{}.{}", p_parts[0], p_parts[1]).as_bytes(), &p_sig)
            .expect("PKCS#1 signed JWT must verify cleanly");
    }

    #[test]
    fn local_rsa_provider_rejects_bad_ttl_directory_path_and_invalid_pem() {
        let kp = test_keypair();
        let app_id = ApplicationId::new("11111111-2222-4333-8444-555555555555").unwrap();

        // TTL > 24h rejected
        let over_ttl = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
            .unwrap()
            .ttl(Duration::from_secs(86_401))
            .build();
        assert!(matches!(over_ttl, Err(AuthTokenError::InvalidKey(_))));

        // TTL < 60s rejected
        let under_ttl = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
            .unwrap()
            .ttl(Duration::from_secs(30))
            .build();
        assert!(matches!(under_ttl, Err(AuthTokenError::InvalidKey(_))));

        // renewal_margin >= ttl rejected
        let bad_margin = LocalRsaTokenProvider::builder_from_pem_str(app_id.clone(), &kp.pkcs8_pem)
            .unwrap()
            .ttl(Duration::from_secs(300))
            .renewal_margin(Duration::from_secs(300))
            .build();
        assert!(matches!(bad_margin, Err(AuthTokenError::InvalidKey(_))));

        // Directory path rejected cleanly (firefly-iii#1362)
        let dir_err = LocalRsaTokenProvider::from_pem_file(app_id.clone(), std::env::temp_dir());
        assert!(
            matches!(dir_err, Err(AuthTokenError::InvalidKey(msg)) if msg.contains("directory"))
        );

        // Malformed PEM rejected
        assert!(matches!(
            LocalRsaTokenProvider::from_pem_str(app_id, "not a pem"),
            Err(AuthTokenError::InvalidKey(_))
        ));
    }
}
