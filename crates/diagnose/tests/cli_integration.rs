//! Offline integration tests exercising `enablebanking-diagnose` end-to-end against a
//! real loopback HTTP `mockserver` with full cryptographic RS256 JWT verification.

use std::sync::Arc;

use enablebanking_diagnose::{DIAGNOSE_JSON_FORMAT, run_cli};
use mockserver::MockServer;
use mockserver::scenarios::DUMMY_APP_ID;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::sha2::Sha256;
use rsa::{Generate, PrivateKey};
use serde_json::Value;

#[tokio::test]
async fn diagnose_cli_runs_full_live_like_workflow_against_loopback_mockserver() {
    let key = PrivateKey::generate();
    let pub_key = key.to_public_key();
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("PKCS#8 PEM encode")
        .to_string();

    let tmp = tempfile::tempdir().expect("tempdir");
    let pem_path = tmp.path().join("dummy-private.pem");
    let pending_path = tmp.path().join("dummy.pending.json");
    let session_path = tmp.path().join("dummy.session.json");
    std::fs::write(&pem_path, &pem).expect("write dummy pem");

    let server = MockServer::new();
    server.set_jwt_verifier(Arc::new(move |jwt: &str| {
        let parts: Vec<&str> = jwt.split('.').collect();
        if parts.len() != 3 {
            return Err("invalid JWT".into());
        }
        let sig = decode_b64url(parts[2])?;
        let input = format!("{}.{}", parts[0], parts[1]);
        pub_key
            .pkcs1v15_verify::<Sha256>(input.as_bytes(), &sig)
            .map_err(|e| format!("RS256 failed: {e}"))
    }));
    let running = server.spawn_http().await.expect("spawn loopback mock");

    let base_flags = vec![
        "--app-id".to_owned(),
        DUMMY_APP_ID.to_owned(),
        "--key-file".to_owned(),
        pem_path.display().to_string(),
        "--base-url".to_owned(),
        running.base_url().to_owned(),
        "--allow-insecure-loopback".to_owned(),
        "--json".to_owned(),
    ];

    // 1. `app`
    let app_json = run_json(&base_flags, &["app"]).await;
    assert_eq!(app_json["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(app_json["data"]["application"]["active"], true);

    // 2. `aspsps --country DE --search dummy`
    let aspsps_json = run_json(
        &base_flags,
        &["aspsps", "--country", "DE", "--search", "dummy"],
    )
    .await;
    assert_eq!(aspsps_json["data"]["count"], 1);
    assert_eq!(aspsps_json["data"]["aspsps"][0]["name"], "Dummy Bank AG");

    // 3. `auth-start`
    let auth_start_json = run_json(
        &base_flags,
        &[
            "auth-start",
            "--bank",
            "Dummy Bank AG",
            "--country",
            "DE",
            "--redirect-url",
            "https://app.example.test/callback",
            "--pending-out",
            &pending_path.display().to_string(),
        ],
    )
    .await;
    let auth_id = auth_start_json["data"]["authorization_id"]
        .as_str()
        .expect("authorization_id")
        .to_owned();
    assert!(pending_path.exists());

    // 4. Simulate browser approval & run `auth-complete`
    let callback_url = server.simulate_browser_approval(&auth_id).unwrap();
    let complete_json = run_json(
        &base_flags,
        &[
            "auth-complete",
            "--pending",
            &pending_path.display().to_string(),
            "--callback",
            &callback_url,
            "--session-out",
            &session_path.display().to_string(),
        ],
    )
    .await;
    assert_eq!(complete_json["data"]["queryable_account_count"], 3);
    assert!(session_path.exists());

    // 5. `session`
    let sess_json = run_json(
        &base_flags,
        &["session", "--session", &session_path.display().to_string()],
    )
    .await;
    assert_eq!(sess_json["data"]["status"], "AUTHORIZED");

    // 6. `fetch-all` (the exact JSON envelope consumable by Python/automation callers)
    let fetch_json = run_json(
        &base_flags,
        &[
            "fetch-all",
            "--session",
            &session_path.display().to_string(),
            "--from",
            "2026-12-01",
            "--to",
            "2026-12-27",
        ],
    )
    .await;
    let accounts = fetch_json["data"]["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 3);
    assert_eq!(
        accounts[0]["transactions_result"]["complete"],
        Value::Bool(true)
    );
    let txs = accounts[0]["transactions_result"]["transactions"]
        .as_array()
        .unwrap();
    assert_eq!(txs.len(), 4);
    assert_eq!(txs[0]["signed_amount"], "-70.000000");
    assert_eq!(txs[0]["effective_date"], "2026-12-20");
    assert_eq!(txs[0]["counterparty_name"], "BLIK Dummy Market");

    // 7. `revoke` (twice -> revoked, then already_ended)
    let rev1 = run_json(
        &base_flags,
        &["revoke", "--session", &session_path.display().to_string()],
    )
    .await;
    assert_eq!(rev1["data"]["outcome"], "revoked");

    let rev2 = run_json(
        &base_flags,
        &["revoke", "--session", &session_path.display().to_string()],
    )
    .await;
    assert_eq!(rev2["data"]["outcome"], "already_ended");
}

async fn run_json(base_flags: &[String], sub: &[&str]) -> Value {
    let mut args = base_flags.to_vec();
    args.extend(sub.iter().map(|s| (*s).to_owned()));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_cli(&args, &mut stdout, &mut stderr)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "CLI failed for {sub:?}: {e}\nstderr: {}",
                String::from_utf8_lossy(&stderr)
            )
        });
    serde_json::from_slice(&stdout).expect("valid JSON stdout")
}

fn decode_b64url(input: &str) -> Result<Vec<u8>, String> {
    // Minimal RFC 4648 base64url decoder for test verification without adding base64 dev-dep
    let mut bits: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    for b in input.bytes() {
        let val: u8 = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return Err("invalid base64url char".into()),
        };
        bits = (bits << 6) | u32::from(val);
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xFF) as u8);
        }
    }
    Ok(out)
}
