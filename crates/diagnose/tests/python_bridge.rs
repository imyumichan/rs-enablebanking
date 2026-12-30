//! End-to-end verification of `scripts/enablebanking_cli_bridge.py` against the compiled
//! `enablebanking-diagnose` binary and a loopback `mockserver`.
//!
//! Ensures changes to `enablebanking-diagnose --json` envelopes or CLI flags never silently
//! break the Python subprocess bridge.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use mockserver::MockServer;
use mockserver::scenarios::DUMMY_APP_ID;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::{Generate, PrivateKey};
use serde_json::Value;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/diagnose must live two levels under workspace root")
        .to_path_buf()
}

fn find_python3() -> Option<&'static str> {
    for candidate in ["python3", "python"] {
        let ok = Command::new(candidate)
            .args([
                "-c",
                "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)",
            ])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(candidate);
        }
    }
    None
}

async fn run_python(
    python: &'static str,
    root: PathBuf,
    script: &'static str,
    extra_envs: Vec<(&'static str, String)>,
) -> String {
    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(python);
        cmd.args(["-c", script])
            .env("PYTHONPATH", &root)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env_remove("ENABLEBANKING_APP_ID")
            .env_remove("ENABLEBANKING_PRIVATE_KEY_PATH")
            .env_remove("ENABLEBANKING_BASE_URL");
        for (k, v) in &extra_envs {
            cmd.env(k, v);
        }

        let output = cmd.output().expect("spawn python3");
        assert!(
            output.status.success(),
            "python bridge script failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("UTF-8 python stdout")
    })
    .await
    .expect("spawn_blocking python task panicked")
}

#[tokio::test]
async fn python_cli_bridge_exercises_all_six_workflows_end_to_end() {
    let python =
        find_python3().expect("Python 3.9+ is required to verify enablebanking_cli_bridge.py");
    let root = workspace_root();
    let binary = env!("CARGO_BIN_EXE_enablebanking-diagnose");

    let tmp = tempfile::tempdir().expect("create tempdir");
    let pem_path = tmp.path().join("bridge-test-key.pem");
    let pem = PrivateKey::generate()
        .to_pkcs8_pem(LineEnding::LF)
        .expect("PKCS#8 PEM encode");
    std::fs::write(&pem_path, pem.as_str()).expect("write test PEM");

    let server = MockServer::new();
    let running = server.spawn_http().await.expect("spawn loopback mock");

    let pending_path = tmp.path().join("bridge.pending.json");
    let session_path = tmp.path().join("bridge.session.json");

    let base_envs = vec![
        ("TEST_BINARY", binary.to_owned()),
        ("TEST_APP_ID", DUMMY_APP_ID.to_owned()),
        ("TEST_KEY_FILE", pem_path.display().to_string()),
        ("TEST_BASE_URL", running.base_url().to_owned()),
        ("TEST_PENDING_PATH", pending_path.display().to_string()),
        ("TEST_SESSION_PATH", session_path.display().to_string()),
    ];

    // Phase 1: application(), list_aspsps(), start_auth()
    let phase1_script = r#"
import json, os
from scripts.enablebanking_cli_bridge import EnableBankingCliBridge

bridge = EnableBankingCliBridge(
    binary=os.environ["TEST_BINARY"],
    app_id=os.environ["TEST_APP_ID"],
    key_file=os.environ["TEST_KEY_FILE"],
    base_url=os.environ["TEST_BASE_URL"],
    allow_insecure_loopback=True,
)

app = bridge.application()
assert app["kid"] == os.environ["TEST_APP_ID"], app
assert app["name"] == "Dummy Enable Banking App", app

banks = bridge.list_aspsps(country="DE", service="AIS", search="Dummy")
assert len(banks) == 1 and banks[0]["name"] == "Dummy Bank AG", banks

started = bridge.start_auth(
    bank_name="Dummy Bank AG",
    country="DE",
    redirect_url="https://app.example.test/callback",
    pending_out=os.environ["TEST_PENDING_PATH"],
)
assert started["authorization_id"], started
print(json.dumps({"authorization_id": started["authorization_id"]}))
"#;

    let phase1_out = run_python(python, root.clone(), phase1_script, base_envs.clone()).await;
    let phase1_json: Value = serde_json::from_str(phase1_out.trim()).expect("phase1 JSON");
    let auth_id = phase1_json["authorization_id"]
        .as_str()
        .expect("authorization_id");

    let callback_url = server
        .simulate_browser_approval(auth_id)
        .expect("simulate browser approval");

    // Phase 2: complete_auth(), fetch_all(), revoke() (x2 idempotent), and error propagation
    let mut phase2_envs = base_envs;
    phase2_envs.push(("TEST_CALLBACK_URL", callback_url));

    let phase2_script = r#"
import os
from scripts.enablebanking_cli_bridge import EnableBankingCliBridge, EnableBankingCliError

bridge = EnableBankingCliBridge(
    binary=os.environ["TEST_BINARY"],
    app_id=os.environ["TEST_APP_ID"],
    key_file=os.environ["TEST_KEY_FILE"],
    base_url=os.environ["TEST_BASE_URL"],
    allow_insecure_loopback=True,
)

completed = bridge.complete_auth(
    pending_path=os.environ["TEST_PENDING_PATH"],
    callback_url=os.environ["TEST_CALLBACK_URL"],
    session_out=os.environ["TEST_SESSION_PATH"],
)
assert completed["queryable_account_count"] == 3, completed

fetched = bridge.fetch_all(
    session_path=os.environ["TEST_SESSION_PATH"],
    date_from="2026-12-01",
    status="BOOK",
)
assert len(fetched["accounts"]) == 3, fetched
assert all(a["balance_error"] is None for a in fetched["accounts"]), fetched
assert all(a["transactions_error"] is None for a in fetched["accounts"]), fetched

rev1 = bridge.revoke(os.environ["TEST_SESSION_PATH"])
assert rev1["outcome"] == "revoked", rev1

rev2 = bridge.revoke(os.environ["TEST_SESSION_PATH"])
assert rev2["outcome"] == "already_ended", rev2

try:
    bridge.revoke(os.environ["TEST_SESSION_PATH"] + ".missing")
except EnableBankingCliError:
    pass
else:
    raise AssertionError("expected EnableBankingCliError for missing session file")
"#;

    let _ = run_python(python, root, phase2_script, phase2_envs).await;
}
