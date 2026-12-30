//! Comprehensive offline integration tests for `enablebanking-diagnose` covering:
//! - Help & global flag validation (`run_cli`, `build_client`, `build_psu_headers`)
//! - All 10 subcommands in both human-readable and `--json` modes, plus error paths
//! - Binary smoke tests executing the compiled `enablebanking-diagnose` executable

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use enablebanking_diagnose::{DIAGNOSE_JSON_FORMAT, run_cli};
use mockserver::scenarios::{
    DUMMY_APP_ID, DUMMY_UID_CHECKING_S1, DUMMY_UID_MULTICURRENCY_S1, DUMMY_UID_REVOLUT_ITAV_S1,
    PaginationScenario, RevocationScenario,
};
use mockserver::{ForcedResponse, MockServer, RunningHttpMockServer};
use rs_enablebanking::{PendingAuth, SessionRecord};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::{Generate, PrivateKey};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Dynamically generated RSA PKCS#8 private key PEM cached once per test binary run.
fn test_key_pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        PrivateKey::generate()
            .to_pkcs8_pem(LineEnding::LF)
            .expect("PKCS#8 PEM encode")
            .to_string()
    })
}

struct CliOutput {
    stdout: String,
    stderr: String,
}

struct TestHarness {
    tmp: TempDir,
    pem_path: PathBuf,
    server: MockServer,
    running: RunningHttpMockServer,
}

impl TestHarness {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let pem_path = tmp.path().join("test-private.pem");
        std::fs::write(&pem_path, test_key_pem()).expect("write test PEM");

        let server = MockServer::new();
        let running = server.spawn_http().await.expect("spawn loopback mock");

        Self {
            tmp,
            pem_path,
            server,
            running,
        }
    }

    fn base_flags(&self, json_out: bool) -> Vec<String> {
        let mut flags = vec![
            "--app-id".to_owned(),
            DUMMY_APP_ID.to_owned(),
            "--key-file".to_owned(),
            self.pem_path.display().to_string(),
            "--base-url".to_owned(),
            self.running.base_url().to_owned(),
            "--allow-insecure-loopback".to_owned(),
        ];
        if json_out {
            flags.push("--json".to_owned());
        }
        flags
    }

    async fn run(&self, json_out: bool, sub_args: &[&str]) -> Result<CliOutput, String> {
        let mut args = self.base_flags(json_out);
        args.extend(sub_args.iter().map(|s| (*s).to_owned()));
        invoke_cli(&args).await
    }

    async fn run_ok(&self, json_out: bool, sub_args: &[&str]) -> CliOutput {
        self.run(json_out, sub_args).await.unwrap_or_else(|e| {
            panic!("CLI unexpectedly failed for {sub_args:?} (json={json_out}): {e}")
        })
    }

    async fn run_json(&self, sub_args: &[&str]) -> (Value, String) {
        let out = self.run_ok(true, sub_args).await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid JSON stdout for {sub_args:?}: {e}\nraw: {}",
                out.stdout
            )
        });
        (parsed, out.stderr)
    }

    async fn run_with_extra_global_flags(
        &self,
        extra_global: &[&str],
        sub_args: &[&str],
    ) -> Result<CliOutput, String> {
        let mut args = self.base_flags(false);
        args.extend(extra_global.iter().map(|s| (*s).to_owned()));
        args.extend(sub_args.iter().map(|s| (*s).to_owned()));
        invoke_cli(&args).await
    }

    async fn assert_err(&self, sub_args: &[&str], expected_substr: &str) {
        let err = self
            .run(false, sub_args)
            .await
            .err()
            .unwrap_or_else(|| panic!("expected Err({expected_substr:?}) for {sub_args:?}"));
        assert!(
            err.contains(expected_substr),
            "expected error containing {expected_substr:?} for {sub_args:?}, got: {err}"
        );
    }

    async fn assert_err_cases(&self, prefix: &[&str], cases: &[(&[&str], &str)]) {
        for &(extra, expected_substr) in cases {
            let mut sub_args = Vec::with_capacity(prefix.len() + extra.len());
            sub_args.extend_from_slice(prefix);
            sub_args.extend_from_slice(extra);
            self.assert_err(&sub_args, expected_substr).await;
        }
    }

    /// Runs `auth-start` for `Dummy Bank AG` (DE) and returns `(pending_path, authorization_id)`.
    async fn start_dummy_auth(&self, label: &str) -> (PathBuf, String) {
        let pending_path = self.tmp.path().join(format!("{label}.pending.json"));
        let (started, _) = self
            .run_json(&[
                "auth-start",
                "--bank",
                "Dummy Bank AG",
                "--country",
                "DE",
                "--redirect-url",
                "https://app.example.test/callback",
                "--pending-out",
                &pending_path.display().to_string(),
            ])
            .await;
        let auth_id = started["data"]["authorization_id"]
            .as_str()
            .expect("authorization_id")
            .to_owned();
        (pending_path, auth_id)
    }

    /// Runs `auth-start` + simulated browser approval and returns `(pending_path_str, callback_url)`.
    async fn start_approved_dummy_auth(&self, label: &str) -> (String, String) {
        let (pending_path, auth_id) = self.start_dummy_auth(label).await;
        let callback = self
            .server
            .simulate_browser_approval(&auth_id)
            .expect("simulate approval");
        (pending_path.display().to_string(), callback)
    }

    /// Runs `auth-start` -> browser approval -> `auth-complete` and returns the saved session path.
    async fn create_authorized_session(&self, label: &str) -> PathBuf {
        let (pending_str, callback) = self.start_approved_dummy_auth(label).await;
        let session_path = self.tmp.path().join(format!("{label}.session.json"));

        let _ = self
            .run_json(&[
                "auth-complete",
                "--pending",
                &pending_str,
                "--callback",
                &callback,
                "--session-out",
                &session_path.display().to_string(),
            ])
            .await;

        session_path
    }
}

async fn invoke_cli(args: &[String]) -> Result<CliOutput, String> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_cli(args, &mut stdout, &mut stderr).await?;
    Ok(CliOutput {
        stdout: String::from_utf8(stdout).expect("UTF-8 stdout"),
        stderr: String::from_utf8(stderr).expect("UTF-8 stderr"),
    })
}

async fn assert_raw_err(args: &[&str], expected_substr: &str) {
    let err = invoke_cli(&strings(args))
        .await
        .err()
        .unwrap_or_else(|| panic!("expected Err({expected_substr:?}) for {args:?}"));
    assert!(
        err.contains(expected_substr),
        "expected error containing {expected_substr:?} for {args:?}, got: {err}"
    );
}

async fn assert_raw_err_cases(cases: &[(&[&str], &str)]) {
    for &(args, expected_substr) in cases {
        assert_raw_err(args, expected_substr).await;
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn forced_500_json(message: &str) -> ForcedResponse {
    ForcedResponse {
        status: 500,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&json!({
            "code": 500,
            "message": message,
            "error": "ASPSP_ERROR"
        }))
        .expect("serialize forced error"),
    }
}

fn clean_binary_command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_enablebanking-diagnose"));
    cmd.env_remove("ENABLEBANKING_APP_ID")
        .env_remove("ENABLEBANKING_PRIVATE_KEY_PATH")
        .env_remove("ENABLEBANKING_BASE_URL");
    cmd
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .expect("stat private file")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "expected mode 0o600 for {}", path.display());
}

#[cfg(not(unix))]
fn assert_mode_0600(_path: &Path) {}

fn assert_saved_private_file_notice(stderr: &str, label: &str) {
    #[cfg(unix)]
    let expected = format!("Saved {label} (mode 0600) to");
    #[cfg(not(unix))]
    let expected = format!("Saved {label} to");
    assert!(
        stderr.contains(&expected),
        "expected stderr to contain '{expected}', got:\n{stderr}"
    );
}

// ============================================================================
// A. Help & Global Flag Validation (`run_cli`)
// ============================================================================

#[tokio::test]
async fn help_invocations_print_usage_and_succeed() {
    let cases: &[&[&str]] = &[&[], &["-h"], &["--help"], &["help"]];
    for case in cases {
        let out = invoke_cli(&strings(case))
            .await
            .unwrap_or_else(|e| panic!("help case {case:?} failed: {e}"));
        assert!(
            out.stdout.contains("enablebanking-diagnose") && out.stdout.contains("SUBCOMMANDS:"),
            "expected usage text for {case:?}, got: {}",
            out.stdout
        );

        let global_header = out
            .stdout
            .lines()
            .find(|line| line.trim_start().starts_with("GLOBAL OPTIONS"))
            .unwrap_or_else(|| panic!("missing GLOBAL OPTIONS header in: {}", out.stdout));
        assert!(
            global_header.contains("ENABLEBANKING_BASE_URL"),
            "expected ENABLEBANKING_BASE_URL in GLOBAL OPTIONS header, got: {global_header}"
        );

        let base_url_line = out
            .stdout
            .lines()
            .find(|line| line.trim_start().starts_with("--base-url"))
            .unwrap_or_else(|| panic!("missing --base-url line in: {}", out.stdout));
        assert!(
            base_url_line.contains("ENABLEBANKING_BASE_URL"),
            "expected ENABLEBANKING_BASE_URL on --base-url line, got: {base_url_line}"
        );

        let auth_start_section = out
            .stdout
            .split_once("auth-start ")
            .and_then(|(_, rest)| rest.split_once("auth-complete "))
            .map(|(section, _)| section)
            .unwrap_or_else(|| panic!("missing auth-start section in: {}", out.stdout));
        assert!(
            auth_start_section.contains("--psu-type")
                && auth_start_section.contains("--safety-hours"),
            "expected auth-start usage to document --psu-type and --safety-hours, got: {auth_start_section}"
        );

        let fetch_all_line = out
            .stdout
            .lines()
            .find(|line| line.trim_start().starts_with("fetch-all "))
            .unwrap_or_else(|| panic!("missing fetch-all line in: {}", out.stdout));
        assert!(
            fetch_all_line.contains("--max-pages"),
            "expected fetch-all usage to document --max-pages, got: {fetch_all_line}"
        );

        assert!(out.stderr.is_empty());
    }
}

#[tokio::test]
async fn missing_global_flag_values_return_error() {
    assert_raw_err_cases(&[
        (&["--app-id"], "missing value for --app-id"),
        (&["--key-file"], "missing value for --key-file"),
        (&["--base-url"], "missing value for --base-url"),
        (&["--psu-ip"], "missing value for --psu-ip"),
        (&["--psu-user-agent"], "missing value for --psu-user-agent"),
    ])
    .await;
}

#[tokio::test]
async fn missing_subcommand_returns_error_with_usage() {
    let err = invoke_cli(&strings(&["--json", "--allow-insecure-loopback"]))
        .await
        .err()
        .expect("expected missing subcommand error");
    assert!(err.contains("missing subcommand"), "got: {err}");
    assert!(err.contains("SUBCOMMANDS:"), "expected usage in: {err}");
}

#[tokio::test]
async fn unknown_subcommand_returns_error_with_usage() {
    let h = TestHarness::new().await;
    let err = h
        .run(false, &["bogus"])
        .await
        .err()
        .expect("expected unknown subcommand error");
    assert!(err.contains("unknown subcommand 'bogus'"), "got: {err}");
    assert!(err.contains("SUBCOMMANDS:"), "expected usage in: {err}");
}

#[tokio::test]
async fn build_client_errors_for_invalid_app_id_missing_key_and_invalid_base_url() {
    let h = TestHarness::new().await;
    let pem_str = h.pem_path.display().to_string();
    let missing_pem = h
        .tmp
        .path()
        .join("does-not-exist.pem")
        .display()
        .to_string();
    let base = h.running.base_url();

    for (app_id, key_file, base_url, expected) in [
        (
            "not-a-valid-uuid",
            pem_str.as_str(),
            base,
            "invalid app_id:",
        ),
        (
            DUMMY_APP_ID,
            missing_pem.as_str(),
            base,
            "failed to load RSA key:",
        ),
        (
            DUMMY_APP_ID,
            pem_str.as_str(),
            "not a url",
            "failed to build client:",
        ),
        (
            DUMMY_APP_ID,
            pem_str.as_str(),
            "http://api.example.test",
            "insecure non-HTTPS URL rejected",
        ),
    ] {
        assert_raw_err(
            &[
                "--app-id",
                app_id,
                "--key-file",
                key_file,
                "--base-url",
                base_url,
                "--allow-insecure-loopback",
                "app",
            ],
            expected,
        )
        .await;
    }
}

#[tokio::test]
async fn build_psu_headers_forwards_valid_headers_and_rejects_invalid_values() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("psu").await;
    let session_str = session_path.display().to_string();

    // Valid --psu-ip and --psu-user-agent forwarded to MockServer
    h.server.clear_recorded_requests();
    let out = h
        .run_with_extra_global_flags(
            &[
                "--psu-ip",
                "203.0.113.42",
                "--psu-user-agent",
                "DiagnoseTest/1.0",
            ],
            &[
                "balances",
                "--session",
                &session_str,
                "--account-uid",
                DUMMY_UID_CHECKING_S1,
            ],
        )
        .await
        .expect("balances with valid PSU headers");
    assert!(out.stdout.contains(DUMMY_UID_CHECKING_S1));

    let recorded = h.server.recorded_requests();
    assert_eq!(recorded.len(), 1);
    let headers = &recorded[0].headers;
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("psu-ip-address") && v == "203.0.113.42"),
        "expected Psu-Ip-Address in {headers:?}"
    );
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("psu-user-agent") && v == "DiagnoseTest/1.0"),
        "expected Psu-User-Agent in {headers:?}"
    );

    // Invalid --psu-ip (empty, whitespace, CRLF) and --psu-user-agent (control chars, empty)
    for (flag, bad_val, expected) in [
        ("--psu-ip", "", "invalid --psu-ip:"),
        ("--psu-ip", "   ", "invalid --psu-ip:"),
        ("--psu-ip", "198.51.100.1\r\n", "invalid --psu-ip:"),
        (
            "--psu-user-agent",
            "Bad\nAgent",
            "invalid --psu-user-agent:",
        ),
        (
            "--psu-user-agent",
            "Bad\x00Agent",
            "invalid --psu-user-agent:",
        ),
        ("--psu-user-agent", "", "invalid --psu-user-agent:"),
    ] {
        let err = h
            .run_with_extra_global_flags(&[flag, bad_val], &["app"])
            .await
            .err()
            .unwrap_or_else(|| panic!("expected Err({expected:?}) for {flag}={bad_val:?}"));
        assert!(err.contains(expected), "got: {err}");
    }
}

// ============================================================================
// B. All 10 Subcommands (Human & --json Modes + Error Paths)
// ============================================================================

#[tokio::test]
async fn subcommand_app_human_json_and_error() {
    let h = TestHarness::new().await;

    // Human mode
    let human = h.run_ok(false, &["app"]).await;
    assert!(
        human
            .stdout
            .contains("Application: Dummy Enable Banking App")
    );
    assert!(human.stdout.contains(DUMMY_APP_ID));
    assert!(human.stdout.contains("environment: SANDBOX"));
    assert!(human.stdout.contains("active:      true"));
    assert!(human.stdout.contains("services:    AIS"));
    assert!(human.stdout.contains("https://app.example.test/callback"));

    // JSON mode
    let (json_val, _) = h.run_json(&["app"]).await;
    assert_eq!(json_val["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(json_val["command"], "app");
    assert_eq!(
        json_val["data"]["application"]["name"],
        "Dummy Enable Banking App"
    );
    assert_eq!(json_val["data"]["application"]["kid"], DUMMY_APP_ID);
    assert_eq!(json_val["data"]["application"]["active"], true);

    // Upstream failure propagates clear error
    h.server
        .push_forced_response(forced_500_json("app unavailable"));
    h.assert_err(&["app"], "GET /application failed:").await;
}

#[tokio::test]
async fn subcommand_aspsps_human_json_filters_and_errors() {
    let h = TestHarness::new().await;

    // Human mode (all banks)
    let human = h.run_ok(false, &["aspsps"]).await;
    assert!(human.stdout.contains("Found 3 ASPSP(s):"));
    assert!(human.stdout.contains("Dummy Bank AG (DE)"));
    assert!(human.stdout.contains("max_validity=90d"));
    assert!(human.stdout.contains("psu_types=[personal,business]"));
    assert!(
        human
            .stdout
            .contains("required_psu_headers=[Psu-Ip-Address,Psu-User-Agent]")
    );
    assert!(human.stdout.contains("Swan Business Mock (FR)"));
    assert!(human.stdout.contains("Revolut Mock (LT)"));

    // JSON mode with --country, --psu-type, --service
    h.server.clear_recorded_requests();
    let (filtered, _) = h
        .run_json(&[
            "aspsps",
            "--country",
            "FR",
            "--psu-type",
            "business",
            "--service",
            "AIS",
        ])
        .await;
    assert_eq!(filtered["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(filtered["command"], "aspsps");
    assert_eq!(filtered["data"]["count"], 1);
    assert_eq!(filtered["data"]["aspsps"][0]["name"], "Swan Business Mock");

    let recorded = h.server.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].query.contains(&("country".into(), "FR".into())));
    assert!(
        recorded[0]
            .query
            .contains(&("psu_type".into(), "business".into()))
    );
    assert!(
        recorded[0]
            .query
            .contains(&("service".into(), "AIS".into()))
    );

    // --search matching bank name (human mode, case-insensitive)
    let by_name = h.run_ok(false, &["aspsps", "--search", "DUMMY"]).await;
    assert!(by_name.stdout.contains("Found 1 ASPSP(s):"));
    assert!(by_name.stdout.contains("Dummy Bank AG (DE)"));

    // --search matching BIC (JSON mode, case-insensitive)
    let (by_bic, _) = h.run_json(&["aspsps", "--search", "swanfrpp"]).await;
    assert_eq!(by_bic["data"]["count"], 1);
    assert_eq!(by_bic["data"]["aspsps"][0]["name"], "Swan Business Mock");

    // Forward-compatible wire-enum values for --psu-type and --service pass through cleanly
    h.server.clear_recorded_requests();
    let (unknown_psu, _) = h
        .run_json(&[
            "aspsps",
            "--psu-type",
            "corporate_custom",
            "--service",
            "CUSTOM_SVC",
        ])
        .await;
    assert_eq!(unknown_psu["data"]["count"], 0);
    let rec = h.server.recorded_requests();
    assert!(
        rec[0]
            .query
            .contains(&("psu_type".into(), "corporate_custom".into()))
    );
    assert!(
        rec[0]
            .query
            .contains(&("service".into(), "CUSTOM_SVC".into()))
    );

    // Error paths: invalid --country, missing flag values, unknown option
    h.assert_err_cases(
        &["aspsps"],
        &[
            (&["--country", "GERMANY"], "invalid --country:"),
            (&["--country"], "missing value for --country"),
            (&["--psu-type"], "missing value for --psu-type"),
            (&["--service"], "missing value for --service"),
            (&["--search"], "missing value for --search"),
            (&["--bogus"], "unknown option for aspsps: '--bogus'"),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_auth_start_human_json_and_nested_dir() {
    let h = TestHarness::new().await;

    // Human mode with --psu-type, --safety-hours, and nested --pending-out directory
    let nested_human = h.tmp.path().join("nested/human/dir/pending.json");
    let human = h
        .run_ok(
            false,
            &[
                "auth-start",
                "--bank",
                "Dummy Bank AG",
                "--country",
                "DE",
                "--redirect-url",
                "https://app.example.test/callback",
                "--psu-type",
                "business",
                "--safety-hours",
                "2",
                "--pending-out",
                &nested_human.display().to_string(),
            ],
        )
        .await;
    assert!(
        human
            .stdout
            .contains("Open this URL in your system browser")
    );
    assert!(human.stdout.contains("Authorization ID: auth-dummy-"));
    assert!(human.stdout.contains("Consent valid until (UTC):"));
    assert_saved_private_file_notice(&human.stderr, "PendingAuth");
    assert!(nested_human.exists());
    assert_mode_0600(&nested_human);
    let parsed_pending =
        PendingAuth::from_json(&std::fs::read_to_string(&nested_human).expect("read pending"))
            .expect("valid PendingAuth JSON");
    assert_eq!(parsed_pending.aspsp.name, "Dummy Bank AG");

    // JSON mode with --safety-hours 0 and nested --pending-out
    let nested_json = h.tmp.path().join("nested/json/dir/pending.json");
    let (json_val, stderr) = h
        .run_json(&[
            "auth-start",
            "--bank",
            "Dummy Bank AG",
            "--country",
            "DE",
            "--redirect-url",
            "https://app.example.test/callback",
            "--psu-type",
            "personal",
            "--safety-hours",
            "0",
            "--pending-out",
            &nested_json.display().to_string(),
        ])
        .await;
    assert_eq!(json_val["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(json_val["command"], "auth-start");
    assert!(json_val["data"]["authorization_url"].is_string());
    assert!(json_val["data"]["authorization_id"].is_string());
    assert!(json_val["data"]["valid_until"].is_string());
    assert_eq!(
        json_val["data"]["pending_path"],
        nested_json.display().to_string()
    );
    assert_saved_private_file_notice(&stderr, "PendingAuth");
    assert!(nested_json.exists());
    assert_mode_0600(&nested_json);

    // Without --pending-out (optional flag)
    let (no_file_json, _) = h
        .run_json(&[
            "auth-start",
            "--bank",
            "Dummy Bank AG",
            "--country",
            "DE",
            "--redirect-url",
            "https://app.example.test/callback",
        ])
        .await;
    assert!(no_file_json["data"]["pending_path"].is_null());
}

#[tokio::test]
async fn subcommand_auth_start_errors() {
    let h = TestHarness::new().await;
    let cb = "https://app.example.test/callback";

    h.assert_err_cases(
        &["auth-start"],
        &[
            (
                &["--country", "DE", "--redirect-url", cb],
                "missing required --bank",
            ),
            (
                &["--bank", "Dummy Bank AG", "--redirect-url", cb],
                "missing required --country",
            ),
            (
                &["--bank", "Dummy Bank AG", "--country", "DE"],
                "missing required --redirect-url",
            ),
            (&["--pending-out"], "missing value for --pending-out"),
            (
                &[
                    "--bank",
                    "Nonexistent Bank AG",
                    "--country",
                    "DE",
                    "--redirect-url",
                    cb,
                ],
                "not found in GET /aspsps",
            ),
            (
                &[
                    "--bank",
                    "Revolut Mock",
                    "--country",
                    "LT",
                    "--redirect-url",
                    cb,
                    "--psu-type",
                    "business",
                ],
                "ASPSP validation failed:",
            ),
            (&["--safety-hours", "-1"], "--safety-hours must be >= 0"),
            (
                &["--safety-hours", "not-a-number"],
                "--safety-hours must be a non-negative integer",
            ),
            (&["--bogus"], "unknown option for auth-start: '--bogus'"),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_auth_complete_authorized_denied_and_empty_accounts() {
    let h = TestHarness::new().await;

    // 1. Authorized flow in human mode with nested --session-out
    let (pending1, cb1) = h.start_approved_dummy_auth("ok-human").await;
    let session_human = h.tmp.path().join("deep/human/session.json");
    let out_human = h
        .run_ok(
            false,
            &[
                "auth-complete",
                "--pending",
                &pending1,
                "--callback",
                &cb1,
                "--session-out",
                &session_human.display().to_string(),
            ],
        )
        .await;
    assert!(
        out_human
            .stdout
            .contains("Session created successfully (4 total accounts, 3 queryable, valid until")
    );
    assert_saved_private_file_notice(&out_human.stderr, "SessionRecord");
    assert!(!out_human.stderr.contains("HINT:"));
    assert!(session_human.exists());
    assert_mode_0600(&session_human);
    let _ =
        SessionRecord::from_json(&std::fs::read_to_string(&session_human).expect("read session"))
            .expect("valid SessionRecord");

    // 2. Authorized flow in --json mode with nested --session-out
    let (pending2, cb2) = h.start_approved_dummy_auth("ok-json").await;
    let session_json = h.tmp.path().join("deep/json/session.json");
    let (val_json, stderr_json) = h
        .run_json(&[
            "auth-complete",
            "--pending",
            &pending2,
            "--callback",
            &cb2,
            "--session-out",
            &session_json.display().to_string(),
        ])
        .await;
    assert_eq!(val_json["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(val_json["command"], "auth-complete");
    assert_eq!(val_json["data"]["account_count"], 4);
    assert_eq!(val_json["data"]["queryable_account_count"], 4); // generation 2 has 4 queryable UIDs
    assert!(val_json["data"]["empty_accounts_hint"].is_null());
    assert_eq!(
        val_json["data"]["session_path"],
        session_json.display().to_string()
    );
    assert_saved_private_file_notice(&stderr_json, "SessionRecord");
    assert!(session_json.exists());
    assert_mode_0600(&session_json);

    // 3. Denied callback in both human and --json modes
    let (pending_deny, auth_id_deny) = h.start_dummy_auth("denied").await;
    let denied_cb = h
        .server
        .simulate_browser_denial(&auth_id_deny)
        .expect("denial");
    for json_mode in [false, true] {
        let err = h
            .run(
                json_mode,
                &[
                    "auth-complete",
                    "--pending",
                    &pending_deny.display().to_string(),
                    "--callback",
                    &denied_cb,
                ],
            )
            .await
            .err()
            .expect("expected denied callback error");
        assert!(
            err.contains("authorization was denied (access_denied): Denied data sharing consent"),
            "json={json_mode}, got: {err}"
        );
    }

    // 4. Empty accounts session (HINT on stderr in human mode, empty_accounts_hint in JSON mode)
    h.server.set_empty_accounts_on_session(true);

    let (pending_empty_h, cb_empty_h) = h.start_approved_dummy_auth("empty-human").await;
    let empty_human = h
        .run_ok(
            false,
            &[
                "auth-complete",
                "--pending",
                &pending_empty_h,
                "--callback",
                &cb_empty_h,
            ],
        )
        .await;
    assert!(empty_human.stdout.contains("0 total accounts, 0 queryable"));
    assert!(
        empty_human
            .stderr
            .contains("HINT: Enable Banking returned 0 accounts")
    );

    let (pending_empty_j, cb_empty_j) = h.start_approved_dummy_auth("empty-json").await;
    let (empty_json, empty_json_stderr) = h
        .run_json(&[
            "auth-complete",
            "--pending",
            &pending_empty_j,
            "--callback",
            &cb_empty_j,
        ])
        .await;
    assert_eq!(empty_json["data"]["account_count"], 0);
    assert_eq!(empty_json["data"]["queryable_account_count"], 0);
    assert!(
        empty_json["data"]["empty_accounts_hint"]
            .as_str()
            .is_some_and(|s| s.contains("Enable Banking returned 0 accounts"))
    );
    assert!(empty_json_stderr.contains("HINT:"));
}

#[tokio::test]
async fn subcommand_auth_complete_errors() {
    let h = TestHarness::new().await;
    let (valid_pending, _) = h.start_dummy_auth("err-base").await;
    let valid_str = valid_pending.display().to_string();
    let missing_str = h
        .tmp
        .path()
        .join("no-such-pending.json")
        .display()
        .to_string();
    let corrupt_path = h.tmp.path().join("corrupt.pending.json");
    std::fs::write(&corrupt_path, "{not-valid-json").expect("write corrupt pending");
    let corrupt_str = corrupt_path.display().to_string();

    h.assert_err_cases(
        &["auth-complete"],
        &[
            (
                &["--callback", "code=x&state=y"],
                "missing required --pending",
            ),
            (&["--pending", &valid_str], "missing required --callback"),
            (&["--session-out"], "missing value for --session-out"),
            (
                &["--pending", &missing_str, "--callback", "code=x&state=y"],
                "failed to read PendingAuth file:",
            ),
            (
                &["--pending", &corrupt_str, "--callback", "code=x&state=y"],
                "invalid PendingAuth file:",
            ),
            (
                &[
                    "--pending",
                    &valid_str,
                    "--callback",
                    "https://app.example.test/callback?code=abc&state=wrong-state",
                ],
                "callback verification failed:",
            ),
            (&["--bogus"], "unknown option for auth-complete: '--bogus'"),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_session_human_json_and_errors() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("sess").await;
    let session_str = session_path.display().to_string();

    // Human mode
    let human = h
        .run_ok(false, &["session", "--session", &session_str])
        .await;
    assert!(
        human
            .stdout
            .contains("ASPSP:            Dummy Bank AG (DE)")
    );
    assert!(human.stdout.contains("Status:           AUTHORIZED"));
    assert!(human.stdout.contains("Valid until UTC:"));
    assert!(human.stdout.contains("Expires <= 7d:    false"));
    assert!(human.stdout.contains("Queryable UIDs:   3"));

    // JSON mode
    let (json_val, _) = h.run_json(&["session", "--session", &session_str]).await;
    assert_eq!(json_val["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(json_val["command"], "session");
    assert_eq!(json_val["data"]["status"], "AUTHORIZED");
    assert_eq!(json_val["data"]["aspsp"]["name"], "Dummy Bank AG");
    assert_eq!(json_val["data"]["expires_within_7d"], false);
    assert_eq!(
        json_val["data"]["account_uids"].as_array().map(Vec::len),
        Some(3)
    );

    // Error paths: missing --session, nonexistent file, corrupt file, unknown option
    let missing_str = h
        .tmp
        .path()
        .join("missing-session.json")
        .display()
        .to_string();
    let bad_path = h.tmp.path().join("bad-session.json");
    std::fs::write(&bad_path, "not json").expect("write bad session");
    let bad_str = bad_path.display().to_string();

    h.assert_err_cases(
        &["session"],
        &[
            (&[], "missing required --session <path> for session"),
            (&["--session", &missing_str], "failed to read session file"),
            (&["--session", &bad_str], "invalid SessionRecord"),
            (&["--bogus"], "unknown option for session: '--bogus'"),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_accounts_cached_refresh_closed_account_and_errors() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("accts").await;
    let session_str = session_path.display().to_string();

    // Cached human mode — makes zero HTTP calls and formats closed account (uid: None)
    h.server.clear_recorded_requests();
    let cached_human = h
        .run_ok(false, &["accounts", "--session", &session_str])
        .await;
    assert!(
        h.server.recorded_requests().is_empty(),
        "cached accounts must not issue network calls"
    );
    assert!(cached_human.stdout.contains(&format!(
        "uid={DUMMY_UID_CHECKING_S1} | iban=XX000000000000000001 | currency=EUR | name=Dummy Checking Account"
    )));
    assert!(cached_human.stdout.contains(
        "uid=<blocked/closed> | iban=XX000000000000000099 | currency=EUR | name=Closed Dummy Account"
    ));

    // Cached JSON mode
    let (cached_json, _) = h.run_json(&["accounts", "--session", &session_str]).await;
    assert_eq!(cached_json["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(cached_json["command"], "accounts");
    assert_eq!(cached_json["data"]["refreshed"], false);
    let cached_list = cached_json["data"]["accounts"]
        .as_array()
        .expect("accounts");
    assert_eq!(cached_list.len(), 4);
    assert!(cached_list[3]["uid"].is_null());

    // Live --refresh human mode — queries GET /accounts/{uid}/details for the 3 queryable UIDs
    h.server.clear_recorded_requests();
    let refreshed_human = h
        .run_ok(false, &["accounts", "--session", &session_str, "--refresh"])
        .await;
    let details_reqs = h.server.recorded_requests();
    assert_eq!(details_reqs.len(), 3);
    assert!(details_reqs.iter().all(|r| r.path.ends_with("/details")));
    assert!(refreshed_human.stdout.contains(DUMMY_UID_CHECKING_S1));
    assert!(refreshed_human.stdout.contains(DUMMY_UID_REVOLUT_ITAV_S1));
    assert!(refreshed_human.stdout.contains(DUMMY_UID_MULTICURRENCY_S1));
    assert!(!refreshed_human.stdout.contains("<blocked/closed>"));

    // Live --refresh JSON mode
    let (refreshed_json, _) = h
        .run_json(&["accounts", "--session", &session_str, "--refresh"])
        .await;
    assert_eq!(refreshed_json["data"]["refreshed"], true);
    assert_eq!(
        refreshed_json["data"]["accounts"].as_array().map(Vec::len),
        Some(3)
    );

    // Error paths: missing --session, unknown option (including unsupported --account-uid)
    h.assert_err_cases(
        &["accounts"],
        &[
            (&[], "missing required --session"),
            (
                &["--session", &session_str, "--bogus"],
                "unknown option for accounts: '--bogus'",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_balances_all_filtered_human_json_and_errors() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("bals").await;
    let session_str = session_path.display().to_string();

    // All accounts (human mode)
    let all_human = h
        .run_ok(false, &["balances", "--session", &session_str])
        .await;
    assert!(all_human.stdout.contains(DUMMY_UID_CHECKING_S1));
    assert!(all_human.stdout.contains("1234.56"));
    assert!(all_human.stdout.contains(DUMMY_UID_REVOLUT_ITAV_S1));
    assert!(all_human.stdout.contains("412.75"));
    assert!(all_human.stdout.contains(DUMMY_UID_MULTICURRENCY_S1));
    assert!(all_human.stdout.contains("-125.50"));

    // All accounts (JSON mode)
    let (all_json, _) = h.run_json(&["balances", "--session", &session_str]).await;
    assert_eq!(all_json["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(all_json["command"], "balances");
    let entries = all_json["data"]["accounts"].as_array().expect("accounts");
    assert_eq!(entries.len(), 3);
    assert_eq!(
        entries[0]["primary_booked_first"]["balance_amount"]["amount"],
        "1234.56"
    );
    assert_eq!(
        entries[0]["primary_available_first"]["balance_amount"]["amount"],
        "1200.00"
    );

    // Filtered with --account-uid (human & JSON)
    h.server.clear_recorded_requests();
    let one_human = h
        .run_ok(
            false,
            &[
                "balances",
                "--session",
                &session_str,
                "--account-uid",
                DUMMY_UID_REVOLUT_ITAV_S1,
            ],
        )
        .await;
    assert_eq!(h.server.recorded_requests().len(), 1);
    assert!(one_human.stdout.contains(DUMMY_UID_REVOLUT_ITAV_S1));
    assert!(one_human.stdout.contains("412.75"));
    assert!(!one_human.stdout.contains(DUMMY_UID_CHECKING_S1));

    let (one_json, _) = h
        .run_json(&[
            "balances",
            "--session",
            &session_str,
            "--account-uid",
            DUMMY_UID_REVOLUT_ITAV_S1,
        ])
        .await;
    let one_entries = one_json["data"]["accounts"].as_array().expect("accounts");
    assert_eq!(one_entries.len(), 1);
    assert_eq!(one_entries[0]["uid"], DUMMY_UID_REVOLUT_ITAV_S1);

    // Error paths: invalid --account-uid, missing --session, unknown option
    h.assert_err_cases(
        &["balances"],
        &[
            (
                &["--session", &session_str, "--account-uid", "not-a-uuid"],
                "invalid --account-uid:",
            ),
            (&[], "missing required --session"),
            (
                &["--session", &session_str, "--bogus"],
                "unknown option for balances: '--bogus'",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_transactions_filters_and_query_forwarding() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("txs").await;
    let session_str = session_path.display().to_string();

    // --account-uid + --from only (human)
    h.server.clear_recorded_requests();
    let from_human = h
        .run_ok(
            false,
            &[
                "transactions",
                "--session",
                &session_str,
                "--account-uid",
                DUMMY_UID_CHECKING_S1,
                "--from",
                "2026-12-01",
            ],
        )
        .await;
    assert!(
        from_human.stdout.contains(&format!(
            "Account {DUMMY_UID_CHECKING_S1}: 4 tx(s) across 3 page(s) [complete=true]"
        )),
        "stdout: {}",
        from_human.stdout
    );
    let reqs = h.server.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert!(
        reqs[0]
            .query
            .contains(&("date_from".into(), "2026-12-01".into()))
    );
    assert!(!reqs[0].query.iter().any(|(k, _)| k == "date_to"));

    // Full filter set: --from + --to + --status + --strategy + --max-pages (JSON)
    h.server.clear_recorded_requests();
    let (full_json, _) = h
        .run_json(&[
            "transactions",
            "--session",
            &session_str,
            "--account-uid",
            DUMMY_UID_CHECKING_S1,
            "--from",
            "2026-12-01",
            "--to",
            "2026-12-27",
            "--status",
            "BOOK",
            "--strategy",
            "longest",
            "--max-pages",
            "10",
        ])
        .await;
    assert_eq!(full_json["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(full_json["command"], "transactions");
    let acct0 = &full_json["data"]["accounts"][0];
    assert_eq!(acct0["uid"], DUMMY_UID_CHECKING_S1);
    assert_eq!(acct0["complete"], true);
    assert_eq!(acct0["pages_fetched"], 3);
    assert!(acct0["partial_error"].is_null());
    assert!(acct0["last_continuation_key"].is_null());
    assert_eq!(acct0["transactions"].as_array().map(Vec::len), Some(4));

    let reqs = h.server.recorded_requests();
    assert!(
        reqs[0]
            .query
            .contains(&("date_from".into(), "2026-12-01".into()))
    );
    assert!(
        reqs[0]
            .query
            .contains(&("date_to".into(), "2026-12-27".into()))
    );
    assert!(
        reqs[0]
            .query
            .contains(&("transaction_status".into(), "BOOK".into()))
    );
    assert!(
        reqs[0]
            .query
            .contains(&("strategy".into(), "longest".into()))
    );

    // Forward-compatible wire-enum values for --status and --strategy pass through in query
    h.server.clear_recorded_requests();
    let _ = h
        .run_json(&[
            "transactions",
            "--session",
            &session_str,
            "--account-uid",
            DUMMY_UID_CHECKING_S1,
            "--status",
            "CUSTOM_STATUS",
            "--strategy",
            "custom_strategy",
        ])
        .await;
    let rec = h.server.recorded_requests();
    assert!(
        rec[0]
            .query
            .contains(&("transaction_status".into(), "CUSTOM_STATUS".into()))
    );
    assert!(
        rec[0]
            .query
            .contains(&("strategy".into(), "custom_strategy".into()))
    );
}

#[tokio::test]
async fn subcommand_transactions_max_pages_and_partial_failure() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("txs-partial").await;
    let session_str = session_path.display().to_string();

    // --max-pages 1 caps pagination cleanly and yields PartialFailure
    let (capped_json, _) = h
        .run_json(&[
            "transactions",
            "--session",
            &session_str,
            "--account-uid",
            DUMMY_UID_CHECKING_S1,
            "--max-pages",
            "1",
        ])
        .await;
    assert_eq!(capped_json["data"]["accounts"][0]["complete"], false);
    assert_eq!(capped_json["data"]["accounts"][0]["pages_fetched"], 1);
    assert!(
        capped_json["data"]["accounts"][0]["partial_error"]
            .as_str()
            .is_some()
    );

    // Partial failure on page 2 via PaginationScenario::Page2RateLimited429 (human & JSON)
    h.server
        .set_pagination_scenario(PaginationScenario::Page2RateLimited429);

    let partial_human = h
        .run_ok(
            false,
            &[
                "transactions",
                "--session",
                &session_str,
                "--account-uid",
                DUMMY_UID_CHECKING_S1,
            ],
        )
        .await;
    assert!(
        partial_human.stdout.contains(&format!(
            "Account {DUMMY_UID_CHECKING_S1}: 2 tx(s) across 1 page(s) [complete=false]"
        )),
        "stdout: {}",
        partial_human.stdout
    );

    let (partial_json, _) = h
        .run_json(&[
            "transactions",
            "--session",
            &session_str,
            "--account-uid",
            DUMMY_UID_CHECKING_S1,
        ])
        .await;
    let p_acct = &partial_json["data"]["accounts"][0];
    assert_eq!(p_acct["complete"], false);
    assert_eq!(p_acct["pages_fetched"], 1);
    assert_eq!(p_acct["last_continuation_key"], "k-429-next");
    assert_eq!(p_acct["transactions"].as_array().map(Vec::len), Some(2));
    assert!(
        p_acct["partial_error"]
            .as_str()
            .is_some_and(|s| s.contains("429") || s.to_ascii_lowercase().contains("rate")),
        "unexpected partial_error: {}",
        p_acct["partial_error"]
    );
}

#[tokio::test]
async fn subcommand_transactions_errors() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("txs-err").await;
    let session_str = session_path.display().to_string();

    h.assert_err_cases(
        &["transactions", "--session", &session_str],
        &[
            (&["--to", "2026-12-27"], "DATE_TO_WITHOUT_DATE_FROM"),
            (
                &["--from", "2026-12-27", "--to", "2026-12-01"],
                "invalid date range:",
            ),
            (&["--from", "bad-date"], "invalid --from date"),
            (&["--to", "2026-99-99"], "invalid --to date"),
            (&["--max-pages", "0"], "invalid --max-pages:"),
            (
                &["--max-pages", "abc"],
                "--max-pages must be a positive integer",
            ),
            (&["--account-uid", "not-a-uuid"], "invalid --account-uid:"),
            (&["--status"], "missing value for --status"),
            (&["--strategy"], "missing value for --strategy"),
            (&["--bogus"], "unknown option for transactions: '--bogus'"),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_fetch_all_human_json_and_fault_isolation() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("fetchall").await;
    let session_str = session_path.display().to_string();

    // Human mode with --from, --to, --status, --max-pages
    let human = h
        .run_ok(
            false,
            &[
                "fetch-all",
                "--session",
                &session_str,
                "--from",
                "2026-12-01",
                "--to",
                "2026-12-27",
                "--status",
                "BOOK",
                "--max-pages",
                "10",
            ],
        )
        .await;
    assert!(
        human
            .stdout
            .contains("Fetched 3 queryable account(s) for Dummy Bank AG (DE):")
    );
    assert!(human.stdout.contains(&format!(
        "{DUMMY_UID_CHECKING_S1} (EUR) | txs=4 | bal_err=none | tx_err=none"
    )));
    assert!(human.stderr.is_empty());

    // JSON mode with --from only
    let (json_val, stderr) = h
        .run_json(&[
            "fetch-all",
            "--session",
            &session_str,
            "--from",
            "2026-12-01",
        ])
        .await;
    assert_eq!(json_val["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(json_val["command"], "fetch-all");
    let accts = json_val["data"]["accounts"].as_array().expect("accounts");
    assert_eq!(accts.len(), 3);
    for acct in accts {
        assert!(acct["balance_error"].is_null());
        assert!(acct["transactions_error"].is_null());
    }
    assert!(stderr.is_empty());

    // Per-account fault isolation (human mode): force 500 on account 1 balances & transactions
    h.server
        .push_forced_response(forced_500_json("forced balance outage"));
    h.server
        .push_forced_response(forced_500_json("forced transactions outage"));
    let isolated_human = h
        .run_ok(false, &["fetch-all", "--session", &session_str])
        .await;
    assert!(isolated_human.stderr.contains(&format!(
        "WARN: balances failed for account {DUMMY_UID_CHECKING_S1}:"
    )));
    assert!(isolated_human.stderr.contains(&format!(
        "WARN: transactions failed for account {DUMMY_UID_CHECKING_S1}:"
    )));
    assert!(isolated_human.stdout.contains(&format!(
        "{DUMMY_UID_REVOLUT_ITAV_S1} (EUR) | txs=4 | bal_err=none | tx_err=none"
    )));
    assert!(isolated_human.stdout.contains(&format!(
        "{DUMMY_UID_MULTICURRENCY_S1} (XXX) | txs=4 | bal_err=none | tx_err=none"
    )));

    // Per-account fault isolation (JSON mode)
    h.server
        .push_forced_response(forced_500_json("forced balance outage"));
    h.server
        .push_forced_response(forced_500_json("forced transactions outage"));
    let (isolated_json, isolated_stderr) =
        h.run_json(&["fetch-all", "--session", &session_str]).await;
    assert!(isolated_stderr.contains("WARN: balances failed for account"));
    assert!(isolated_stderr.contains("WARN: transactions failed for account"));
    let iso_accts = isolated_json["data"]["accounts"]
        .as_array()
        .expect("accounts");
    assert_eq!(iso_accts.len(), 3);
    assert!(iso_accts[0]["balance_error"].as_str().is_some());
    assert!(iso_accts[0]["balances"].is_null());
    assert!(iso_accts[0]["transactions_error"].as_str().is_some());
    assert!(iso_accts[0]["transactions_result"].is_null());
    // Remaining accounts succeeded cleanly
    assert!(iso_accts[1]["balance_error"].is_null());
    assert!(iso_accts[1]["transactions_error"].is_null());
    assert_eq!(
        iso_accts[1]["transactions_result"]["transactions"]
            .as_array()
            .map(Vec::len),
        Some(4)
    );
    assert!(iso_accts[2]["balance_error"].is_null());
    assert!(iso_accts[2]["transactions_error"].is_null());
}

#[tokio::test]
async fn subcommand_fetch_all_errors() {
    let h = TestHarness::new().await;
    let session_path = h.create_authorized_session("fetchall-err").await;
    let session_str = session_path.display().to_string();

    h.assert_err(&["fetch-all"], "missing required --session")
        .await;
    h.assert_err_cases(
        &["fetch-all", "--session", &session_str],
        &[
            (
                &["--to", "2026-12-27"],
                "--to cannot be provided without --from",
            ),
            (
                &["--from", "2026-12-27", "--to", "2026-12-01"],
                "invalid date range:",
            ),
            (&["--from", "bad"], "invalid --from date:"),
            (&["--to", "bad"], "invalid --to date:"),
            (&["--max-pages", "0"], "invalid --max-pages:"),
            (
                &["--max-pages", "nope"],
                "--max-pages must be a positive integer",
            ),
            (&["--bogus"], "unknown option for fetch-all: '--bogus'"),
        ],
    )
    .await;
}

#[tokio::test]
async fn subcommand_revoke_human_json_both_outcomes_and_errors() {
    let h = TestHarness::new().await;

    // Human mode: first call -> Revoked, second call -> AlreadyEnded
    let session1 = h.create_authorized_session("rev-human").await;
    let session1_str = session1.display().to_string();

    let rev1_human = h
        .run_ok(false, &["revoke", "--session", &session1_str])
        .await;
    assert!(rev1_human.stdout.contains("Session revoked."));

    let rev2_human = h
        .run_ok(false, &["revoke", "--session", &session1_str])
        .await;
    assert!(
        rev2_human.stdout.contains("Session already ended ("),
        "got: {}",
        rev2_human.stdout
    );

    // JSON mode: first call -> revoked, second call -> already_ended
    let session2 = h.create_authorized_session("rev-json").await;
    let session2_str = session2.display().to_string();

    let (rev1_json, _) = h.run_json(&["revoke", "--session", &session2_str]).await;
    assert_eq!(rev1_json["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(rev1_json["command"], "revoke");
    assert_eq!(rev1_json["data"]["outcome"], "revoked");
    assert!(rev1_json["data"]["reason"].is_null());

    let (rev2_json, _) = h.run_json(&["revoke", "--session", &session2_str]).await;
    assert_eq!(rev2_json["data"]["outcome"], "already_ended");
    assert!(
        rev2_json["data"]["reason"]
            .as_str()
            .is_some_and(|r| !r.is_empty()),
        "expected non-empty reason in {rev2_json}"
    );

    // Error paths: unknown option, missing --session, upstream 500
    h.assert_err_cases(
        &["revoke"],
        &[
            (
                &["--session", &session2_str, "--bogus"],
                "unknown option for revoke: '--bogus'",
            ),
            (&[], "missing required --session <path> for revoke"),
        ],
    )
    .await;

    h.server
        .set_revocation_scenario(RevocationScenario::ServerError500);
    h.assert_err(
        &["revoke", "--session", &session2_str],
        "DELETE /sessions failed:",
    )
    .await;
}

// ============================================================================
// C. Binary Smoke Tests (`crates/diagnose/src/main.rs`)
// ============================================================================

#[test]
fn binary_help_exits_zero_and_prints_usage() {
    let output = clean_binary_command()
        .arg("--help")
        .output()
        .expect("execute enablebanking-diagnose --help");
    assert!(
        output.status.success(),
        "expected exit 0, got {:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("enablebanking-diagnose"));
    assert!(stdout.contains("SUBCOMMANDS:"));
    assert!(stderr.is_empty(), "expected empty stderr, got: {stderr}");
}

#[test]
fn binary_missing_app_id_exits_nonzero_with_stderr_error() {
    let output = clean_binary_command()
        .arg("app")
        .output()
        .expect("execute enablebanking-diagnose app");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error: "), "got: {stderr}");
    assert!(
        stderr.contains("missing Enable Banking Application ID"),
        "got: {stderr}"
    );
}

#[test]
fn binary_missing_key_file_exits_nonzero_with_stderr_error() {
    let output = clean_binary_command()
        .args(["app", "--app-id", DUMMY_APP_ID])
        .output()
        .expect("execute enablebanking-diagnose app --app-id ...");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error: "), "got: {stderr}");
    assert!(
        stderr.contains("missing RSA private key PEM path"),
        "got: {stderr}"
    );
}

#[tokio::test]
async fn binary_live_app_json_exits_zero_with_valid_envelope() {
    let h = TestHarness::new().await;
    let base_url = h.running.base_url().to_owned();
    let pem_path = h.pem_path.display().to_string();

    // Run blocking child process on Tokio's blocking pool so the single-threaded runtime
    // stays free to serve the loopback MockServer HTTP listener.
    let output = tokio::task::spawn_blocking(move || {
        clean_binary_command()
            .args([
                "app",
                "--json",
                "--allow-insecure-loopback",
                "--base-url",
                &base_url,
                "--app-id",
                DUMMY_APP_ID,
                "--key-file",
                &pem_path,
            ])
            .output()
    })
    .await
    .expect("join blocking command")
    .expect("execute enablebanking-diagnose");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit 0, got {:?}, stderr: {stderr}",
        output.status
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let envelope: Value = serde_json::from_str(&stdout).expect("valid JSON envelope");
    assert_eq!(envelope["format"], DIAGNOSE_JSON_FORMAT);
    assert_eq!(envelope["command"], "app");
    assert_eq!(envelope["data"]["application"]["active"], true);
    assert_eq!(envelope["data"]["application"]["kid"], DUMMY_APP_ID);
}
