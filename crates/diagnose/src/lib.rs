//! Read-only Enable Banking live-bank and sandbox diagnostic CLI library.
//!
//! Built strictly on `rs-enablebanking`'s public API. Supports human-readable output and
//! versioned machine-readable JSON (`--json`, format `"enablebanking-diagnose/1"`) so
//! external tools (including Python scripts) can invoke it via subprocess without
//! embedding private keys or duplicating PSD2 quirk logic.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use rs_enablebanking::{
    AccountUid, ApplicationId, AspspsFilter, AuthCallbackOutcome, BalancePreference, Client,
    CountryCode, DEFAULT_BASE_URL, DateRange, FetchCompleteness, HttpTransport,
    LocalRsaTokenProvider, PaginationOptions, PendingAuth, PsuHeaders, PsuType, RevocationOutcome,
    Service, SessionRecord, StartAuthRequest, TransactionStatus, TransactionsFetchStrategy,
    TransactionsQuery, compute_valid_until, fingerprint_transactions, parse_auth_callback,
    select_balance,
};
use serde_json::{Value, json};

/// Versioned JSON envelope format emitted when `--json` is passed.
pub const DIAGNOSE_JSON_FORMAT: &str = "enablebanking-diagnose/1";

/// Global configuration parsed from CLI flags and environment variables.
#[derive(Debug, Clone)]
pub struct GlobalConfig {
    /// Enable Banking Application ID (`--app-id` or `ENABLEBANKING_APP_ID`).
    pub app_id: Option<String>,
    /// Path to RSA private key PEM (`--key-file` or `ENABLEBANKING_PRIVATE_KEY_PATH`).
    pub key_file: Option<PathBuf>,
    /// API base URL (`--base-url` or `ENABLEBANKING_BASE_URL`, default official URL).
    pub base_url: String,
    /// Emit machine-readable JSON on stdout.
    pub json: bool,
    /// Allow plaintext loopback `http://127.0.0.1` (for offline mockserver tests only).
    pub allow_insecure_loopback: bool,
    /// Optional online-mode `Psu-Ip-Address` header.
    pub psu_ip: Option<String>,
    /// Optional online-mode `Psu-User-Agent` header.
    pub psu_user_agent: Option<String>,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            app_id: env::var("ENABLEBANKING_APP_ID").ok(),
            key_file: env::var("ENABLEBANKING_PRIVATE_KEY_PATH")
                .ok()
                .map(PathBuf::from),
            base_url: env::var("ENABLEBANKING_BASE_URL")
                .unwrap_or_else(|_| DEFAULT_BASE_URL.to_owned()),
            json: false,
            allow_insecure_loopback: false,
            psu_ip: None,
            psu_user_agent: None,
        }
    }
}

fn parse_global_args(args: &[String]) -> Result<(GlobalConfig, String, Vec<String>), String> {
    let mut cfg = GlobalConfig::default();
    let mut subcommand: Option<String> = None;
    let mut sub_args: Vec<String> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        match arg.as_str() {
            "--app-id" => {
                idx += 1;
                cfg.app_id = Some(next_value(args, idx, "--app-id")?);
            }
            "--key-file" => {
                idx += 1;
                cfg.key_file = Some(PathBuf::from(next_value(args, idx, "--key-file")?));
            }
            "--base-url" => {
                idx += 1;
                cfg.base_url = next_value(args, idx, "--base-url")?;
            }
            "--json" => {
                cfg.json = true;
            }
            "--allow-insecure-loopback" => {
                cfg.allow_insecure_loopback = true;
            }
            "--psu-ip" => {
                idx += 1;
                cfg.psu_ip = Some(next_value(args, idx, "--psu-ip")?);
            }
            "--psu-user-agent" => {
                idx += 1;
                cfg.psu_user_agent = Some(next_value(args, idx, "--psu-user-agent")?);
            }
            _ if subcommand.is_none() && !arg.starts_with('-') => {
                subcommand = Some(arg.clone());
            }
            _ => {
                sub_args.push(arg.clone());
            }
        }
        idx += 1;
    }

    let Some(cmd) = subcommand else {
        return Err(format!("missing subcommand\n\n{}", usage_text()));
    };

    Ok((cfg, cmd, sub_args))
}

/// Parse and validate CLI arguments (global flags, subcommand name, and subcommand options)
/// without loading private keys, reading session files, or performing network I/O.
///
/// Returns `Ok(true)` for help invocations (`[]`, `-h`, `--help`, `help`) and `Ok(false)`
/// when a subcommand invocation is syntactically valid.
///
/// # Errors
/// Returns a descriptive error string if any global flag, subcommand name, or subcommand
/// option is unknown, missing a required argument, or has an invalid value.
pub fn validate_cli_args(args: &[String]) -> Result<bool, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(true);
    }

    let (cfg, cmd, sub_args) = parse_global_args(args)?;
    let _ = build_psu_headers(&cfg)?;

    match cmd.as_str() {
        "app" => {
            if let Some(extra) = sub_args.first() {
                return Err(format!("unknown option for app: '{extra}'"));
            }
        }
        "aspsps" => {
            let _ = parse_aspsps_args(&sub_args)?;
        }
        "auth-start" => {
            let _ = parse_auth_start_args(&sub_args)?;
        }
        "auth-complete" => {
            let _ = parse_auth_complete_args(&sub_args)?;
        }
        "session" => {
            let _ = parse_single_session_arg(&sub_args, "session")?;
        }
        "accounts" => {
            let _ = parse_accounts_args(&sub_args)?;
        }
        "balances" => {
            let _ = parse_session_and_optional_uid_args(&sub_args, "balances")?;
        }
        "transactions" => {
            let _ = parse_transactions_args(&sub_args)?;
        }
        "fetch-all" => {
            let _ = parse_fetch_all_args(&sub_args)?;
        }
        "revoke" => {
            let _ = parse_single_session_arg(&sub_args, "revoke")?;
        }
        other => return Err(format!("unknown subcommand '{other}'\n\n{}", usage_text())),
    }

    Ok(false)
}

/// Entry point accepting CLI arguments (excluding `argv[0]`) and writing stdout/stderr.
///
/// Built strictly on `rs-enablebanking`'s public API. Supports human-readable output and
/// versioned machine-readable JSON (`--json`, format `"enablebanking-diagnose/1"`) so
/// external tools (including Python scripts) can invoke it via subprocess without
/// embedding private keys or duplicating PSD2 quirk logic.
pub async fn run_cli<W1: Write, W2: Write>(
    args: &[String],
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        writeln!(stdout, "{}", usage_text()).map_err(|e| e.to_string())?;
        return Ok(());
    }

    let (cfg, cmd, sub_args) = parse_global_args(args)?;

    let client = build_client(&cfg)?;
    let psu = build_psu_headers(&cfg)?;

    match cmd.as_str() {
        "app" => cmd_app(&client, cfg.json, stdout).await,
        "aspsps" => cmd_aspsps(&client, &sub_args, cfg.json, stdout).await,
        "auth-start" => cmd_auth_start(&client, &sub_args, &cfg, stdout, stderr).await,
        "auth-complete" => cmd_auth_complete(&client, &sub_args, cfg.json, stdout, stderr).await,
        "session" => cmd_session(&client, &sub_args, cfg.json, stdout).await,
        "accounts" => cmd_accounts(&client, &sub_args, &psu, cfg.json, stdout).await,
        "balances" => cmd_balances(&client, &sub_args, &psu, cfg.json, stdout).await,
        "transactions" => cmd_transactions(&client, &sub_args, &psu, cfg.json, stdout).await,
        "fetch-all" => cmd_fetch_all(&client, &sub_args, &psu, cfg.json, stdout, stderr).await,
        "revoke" => cmd_revoke(&client, &sub_args, &psu, cfg.json, stdout).await,
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage_text())),
    }
}

fn build_client(cfg: &GlobalConfig) -> Result<Client, String> {
    let raw_app_id = cfg.app_id.as_deref().ok_or_else(|| {
        "missing Enable Banking Application ID (set --app-id or ENABLEBANKING_APP_ID)".to_owned()
    })?;
    let key_path = cfg.key_file.as_deref().ok_or_else(|| {
        "missing RSA private key PEM path (set --key-file or ENABLEBANKING_PRIVATE_KEY_PATH)"
            .to_owned()
    })?;

    let app_id = ApplicationId::new(raw_app_id).map_err(|e| format!("invalid app_id: {e}"))?;
    let provider = LocalRsaTokenProvider::from_pem_file(app_id, key_path)
        .map_err(|e| format!("failed to load RSA key: {e}"))?;

    let transport = HttpTransport::builder()
        .allow_insecure_loopback_for_tests(cfg.allow_insecure_loopback)
        .build()
        .map_err(|e| format!("failed to initialize HTTP transport: {e}"))?;

    Client::builder(Arc::new(provider))
        .transport(Arc::new(transport))
        .base_url(&cfg.base_url)
        .allow_insecure_redirect_urls_for_tests(cfg.allow_insecure_loopback)
        .build()
        .map_err(|e| format!("failed to build client: {e}"))
}

fn build_psu_headers(cfg: &GlobalConfig) -> Result<PsuHeaders, String> {
    let mut psu = PsuHeaders::background();
    if let Some(ip) = &cfg.psu_ip {
        psu = psu
            .ip_address(ip)
            .map_err(|e| format!("invalid --psu-ip: {e}"))?;
    }
    if let Some(ua) = &cfg.psu_user_agent {
        psu = psu
            .user_agent(ua)
            .map_err(|e| format!("invalid --psu-user-agent: {e}"))?;
    }
    Ok(psu)
}

async fn cmd_app<W: Write>(client: &Client, json_out: bool, stdout: &mut W) -> Result<(), String> {
    let info = client
        .application()
        .await
        .map_err(|e| format!("GET /application failed: {e}"))?;

    if json_out {
        emit_json(stdout, "app", json!({ "application": info }))
    } else {
        writeln!(stdout, "Application: {}", info.name).map_err(|e| e.to_string())?;
        writeln!(stdout, "  kid:         {}", info.kid).map_err(|e| e.to_string())?;
        writeln!(stdout, "  environment: {}", info.environment).map_err(|e| e.to_string())?;
        writeln!(stdout, "  active:      {}", info.active).map_err(|e| e.to_string())?;
        writeln!(
            stdout,
            "  services:    {}",
            info.services
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
        .map_err(|e| e.to_string())?;
        writeln!(stdout, "  redirects:   {}", info.redirect_urls.join(", "))
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

struct AspspsArgs {
    filter: AspspsFilter,
    search: Option<String>,
}

fn parse_aspsps_args(args: &[String]) -> Result<AspspsArgs, String> {
    let mut filter = AspspsFilter::new();
    let mut search: Option<String> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--country" => {
                idx += 1;
                let code = CountryCode::new(next_value(args, idx, "--country")?)
                    .map_err(|e| format!("invalid --country: {e}"))?;
                filter = filter.country(code);
            }
            "--psu-type" => {
                idx += 1;
                let raw = next_value(args, idx, "--psu-type")?;
                filter = filter.psu_type(PsuType::from(raw));
            }
            "--service" => {
                idx += 1;
                let raw = next_value(args, idx, "--service")?;
                filter = filter.service(Service::from(raw));
            }
            "--search" => {
                idx += 1;
                search = Some(next_value(args, idx, "--search")?.to_ascii_lowercase());
            }
            unknown => return Err(format!("unknown option for aspsps: '{unknown}'")),
        }
        idx += 1;
    }

    Ok(AspspsArgs { filter, search })
}

async fn cmd_aspsps<W: Write>(
    client: &Client,
    args: &[String],
    json_out: bool,
    stdout: &mut W,
) -> Result<(), String> {
    let parsed = parse_aspsps_args(args)?;

    let mut list = client
        .aspsps(&parsed.filter)
        .await
        .map_err(|e| format!("GET /aspsps failed: {e}"))?;

    if let Some(needle) = &parsed.search {
        list.retain(|a| {
            a.name.to_ascii_lowercase().contains(needle)
                || a.bic
                    .as_deref()
                    .is_some_and(|b| b.to_ascii_lowercase().contains(needle))
        });
    }

    if json_out {
        emit_json(
            stdout,
            "aspsps",
            json!({ "count": list.len(), "aspsps": list }),
        )
    } else {
        writeln!(stdout, "Found {} ASPSP(s):", list.len()).map_err(|e| e.to_string())?;
        for bank in &list {
            let days = bank.maximum_consent_validity / 86_400;
            let psu_list = bank
                .psu_types
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            writeln!(
                stdout,
                "  - {} ({}) | max_validity={}d | psu_types=[{}] | required_psu_headers=[{}]",
                bank.name,
                bank.country,
                days,
                psu_list,
                bank.required_psu_headers.join(",")
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

struct AuthStartArgs {
    bank_name: String,
    country: CountryCode,
    redirect_url: String,
    psu_type: PsuType,
    pending_out: Option<PathBuf>,
    safety_hours: i64,
}

fn parse_auth_start_args(args: &[String]) -> Result<AuthStartArgs, String> {
    let mut bank_name: Option<String> = None;
    let mut country: Option<CountryCode> = None;
    let mut redirect_url: Option<String> = None;
    let mut psu_type = PsuType::Personal;
    let mut pending_out: Option<PathBuf> = None;
    let mut safety_hours: i64 = 1;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--bank" => {
                idx += 1;
                bank_name = Some(next_value(args, idx, "--bank")?);
            }
            "--country" => {
                idx += 1;
                country = Some(
                    CountryCode::new(next_value(args, idx, "--country")?)
                        .map_err(|e| format!("invalid --country: {e}"))?,
                );
            }
            "--redirect-url" => {
                idx += 1;
                redirect_url = Some(next_value(args, idx, "--redirect-url")?);
            }
            "--psu-type" => {
                idx += 1;
                let raw = next_value(args, idx, "--psu-type")?;
                psu_type = PsuType::from(raw);
            }
            "--pending-out" => {
                idx += 1;
                pending_out = Some(PathBuf::from(next_value(args, idx, "--pending-out")?));
            }
            "--safety-hours" => {
                idx += 1;
                safety_hours = next_value(args, idx, "--safety-hours")?
                    .parse::<i64>()
                    .map_err(|_| "--safety-hours must be a non-negative integer".to_owned())?;
                if safety_hours < 0 {
                    return Err("--safety-hours must be >= 0".to_owned());
                }
            }
            unknown => return Err(format!("unknown option for auth-start: '{unknown}'")),
        }
        idx += 1;
    }

    Ok(AuthStartArgs {
        bank_name: bank_name.ok_or("missing required --bank <name>")?,
        country: country.ok_or("missing required --country <CC>")?,
        redirect_url: redirect_url.ok_or("missing required --redirect-url <url>")?,
        psu_type,
        pending_out,
        safety_hours,
    })
}

async fn cmd_auth_start<W1: Write, W2: Write>(
    client: &Client,
    args: &[String],
    cfg: &GlobalConfig,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), String> {
    let AuthStartArgs {
        bank_name,
        country,
        redirect_url,
        psu_type,
        pending_out,
        safety_hours,
    } = parse_auth_start_args(args)?;

    let catalog = client
        .aspsps(
            &AspspsFilter::new()
                .country(country.clone())
                .service(Service::Ais),
        )
        .await
        .map_err(|e| format!("GET /aspsps failed: {e}"))?;
    let bank = catalog
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&bank_name))
        .ok_or_else(|| format!("ASPSP '{bank_name}' ({country}) not found in GET /aspsps"))?;

    let now = Timestamp::now();
    let valid_until = compute_valid_until(bank, now, SignedDuration::from_hours(safety_hours))
        .map_err(|e| format!("failed to compute valid_until: {e}"))?;

    let req = StartAuthRequest::builder(bank.aspsp_ref(), &redirect_url, valid_until)
        .psu_type(psu_type)
        .balances(true)
        .transactions(true)
        .allow_insecure_redirect_url_for_tests(cfg.allow_insecure_loopback)
        .validate_against_aspsp_at(bank, now)
        .map_err(|e| format!("ASPSP validation failed: {e}"))?
        .build()
        .map_err(|e| format!("invalid auth request: {e}"))?;

    let started = client
        .start_authorization(&req)
        .await
        .map_err(|e| format!("POST /auth failed: {e}"))?;

    let pending_json = started
        .pending
        .to_json()
        .map_err(|e| format!("failed to serialize PendingAuth: {e}"))?;

    if let Some(path) = &pending_out {
        write_private_file(path, pending_json.as_bytes())?;
        let _ = writeln!(stderr, "{}", saved_private_file_notice("PendingAuth", path));
    }

    if cfg.json {
        emit_json(
            stdout,
            "auth-start",
            json!({
                "authorization_url": started.response.url,
                "authorization_id": started.response.authorization_id,
                "valid_until": valid_until,
                "pending_path": pending_out.as_ref().map(|p| p.display().to_string()),
                "pending": started.pending,
            }),
        )
    } else {
        writeln!(
            stdout,
            "Open this URL in your system browser (NOT an iframe/WebView):"
        )
        .map_err(|e| e.to_string())?;
        writeln!(stdout, "  {}", started.response.url).map_err(|e| e.to_string())?;
        writeln!(
            stdout,
            "Authorization ID: {}",
            started.response.authorization_id
        )
        .map_err(|e| e.to_string())?;
        writeln!(stdout, "Consent valid until (UTC): {valid_until}").map_err(|e| e.to_string())?;
        Ok(())
    }
}

struct AuthCompleteArgs {
    pending_path: PathBuf,
    callback_input: String,
    session_out: Option<PathBuf>,
}

fn parse_auth_complete_args(args: &[String]) -> Result<AuthCompleteArgs, String> {
    let mut pending_path: Option<PathBuf> = None;
    let mut callback_input: Option<String> = None;
    let mut session_out: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--pending" => {
                idx += 1;
                pending_path = Some(PathBuf::from(next_value(args, idx, "--pending")?));
            }
            "--callback" => {
                idx += 1;
                callback_input = Some(next_value(args, idx, "--callback")?);
            }
            "--session-out" => {
                idx += 1;
                session_out = Some(PathBuf::from(next_value(args, idx, "--session-out")?));
            }
            unknown => return Err(format!("unknown option for auth-complete: '{unknown}'")),
        }
        idx += 1;
    }

    Ok(AuthCompleteArgs {
        pending_path: pending_path.ok_or("missing required --pending <path>")?,
        callback_input: callback_input.ok_or("missing required --callback <url-or-query>")?,
        session_out,
    })
}

async fn cmd_auth_complete<W1: Write, W2: Write>(
    client: &Client,
    args: &[String],
    json_out: bool,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), String> {
    let AuthCompleteArgs {
        pending_path,
        callback_input,
        session_out,
    } = parse_auth_complete_args(args)?;

    let pending_raw = fs::read_to_string(&pending_path)
        .map_err(|e| format!("failed to read PendingAuth file: {e}"))?;
    let pending = PendingAuth::from_json(&pending_raw)
        .map_err(|e| format!("invalid PendingAuth file: {e}"))?;

    let outcome = parse_auth_callback(&callback_input, &pending.state)
        .map_err(|e| format!("callback verification failed: {e}"))?;

    let code = match outcome {
        AuthCallbackOutcome::Authorized { code } => code,
        AuthCallbackOutcome::Denied { error, description } => {
            return Err(format!(
                "authorization was denied ({error}): {}",
                description.unwrap_or_else(|| "no description".into())
            ));
        }
        _ => return Err("unrecognized callback outcome".into()),
    };

    let created = client
        .create_session(&code)
        .await
        .map_err(|e| format!("POST /sessions failed: {e}"))?;

    let empty_accounts_hint = created.accounts.is_empty().then_some(
        "Enable Banking returned 0 accounts. If using a free restricted Production app, \
         ensure your bank account is pre-linked in the Enable Banking Control Panel.",
    );
    if let Some(hint) = empty_accounts_hint {
        let _ = writeln!(stderr, "HINT: {hint}");
    }

    let record = created.into_session_record(Timestamp::now());
    let record_json = record
        .to_json()
        .map_err(|e| format!("failed to serialize SessionRecord: {e}"))?;

    if let Some(path) = &session_out {
        write_private_file(path, record_json.as_bytes())?;
        let _ = writeln!(
            stderr,
            "{}",
            saved_private_file_notice("SessionRecord", path)
        );
    }

    if json_out {
        emit_json(
            stdout,
            "auth-complete",
            json!({
                "account_count": record.accounts.len(),
                "queryable_account_count": record.queryable_accounts().count(),
                "valid_until": record.valid_until(),
                "session_path": session_out.as_ref().map(|p| p.display().to_string()),
                "empty_accounts_hint": empty_accounts_hint,
                "accounts": summarize_accounts(&record),
            }),
        )
    } else {
        writeln!(
            stdout,
            "Session created successfully ({} total accounts, {} queryable, valid until {}).",
            record.accounts.len(),
            record.queryable_accounts().count(),
            record.valid_until()
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

async fn cmd_session<W: Write>(
    client: &Client,
    args: &[String],
    json_out: bool,
    stdout: &mut W,
) -> Result<(), String> {
    let session_path = parse_single_session_arg(args, "session")?;
    let record = load_session_record(&session_path)?;

    let live = client
        .session(&record.session_id)
        .await
        .map_err(|e| format!("GET /sessions failed: {e}"))?;
    let now = Timestamp::now();
    let expires_within_7d = record.expires_within(now, SignedDuration::from_hours(24 * 7));

    if json_out {
        emit_json(
            stdout,
            "session",
            json!({
                "status": live.status,
                "aspsp": live.aspsp,
                "valid_until": live.access.valid_until,
                "expires_within_7d": expires_within_7d,
                "account_uids": live.accounts,
            }),
        )
    } else {
        writeln!(
            stdout,
            "ASPSP:            {} ({})",
            live.aspsp.name, live.aspsp.country
        )
        .map_err(|e| e.to_string())?;
        writeln!(stdout, "Status:           {}", live.status).map_err(|e| e.to_string())?;
        writeln!(stdout, "Valid until UTC:  {}", live.access.valid_until)
            .map_err(|e| e.to_string())?;
        writeln!(stdout, "Expires <= 7d:    {expires_within_7d}").map_err(|e| e.to_string())?;
        writeln!(stdout, "Queryable UIDs:   {}", live.accounts.len()).map_err(|e| e.to_string())?;
        Ok(())
    }
}

struct AccountsArgs {
    session_path: PathBuf,
    refresh: bool,
}

fn parse_accounts_args(args: &[String]) -> Result<AccountsArgs, String> {
    let mut session_path: Option<PathBuf> = None;
    let mut refresh = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--session" => {
                idx += 1;
                session_path = Some(PathBuf::from(next_value(args, idx, "--session")?));
            }
            "--refresh" => refresh = true,
            unknown => return Err(format!("unknown option for accounts: '{unknown}'")),
        }
        idx += 1;
    }

    Ok(AccountsArgs {
        session_path: session_path.ok_or("missing required --session <path>")?,
        refresh,
    })
}

async fn cmd_accounts<W: Write>(
    client: &Client,
    args: &[String],
    psu: &PsuHeaders,
    json_out: bool,
    stdout: &mut W,
) -> Result<(), String> {
    let AccountsArgs {
        session_path,
        refresh,
    } = parse_accounts_args(args)?;

    let record = load_session_record(&session_path)?;
    let mut accounts = Vec::new();
    if refresh {
        for (uid, _) in record.queryable_accounts() {
            let live = client
                .account_details(uid, psu)
                .await
                .map_err(|e| format!("GET /accounts/{uid}/details failed: {e}"))?;
            accounts.push(live);
        }
    } else {
        accounts = record.accounts.clone();
    }

    if json_out {
        emit_json(
            stdout,
            "accounts",
            json!({
                "aspsp": record.aspsp,
                "refreshed": refresh,
                "accounts": accounts,
            }),
        )
    } else {
        for acct in &accounts {
            let iban = acct
                .account_id
                .as_ref()
                .and_then(|id| id.iban.as_ref())
                .map_or("<no-iban>", |i| i.as_str());
            let uid_str = acct.uid.as_ref().map_or("<blocked/closed>", |u| u.as_str());
            writeln!(
                stdout,
                "  - uid={uid_str} | iban={iban} | currency={} | name={}",
                acct.currency,
                acct.name.as_deref().unwrap_or("<unnamed>")
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

async fn cmd_balances<W: Write>(
    client: &Client,
    args: &[String],
    psu: &PsuHeaders,
    json_out: bool,
    stdout: &mut W,
) -> Result<(), String> {
    let (record, target_uids) = parse_session_and_optional_uid(args, "balances")?;
    let mut out_entries = Vec::new();

    for uid in target_uids {
        let bals = client
            .balances(&uid, psu)
            .await
            .map_err(|e| format!("GET /accounts/{uid}/balances failed: {e}"))?;
        let primary_booked = select_balance(&bals, BalancePreference::BookedFirst).cloned();
        let primary_avail = select_balance(&bals, BalancePreference::AvailableFirst).cloned();
        out_entries.push(json!({
            "uid": uid,
            "primary_booked_first": primary_booked,
            "primary_available_first": primary_avail,
            "balances": bals,
        }));
    }

    if json_out {
        emit_json(
            stdout,
            "balances",
            json!({
                "aspsp": record.aspsp,
                "accounts": out_entries,
            }),
        )
    } else {
        for entry in &out_entries {
            writeln!(
                stdout,
                "Account {}: {}",
                entry["uid"].as_str().unwrap_or("?"),
                entry["primary_booked_first"]["balance_amount"]
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

struct TransactionsArgs {
    session_path: PathBuf,
    uid_filter: Option<AccountUid>,
    query: TransactionsQuery,
    options: PaginationOptions,
}

fn parse_transactions_args(args: &[String]) -> Result<TransactionsArgs, String> {
    let mut session_path: Option<PathBuf> = None;
    let mut uid_filter: Option<AccountUid> = None;
    let mut from_date: Option<Date> = None;
    let mut to_date: Option<Date> = None;
    let mut status_filter: Option<TransactionStatus> = None;
    let mut strategy: Option<TransactionsFetchStrategy> = None;
    let mut max_pages: usize = 100;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--session" => {
                idx += 1;
                session_path = Some(PathBuf::from(next_value(args, idx, "--session")?));
            }
            "--account-uid" => {
                idx += 1;
                uid_filter = Some(
                    AccountUid::new(next_value(args, idx, "--account-uid")?)
                        .map_err(|e| format!("invalid --account-uid: {e}"))?,
                );
            }
            "--from" => {
                idx += 1;
                from_date = Some(
                    next_value(args, idx, "--from")?
                        .parse::<Date>()
                        .map_err(|e| format!("invalid --from date (expected YYYY-MM-DD): {e}"))?,
                );
            }
            "--to" => {
                idx += 1;
                to_date = Some(
                    next_value(args, idx, "--to")?
                        .parse::<Date>()
                        .map_err(|e| format!("invalid --to date (expected YYYY-MM-DD): {e}"))?,
                );
            }
            "--status" => {
                idx += 1;
                let raw = next_value(args, idx, "--status")?;
                status_filter = Some(TransactionStatus::from(raw));
            }
            "--strategy" => {
                idx += 1;
                let raw = next_value(args, idx, "--strategy")?;
                strategy = Some(TransactionsFetchStrategy::from(raw));
            }
            "--max-pages" => {
                idx += 1;
                max_pages = next_value(args, idx, "--max-pages")?
                    .parse::<usize>()
                    .map_err(|_| "--max-pages must be a positive integer".to_owned())?;
            }
            unknown => return Err(format!("unknown option for transactions: '{unknown}'")),
        }
        idx += 1;
    }

    let session_path = session_path.ok_or("missing required --session <path>")?;
    let date_range = match (from_date, to_date) {
        (None, None) => DateRange::All,
        (Some(f), None) => DateRange::From(f),
        (Some(f), Some(t)) => {
            DateRange::between(f, t).map_err(|e| format!("invalid date range: {e}"))?
        }
        (None, Some(_)) => {
            return Err(
                "--to cannot be provided without --from (DATE_TO_WITHOUT_DATE_FROM)".into(),
            );
        }
    };

    let mut query = TransactionsQuery::new(date_range);
    if let Some(st) = status_filter {
        query = query.transaction_status(st);
    }
    if let Some(strat) = strategy {
        query = query.strategy(strat);
    }
    let options = PaginationOptions::with_max_pages(max_pages)
        .map_err(|e| format!("invalid --max-pages: {e}"))?;

    Ok(TransactionsArgs {
        session_path,
        uid_filter,
        query,
        options,
    })
}

async fn cmd_transactions<W: Write>(
    client: &Client,
    args: &[String],
    psu: &PsuHeaders,
    json_out: bool,
    stdout: &mut W,
) -> Result<(), String> {
    let TransactionsArgs {
        session_path,
        uid_filter,
        query,
        options,
    } = parse_transactions_args(args)?;

    let record = load_session_record(&session_path)?;

    let uids = resolve_target_uids(&record, uid_filter);
    let mut results = Vec::new();
    for uid in uids {
        let page_set = client
            .transactions_all(&uid, &query, options, psu)
            .await
            .map_err(|e| format!("GET /accounts/{uid}/transactions failed: {e}"))?;
        results.push(format_tx_page_set(&uid, &page_set));
    }

    if json_out {
        emit_json(
            stdout,
            "transactions",
            json!({
                "aspsp": record.aspsp,
                "accounts": results,
            }),
        )
    } else {
        for acct in &results {
            writeln!(
                stdout,
                "Account {}: {} tx(s) across {} page(s) [complete={}]",
                acct["uid"].as_str().unwrap_or("?"),
                acct["transactions"].as_array().map_or(0, Vec::len),
                acct["pages_fetched"],
                acct["complete"]
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

struct FetchAllArgs {
    session_path: PathBuf,
    query: TransactionsQuery,
    options: PaginationOptions,
}

fn parse_fetch_all_args(args: &[String]) -> Result<FetchAllArgs, String> {
    let mut session_path: Option<PathBuf> = None;
    let mut from_date: Option<Date> = None;
    let mut to_date: Option<Date> = None;
    let mut status_filter: Option<TransactionStatus> = None;
    let mut max_pages: usize = 100;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--session" => {
                idx += 1;
                session_path = Some(PathBuf::from(next_value(args, idx, "--session")?));
            }
            "--from" => {
                idx += 1;
                from_date = Some(
                    next_value(args, idx, "--from")?
                        .parse::<Date>()
                        .map_err(|e| format!("invalid --from date: {e}"))?,
                );
            }
            "--to" => {
                idx += 1;
                to_date = Some(
                    next_value(args, idx, "--to")?
                        .parse::<Date>()
                        .map_err(|e| format!("invalid --to date: {e}"))?,
                );
            }
            "--status" => {
                idx += 1;
                let raw = next_value(args, idx, "--status")?;
                status_filter = Some(TransactionStatus::from(raw));
            }
            "--max-pages" => {
                idx += 1;
                max_pages = next_value(args, idx, "--max-pages")?
                    .parse::<usize>()
                    .map_err(|_| "--max-pages must be a positive integer".to_owned())?;
            }
            unknown => return Err(format!("unknown option for fetch-all: '{unknown}'")),
        }
        idx += 1;
    }

    let session_path = session_path.ok_or("missing required --session <path>")?;
    let date_range = match (from_date, to_date) {
        (None, None) => DateRange::All,
        (Some(f), None) => DateRange::From(f),
        (Some(f), Some(t)) => {
            DateRange::between(f, t).map_err(|e| format!("invalid date range: {e}"))?
        }
        (None, Some(_)) => {
            return Err("--to cannot be provided without --from".into());
        }
    };
    let mut query = TransactionsQuery::new(date_range);
    if let Some(st) = status_filter {
        query = query.transaction_status(st);
    }
    let options = PaginationOptions::with_max_pages(max_pages)
        .map_err(|e| format!("invalid --max-pages: {e}"))?;

    Ok(FetchAllArgs {
        session_path,
        query,
        options,
    })
}

async fn cmd_fetch_all<W1: Write, W2: Write>(
    client: &Client,
    args: &[String],
    psu: &PsuHeaders,
    json_out: bool,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), String> {
    let FetchAllArgs {
        session_path,
        query,
        options,
    } = parse_fetch_all_args(args)?;

    let record = load_session_record(&session_path)?;

    // Per-account fault isolation so one closed/erroring account never aborts a multi-account sync.
    let mut account_bundles = Vec::new();
    for (uid, acct) in record.queryable_accounts() {
        let balance_result = client.balances(uid, psu).await;
        let tx_result = client.transactions_all(uid, &query, options, psu).await;

        let (primary_balance, balances_json, balance_error) = match balance_result {
            Ok(bals) => (
                select_balance(&bals, BalancePreference::BookedFirst).cloned(),
                Some(bals),
                None,
            ),
            Err(e) => {
                let _ = writeln!(stderr, "WARN: balances failed for account {uid}: {e}");
                (None, None, Some(e.to_string()))
            }
        };

        let (tx_bundle, tx_error) = match tx_result {
            Ok(page_set) => (Some(format_tx_page_set(uid, &page_set)), None),
            Err(e) => {
                let _ = writeln!(stderr, "WARN: transactions failed for account {uid}: {e}");
                (None, Some(e.to_string()))
            }
        };

        account_bundles.push(json!({
            "uid": uid,
            "iban": acct.account_id.as_ref().and_then(|id| id.iban.as_ref()),
            "currency": acct.currency,
            "name": acct.name,
            "primary_balance": primary_balance,
            "balances": balances_json,
            "balance_error": balance_error,
            "transactions_result": tx_bundle,
            "transactions_error": tx_error,
        }));
    }

    if json_out {
        emit_json(
            stdout,
            "fetch-all",
            json!({
                "aspsp": record.aspsp,
                "valid_until": record.valid_until(),
                "accounts": account_bundles,
            }),
        )
    } else {
        writeln!(
            stdout,
            "Fetched {} queryable account(s) for {} ({}):",
            account_bundles.len(),
            record.aspsp.name,
            record.aspsp.country
        )
        .map_err(|e| e.to_string())?;
        for b in &account_bundles {
            let tx_count = b["transactions_result"]["transactions"]
                .as_array()
                .map_or(0, Vec::len);
            writeln!(
                stdout,
                "  - {} ({}) | txs={tx_count} | bal_err={} | tx_err={}",
                b["uid"].as_str().unwrap_or("?"),
                b["currency"].as_str().unwrap_or("?"),
                b["balance_error"].as_str().unwrap_or("none"),
                b["transactions_error"].as_str().unwrap_or("none")
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

async fn cmd_revoke<W: Write>(
    client: &Client,
    args: &[String],
    psu: &PsuHeaders,
    json_out: bool,
    stdout: &mut W,
) -> Result<(), String> {
    let session_path = parse_single_session_arg(args, "revoke")?;
    let record = load_session_record(&session_path)?;

    let outcome = client
        .revoke_session(&record.session_id, psu)
        .await
        .map_err(|e| format!("DELETE /sessions failed: {e}"))?;

    let (status_label, reason_label) = match outcome {
        RevocationOutcome::Revoked => ("revoked", None),
        RevocationOutcome::AlreadyEnded(reason) => ("already_ended", Some(reason.to_string())),
        _ => ("unknown", None),
    };

    if json_out {
        emit_json(
            stdout,
            "revoke",
            json!({
                "outcome": status_label,
                "reason": reason_label,
            }),
        )
    } else {
        match reason_label {
            Some(r) => writeln!(stdout, "Session already ended ({r}).").map_err(|e| e.to_string()),
            None => writeln!(stdout, "Session revoked.").map_err(|e| e.to_string()),
        }
    }
}

fn format_tx_page_set(uid: &AccountUid, page_set: &rs_enablebanking::TransactionPageSet) -> Value {
    let fps = fingerprint_transactions(&page_set.transactions);
    let normalized: Vec<Value> = page_set
        .transactions
        .iter()
        .zip(fps.iter())
        .map(|(tx, fp)| {
            let cp = tx.counterparty();
            let cp_iban = cp
                .as_ref()
                .and_then(|c| c.account)
                .and_then(|a| a.iban.as_ref())
                .map(|i| i.as_str());
            json!({
                "entry_reference": tx.entry_reference,
                "fingerprint": fp.as_str(),
                "status": tx.status,
                "credit_debit_indicator": tx.credit_debit_indicator,
                "signed_amount": tx.signed_amount().to_string(),
                "currency": tx.transaction_amount.currency,
                "has_sign_contradiction": tx.has_sign_contradiction(),
                "effective_date": tx.effective_date(),
                "booking_date": tx.booking_date,
                "value_date": tx.value_date,
                "transaction_date": tx.transaction_date,
                "counterparty_name": cp.as_ref().and_then(|c| c.display_name()),
                "counterparty_iban": cp_iban,
                "remittance_information": tx.remittance_information,
                "reference_number": tx.reference_number,
                "transaction_id": tx.transaction_id,
            })
        })
        .collect();

    let (complete, partial_error, last_continuation_key) = match &page_set.completeness {
        FetchCompleteness::Complete => (true, None, None),
        FetchCompleteness::PartialFailure {
            last_continuation_key,
            error,
        } => (
            false,
            Some(error.to_string()),
            last_continuation_key.clone(),
        ),
        _ => (false, Some("unknown completeness state".into()), None),
    };

    json!({
        "uid": uid,
        "pages_fetched": page_set.pages_fetched,
        "complete": complete,
        "partial_error": partial_error,
        "last_continuation_key": last_continuation_key,
        "transactions": normalized,
    })
}

fn summarize_accounts(record: &SessionRecord) -> Vec<Value> {
    record
        .accounts
        .iter()
        .map(|a| {
            json!({
                "uid": a.uid,
                "iban": a.account_id.as_ref().and_then(|id| id.iban.as_ref()),
                "currency": a.currency,
                "name": a.name,
                "cash_account_type": a.cash_account_type,
                "identification_hash": a.identification_hash,
            })
        })
        .collect()
}

fn parse_single_session_arg(args: &[String], cmd: &str) -> Result<PathBuf, String> {
    let mut session_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--session" => {
                idx += 1;
                session_path = Some(PathBuf::from(next_value(args, idx, "--session")?));
            }
            unknown => return Err(format!("unknown option for {cmd}: '{unknown}'")),
        }
        idx += 1;
    }
    session_path.ok_or_else(|| format!("missing required --session <path> for {cmd}"))
}

fn parse_session_and_optional_uid_args(
    args: &[String],
    cmd: &str,
) -> Result<(PathBuf, Option<AccountUid>), String> {
    let mut session_path: Option<PathBuf> = None;
    let mut uid_filter: Option<AccountUid> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--session" => {
                idx += 1;
                session_path = Some(PathBuf::from(next_value(args, idx, "--session")?));
            }
            "--account-uid" => {
                idx += 1;
                uid_filter = Some(
                    AccountUid::new(next_value(args, idx, "--account-uid")?)
                        .map_err(|e| format!("invalid --account-uid: {e}"))?,
                );
            }
            unknown => return Err(format!("unknown option for {cmd}: '{unknown}'")),
        }
        idx += 1;
    }

    Ok((
        session_path.ok_or("missing required --session <path>")?,
        uid_filter,
    ))
}

fn parse_session_and_optional_uid(
    args: &[String],
    cmd: &str,
) -> Result<(SessionRecord, Vec<AccountUid>), String> {
    let (session_path, uid_filter) = parse_session_and_optional_uid_args(args, cmd)?;
    let record = load_session_record(&session_path)?;
    let uids = resolve_target_uids(&record, uid_filter);
    Ok((record, uids))
}

fn resolve_target_uids(record: &SessionRecord, filter: Option<AccountUid>) -> Vec<AccountUid> {
    match filter {
        Some(uid) => vec![uid],
        None => record
            .queryable_accounts()
            .map(|(uid, _)| uid.clone())
            .collect(),
    }
}

fn load_session_record(path: &Path) -> Result<SessionRecord, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read session file '{}': {e}", path.display()))?;
    SessionRecord::from_json(&raw)
        .map_err(|e| format!("invalid SessionRecord in '{}': {e}", path.display()))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    }

    Ok(())
}

fn saved_private_file_notice(label: &str, path: &Path) -> String {
    #[cfg(unix)]
    {
        format!("Saved {label} (mode 0600) to {}", path.display())
    }
    #[cfg(not(unix))]
    {
        format!("Saved {label} to {}", path.display())
    }
}

fn emit_json<W: Write>(stdout: &mut W, command: &str, data: Value) -> Result<(), String> {
    let envelope = json!({
        "format": DIAGNOSE_JSON_FORMAT,
        "command": command,
        "data": data,
    });
    let rendered = serde_json::to_string_pretty(&envelope)
        .map_err(|e| format!("failed to render JSON output: {e}"))?;
    writeln!(stdout, "{rendered}").map_err(|e| e.to_string())
}

fn next_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Return the canonical CLI `--help` usage text.
#[must_use]
pub fn usage_text() -> &'static str {
    concat!(
        "enablebanking-diagnose — Read-only Enable Banking live-bank & sandbox diagnostic CLI\n",
        "\n",
        "GLOBAL OPTIONS (or env ENABLEBANKING_APP_ID / ENABLEBANKING_PRIVATE_KEY_PATH / ENABLEBANKING_BASE_URL):\n",
        "  --app-id <uuid>                Enable Banking Application ID (kid)\n",
        "  --key-file <path>              Path to RSA private key PEM (PKCS#8 or PKCS#1)\n",
        "  --base-url <url>               API base URL (env: ENABLEBANKING_BASE_URL; default: https://api.enablebanking.com)\n",
        "  --json                         Emit machine-readable JSON (format enablebanking-diagnose/1)\n",
        "  --psu-ip <ip>                  Optional online-mode Psu-Ip-Address header\n",
        "  --psu-user-agent <ua>          Optional online-mode Psu-User-Agent header\n",
        "  --allow-insecure-loopback      Allow http://127.0.0.1 for local mockserver tests\n",
        "\n",
        "SUBCOMMANDS:\n",
        "  app                            Inspect registered application (GET /application)\n",
        "  aspsps [--country DE] [--psu-type personal|business] [--service AIS] [--search <q>]\n",
        "  auth-start --bank <name> --country <CC> --redirect-url <https://...> [--psu-type personal|business]\n",
        "             [--safety-hours N] [--pending-out <file>]\n",
        "  auth-complete --pending <file> --callback <url-or-query> [--session-out <file>]\n",
        "  session --session <file>       Check live session status & expiry horizon\n",
        "  accounts --session <file> [--refresh]\n",
        "  balances --session <file> [--account-uid <uid>]\n",
        "  transactions --session <file> [--account-uid <uid>] [--from YYYY-MM-DD] [--to YYYY-MM-DD]\n",
        "               [--status BOOK|PDNG] [--strategy default|longest] [--max-pages N]\n",
        "  fetch-all --session <file> [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--status BOOK] [--max-pages N]\n",
        "  revoke --session <file>        Idempotently close/revoke the session",
    )
}
