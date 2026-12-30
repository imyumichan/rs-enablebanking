//! Shared documentation generators and workspace maintenance helpers for `xtask`.
//!
//! Keeps reference tables, CLI `--help` output, Cargo feature/MSRV metadata, and the
//! workspace layout generated from single sources of truth in code so manual
//! documentation updates are minimized and drift fails CI automatically.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::Timestamp;
use rs_enablebanking::client::ALLOWED_AIS_ROUTES;
use rs_enablebanking::error::{Error, ErrorCode, classify_api_error};
use rs_enablebanking::psu::{
    ALL_PSU_HEADERS, PSU_ACCEPT, PSU_ACCEPT_CHARSET, PSU_ACCEPT_ENCODING, PSU_ACCEPT_LANGUAGE,
    PSU_GEO_LOCATION, PSU_IP_ADDRESS, PSU_REFERER, PSU_USER_AGENT,
};

/// Opening marker for the generated `--help` block in `crates/diagnose/README.md`.
pub const HELP_START_MARKER: &str = "<!-- BEGIN GENERATED HELP -->\n```text\n";
/// Closing marker for the generated `--help` block in `crates/diagnose/README.md`.
pub const HELP_END_MARKER: &str = "\n```\n<!-- END GENERATED HELP -->";

/// Opening marker for the generated error classification table in `docs/troubleshooting.md`.
pub const ERROR_TABLE_START_MARKER: &str = "<!-- BEGIN GENERATED ERROR TABLE -->";
/// Closing marker for the generated error classification table in `docs/troubleshooting.md`.
pub const ERROR_TABLE_END_MARKER: &str = "<!-- END GENERATED ERROR TABLE -->";

/// Opening marker for the generated read-only AIS routes table in `docs/architecture.md`.
pub const ROUTES_START_MARKER: &str = "<!-- BEGIN GENERATED ROUTES -->";
/// Closing marker for the generated read-only AIS routes table in `docs/architecture.md`.
pub const ROUTES_END_MARKER: &str = "<!-- END GENERATED ROUTES -->";

/// Opening marker for the generated PSU headers table in `docs/architecture.md`.
pub const PSU_HEADERS_START_MARKER: &str = "<!-- BEGIN GENERATED PSU HEADERS -->";
/// Closing marker for the generated PSU headers table in `docs/architecture.md`.
pub const PSU_HEADERS_END_MARKER: &str = "<!-- END GENERATED PSU HEADERS -->";

/// Opening marker for the generated Cargo features & MSRV block in `README.md`.
pub const FEATURES_START_MARKER: &str = "<!-- BEGIN GENERATED FEATURES -->";
/// Closing marker for the generated Cargo features & MSRV block in `README.md`.
pub const FEATURES_END_MARKER: &str = "<!-- END GENERATED FEATURES -->";

/// Opening marker for the generated workspace layout in `docs/architecture.md`.
pub const WORKSPACE_LAYOUT_START_MARKER: &str = "<!-- BEGIN GENERATED WORKSPACE LAYOUT -->";
/// Closing marker for the generated workspace layout in `docs/architecture.md`.
pub const WORKSPACE_LAYOUT_END_MARKER: &str = "<!-- END GENERATED WORKSPACE LAYOUT -->";

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Mapping from changed code paths to the documentation files that must be reviewed/updated
/// by automated PR doc-impact checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocImpactRule {
    /// Human-readable label for the changed area reported on doc-impact violations.
    pub area_label: &'static str,
    /// Workspace-relative file or directory prefixes (trailing `/` = directory prefix).
    pub code_prefixes: &'static [&'static str],
    /// Workspace-relative documentation/bridge paths linked to this area.
    pub doc_targets: &'static [&'static str],
}

/// Canonical code-to-documentation mapping rules for the workspace.
pub const DOC_IMPACT_RULES: &[DocImpactRule] = &[
    DocImpactRule {
        area_label: "`src/lib.rs`, `Cargo.toml` (features, exports)",
        code_prefixes: &["src/lib.rs", "Cargo.toml"],
        doc_targets: &["src/lib.rs", "README.md", "docs/architecture.md"],
    },
    DocImpactRule {
        area_label: "`src/auth.rs`, `src/callback.rs`, `src/session.rs`",
        code_prefixes: &["src/auth.rs", "src/callback.rs", "src/session.rs"],
        doc_targets: &[
            "docs/consent-and-key-custody.md",
            "docs/getting-started.md",
            "docs/architecture.md",
        ],
    },
    DocImpactRule {
        area_label: "`src/client.rs`, `src/models/`, `src/pagination.rs`, `src/helpers.rs`",
        code_prefixes: &[
            "src/client.rs",
            "src/models/",
            "src/pagination.rs",
            "src/helpers.rs",
        ],
        doc_targets: &[
            "docs/troubleshooting.md",
            "docs/architecture.md",
            "README.md",
        ],
    },
    DocImpactRule {
        area_label: "`src/error.rs`, `src/psu.rs`, `src/wire.rs`",
        code_prefixes: &["src/error.rs", "src/psu.rs", "src/wire.rs"],
        doc_targets: &["docs/troubleshooting.md", "docs/architecture.md"],
    },
    DocImpactRule {
        area_label: "`crates/diagnose/` (CLI flags, env vars, subcommands)",
        code_prefixes: &["crates/diagnose/src/"],
        doc_targets: &[
            "crates/diagnose/README.md",
            "README.md",
            "docs/getting-started.md",
            "scripts/enablebanking_cli_bridge.py",
        ],
    },
    DocImpactRule {
        area_label: "`crates/mockserver/` (defaults, scenarios, helpers)",
        code_prefixes: &["crates/mockserver/src/"],
        doc_targets: &["crates/mockserver/README.md"],
    },
    DocImpactRule {
        area_label: "`crates/xtask/` (doc generators, policy checks)",
        code_prefixes: &["crates/xtask/src/"],
        doc_targets: &["crates/xtask/README.md", "CONTRIBUTING.md"],
    },
];

/// Parsed workspace metadata extracted directly from `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoMetadata {
    /// Minimum Supported Rust Version (`package.rust-version`).
    pub rust_version: String,
    /// Default Cargo features from `[features] default = [...]`.
    pub default_features: Vec<String>,
    /// Non-default feature names in declaration order from `[features]`.
    pub features: Vec<String>,
    /// Workspace member paths from `[workspace] members = [...]`.
    pub workspace_members: Vec<String>,
}

/// Resolve the `rs-enablebanking` workspace root from `CARGO_MANIFEST_DIR`.
pub fn workspace_root() -> Result<PathBuf, Box<dyn StdError>> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| io::Error::other("failed to locate workspace root").into())
}

/// Parse MSRV, Cargo features, and workspace members from `Cargo.toml`.
pub fn parse_cargo_metadata(root: &Path) -> Result<CargoMetadata, Box<dyn StdError>> {
    let content = fs::read_to_string(root.join("Cargo.toml"))?;
    let mut section = String::new();
    let mut rust_version: Option<String> = None;
    let mut default_features: Vec<String> = Vec::new();
    let mut features: Vec<String> = Vec::new();
    let mut workspace_members: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();

        match (section.as_str(), key) {
            ("package", "rust-version") => {
                rust_version = Some(val.trim_matches('"').to_owned());
            }
            ("workspace", "members") => {
                workspace_members = parse_toml_string_array(val);
            }
            ("features", "default") => {
                default_features = parse_toml_string_array(val);
            }
            ("features", feat) => {
                features.push(feat.to_owned());
            }
            _ => {}
        }
    }

    let rust_version =
        rust_version.ok_or_else(|| io::Error::other("Cargo.toml missing package.rust-version"))?;
    Ok(CargoMetadata {
        rust_version,
        default_features,
        features,
        workspace_members,
    })
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_matches('"').to_owned())
        .collect()
}

fn split_marked_block<'a>(
    normalized: &'a str,
    start: &str,
    end: &str,
    label: &str,
) -> Result<(&'a str, &'a str, &'a str), String> {
    if normalized.matches(start).count() != 1 || normalized.matches(end).count() != 1 {
        return Err(format!("{label} must contain exactly one generated block"));
    }
    let (before, remainder) = normalized
        .split_once(start)
        .ok_or_else(|| format!("{label} start marker missing"))?;
    let (documented, after) = remainder
        .split_once(end)
        .ok_or_else(|| format!("{label} end marker missing or out of order"))?;
    Ok((before, documented, after))
}

fn replace_marked_block(
    normalized: &str,
    start: &str,
    end: &str,
    label: &str,
    replacement: &str,
) -> Result<String, Box<dyn StdError>> {
    let (before, _, after) =
        split_marked_block(normalized, start, end, label).map_err(io::Error::other)?;
    let prefix_nl = if start.ends_with('\n') { "" } else { "\n" };
    let suffix_nl = if end.starts_with('\n') { "" } else { "\n" };
    Ok(format!(
        "{before}{start}{prefix_nl}{replacement}{suffix_nl}{end}{after}"
    ))
}

fn restore_line_endings(original: &str, updated_lf: String) -> String {
    if original.contains("\r\n") {
        updated_lf.replace('\n', "\r\n")
    } else {
        updated_lf
    }
}

/// Extract the generated `--help` block from LF-normalized `crates/diagnose/README.md`.
pub fn split_help_block(normalized: &str) -> Result<(&str, &str, &str), String> {
    split_marked_block(
        normalized,
        HELP_START_MARKER,
        HELP_END_MARKER,
        "crates/diagnose/README.md help",
    )
}

/// Classification tier metadata paired with runtime `classify_api_error` routing.
struct ErrorTierMeta {
    priority: u8,
    status_fallback: Option<&'static str>,
    variant: &'static str,
    consent_valid: &'static str,
    action: &'static str,
}

const ERROR_TIERS: [ErrorTierMeta; 10] = [
    ErrorTierMeta {
        priority: 1,
        status_fallback: None,
        variant: "`Error::SessionInvalid { reason, api }`",
        consent_valid: "**No**",
        action: "Start a new `POST /auth` consent flow and reconcile accounts via `reconcile_session_accounts`.",
    },
    ErrorTierMeta {
        priority: 2,
        status_fallback: Some("HTTP `429`"),
        variant: "`Error::RateLimited { retry_after, api }`",
        consent_valid: "**Yes**",
        action: "Honor `retry_after` (parsed & clamped to 7 days) or back off ~6 hours for background syncs. **Never** mark the consent expired!",
    },
    ErrorTierMeta {
        priority: 3,
        status_fallback: None,
        variant: "`Error::PsuHeader { api }`",
        consent_valid: "**Yes**",
        action: "Enforce the all-or-nothing rule via `PsuHeaders::validate_for_aspsp`: send either **all** `required_psu_headers` (online) or **none** (`PsuHeaders::background()`).",
    },
    ErrorTierMeta {
        priority: 4,
        status_fallback: None,
        variant: "`Error::InvalidDatePeriod { api }`",
        consent_valid: "**Yes**",
        action: "Narrow the window to ≤ 90 days (post-SCA history cap) or retry with `TransactionsFetchStrategy::Longest`.",
    },
    ErrorTierMeta {
        priority: 5,
        status_fallback: None,
        variant: "`Error::AuthCode { api }`",
        consent_valid: "N/A",
        action: "Restart OAuth redirect authorization (`POST /auth`).",
    },
    ErrorTierMeta {
        priority: 6,
        status_fallback: None,
        variant: "`Error::PsuActionRequired { api }`",
        consent_valid: "Needs user",
        action: "Prompt the user to complete the bank-side action (KYC, app unlock, etc.).",
    },
    ErrorTierMeta {
        priority: 7,
        status_fallback: Some("HTTP `408`/`500`/`502`/`503`/`504`"),
        variant: "`Error::AspspTransient { api }`",
        consent_valid: "**Yes**",
        action: "Retry with exponential backoff; isolate the failing account so other accounts in the session still sync.",
    },
    ErrorTierMeta {
        priority: 8,
        status_fallback: Some("other HTTP `401`/`403`"),
        variant: "`Error::ApplicationAuth { api }`",
        consent_valid: "Unknown",
        action: "Check `ApplicationId` (`kid`), RSA key pair, system clock skew, IP allowlist, Control Panel activation, or registered `redirect_urls`.",
    },
    ErrorTierMeta {
        priority: 9,
        status_fallback: Some("HTTP `404`"),
        variant: "`Error::ResourceNotFound { api }`",
        consent_valid: "**Yes**",
        action: "Account was closed/removed or `AccountUid`/`TransactionHandle` is stale; isolate the account.",
    },
    ErrorTierMeta {
        priority: 10,
        status_fallback: Some("Other `4xx` / unrecognized codes"),
        variant: "`Error::Api(api)`",
        consent_valid: "Usually",
        action: "Inspect `api.status()` and `api.error_code()` (e.g., `WRONG_ASPSP_PROVIDED` → refresh `GET /aspsps` after a bank rebrand).",
    },
];

/// Return the 1-based classification priority tier (1..=10) produced by `classify_api_error`
/// for a given wire `ErrorCode` string under a neutral HTTP `400` status.
#[must_use]
pub fn classify_error_code_priority(wire_code: &str) -> u8 {
    let body = format!(r#"{{"error":"{wire_code}","message":"synthetic"}}"#);
    let err = classify_api_error(400, body.as_bytes(), None, Timestamp::UNIX_EPOCH);
    match err {
        Error::SessionInvalid { .. } => 1,
        Error::RateLimited { .. } => 2,
        Error::PsuHeader { .. } => 3,
        Error::InvalidDatePeriod { .. } => 4,
        Error::AuthCode { .. } => 5,
        Error::PsuActionRequired { .. } => 6,
        Error::AspspTransient { .. } => 7,
        Error::ApplicationAuth { .. } => 8,
        Error::ResourceNotFound { .. } => 9,
        _ => 10,
    }
}

/// Render the Markdown error classification reference table directly from
/// [`ErrorCode::ALL_KNOWN_WIRE_VALUES`] and [`classify_api_error`].
#[must_use]
pub fn render_error_table() -> String {
    let mut tier_codes: [Vec<&'static str>; 10] = std::array::from_fn(|_| Vec::new());

    for &wire_code in ErrorCode::ALL_KNOWN_WIRE_VALUES {
        let priority = classify_error_code_priority(wire_code);
        tier_codes[usize::from(priority - 1)].push(wire_code);
    }

    let mut out = String::from(
        "| Priority | Trigger (`ErrorCode` or Status Fallback) | `Error` Variant | Consent Valid? | Recommended Action |\n\
         | :---: | --- | --- | :---: | --- |\n",
    );

    for (idx, meta) in ERROR_TIERS.iter().enumerate() {
        let trigger = if meta.priority == 10 {
            format!(
                "Other `4xx` / unrecognized codes ({} remaining `ErrorCode` variants, e.g. `WRONG_ASPSP_PROVIDED`)",
                tier_codes[idx].len()
            )
        } else {
            let formatted_codes = tier_codes[idx]
                .iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(", ");
            match meta.status_fallback {
                Some(fb) if !formatted_codes.is_empty() => format!("{formatted_codes}, or {fb}"),
                Some(fb) => fb.to_owned(),
                None => formatted_codes,
            }
        };

        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            meta.priority, trigger, meta.variant, meta.consent_valid, meta.action,
        );
    }

    let _ = write!(
        out,
        "\n*Auto-generated from all {} documented `ErrorCode` variants via `classify_api_error` (`cargo xtask update-docs`).*",
        ErrorCode::ALL_KNOWN_WIRE_VALUES.len()
    );

    out
}

/// Return the human-readable description for a route in [`ALLOWED_AIS_ROUTES`].
fn describe_route(method: &str, path: &str) -> Result<&'static str, Box<dyn StdError>> {
    match (method, path) {
        ("GET", "/application") => {
            Ok("Inspect registered application metadata (`Client::application`)")
        }
        ("GET", "/aspsps") => {
            Ok("Discover supported ASPSPs and consent constraints (`Client::aspsps`)")
        }
        ("POST", "/auth") => {
            Ok("Initiate PSD2 browser OAuth authorization (`Client::start_authorization`)")
        }
        ("POST", "/sessions") => Ok(
            "Exchange single-use OAuth `code` for session & one-time accounts (`Client::create_session`)",
        ),
        ("GET", "/sessions/{session_id}") => {
            Ok("Inspect live session status and queryable UIDs (`Client::session`)")
        }
        ("DELETE", "/sessions/{session_id}") => {
            Ok("Idempotently close/revoke an active consent (`Client::revoke_session`)")
        }
        ("GET", "/accounts/{account_id}/details") => {
            Ok("Fetch refreshed metadata for one account (`Client::account_details`)")
        }
        ("GET", "/accounts/{account_id}/balances") => {
            Ok("Fetch account balances (`Client::balances`)")
        }
        ("GET", "/accounts/{account_id}/transactions") => Ok(
            "Fetch paginated account transactions (`Client::transactions_page`, `Client::transactions_all`)",
        ),
        ("GET", "/accounts/{account_id}/transactions/{transaction_id}") => {
            Ok("Fetch single transaction detail by handle (`Client::transaction_details`)")
        }
        _ => Err(io::Error::other(format!(
            "missing description in xtask for route {method} {path}"
        ))
        .into()),
    }
}

/// Render the Markdown table of all permitted read-only AIS routes from [`ALLOWED_AIS_ROUTES`].
pub fn render_routes_table() -> Result<String, Box<dyn StdError>> {
    let mut out = String::from(
        "| # | Method | Route Template | Purpose |\n\
         | :---: | :---: | --- | --- |\n",
    );

    for (idx, (method, path)) in ALLOWED_AIS_ROUTES.iter().enumerate() {
        let method_str = method.as_str();
        let purpose = describe_route(method_str, path)?;
        let _ = writeln!(
            out,
            "| {} | `{}` | `{}` | {} |",
            idx + 1,
            method_str,
            path,
            purpose
        );
    }

    Ok(out.trim_end_matches('\n').to_owned())
}

fn describe_psu_header(header: &str) -> Result<(&'static str, &'static str), Box<dyn StdError>> {
    match header {
        PSU_IP_ADDRESS => Ok(("`PSU_IP_ADDRESS`", "`PsuHeaders::ip_address`")),
        PSU_USER_AGENT => Ok(("`PSU_USER_AGENT`", "`PsuHeaders::user_agent`")),
        PSU_REFERER => Ok(("`PSU_REFERER`", "`PsuHeaders::referer`")),
        PSU_ACCEPT => Ok(("`PSU_ACCEPT`", "`PsuHeaders::accept`")),
        PSU_ACCEPT_CHARSET => Ok(("`PSU_ACCEPT_CHARSET`", "`PsuHeaders::accept_charset`")),
        PSU_ACCEPT_ENCODING => Ok(("`PSU_ACCEPT_ENCODING`", "`PsuHeaders::accept_encoding`")),
        PSU_ACCEPT_LANGUAGE => Ok(("`PSU_ACCEPT_LANGUAGE`", "`PsuHeaders::accept_language`")),
        PSU_GEO_LOCATION => Ok((
            "`PSU_GEO_LOCATION`",
            "`PsuHeaders::geo_location` / `PsuHeaders::geo_location_raw`",
        )),
        other => Err(io::Error::other(format!(
            "missing description in xtask for PSU header '{other}'"
        ))
        .into()),
    }
}

/// Render the Markdown table of all canonical PSD2 `Psu-*` headers from [`ALL_PSU_HEADERS`].
pub fn render_psu_headers_table() -> Result<String, Box<dyn StdError>> {
    let mut out = String::from(
        "| HTTP Header | Rust Constant | Builder Method |\n\
         | --- | --- | --- |\n",
    );

    for &header in ALL_PSU_HEADERS {
        let (const_name, builder_method) = describe_psu_header(header)?;
        let _ = writeln!(out, "| `{header}` | {const_name} | {builder_method} |");
    }

    Ok(out.trim_end_matches('\n').to_owned())
}

fn describe_feature(feature: &str) -> Result<&'static str, Box<dyn StdError>> {
    match feature {
        "http" => Ok(
            "Enables `HttpTransport` (`reqwest 0.12` + `rustls`, no OpenSSL / `native-tls` / `aws-lc-rs`)",
        ),
        "local-jwt" => {
            Ok("Enables 100% pure-Rust `LocalRsaTokenProvider` (`rsa 0.10` + `base64`, zero C/asm)")
        }
        other => Err(io::Error::other(format!(
            "missing description in xtask for Cargo feature '{other}'"
        ))
        .into()),
    }
}

/// Render the MSRV line + Cargo feature matrix directly from `Cargo.toml`.
pub fn render_features_section(root: &Path) -> Result<String, Box<dyn StdError>> {
    let meta = parse_cargo_metadata(root)?;
    let default_set: BTreeSet<&str> = meta.default_features.iter().map(String::as_str).collect();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Minimum Supported Rust Version (MSRV): **Rust {}** (Edition 2024).\n",
        meta.rust_version
    );
    out.push_str(
        "| Feature | Default | Description |\n\
         | --- | :---: | --- |\n",
    );
    for feat in &meta.features {
        let is_default = if default_set.contains(feat.as_str()) {
            "Yes"
        } else {
            "No"
        };
        let desc = describe_feature(feat)?;
        let _ = writeln!(out, "| `{feat}` | {is_default} | {desc} |");
    }

    Ok(out.trim_end_matches('\n').to_owned())
}

/// Extract the first `//!` doc paragraph from a Rust module source file.
fn extract_module_summary(path: &Path) -> Result<String, Box<dyn StdError>> {
    let content = fs::read_to_string(path)?;
    let mut lines = Vec::new();
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("//!") else {
            if !lines.is_empty() {
                break;
            }
            continue;
        };
        let trimmed = rest.trim();
        if trimmed.is_empty() {
            if !lines.is_empty() {
                break;
            }
            continue;
        }
        lines.push(trimmed);
    }

    let summary = lines.join(" ").replace("[`", "`").replace("`]", "`");
    if summary.is_empty() {
        return Err(io::Error::other(format!(
            "module {} is missing a leading `//!` summary",
            path.display()
        ))
        .into());
    }
    Ok(summary)
}

/// Extract the `description = "..."` field from a crate's `Cargo.toml`.
fn extract_crate_description(crate_dir: &Path) -> Result<String, Box<dyn StdError>> {
    let content = fs::read_to_string(crate_dir.join("Cargo.toml"))?;
    let mut in_package = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "description"
        {
            return Ok(val.trim().trim_matches('"').to_owned());
        }
    }
    Err(io::Error::other(format!(
        "Cargo.toml in {} missing package.description",
        crate_dir.display()
    ))
    .into())
}

/// Render the workspace layout table directly from `Cargo.toml` and `src/lib.rs` `pub mod` docs.
pub fn render_workspace_layout(root: &Path) -> Result<String, Box<dyn StdError>> {
    let meta = parse_cargo_metadata(root)?;
    let lib_rs = fs::read_to_string(root.join("src/lib.rs"))?;

    let mut out = String::from(
        "### Library Modules (`src/`)\n\n\
         | Module | Summary (from `//!` module docs) |\n\
         | --- | --- |\n",
    );

    for line in lib_rs.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub mod ")
            && let Some(mod_name) = rest.strip_suffix(';')
        {
            let file_path = root.join(format!("src/{mod_name}.rs"));
            let dir_path = root.join(format!("src/{mod_name}/mod.rs"));
            let (rel_display, source_path) = if file_path.is_file() {
                (format!("`src/{mod_name}.rs`"), file_path)
            } else if dir_path.is_file() {
                (format!("`src/{mod_name}/`"), dir_path)
            } else {
                return Err(io::Error::other(format!(
                    "cannot locate source file for `pub mod {mod_name}`"
                ))
                .into());
            };
            let summary = extract_module_summary(&source_path)?;
            let _ = writeln!(out, "| {rel_display} | {summary} |");
        }
    }

    out.push_str(
        "\n### Companion Workspace Crates & Directories\n\n\
         | Path | Purpose |\n\
         | --- | --- |\n",
    );
    for member in &meta.workspace_members {
        if member == "." {
            continue;
        }
        let desc = extract_crate_description(&root.join(member))?;
        let readme = format!("{member}/README.md");
        if root.join(&readme).is_file() {
            let _ = writeln!(
                out,
                "| [`{member}/`](../{readme}) | {desc} (`publish = false`) |"
            );
        } else {
            let _ = writeln!(out, "| `{member}/` | {desc} (`publish = false`) |");
        }
    }
    out.push_str(
        "| `examples/` | Compile-checked library examples (`sandbox_smoke`, `custom_token_provider`) |\n\
         | `scripts/` | Unpublished helper scripts (`enablebanking_cli_bridge.py`) |\n\
         | `tests/` | Offline integration, quirk, security/canary, transport, and proptest suites |\n\
         | `docs/` | Developer guides (included in published crate for doctests) |",
    );

    Ok(out)
}

/// Render updated `crates/diagnose/README.md` with its generated `--help` block refreshed.
pub fn render_updated_diagnose_readme(
    original: &str,
    help: &str,
) -> Result<String, Box<dyn StdError>> {
    let normalized = original.replace("\r\n", "\n");
    let clean_help = help.replace("\r\n", "\n");
    let updated = replace_marked_block(
        &normalized,
        HELP_START_MARKER,
        HELP_END_MARKER,
        "crates/diagnose/README.md help",
        clean_help.trim_end_matches('\n'),
    )?;
    Ok(restore_line_endings(original, updated))
}

/// Render updated `docs/troubleshooting.md` with its generated error classification table.
pub fn render_updated_troubleshooting_doc(original: &str) -> Result<String, Box<dyn StdError>> {
    let normalized = original.replace("\r\n", "\n");
    let table = render_error_table();
    let updated = replace_marked_block(
        &normalized,
        ERROR_TABLE_START_MARKER,
        ERROR_TABLE_END_MARKER,
        "docs/troubleshooting.md error table",
        &table,
    )?;
    Ok(restore_line_endings(original, updated))
}

/// Render updated `docs/architecture.md` with its generated workspace layout, routes,
/// and PSU headers tables.
pub fn render_updated_architecture_doc(
    root: &Path,
    original: &str,
) -> Result<String, Box<dyn StdError>> {
    let normalized = original.replace("\r\n", "\n");
    let layout = render_workspace_layout(root)?;
    let with_layout = replace_marked_block(
        &normalized,
        WORKSPACE_LAYOUT_START_MARKER,
        WORKSPACE_LAYOUT_END_MARKER,
        "docs/architecture.md workspace layout",
        &layout,
    )?;
    let routes = render_routes_table()?;
    let with_routes = replace_marked_block(
        &with_layout,
        ROUTES_START_MARKER,
        ROUTES_END_MARKER,
        "docs/architecture.md routes",
        &routes,
    )?;
    let psu_headers = render_psu_headers_table()?;
    let updated = replace_marked_block(
        &with_routes,
        PSU_HEADERS_START_MARKER,
        PSU_HEADERS_END_MARKER,
        "docs/architecture.md PSU headers",
        &psu_headers,
    )?;
    Ok(restore_line_endings(original, updated))
}

/// Render updated `README.md` with its generated Cargo features & MSRV section.
pub fn render_updated_readme(root: &Path, original: &str) -> Result<String, Box<dyn StdError>> {
    let normalized = original.replace("\r\n", "\n");
    let features = render_features_section(root)?;
    let updated = replace_marked_block(
        &normalized,
        FEATURES_START_MARKER,
        FEATURES_END_MARKER,
        "README.md features",
        &features,
    )?;
    Ok(restore_line_endings(original, updated))
}

fn prepare_file_update(
    path: &Path,
    render: impl FnOnce(&str) -> Result<String, Box<dyn StdError>>,
) -> Result<Option<String>, Box<dyn StdError>> {
    let original = fs::read_to_string(path)?;
    let updated = render(&original)?;
    Ok((updated != original).then_some(updated))
}

fn write_file_atomically(path: &Path, content: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("xtask-output");
    let pid = std::process::id();

    let (tmp_path, mut file) = loop {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };

    let write_res = file.write_all(content).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Pending documentation update computed for one target file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDocUpdate {
    /// Workspace-relative path for reporting.
    pub rel_path: &'static str,
    /// Full filesystem path to the target document.
    pub path: PathBuf,
    /// New file contents if the file drifted from generated output, or `None` if up to date.
    pub updated: Option<String>,
}

/// Compute pending updates for all generated documentation files under `root`.
///
/// Renders every target before touching disk so a missing marker never leaves partial edits.
pub fn compute_doc_updates(root: &Path) -> Result<Vec<PendingDocUpdate>, Box<dyn StdError>> {
    let diagnose_readme = root.join("crates/diagnose/README.md");
    let troubleshooting = root.join("docs/troubleshooting.md");
    let architecture = root.join("docs/architecture.md");
    let readme = root.join("README.md");
    let help = enablebanking_diagnose::usage_text();

    Ok(vec![
        PendingDocUpdate {
            rel_path: "crates/diagnose/README.md",
            updated: prepare_file_update(&diagnose_readme, |orig| {
                render_updated_diagnose_readme(orig, help)
            })?,
            path: diagnose_readme,
        },
        PendingDocUpdate {
            rel_path: "docs/troubleshooting.md",
            updated: prepare_file_update(&troubleshooting, render_updated_troubleshooting_doc)?,
            path: troubleshooting,
        },
        PendingDocUpdate {
            rel_path: "docs/architecture.md",
            updated: prepare_file_update(&architecture, |orig| {
                render_updated_architecture_doc(root, orig)
            })?,
            path: architecture,
        },
        PendingDocUpdate {
            rel_path: "README.md",
            updated: prepare_file_update(&readme, |orig| render_updated_readme(root, orig))?,
            path: readme,
        },
    ])
}

/// Refresh all generated documentation sections under `root`.
pub fn run_update_docs(root: &Path) -> Result<(), Box<dyn StdError>> {
    let pending = compute_doc_updates(root)?;
    for item in pending {
        if let Some(content) = item.updated {
            write_file_atomically(&item.path, content.as_bytes())?;
            println!("updated {}", item.rel_path);
        } else {
            println!("up to date: {}", item.rel_path);
        }
    }
    Ok(())
}

/// Verify all generated documentation sections under `root` are synchronized with code.
pub fn run_check_docs(root: &Path) -> Result<(), Box<dyn StdError>> {
    let pending = compute_doc_updates(root)?;
    let drifted: Vec<&str> = pending
        .iter()
        .filter_map(|item| item.updated.is_some().then_some(item.rel_path))
        .collect();

    if drifted.is_empty() {
        println!(
            "all {} generated documentation files are up to date",
            pending.len()
        );
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "generated documentation out of sync in: {}\nRun `cargo xtask update-docs` to refresh.",
            drifted.join(", ")
        ))
        .into())
    }
}

/// Violation reported when a public API / CLI / feature diff did not update mapped docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocImpactViolation {
    /// Human-readable label of the affected area.
    pub area_label: &'static str,
    /// Changed code files that triggered the rule.
    pub changed_code_files: Vec<String>,
    /// Mapped documentation targets expected to be reviewed/updated.
    pub expected_docs: Vec<&'static str>,
}

/// Return `true` if a unified diff hunk (`git diff -U0`) modifies a user-facing surface
/// (public Rust items, Cargo features/MSRV, CLI flags, or wire serde attributes).
#[must_use]
pub fn diff_touches_user_facing_surface(path: &str, unified_diff: &str) -> bool {
    for raw_line in unified_diff.lines() {
        if raw_line.starts_with("+++") || raw_line.starts_with("---") {
            continue;
        }
        let Some(body) = raw_line
            .strip_prefix('+')
            .or_else(|| raw_line.strip_prefix('-'))
        else {
            continue;
        };
        let trimmed = body.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }

        if path == "Cargo.toml" {
            if trimmed.starts_with("rust-version")
                || trimmed.starts_with("[features]")
                || trimmed.starts_with("default ")
                || trimmed.starts_with("default=")
                || trimmed.contains("dep:")
            {
                return true;
            }
            continue;
        }

        if path.ends_with(".rs") {
            // Public Rust API items (excluding crate/super-restricted visibility).
            if trimmed.starts_with("pub ") && !trimmed.starts_with("pub(") {
                return true;
            }
            // Wire serde attribute changes in models.
            if path.starts_with("src/models/") && trimmed.starts_with("#[serde(") {
                return true;
            }
            // CLI flag or usage text changes in `crates/diagnose/src/`.
            if path.starts_with("crates/diagnose/src/") && trimmed.contains("\"--") {
                return true;
            }
        }
    }
    false
}

/// Return `true` if any commit message contains an explicit `Docs: none` opt-out trailer.
#[must_use]
pub fn has_docs_none_trailer(commit_messages: &str) -> bool {
    commit_messages.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower == "docs: none"
            || lower.starts_with("docs: none ")
            || lower.starts_with("docs: none-")
            || lower.starts_with("docs: none—")
            || lower.starts_with("docs: none:")
    })
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
    }
}

/// Evaluate [`DOC_IMPACT_RULES`] against a set of changed files and per-file unified diffs.
#[must_use]
pub fn evaluate_doc_impact<F>(
    changed_files: &[String],
    allow_skip: bool,
    commit_messages: &str,
    mut diff_for_file: F,
) -> Vec<DocImpactViolation>
where
    F: FnMut(&str) -> String,
{
    if allow_skip || has_docs_none_trailer(commit_messages) {
        return Vec::new();
    }

    let changed_set: BTreeSet<&str> = changed_files.iter().map(String::as_str).collect();
    let mut violations = Vec::new();

    for rule in DOC_IMPACT_RULES {
        let matching_code: Vec<String> = changed_files
            .iter()
            .filter(|file| {
                rule.code_prefixes
                    .iter()
                    .any(|prefix| path_matches_prefix(file, prefix))
            })
            .cloned()
            .collect();

        if matching_code.is_empty() {
            continue;
        }

        let surface_changed = matching_code
            .iter()
            .any(|file| diff_touches_user_facing_surface(file, &diff_for_file(file)));
        if !surface_changed {
            continue;
        }

        // At least one non-code doc target (or `//!` crate doc update for `src/lib.rs`) must be touched.
        let doc_updated = rule.doc_targets.iter().any(|target| {
            if !changed_set.contains(target) {
                return false;
            }
            if *target == "src/lib.rs" && matching_code.iter().any(|f| f == "src/lib.rs") {
                return diff_for_file("src/lib.rs").lines().any(|l| {
                    (l.starts_with('+') || l.starts_with('-'))
                        && l[1..].trim_start().starts_with("//!")
                });
            }
            true
        });

        if !doc_updated {
            violations.push(DocImpactViolation {
                area_label: rule.area_label,
                changed_code_files: matching_code,
                expected_docs: rule.doc_targets.to_vec(),
            });
        }
    }

    violations
}

fn run_git(root: &Path, args: &[&str]) -> Result<String, Box<dyn StdError>> {
    let output = Command::new("git").current_dir(root).args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// Check PR/branch git diff against `base_ref` using [`DOC_IMPACT_RULES`].
pub fn run_check_doc_impact(
    root: &Path,
    base_ref: &str,
    allow_skip: bool,
) -> Result<(), Box<dyn StdError>> {
    let range = format!("{base_ref}...HEAD");
    let changed_raw = run_git(root, &["diff", "--name-only", &range])?;
    let changed_files: Vec<String> = changed_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    if changed_files.is_empty() {
        println!("no changed files relative to {base_ref}");
        return Ok(());
    }

    let log_range = format!("{base_ref}..HEAD");
    let commit_messages = run_git(root, &["log", "--format=%B", &log_range]).unwrap_or_default();

    let violations = evaluate_doc_impact(&changed_files, allow_skip, &commit_messages, |file| {
        run_git(root, &["diff", "-U0", &range, "--", file]).unwrap_or_default()
    });

    if violations.is_empty() {
        println!(
            "doc-impact check passed for {} changed file(s) against {base_ref}",
            changed_files.len()
        );
        return Ok(());
    }

    let mut report = String::from(
        "public API / CLI / feature changes detected without matching documentation updates:\n",
    );
    for v in &violations {
        let _ = writeln!(
            report,
            "  - Area: {}\n    Changed code: {}\n    Expected docs: {}",
            v.area_label,
            v.changed_code_files.join(", "),
            v.expected_docs.join(", "),
        );
    }
    report.push_str(
        "\nUpdate the relevant documentation (start with `cargo xtask update-docs`), \
         or opt out explicitly with the `docs-not-needed` PR label or a `Docs: none — <reason>` commit trailer.",
    );

    Err(io::Error::other(report).into())
}

/// Allowed Conventional Commit types for automated `git-cliff` changelog generation.
pub const CONVENTIONAL_COMMIT_TYPES: &[&str] = &[
    "feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert",
    "security",
];

/// Validate that a commit subject or PR title conforms to Conventional Commits
/// (`<type>[(<scope>)][!]: <description>`).
pub fn validate_conventional_commit_subject(subject: &str) -> Result<(), String> {
    let trimmed = subject.trim();
    let Some((prefix, desc)) = trimmed.split_once(": ") else {
        return Err(format!(
            "subject '{trimmed}' must match '<type>[(<scope>)][!]: <description>'"
        ));
    };
    if desc.trim().is_empty() {
        return Err(format!("subject '{trimmed}' has an empty description"));
    }

    let prefix = prefix.strip_suffix('!').unwrap_or(prefix);
    let (commit_type, scope) = match prefix.split_once('(') {
        Some((ty, rest)) => {
            let Some(sc) = rest.strip_suffix(')') else {
                return Err(format!("unclosed scope parenthesis in '{trimmed}'"));
            };
            (ty, Some(sc))
        }
        None => (prefix, None),
    };

    if !CONVENTIONAL_COMMIT_TYPES.contains(&commit_type) {
        return Err(format!(
            "unsupported Conventional Commit type '{commit_type}'; allowed: {}",
            CONVENTIONAL_COMMIT_TYPES.join(", ")
        ));
    }
    if let Some(sc) = scope
        && (sc.is_empty()
            || !sc.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b',' | b'.')
            }))
    {
        return Err(format!("invalid commit scope '({sc})' in '{trimmed}'"));
    }

    Ok(())
}

/// Execution strategy for a single step in `cargo xtask ci`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CiStepKind {
    /// Run a `cargo` subcommand with inherited stdio and optional environment variables.
    Cargo {
        /// Arguments passed to `cargo`.
        args: &'static [&'static str],
        /// Additional environment variables set for the child command.
        env: &'static [(&'static str, &'static str)],
    },
    /// Inspect `cargo tree` output for the `local-jwt` build graph and reject `cc`/`cmake`/`nasm`.
    PureRustLocalJwtBuildDepCheck {
        /// Arguments passed to `cargo` to produce the build-dependency tree.
        args: &'static [&'static str],
    },
    /// Run [`run_check_docs`] in-process.
    CheckDocs,
}

/// One step in the full local CI and documentation verification runner (`cargo xtask ci`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiStep {
    /// Human-readable label displayed in `==> [<n>/<total>] <label>`.
    pub label: &'static str,
    /// Action performed by this step.
    pub kind: CiStepKind,
}

const FORBIDDEN_BUILD_DEP_TOKENS: &[&str] = &["cc", "cmake", "nasm"];

/// Return any standalone forbidden C/asm build-dependency crate tokens (`cc`, `cmake`, `nasm`)
/// found in `cargo tree` output.
#[must_use]
pub fn find_forbidden_build_deps(tree_output: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for line in tree_output.lines() {
        let without_path = line.split(" (").next().unwrap_or(line);
        for token in without_path.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if FORBIDDEN_BUILD_DEP_TOKENS.contains(&token) {
                found.insert(token.to_owned());
            }
        }
    }
    found.into_iter().collect()
}

/// Return the ordered list of local CI and documentation verification steps executed by [`run_ci`].
#[must_use]
pub fn ci_steps() -> Vec<CiStep> {
    vec![
        CiStep {
            label: "cargo fmt --all -- --check",
            kind: CiStepKind::Cargo {
                args: &["fmt", "--all", "--", "--check"],
                env: &[],
            },
        },
        CiStep {
            label: "cargo clippy -p rs-enablebanking --no-default-features -- -D warnings",
            kind: CiStepKind::Cargo {
                args: &[
                    "clippy",
                    "-p",
                    "rs-enablebanking",
                    "--no-default-features",
                    "--",
                    "-D",
                    "warnings",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo clippy -p rs-enablebanking -- -D warnings",
            kind: CiStepKind::Cargo {
                args: &["clippy", "-p", "rs-enablebanking", "--", "-D", "warnings"],
                env: &[],
            },
        },
        CiStep {
            label: "cargo clippy -p rs-enablebanking --no-default-features --features local-jwt -- -D warnings",
            kind: CiStepKind::Cargo {
                args: &[
                    "clippy",
                    "-p",
                    "rs-enablebanking",
                    "--no-default-features",
                    "--features",
                    "local-jwt",
                    "--",
                    "-D",
                    "warnings",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo clippy --workspace --all-targets --all-features -- -D warnings",
            kind: CiStepKind::Cargo {
                args: &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo deny --all-features check",
            kind: CiStepKind::Cargo {
                args: &["deny", "--all-features", "check"],
                env: &[],
            },
        },
        CiStep {
            label: "pure-Rust zero-C/asm local-jwt build-dep check",
            kind: CiStepKind::PureRustLocalJwtBuildDepCheck {
                args: &[
                    "tree",
                    "-p",
                    "rs-enablebanking",
                    "--no-default-features",
                    "--features",
                    "local-jwt",
                    "-e",
                    "build",
                ],
            },
        },
        CiStep {
            label: "cargo test -p rs-enablebanking --lib --tests --no-default-features",
            kind: CiStepKind::Cargo {
                args: &[
                    "test",
                    "-p",
                    "rs-enablebanking",
                    "--lib",
                    "--tests",
                    "--no-default-features",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo test -p rs-enablebanking --lib --tests",
            kind: CiStepKind::Cargo {
                args: &["test", "-p", "rs-enablebanking", "--lib", "--tests"],
                env: &[],
            },
        },
        CiStep {
            label: "cargo test -p rs-enablebanking --lib --tests --no-default-features --features local-jwt",
            kind: CiStepKind::Cargo {
                args: &[
                    "test",
                    "-p",
                    "rs-enablebanking",
                    "--lib",
                    "--tests",
                    "--no-default-features",
                    "--features",
                    "local-jwt",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo test --workspace --lib --bins --tests --all-features -- --skip doc_check_",
            kind: CiStepKind::Cargo {
                args: &[
                    "test",
                    "--workspace",
                    "--lib",
                    "--bins",
                    "--tests",
                    "--all-features",
                    "--",
                    "--skip",
                    "doc_check_",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo xtask check-docs",
            kind: CiStepKind::CheckDocs,
        },
        CiStep {
            label: "RUSTDOCFLAGS=\"-D warnings\" cargo doc -p rs-enablebanking --no-deps --no-default-features",
            kind: CiStepKind::Cargo {
                args: &[
                    "doc",
                    "-p",
                    "rs-enablebanking",
                    "--no-deps",
                    "--no-default-features",
                ],
                env: &[("RUSTDOCFLAGS", "-D warnings")],
            },
        },
        CiStep {
            label: "RUSTDOCFLAGS=\"-D warnings\" cargo doc --workspace --no-deps --all-features",
            kind: CiStepKind::Cargo {
                args: &["doc", "--workspace", "--no-deps", "--all-features"],
                env: &[("RUSTDOCFLAGS", "-D warnings")],
            },
        },
        CiStep {
            label: "cargo test --doc -p rs-enablebanking --no-default-features",
            kind: CiStepKind::Cargo {
                args: &[
                    "test",
                    "--doc",
                    "-p",
                    "rs-enablebanking",
                    "--no-default-features",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo test --doc -p rs-enablebanking",
            kind: CiStepKind::Cargo {
                args: &["test", "--doc", "-p", "rs-enablebanking"],
                env: &[],
            },
        },
        CiStep {
            label: "cargo test --doc -p rs-enablebanking --no-default-features --features local-jwt",
            kind: CiStepKind::Cargo {
                args: &[
                    "test",
                    "--doc",
                    "-p",
                    "rs-enablebanking",
                    "--no-default-features",
                    "--features",
                    "local-jwt",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo test --doc --workspace --all-features",
            kind: CiStepKind::Cargo {
                args: &["test", "--doc", "--workspace", "--all-features"],
                env: &[],
            },
        },
        CiStep {
            label: "cargo test --workspace --all-features --tests doc_check_",
            kind: CiStepKind::Cargo {
                args: &[
                    "test",
                    "--workspace",
                    "--all-features",
                    "--tests",
                    "doc_check_",
                ],
                env: &[],
            },
        },
        CiStep {
            label: "cargo package -p rs-enablebanking --list",
            kind: CiStepKind::Cargo {
                args: &["package", "-p", "rs-enablebanking", "--list"],
                env: &[],
            },
        },
        CiStep {
            label: "cargo package -p rs-enablebanking --locked --allow-dirty",
            kind: CiStepKind::Cargo {
                args: &[
                    "package",
                    "-p",
                    "rs-enablebanking",
                    "--locked",
                    "--allow-dirty",
                ],
                env: &[],
            },
        },
    ]
}

/// Run the full local CI and documentation verification suite in order, stopping on first failure.
pub fn run_ci(root: &Path) -> Result<(), Box<dyn StdError>> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let steps = ci_steps();
    let total = steps.len();

    for (idx, step) in steps.iter().enumerate() {
        let step_num = idx + 1;
        println!("==> [{step_num}/{total}] {}", step.label);
        let _ = io::stdout().flush();

        match step.kind {
            CiStepKind::Cargo { args, env } => {
                let mut cmd = Command::new(&cargo);
                cmd.current_dir(root).args(args);
                for &(key, val) in env {
                    cmd.env(key, val);
                }
                let status = cmd.status()?;
                if !status.success() {
                    return Err(io::Error::other(format!(
                        "CI step [{step_num}/{total}] failed ({}): exit status {status}",
                        step.label
                    ))
                    .into());
                }
            }
            CiStepKind::PureRustLocalJwtBuildDepCheck { args } => {
                let output = Command::new(&cargo).current_dir(root).args(args).output()?;
                if !output.status.success() {
                    return Err(io::Error::other(format!(
                        "CI step [{step_num}/{total}] failed ({}): {}",
                        step.label,
                        String::from_utf8_lossy(&output.stderr).trim()
                    ))
                    .into());
                }
                let stdout = String::from_utf8(output.stdout)?;
                let forbidden = find_forbidden_build_deps(&stdout);
                if !forbidden.is_empty() {
                    return Err(io::Error::other(format!(
                        "CI step [{step_num}/{total}] failed ({}): forbidden C/asm build dependencies detected in `local-jwt` graph: {}",
                        step.label,
                        forbidden.join(", ")
                    ))
                    .into());
                }
            }
            CiStepKind::CheckDocs => {
                run_check_docs(root).map_err(|err| {
                    io::Error::other(format!(
                        "CI step [{step_num}/{total}] failed ({}): {err}",
                        step.label
                    ))
                })?;
            }
        }
    }

    println!("==> all {total} CI verification steps passed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_error_table_covers_all_known_error_codes() {
        let table = render_error_table();
        assert!(table.contains("`EXPIRED_SESSION`"));
        assert!(table.contains("`ASPSP_RATE_LIMIT_EXCEEDED`"));
        assert!(table.contains(&format!(
            "all {} documented `ErrorCode` variants",
            ErrorCode::ALL_KNOWN_WIRE_VALUES.len()
        )));
    }

    #[test]
    fn render_routes_table_covers_all_allowed_routes() {
        let table = render_routes_table().unwrap();
        for (method, path) in ALLOWED_AIS_ROUTES {
            assert!(table.contains(&format!("`{}`", method.as_str())));
            assert!(table.contains(&format!("`{path}`")));
        }
    }

    #[test]
    fn render_psu_headers_table_covers_all_headers() {
        let table = render_psu_headers_table().unwrap();
        for header in ALL_PSU_HEADERS {
            assert!(table.contains(&format!("`{header}`")));
        }
    }

    #[test]
    fn render_updated_troubleshooting_preserves_crlf() {
        let crlf = format!(
            "Intro\r\n{ERROR_TABLE_START_MARKER}\r\nSTALE_PLACEHOLDER_CONTENT\r\n{ERROR_TABLE_END_MARKER}\r\nOutro\r\n",
        );
        let updated = render_updated_troubleshooting_doc(&crlf).unwrap();
        assert!(updated.contains("`EXPIRED_SESSION`"));
        assert!(!updated.contains("STALE_PLACEHOLDER_CONTENT"));
        assert!(updated.contains("\r\n"));
    }

    #[test]
    fn doc_impact_skips_internal_refactors_and_flags_undocumented_public_api_changes() {
        let changed = vec!["src/client.rs".to_owned()];

        // Pure internal refactor (no `pub ` item changed) -> zero violations.
        let refactor_violations = evaluate_doc_impact(&changed, false, "", |_| {
            "+fn internal_helper() {}\n-fn old_internal() {}\n".to_owned()
        });
        assert!(refactor_violations.is_empty());

        // Public API change without doc update -> violation reported.
        let api_violations = evaluate_doc_impact(&changed, false, "", |_| {
            "+pub async fn new_endpoint(&self) {}\n".to_owned()
        });
        assert_eq!(api_violations.len(), 1);
        assert!(api_violations[0].expected_docs.contains(&"README.md"));

        // Explicit commit trailer opt-out -> zero violations.
        let opted_out = evaluate_doc_impact(
            &changed,
            false,
            "feat(client): add helper\n\nDocs: none — self-explanatory alias\n",
            |_| "+pub async fn new_endpoint(&self) {}\n".to_owned(),
        );
        assert!(opted_out.is_empty());

        // Explicit --allow-skip (PR label) -> zero violations.
        let label_skipped = evaluate_doc_impact(&changed, true, "", |_| {
            "+pub async fn new_endpoint(&self) {}\n".to_owned()
        });
        assert!(label_skipped.is_empty());

        // Public API change WITH mapped doc updated -> zero violations.
        let with_doc = vec![
            "src/client.rs".to_owned(),
            "docs/architecture.md".to_owned(),
        ];
        let satisfied = evaluate_doc_impact(&with_doc, false, "", |_| {
            "+pub async fn new_endpoint(&self) {}\n".to_owned()
        });
        assert!(satisfied.is_empty());
    }

    #[test]
    fn doc_impact_detects_cli_flag_changes() {
        let changed = vec!["crates/diagnose/src/lib.rs".to_owned()];
        let violations = evaluate_doc_impact(&changed, false, "", |_| {
            "+\"--new-flag\" => {}\n".to_owned()
        });
        assert_eq!(violations.len(), 1);
        assert!(
            violations[0]
                .expected_docs
                .contains(&"crates/diagnose/README.md")
        );
    }

    #[test]
    fn conventional_commit_validator_accepts_valid_and_rejects_invalid_subjects() {
        for ok in [
            "feat(helpers): include note in fingerprints",
            "fix: handle empty continuation_key",
            "refactor(client,transport)!: tighten allowlist signature",
            "ci(docs): enforce doc-impact gate",
            "chore(release): prepare v0.2.0",
        ] {
            assert!(
                validate_conventional_commit_subject(ok).is_ok(),
                "expected '{ok}' to pass"
            );
        }

        for bad in [
            "Add new feature",
            "feat: ",
            "unknown(scope): bad type",
            "feat(unclosed: missing paren",
            "feat(): empty scope",
        ] {
            assert!(
                validate_conventional_commit_subject(bad).is_err(),
                "expected '{bad}' to fail"
            );
        }
    }

    #[test]
    fn render_workspace_layout_emits_docs_relative_crate_links() {
        let root = workspace_root().unwrap();
        let layout = render_workspace_layout(&root).unwrap();
        assert!(layout.contains("| [`crates/mockserver/`](../crates/mockserver/README.md) |"));
        assert!(layout.contains("| [`crates/diagnose/`](../crates/diagnose/README.md) |"));
        assert!(layout.contains("| [`crates/xtask/`](../crates/xtask/README.md) |"));
        assert!(!layout.contains("](crates/"));
        assert!(layout.contains("| `src/client.rs` |"));
        assert!(layout.contains("| `src/models/` |"));
    }

    #[test]
    fn render_updated_architecture_doc_updates_all_three_generated_blocks() {
        let root = workspace_root().unwrap();
        let template = format!(
            "# Arch\r\n\
             {WORKSPACE_LAYOUT_START_MARKER}\r\nSTALE_LAYOUT\r\n{WORKSPACE_LAYOUT_END_MARKER}\r\n\
             {ROUTES_START_MARKER}\r\nSTALE_ROUTES\r\n{ROUTES_END_MARKER}\r\n\
             {PSU_HEADERS_START_MARKER}\r\nSTALE_PSU\r\n{PSU_HEADERS_END_MARKER}\r\n",
        );
        let updated = render_updated_architecture_doc(&root, &template).unwrap();
        assert!(!updated.contains("STALE_LAYOUT"));
        assert!(!updated.contains("STALE_ROUTES"));
        assert!(!updated.contains("STALE_PSU"));
        assert!(updated.contains("[`crates/mockserver/`](../crates/mockserver/README.md)"));
        assert!(updated.contains("`/accounts/{account_id}/transactions`"));
        assert!(updated.contains("`Psu-Ip-Address`"));
        assert!(updated.contains("\r\n"));
    }

    #[test]
    fn ci_steps_cover_full_local_verification_matrix() {
        let steps = ci_steps();
        assert_eq!(steps.len(), 21);

        assert_eq!(
            steps[0].kind,
            CiStepKind::Cargo {
                args: &["fmt", "--all", "--", "--check"],
                env: &[],
            }
        );
        assert_eq!(
            steps[5].kind,
            CiStepKind::Cargo {
                args: &["deny", "--all-features", "check"],
                env: &[],
            }
        );
        assert_eq!(
            steps[6].kind,
            CiStepKind::PureRustLocalJwtBuildDepCheck {
                args: &[
                    "tree",
                    "-p",
                    "rs-enablebanking",
                    "--no-default-features",
                    "--features",
                    "local-jwt",
                    "-e",
                    "build",
                ],
            }
        );
        assert_eq!(steps[11].kind, CiStepKind::CheckDocs);
        assert_eq!(
            steps[12].kind,
            CiStepKind::Cargo {
                args: &[
                    "doc",
                    "-p",
                    "rs-enablebanking",
                    "--no-deps",
                    "--no-default-features",
                ],
                env: &[("RUSTDOCFLAGS", "-D warnings")],
            }
        );
        assert_eq!(
            steps[13].kind,
            CiStepKind::Cargo {
                args: &["doc", "--workspace", "--no-deps", "--all-features"],
                env: &[("RUSTDOCFLAGS", "-D warnings")],
            }
        );
        assert_eq!(
            steps[18].kind,
            CiStepKind::Cargo {
                args: &[
                    "test",
                    "--workspace",
                    "--all-features",
                    "--tests",
                    "doc_check_",
                ],
                env: &[],
            }
        );
        assert_eq!(
            steps[20].kind,
            CiStepKind::Cargo {
                args: &[
                    "package",
                    "-p",
                    "rs-enablebanking",
                    "--locked",
                    "--allow-dirty",
                ],
                env: &[],
            }
        );
    }

    #[test]
    fn find_forbidden_build_deps_detects_only_standalone_c_asm_tokens() {
        let clean = "\
rs-enablebanking v0.1.0 (/Users/dev/cc/cmake/nasm/rs-enablebanking)
├── account v0.1.0
├── ecc-utils v1.0.0
[build-dependencies]
├── proc-macro2 v1.0.95
└── syn v2.0.100
";
        assert!(find_forbidden_build_deps(clean).is_empty());

        let dirty = "\
rs-enablebanking v0.1.0 (/tmp/repo)
[build-dependencies]
├── cc v1.2.0
├── cmake v0.1.54
└── nasm-rs v0.3.0
";
        assert_eq!(
            find_forbidden_build_deps(dirty),
            vec!["cc".to_owned(), "cmake".to_owned(), "nasm".to_owned()]
        );
    }
}
