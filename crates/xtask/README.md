# xtask

Internal, unpublished (`publish = false`) workspace maintenance and documentation automation tasks for `rs-enablebanking`.

## Commands

Run from the `rs-enablebanking/` workspace root (configured via `.cargo/config.toml`):

```bash
# Show available tasks and options:
cargo xtask --help   # or -h

# Run the full local CI and documentation verification suite:
cargo xtask ci

# Refresh all generated documentation sections from code:
cargo xtask update-docs

# Verify all generated documentation sections are up to date (CI check):
cargo xtask check-docs

# Check whether user-facing diffs (pub API, CLI flags, Cargo features) updated mapped docs:
cargo xtask check-doc-impact --base origin/main

# Validate a PR title or commit subject against Conventional Commits (used by git-cliff):
cargo xtask check-commit-subject "feat(client): add helper"
```

## Automated Enforcement & Opt-Outs

- **Generated sections:** On same-repository PRs, `.github/workflows/docs-autofix.yml` runs `cargo xtask update-docs` and commits refreshed generated blocks automatically.
- **Narrative doc-impact gate:** `.github/workflows/docs.yml` runs `cargo xtask check-doc-impact` on pull requests whenever a diff modifies `pub` Rust items, `#[serde(...)]` wire attributes, CLI flags, or `Cargo.toml` features/MSRV (skipping internal refactors). To opt out explicitly when no narrative doc change is warranted, add the `docs-not-needed` PR label or a `Docs: none — <reason>` commit trailer.
- **Executable doc checks:** `cargo test --workspace --all-features --tests doc_check_` enforces generated section sync, runtime `classify_api_error` parity, relative links + `#heading` anchors, CLI snippet parsing via `enablebanking_diagnose::validate_cli_args`, qualified workspace Rust API symbol existence (such as `Client::transactions_all`), and MSRV consistency.

## Generated Documentation Sections

`cargo xtask update-docs` maintains these marked sections directly from source code and `Cargo.toml`:

| File | Generated Section | Single Source of Truth |
| --- | --- | --- |
| `crates/diagnose/README.md` | CLI Command Reference (`--help`) | `enablebanking_diagnose::usage_text()` |
| `docs/troubleshooting.md` | Error Classification Reference table | `ErrorCode::ALL_KNOWN_WIRE_VALUES` + `classify_api_error` |
| `docs/architecture.md` | Workspace layout, allowed read-only AIS routes & PSD2 `Psu-*` headers | `Cargo.toml`, `src/lib.rs` `//!` module docs, `client::ALLOWED_AIS_ROUTES`, `psu::ALL_PSU_HEADERS` |
| `README.md` | MSRV & Cargo feature flags table | `Cargo.toml` (`[package]`, `[features]`) |

The workspace documentation tests (`cargo test --workspace --all-features --tests doc_check_`) verify that all generated sections, links, and documentation invariants stay synchronized with the code.
