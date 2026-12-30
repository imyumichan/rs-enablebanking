# xtask

Internal, unpublished (`publish = false`) workspace maintenance and documentation automation tasks for `rs-enablebanking`.

## Commands

Run from the `rs-enablebanking/` workspace root (configured via `.cargo/config.toml`):

```bash
# Show available tasks and options:
cargo xtask --help   # or -h

# Refresh all generated documentation sections from code:
cargo xtask update-docs

# Verify all generated documentation sections are up to date (CI check):
cargo xtask check-docs
```

## Generated Documentation Sections

`cargo xtask update-docs` maintains these marked sections directly from source code and `Cargo.toml`:

| File | Generated Section | Single Source of Truth |
| --- | --- | --- |
| `crates/diagnose/README.md` | CLI Command Reference (`--help`) | `enablebanking_diagnose::usage_text()` |
| `docs/troubleshooting.md` | Error Classification Reference table | `ErrorCode::ALL_KNOWN_WIRE_VALUES` + `classify_api_error` |
| `docs/architecture.md` | Allowed read-only AIS routes & PSD2 `Psu-*` headers | `client::ALLOWED_AIS_ROUTES`, `psu::ALL_PSU_HEADERS` |
| `README.md` | MSRV & Cargo feature flags table | `Cargo.toml` (`[package]`, `[features]`) |
| `CONTRIBUTING.md` | Workspace layout | `Cargo.toml`, `src/lib.rs` `//!` module docs |

The workspace documentation tests (`cargo test --workspace --all-features --tests doc_check_`) verify that all generated sections, links, and documentation invariants stay synchronized with the code.
