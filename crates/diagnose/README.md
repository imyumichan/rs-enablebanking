# enablebanking-diagnose

`enablebanking-diagnose` is an unpublished (`publish = false`), strictly read-only CLI built solely on `rs-enablebanking`'s public API for verifying live European banks and Enable Banking's Sandbox Mock ASPSP. Run the examples below from the `rs-enablebanking/` workspace root (after `cargo build -p enablebanking-diagnose`, `./target/debug/enablebanking-diagnose` can replace `cargo run -p enablebanking-diagnose --`).

## Examples

Export your Enable Banking Application UUID (`kid`) and local RSA private key PEM path in your shell (never commit keys or session files):

```bash
export ENABLEBANKING_APP_ID="<your-app-uuid>"
export ENABLEBANKING_PRIVATE_KEY_PATH="/path/to/your-private.pem"

# 1. Verify RS256 JWT authentication against GET /application
cargo run -p enablebanking-diagnose -- app

# 2. Discover Sandbox Mock ASPSP (or use --country DE for German banks)
cargo run -p enablebanking-diagnose -- aspsps --country FI --service AIS --search "Mock"

# 3. Start consent & save PendingAuth (mode 0600 on Unix); open printed URL in system browser
cargo run -p enablebanking-diagnose -- auth-start \
  --bank "Mock ASPSP" --country FI \
  --redirect-url "https://app.example.test/callback" \
  --pending-out ./local.pending.json

# 4. Complete consent after redirect & save SessionRecord (mode 0600 on Unix)
cargo run -p enablebanking-diagnose -- auth-complete \
  --pending ./local.pending.json \
  --callback "https://app.example.test/callback?code=...&state=..." \
  --session-out ./local.session.json

# 5. Inspect live session status & 7-day expiry horizon
cargo run -p enablebanking-diagnose -- session --session ./local.session.json

# 6. Fetch normalized balances & transactions across all queryable accounts as JSON
cargo run -p enablebanking-diagnose -- --json fetch-all \
  --session ./local.session.json --from 2026-12-01 --status BOOK

# 7. Idempotently revoke/close the session when finished
cargo run -p enablebanking-diagnose -- revoke --session ./local.session.json
```

### Python Subprocess Bridge

A zero-dependency Python wrapper around `enablebanking-diagnose --json` is available at [`scripts/enablebanking_cli_bridge.py`](../../scripts/enablebanking_cli_bridge.py) covering the core 6-step workflow (`app`, `aspsps`, `auth-start`, `auth-complete`, `fetch-all`, `revoke`).

## Command Reference

The following reference matches `enablebanking-diagnose --help` (verified automatically by `doc_check_diagnose_readme_help_matches_cli`):

<!-- BEGIN GENERATED HELP -->
```text
enablebanking-diagnose — Read-only Enable Banking live-bank & sandbox diagnostic CLI

GLOBAL OPTIONS (or env ENABLEBANKING_APP_ID / ENABLEBANKING_PRIVATE_KEY_PATH / ENABLEBANKING_BASE_URL):
  --app-id <uuid>                Enable Banking Application ID (kid)
  --key-file <path>              Path to RSA private key PEM (PKCS#8 or PKCS#1)
  --base-url <url>               API base URL (env: ENABLEBANKING_BASE_URL; default: https://api.enablebanking.com)
  --json                         Emit machine-readable JSON (format enablebanking-diagnose/1)
  --psu-ip <ip>                  Optional online-mode Psu-Ip-Address header
  --psu-user-agent <ua>          Optional online-mode Psu-User-Agent header
  --allow-insecure-loopback      Allow http://127.0.0.1 for local mockserver tests

SUBCOMMANDS:
  app                            Inspect registered application (GET /application)
  aspsps [--country DE] [--psu-type personal|business] [--service AIS] [--search <q>]
  auth-start --bank <name> --country <CC> --redirect-url <https://...> [--psu-type personal|business]
             [--safety-hours N] [--pending-out <file>]
  auth-complete --pending <file> --callback <url-or-query> [--session-out <file>]
  session --session <file>       Check live session status & expiry horizon
  accounts --session <file> [--refresh]
  balances --session <file> [--account-uid <uid>]
  transactions --session <file> [--account-uid <uid>] [--from YYYY-MM-DD] [--to YYYY-MM-DD]
               [--status BOOK|PDNG] [--strategy default|longest] [--max-pages N]
  fetch-all --session <file> [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--status BOOK] [--max-pages N]
  revoke --session <file>        Idempotently close/revoke the session
```
<!-- END GENERATED HELP -->

Global options may be passed before or after the subcommand; CLI flags override environment variables (`ENABLEBANKING_APP_ID`, `ENABLEBANKING_PRIVATE_KEY_PATH`, `ENABLEBANKING_BASE_URL`).

When `--json` is passed, stdout emits a single pretty-printed JSON envelope:
`{"format": "enablebanking-diagnose/1", "command": "<subcommand>", "data": { ... }}`.

## Credentials, Permissions & Privacy

- `auth-start --pending-out` and `auth-complete --session-out` write files with Unix mode `0600` (owner read/write only). `SessionRecord` contains `session_id` and account PII — treat saved session files as sensitive and never commit `*.json` or `*.pem` files.
- If `auth-complete` prints a hint that Enable Banking returned `0` accounts on a restricted Production application, link your bank account in the Enable Banking Control Panel and re-authorize.
- `fetch-all` isolates per-account failures so one closed or rate-limited account never aborts a multi-account sync.
- See [Consent Lifecycle & Key Custody](../../docs/consent-and-key-custody.md) and [Troubleshooting & ASPSP Quirks](../../docs/troubleshooting.md) for deeper guidance.
