# Troubleshooting & European ASPSP Quirks

This guide documents `rs-enablebanking`'s strict error classification rules, how to handle recurring European ASPSP quirks without losing financial fidelity, and how to debug unknown payloads with zero PII exposure.

## 1. Error Classification Reference (`ErrorCode`-First)

`classify_api_error` inspects Enable Banking's structured `ErrorCode` first and HTTP status second — **never** substring-matching bank `detail` text.

<!-- BEGIN GENERATED ERROR TABLE -->
| Priority | Trigger (`ErrorCode` or Status Fallback) | `Error` Variant | Consent Valid? | Recommended Action |
| :---: | --- | --- | :---: | --- |
| 1 | `EXPIRED_SESSION`, `REVOKED_SESSION`, `CLOSED_SESSION`, `SESSION_DOES_NOT_EXIST`, `WRONG_SESSION_STATUS` | `Error::SessionInvalid { reason, api }` | **No** | Start a new `POST /auth` consent flow and reconcile accounts via `reconcile_session_accounts`. |
| 2 | `ASPSP_RATE_LIMIT_EXCEEDED`, or HTTP `429` | `Error::RateLimited { retry_after, api }` | **Yes** | Honor `retry_after` (parsed & clamped to 7 days) or back off ~6 hours for background syncs. **Never** mark the consent expired! |
| 3 | `PSU_HEADER_NOT_PROVIDED`, `PSU_HEADER_INVALID` | `Error::PsuHeader { api }` | **Yes** | Enforce the all-or-nothing rule via `PsuHeaders::validate_for_aspsp`: send either **all** `required_psu_headers` (online) or **none** (`PsuHeaders::background()`). |
| 4 | `DATE_FROM_IN_FUTURE`, `DATE_TO_WITHOUT_DATE_FROM`, `WRONG_DATE_INTERVAL`, `WRONG_TRANSACTIONS_PERIOD` | `Error::InvalidDatePeriod { api }` | **Yes** | Narrow the window to ≤ 90 days (post-SCA history cap) or retry with `TransactionsFetchStrategy::Longest`. |
| 5 | `EXPIRED_AUTHORIZATION_CODE`, `WRONG_AUTHORIZATION_CODE`, `ALREADY_AUTHORIZED` | `Error::AuthCode { api }` | N/A | Restart OAuth redirect authorization (`POST /auth`). |
| 6 | `ASPSP_PSU_ACTION_REQUIRED` | `Error::PsuActionRequired { api }` | Needs user | Prompt the user to complete the bank-side action (KYC, app unlock, etc.). |
| 7 | `ASPSP_ERROR`, `ASPSP_TIMEOUT`, or HTTP `408`/`500`/`502`/`503`/`504` | `Error::AspspTransient { api }` | **Yes** | Retry with exponential backoff; isolate the failing account so other accounts in the session still sync. |
| 8 | `ACCESS_DENIED`, `AUTHORIZATION_NOT_PROVIDED`, `UNAUTHORIZED_ACCESS`, `UNAUTHORIZED_IP`, `INVALID_HOST`, `REDIRECT_URI_NOT_ALLOWED`, `NO_ACCOUNTS_ADDED`, or other HTTP `401`/`403` | `Error::ApplicationAuth { api }` | Unknown | Check `ApplicationId` (`kid`), RSA key pair, system clock skew, IP allowlist, Control Panel activation, or registered `redirect_urls`. |
| 9 | `ACCOUNT_DOES_NOT_EXIST`, `ASPSP_ACCOUNT_NOT_ACCESSIBLE`, `INVALID_ACCOUNT_ID`, `TRANSACTION_DOES_NOT_EXIST`, or HTTP `404` | `Error::ResourceNotFound { api }` | **Yes** | Account was closed/removed or `AccountUid`/`TransactionHandle` is stale; isolate the account. |
| 10 | Other `4xx` / unrecognized codes (14 remaining `ErrorCode` variants, e.g. `WRONG_ASPSP_PROVIDED`) | `Error::Api(api)` | Usually | Inspect `api.status()` and `api.error_code()` (e.g., `WRONG_ASPSP_PROVIDED` → refresh `GET /aspsps` after a bank rebrand). |

*Auto-generated from all 43 documented `ErrorCode` variants via `classify_api_error` (`cargo xtask update-docs`).*
<!-- END GENERATED ERROR TABLE -->

### Why HTTP `429` with `"consented multiplicity"` Is Never `SessionInvalid`

Several Berlin Group banks return HTTP `429` (`ASPSP_RATE_LIMIT_EXCEEDED`) with `detail` text such as `"exceeding the consented multiplicity per day"`. Naive clients matching `"consent"` in error text wrongly invalidate live 90/180-day consents. `rs-enablebanking` classifies strictly by `ErrorCode` and HTTP status:

```rust
use jiff::Timestamp;
use rs_enablebanking::{Error, classify_api_error};

let body = br#"{"error":"ASPSP_RATE_LIMIT_EXCEEDED","message":"Too many requests","detail":"exceeding the consented multiplicity per day"}"#;
let now: Timestamp = "2026-12-28T12:00:00Z".parse().unwrap();
let err = classify_api_error(429, body, Some("3600"), now);

assert!(matches!(err, Error::RateLimited { retry_after: Some(d), .. } if d.as_secs() == 3600));
```

## 2. Common Integration Pitfalls

### `POST /sessions` Returns `accounts: []` (0 Accounts)

In Enable Banking's free **restricted Production ("Linked Accounts")** mode, only bank accounts explicitly pre-linked in the Enable Banking Control Panel are returned after consent. Authorizing an unlinked account succeeds with `accounts: []`. Link the account in the Control Panel (or verify Sandbox Mock ASPSP configuration) and re-authorize.

### `422 PSU_HEADER_NOT_PROVIDED` vs. 4/Day Background Quota

Enable Banking enforces an **all-or-nothing** PSD2 rule for `Psu-*` headers:
- **Background mode (`PsuHeaders::background()`):** Send **zero** `Psu-*` headers. Subject to the bank's ~4 calls/day background allowance. Never fabricate fake IP or User-Agent headers in background jobs.
- **Online mode (user actively present):** Send **every** header listed in `AspspData.required_psu_headers`. Call `psu.validate_for_aspsp(&aspsp)?` pre-flight to catch omissions locally with `Error::MissingRequiredPsuHeaders`.

### `422 WRONG_TRANSACTIONS_PERIOD` After Initial Consent

Many ASPSPs allow >90-day historical fetches only briefly after SCA (sometimes as little as 3 minutes) before enforcing a 90-day ceiling. Narrow `DateRange` to ≤ 90 days or pass `.strategy(TransactionsFetchStrategy::Longest)` (note: `longest` ignores `date_to` and consumes extra ASPSP calls).

### Pagination Failures & `FetchCompleteness::PartialFailure`

`Client::transactions_all` snapshots `TransactionsQuery` and `PsuHeaders` verbatim across follow-up pages, continues across empty `transactions: []` pages with a non-null `continuation_key`, detects immediate and multi-step cursor cycles (`Error::PaginationCycle`), and enforces `PaginationOptions::max_pages` (`Error::PaginationLimitExceeded`).

- If **page 1** fails, `transactions_all` returns `Err(error)`.
- If **page `k > 1`** fails, cycles, or reaches `max_pages`, `transactions_all` returns `Ok(TransactionPageSet)` with pages `1..=k-1` intact and `FetchCompleteness::PartialFailure { last_continuation_key, error }`. Always check `page_set.completeness.is_complete()` before treating a fetch as a complete accounting history.

## 3. Real-World European ASPSP Quirks Handled by `rs-enablebanking`

| Real-World Quirk | Library Behavior / Helper |
| --- | --- |
| Negative debit wire amount (`"-70.000000"` + `DBIT`, e.g., Trade Republic) | `Transaction::signed_amount()` returns `-amount.abs()` (`-70.000000`); `has_negative_debit_wire_amount()` flags the wire quirk without mutating raw fields. |
| Negative credit reversal (`"-5.00"` + `CRDT`) | `Transaction::signed_amount()` preserves `-5.00` (never flips to `+5.00`); `has_sign_contradiction()` returns `true`. |
| `"DRBT"` typo for `"DBIT"` | `CreditDebitIndicator` deserializes both `"DBIT"` and `"DRBT"` as `CreditDebitIndicator::Debit`. |
| Placeholder `1970-01-01` / `1970-01-01T05:00:00Z` booking date | Raw `booking_date` is preserved as `Some(1970-01-01)`; `Transaction::effective_date()` skips `<= 1970-01-01` and falls back `booking_date → value_date → transaction_date`. |
| `ITAV`-only balances (e.g., Revolut) | `select_balance(&balances, BalancePreference::BookedFirst)` includes `BalanceStatus::Itav` in its fallback chain so accounts are never dropped. |
| Unknown / multi-currency accounts (`"XXX"`) | `Currency::XXX` is accepted and flagged via `currency.is_unknown_or_multi()` rather than rejected or defaulted to `"EUR"`. |
| `DBIT` with `creditor: null` | `Transaction::counterparty()` inspects `creditor*` only on `Debit` and `debtor*` only on `Credit` — never falling back to the account holder's own side. |
| Polish BLIK merchant name in `postal_address.address_line` | `CounterpartyView::display_name()` falls back from `party.name` to the first non-empty line in `party.postal_address.address_line`. |
| Empty `""` `entry_reference` & partial-refund collisions | `""` / whitespace normalizes to `None`. When `entry_reference` is present, deduplicate by `(identification_hash, entry_reference, signed_amount, currency)` (not `entry_reference` alone). When absent, use `fingerprint_transactions(&txs)` (SHA-256 `"eb-fp1:<hex>"` with per-slice occurrence numbering). |
| Per-ASPSP `date_to` quirks (Alior PL vs. VDK BE) | Use `DateRange::between(from, today_utc)` for ASPSPs pinning `date_to` inside `continuation_key`, or `DateRange::From(from)` for ASPSPs rejecting `date_to`. |
| Integer `member_id` & single-object additional IDs | `ClearingSystemMemberIdentification.member_id` accepts JSON string or integer; `*_account_additional_identification` accepts an array, single object, or `null`. |

## 4. Zero-PII Payload Shape Debugging (`describe_payload_shape`)

Never paste raw Enable Banking JSON responses (which contain IBANs, holder/counterparty names, amounts, addresses, and remittance text) into bug reports or logs. Use `describe_payload_shape` to capture **only** object keys, array lengths, and primitive JSON type labels (`str`, `num`, `bool`, `null`):

```rust
use rs_enablebanking::describe_payload_shape;
use serde_json::json;

let payload = json!({
    "session_id": "sensitive-session-uuid",
    "accounts": [
        {"uid": null, "currency": "EUR", "account_id": {"iban": "DE89370400440532013000"}},
        {"uid": "aaaa0001-0000-4000-8000-000000000001", "currency": "XXX"}
    ]
});

let shape = describe_payload_shape(&payload);
assert!(!shape.contains("DE89370400440532013000"));
assert!(!shape.contains("sensitive-session-uuid"));
assert!(shape.contains("session_id: str"));
```

When `Client` fails to deserialize a response, it automatically logs only this structural shape at `tracing::debug!` level — never the raw response body.
