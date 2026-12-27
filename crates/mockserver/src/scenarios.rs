//! Synthetic Enable Banking ASPSP catalog, dummy account datasets, and real-world
//! 2026 bank quirk scenarios (Q1–Q12).
//!
//! All data in this module is 100% synthetic dummy test data (fictional IBANs, names,
//! UUIDs, and amounts) — zero personal or live banking details.

use serde_json::{Value, json};

/// Deterministic dummy Application ID (`kid`).
pub const DUMMY_APP_ID: &str = "11111111-2222-4333-8444-555555555555";

/// Dummy account UIDs for Session 1 (initial authorization).
pub const DUMMY_UID_CHECKING_S1: &str = "aaaa0001-0000-4000-8000-000000000001";
pub const DUMMY_UID_REVOLUT_ITAV_S1: &str = "aaaa0002-0000-4000-8000-000000000002";
pub const DUMMY_UID_MULTICURRENCY_S1: &str = "aaaa0003-0000-4000-8000-000000000003";

/// Dummy account UIDs for Session 2 (simulated 90-day consent renewal).
pub const DUMMY_UID_CHECKING_S2: &str = "bbbb0001-0000-4000-8000-000000000001";
pub const DUMMY_UID_REVOLUT_ITAV_S2: &str = "bbbb0002-0000-4000-8000-000000000002";
pub const DUMMY_UID_MULTICURRENCY_S2: &str = "bbbb0003-0000-4000-8000-000000000003";
pub const DUMMY_UID_NEW_SAVINGS_S2: &str = "bbbb0004-0000-4000-8000-000000000004";

/// Dummy transaction handle for `GET /accounts/{uid}/transactions/{transaction_id}`.
pub const DUMMY_TX_HANDLE_1: &str = "tx-handle-dummy-001";

/// Configurable pagination behavior for `GET /accounts/{uid}/transactions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaginationScenario {
    /// 3 pages: page 1 (2 txs, key="k-page-2"), page 2 (empty `[]`, key="k-page-3"),
    /// page 3 (2 txs, key=`""` normalizing to `None`). Enforces strict query+PSU binding.
    StandardWithEmptyMiddlePage,
    /// Immediate cycle: page 1 returns `k-loop`, `k-loop` returns `k-loop`.
    ImmediateCycle,
    /// Multi-step cycle: page 1 -> `k-a` -> `k-b` -> `k-a`.
    MultiStepCycle,
    /// Unbounded pages (`k-1`, `k-2`, ...) to verify `max_pages` cap.
    InfiniteUniquePages,
    /// Page 1 succeeds, page 2 fails with `429 ASPSP_RATE_LIMIT_EXCEEDED`,
    /// `detail: "exceeding the consented multiplicity per day"`, and `Retry-After: 3600`.
    Page2RateLimited429,
    /// Page 1 succeeds, page 2 fails with non-JSON `502` HTML gateway page.
    Page2Gateway502Html,
}

/// Configurable behavior for `DELETE /sessions/{session_id}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationScenario {
    /// Normal stateful revocation (`200 OK` first time, `401 CLOSED_SESSION` thereafter).
    Stateful,
    /// Always return `401 EXPIRED_SESSION`.
    ExpiredSession401,
    /// Always return `401 REVOKED_SESSION`.
    RevokedSession401,
    /// Always return `404` (`SESSION_DOES_NOT_EXIST`).
    NotFound404,
    /// Always return `403 ACCESS_DENIED` ("Application is not active").
    InactiveApp403,
    /// Always return `500 ASPSP_ERROR`.
    ServerError500,
}

/// Synthetic `GET /application` JSON payload.
#[must_use]
pub fn dummy_application_json() -> Value {
    json!({
        "name": "Dummy Enable Banking App",
        "description": "Offline synthetic test application",
        "kid": DUMMY_APP_ID,
        "environment": "SANDBOX",
        "redirect_urls": [
            "https://app.example.test/callback",
            "http://127.0.0.1/callback"
        ],
        "active": true,
        "countries": ["DE", "FI", "FR", "LT", "NL", "PL"],
        "services": ["AIS"]
    })
}

/// Synthetic `GET /aspsps` catalog covering retail, business-only, and quirk-heavy banks.
#[must_use]
pub fn dummy_aspsps_catalog() -> Vec<Value> {
    vec![
        json!({
            "name": "Dummy Bank AG",
            "country": "DE",
            "logo": "https://cdn.example.test/dummy-bank.png",
            "psu_types": ["personal", "business"],
            "auth_methods": [
                {
                    "name": "redirect_default",
                    "title": "Browser Redirect",
                    "psu_type": "personal",
                    "credentials": [],
                    "approach": "REDIRECT",
                    "hidden_method": false
                },
                {
                    "name": "embedded_pin",
                    "title": "Embedded Login",
                    "psu_type": "personal",
                    "credentials": [
                        {
                            "name": "username",
                            "title": "Login ID",
                            "required": true,
                            "description": "Dummy login identifier",
                            "template": null
                        }
                    ],
                    "approach": "EMBEDDED",
                    "hidden_method": false
                }
            ],
            "maximum_consent_validity": 7776000,
            "beta": false,
            "bic": "DUMMYDEFFXXX",
            "required_psu_headers": ["Psu-Ip-Address", "Psu-User-Agent"],
            "group": {
                "name": "Dummy Banking Group",
                "logo": null
            },
            "sandbox": {
                "users": [
                    {
                        "username": "dummy-user",
                        "password": "dummy-password",
                        "otp": "000000"
                    }
                ]
            },
            "unknown_additive_field": "ignored-cleanly"
        }),
        json!({
            "name": "Swan Business Mock",
            "country": "FR",
            "logo": null,
            "psu_types": ["business"],
            "auth_methods": [
                {
                    "name": "business_redirect",
                    "title": "Business Redirect",
                    "psu_type": "business",
                    "credentials": null,
                    "approach": "REDIRECT",
                    "hidden_method": null
                }
            ],
            "maximum_consent_validity": 15552000,
            "beta": false,
            "bic": "SWANFRPPXXX",
            "required_psu_headers": ["Psu-Ip-Address", "Psu-Accept-language"],
            "group": null,
            "sandbox": null
        }),
        json!({
            "name": "Revolut Mock",
            "country": "LT",
            "logo": null,
            "psu_types": ["personal"],
            "auth_methods": [
                {
                    "name": "decoupled_app",
                    "title": "App Approval",
                    "psu_type": "personal",
                    "credentials": [],
                    "approach": "DECOUPLED",
                    "hidden_method": false
                }
            ],
            "maximum_consent_validity": 7776000,
            "beta": true,
            "bic": "REVOLT21XXX",
            "required_psu_headers": [],
            "group": null,
            "sandbox": null
        }),
    ]
}

/// Synthetic account list for an initial session (`session_generation == 1`) or renewed
/// session (`session_generation >= 2`).
#[must_use]
pub fn dummy_accounts_for_generation(generation: u32) -> Vec<Value> {
    if generation <= 1 {
        vec![
            json!({
                "uid": DUMMY_UID_CHECKING_S1,
                "account_id": {
                    "iban": "XX000000000000000001",
                    "other": null
                },
                "all_account_ids": [
                    {
                        "identification": "XX000000000000000001",
                        "scheme_name": "IBAN",
                        "issuer": null
                    }
                ],
                "account_servicer": {
                    "bic_fi": "DUMMYDEFFXXX",
                    "clearing_system_member_id": {
                        "clearing_system_id": "DEBLZ",
                        "member_id": 20368
                    },
                    "name": "Dummy Bank AG"
                },
                "name": "Dummy Checking Account",
                "details": "Primary dummy checking",
                "usage": "PRIV",
                "cash_account_type": "CACC",
                "product": "Giro Dummy",
                "currency": "EUR",
                "psu_status": "active",
                "credit_limit": {
                    "amount": "2500.00",
                    "currency": "EUR"
                },
                "legal_age": true,
                "postal_address": {
                    "address_type": "Residential",
                    "street_name": "Dummy Strasse",
                    "building_number": "42",
                    "post_code": "10115",
                    "town_name": "Berlin",
                    "country": "DE",
                    "address_line": ["Dummy Strasse 42", "10115 Berlin"]
                },
                "identification_hash": "hash-dummy-checking-primary",
                "identification_hashes": [
                    "hash-dummy-checking-primary",
                    "hash-dummy-checking-iban"
                ]
            }),
            json!({
                "uid": DUMMY_UID_REVOLUT_ITAV_S1,
                "account_id": {
                    "iban": "XX000000000000000002",
                    "other": null
                },
                "all_account_ids": null,
                "account_servicer": null,
                "name": "Dummy ITAV Account",
                "details": null,
                "usage": "PRIV",
                "cash_account_type": "CACC",
                "product": "Pocket",
                "currency": "EUR",
                "psu_status": null,
                "credit_limit": null,
                "legal_age": null,
                "postal_address": null,
                "identification_hash": "hash-dummy-itav-v1",
                "identification_hashes": [
                    "hash-dummy-itav-v1",
                    "hash-dummy-itav-shared-secondary"
                ]
            }),
            json!({
                "uid": DUMMY_UID_MULTICURRENCY_S1,
                "account_id": {
                    "iban": "XX000000000000000003",
                    "other": null
                },
                "all_account_ids": [],
                "account_servicer": null,
                "name": "Dummy Multi-Currency Card",
                "details": null,
                "usage": "PRIV",
                "cash_account_type": "CARD",
                "product": "MultiCard",
                "currency": "XXX",
                "credit_limit": {
                    "amount": "5000.00",
                    "currency": "EUR"
                },
                "identification_hash": "hash-dummy-multi-old",
                "identification_hashes": ["hash-dummy-multi-old"]
            }),
            json!({
                "uid": null,
                "account_id": {
                    "iban": "XX000000000000000099",
                    "other": null
                },
                "all_account_ids": [],
                "name": "Closed Dummy Account",
                "currency": "EUR",
                "identification_hash": "hash-dummy-closed",
                "identification_hashes": ["hash-dummy-closed"]
            }),
        ]
    } else {
        // Renewed session: new UIDs; checking matches by primary hash, ITAV matches by
        // secondary hash, multi-currency matches by IBAN, closed account dropped, new savings added.
        vec![
            json!({
                "uid": DUMMY_UID_CHECKING_S2,
                "account_id": { "iban": "XX000000000000000001" },
                "currency": "EUR",
                "identification_hash": "hash-dummy-checking-primary",
                "identification_hashes": ["hash-dummy-checking-primary"]
            }),
            json!({
                "uid": DUMMY_UID_REVOLUT_ITAV_S2,
                "account_id": { "iban": "XX000000000000000002" },
                "currency": "EUR",
                "identification_hash": "hash-dummy-itav-v2",
                "identification_hashes": ["hash-dummy-itav-v2", "hash-dummy-itav-shared-secondary"]
            }),
            json!({
                "uid": DUMMY_UID_MULTICURRENCY_S2,
                "account_id": { "iban": "XX000000000000000003" },
                "currency": "XXX",
                "identification_hash": "hash-dummy-multi-rotated",
                "identification_hashes": ["hash-dummy-multi-rotated"]
            }),
            json!({
                "uid": DUMMY_UID_NEW_SAVINGS_S2,
                "account_id": { "iban": "XX000000000000000004" },
                "currency": "EUR",
                "cash_account_type": "SVGS",
                "identification_hash": "hash-dummy-savings-new",
                "identification_hashes": ["hash-dummy-savings-new"]
            }),
        ]
    }
}

/// Synthetic `GET /accounts/{uid}/balances` payload tailored by account UID.
#[must_use]
pub fn dummy_balances_for_uid(uid: &str) -> Value {
    if uid == DUMMY_UID_REVOLUT_ITAV_S1 || uid == DUMMY_UID_REVOLUT_ITAV_S2 {
        // Revolut ITAV-only quirk
        json!({
            "balances": [
                {
                    "name": "Available",
                    "balance_amount": { "amount": "412.75", "currency": "EUR" },
                    "balance_type": "ITAV",
                    "last_change_date_time": "2026-12-27T10:15:00Z",
                    "reference_date": null,
                    "last_committed_transaction": ""
                }
            ]
        })
    } else if uid == DUMMY_UID_MULTICURRENCY_S1 || uid == DUMMY_UID_MULTICURRENCY_S2 {
        json!({
            "balances": [
                {
                    "name": "Card Balance",
                    "balance_amount": { "amount": "-125.50", "currency": "XXX" },
                    "balance_type": "PRCD",
                    "reference_date": "2026-12-26"
                }
            ]
        })
    } else {
        json!({
            "balances": [
                {
                    "name": "Closing Booked",
                    "balance_amount": { "amount": "1234.56", "currency": "EUR" },
                    "balance_type": "CLBD",
                    "last_change_date_time": "2026-12-27T08:00:00Z",
                    "reference_date": "2026-12-27"
                },
                {
                    "name": "Interim Available",
                    "balance_amount": { "amount": "1200.00", "currency": "EUR" },
                    "balance_type": "ITAV",
                    "reference_date": "2026-12-27T08:00:00Z"
                }
            ]
        })
    }
}

/// Synthetic page 1 transactions (including Trade Republic negative DBIT + normal CRDT).
#[must_use]
pub fn dummy_transactions_page1() -> Vec<Value> {
    vec![
        json!({
            "entry_reference": "REF-DUMMY-001",
            "merchant_category_code": "5411",
            "transaction_amount": { "amount": "-70.000000", "currency": "EUR" },
            "credit_debit_indicator": "DBIT",
            "status": "BOOK",
            "booking_date": "1970-01-01T05:00:00Z",
            "value_date": "2026-12-20",
            "transaction_date": "2026-12-19",
            "balance_after_transaction": { "amount": "1164.56", "currency": "EUR" },
            "reference_number": "RF18539007547034",
            "reference_number_schema": "INTL",
            "debtor": { "name": "Dummy Holder" },
            "debtor_account": { "iban": "XX000000000000000001" },
            "debtor_account_additional_identification": {
                "identification": "0000000001",
                "scheme_name": "BBAN"
            },
            "creditor": {
                "name": "",
                "postal_address": {
                    "address_line": ["BLIK Dummy Market", "Warsaw"]
                }
            },
            "creditor_account": { "iban": "XX000000000000000111" },
            "creditor_agent": {
                "bic_fi": "DUMMYDEFFXXX",
                "clearing_system_member_id": {
                    "clearing_system_id": "DEBLZ",
                    "member_id": 20368
                }
            },
            "remittance_information": ["Weekly groceries"],
            "transaction_id": DUMMY_TX_HANDLE_1
        }),
        json!({
            "entry_reference": "",
            "transaction_amount": { "amount": "1500.00", "currency": "EUR" },
            "credit_debit_indicator": "CRDT",
            "status": "BOOK",
            "booking_date": "2026-12-18",
            "value_date": "2026-12-18",
            "debtor": { "name": "Dummy Tenant GmbH" },
            "debtor_account": { "iban": "XX000000000000000222" },
            "creditor": { "name": "Dummy Holder" },
            "remittance_information": ["Monthly rent 2026-12"],
            "transaction_id": ""
        }),
    ]
}

/// Synthetic page 3 transactions (including `DRBT` typo, negative `CRDT` reversal, and `DBIT` with `creditor: null`).
#[must_use]
pub fn dummy_transactions_page3() -> Vec<Value> {
    vec![
        json!({
            "entry_reference": "REF-DUMMY-003",
            "transaction_amount": { "amount": "12.50", "currency": "EUR" },
            "credit_debit_indicator": "DRBT",
            "status": "BOOK",
            "booking_date": "2026-12-15",
            "debtor": { "name": "Dummy Holder" },
            "creditor": null,
            "remittance_information": ["Card purchase at unnamed terminal"]
        }),
        json!({
            "entry_reference": "REF-DUMMY-004",
            "transaction_amount": { "amount": "-5.00", "currency": "EUR" },
            "credit_debit_indicator": "CRDT",
            "status": "PDNG",
            "booking_date": null,
            "value_date": "2026-12-14",
            "debtor": { "name": "Dummy Merchant Refund" },
            "remittance_information": ["Credit reversal adjustment"]
        }),
    ]
}
