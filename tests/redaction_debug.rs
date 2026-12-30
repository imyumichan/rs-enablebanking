//! PII and secret redaction verification for the model, helper, transport, client,
//! PSU, and local-JWT custom `fmt::Debug` implementations in `rs-enablebanking`.
//!
//! Scalar secret/ID wrappers, `ApiError`, `BalanceResource`, and `PendingAuth` are
//! verified in `tests/errors_and_security.rs`.
//!
//! Each test populates fields with unique sentinel ("canary") strings and asserts both:
//! 1. Zero canary leakage in compact (`{x:?}`) and pretty (`{x:#?}`) debug output.
//! 2. Presence of the expected redaction markers (`"****"`, `has_*`, `*_count`,
//!    sanitized URLs without query/fragment parameters, present header names, etc.).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use jiff::Timestamp;
use rs_enablebanking::{
    Access, AccountIdentification, AccountResource, AspspRef, AuthTokenError,
    AuthorizeSessionResponse, BearerToken, BoxFuture, Client, ContactDetails, CountryCode,
    ExchangeRate, GenericIdentification, GetSessionResponse, HttpMethod, HttpRequest, HttpResponse,
    Iban, PSU_ACCEPT, PSU_ACCEPT_CHARSET, PSU_ACCEPT_ENCODING, PSU_ACCEPT_LANGUAGE,
    PSU_GEO_LOCATION, PSU_IP_ADDRESS, PSU_REFERER, PSU_USER_AGENT, PartyIdentification,
    PostalAddress, PsuHeaders, PsuType, SandboxUser, SchemeName, StartAuthRequest,
    StartAuthResponse, TokenProvider, Transaction, Transport, TransportError, TransportErrorKind,
};
use serde_json::json;

/// Assert that `value`'s compact and pretty `fmt::Debug` output never contain any
/// `canaries`, and that its compact `fmt::Debug` output contains all `expected_markers`.
fn assert_debug_redacted<T: fmt::Debug>(value: &T, canaries: &[&str], expected_markers: &[&str]) {
    let compact = format!("{value:?}");
    let pretty = format!("{value:#?}");

    for &canary in canaries {
        assert!(
            !canary.is_empty(),
            "test bug: empty canary string is meaningless"
        );
        assert!(
            !compact.contains(canary),
            "CANARY LEAKED in compact Debug: '{canary}' appeared in:\n{compact}"
        );
        assert!(
            !pretty.contains(canary),
            "CANARY LEAKED in pretty Debug: '{canary}' appeared in:\n{pretty}"
        );
    }

    for &marker in expected_markers {
        assert!(
            compact.contains(marker),
            "expected redaction marker '{marker}' missing from Debug output:\n{compact}"
        );
    }
}

#[test]
fn models_mod_postal_address_contact_details_and_party_identification_redact_pii() {
    let address: PostalAddress = serde_json::from_value(json!({
        "address_type": "Residential",
        "department": "CANARY_PA_DEPT_01",
        "sub_department": "CANARY_PA_SUBDEPT_02",
        "street_name": "CANARY_PA_STREET_03",
        "building_number": "CANARY_PA_BLDG_04",
        "post_code": "CANARY_PA_POST_05",
        "town_name": "CANARY_PA_TOWN_06",
        "country_sub_division": "CANARY_PA_REGION_07",
        "country": "CANARY_PA_COUNTRY_08",
        "address_line": ["CANARY_PA_LINE_09", "CANARY_PA_LINE_10"]
    }))
    .unwrap();

    assert_debug_redacted(
        &address,
        &[
            "CANARY_PA_DEPT_01",
            "CANARY_PA_SUBDEPT_02",
            "CANARY_PA_STREET_03",
            "CANARY_PA_BLDG_04",
            "CANARY_PA_POST_05",
            "CANARY_PA_TOWN_06",
            "CANARY_PA_REGION_07",
            "CANARY_PA_COUNTRY_08",
            "CANARY_PA_LINE_09",
            "CANARY_PA_LINE_10",
        ],
        &[
            "PostalAddress",
            "address_type: Some(Residential)",
            "address_line_count: 2",
            "details: \"****\"",
        ],
    );

    let contact: ContactDetails = serde_json::from_value(json!({
        "email_address": "canary.contact@example.test",
        "phone_number": "+49-CANARY-CONTACT-99"
    }))
    .unwrap();

    assert_debug_redacted(
        &contact,
        &["canary.contact@example.test", "+49-CANARY-CONTACT-99"],
        &["ContactDetails", "has_email: true", "has_phone: true"],
    );

    let empty_contact: ContactDetails = serde_json::from_value(json!({})).unwrap();
    assert_debug_redacted(
        &empty_contact,
        &["@"],
        &["ContactDetails", "has_email: false", "has_phone: false"],
    );

    let party: PartyIdentification = serde_json::from_value(json!({
        "name": "CANARY_PARTY_NAME_11",
        "postal_address": {
            "address_type": "Business",
            "street_name": "CANARY_PARTY_STREET_12",
            "town_name": "CANARY_PARTY_TOWN_13",
            "address_line": ["CANARY_PARTY_LINE_14"]
        },
        "organisation_id": {
            "identification": "CANARY_PARTY_ORG_ID_15",
            "scheme_name": "COID",
            "issuer": "DE-REG"
        },
        "private_id": {
            "identification": "CANARY_PARTY_PRIV_ID_16",
            "scheme_name": "NIDN",
            "issuer": "DE-GOV"
        },
        "contact_details": {
            "email_address": "canary.party@example.test",
            "phone_number": "+49-CANARY-PARTY-17"
        }
    }))
    .unwrap();

    assert_debug_redacted(
        &party,
        &[
            "CANARY_PARTY_NAME_11",
            "CANARY_PARTY_STREET_12",
            "CANARY_PARTY_TOWN_13",
            "CANARY_PARTY_LINE_14",
            "CANARY_PARTY_ORG_ID_15",
            "CANARY_PARTY_PRIV_ID_16",
            "canary.party@example.test",
            "+49-CANARY-PARTY-17",
        ],
        &[
            "PartyIdentification",
            "name: Some(\"****\")",
            "address_line_count: 1",
            "details: \"****\"",
            "identification: \"****\"",
            "has_email: true",
            "has_phone: true",
        ],
    );
}

#[test]
fn models_account_generic_id_account_id_and_account_resource_redact_pii() {
    let generic = GenericIdentification::new(
        "CANARY_GENERIC_BBAN_20",
        Some(SchemeName::Bban),
        Some("DE-CLEARING".into()),
    );

    assert_debug_redacted(
        &generic,
        &["CANARY_GENERIC_BBAN_20"],
        &[
            "GenericIdentification",
            "identification: \"****\"",
            "scheme_name: Some(Bban)",
        ],
    );

    let account_id: AccountIdentification = serde_json::from_value(json!({
        "iban": "DE89CANARYACCTIDIBAN01",
        "other": {
            "identification": "CANARY_ACCTID_OTHER_21",
            "scheme_name": "BBAN"
        }
    }))
    .unwrap();

    assert_debug_redacted(
        &account_id,
        &["DE89CANARYACCTIDIBAN01", "CANARY_ACCTID_OTHER_21"],
        &[
            "AccountIdentification",
            "iban: Some(Iban(****))",
            "identification: \"****\"",
        ],
    );

    let account: AccountResource = serde_json::from_value(json!({
        "uid": "11111111-2222-4333-8444-555555555555",
        "account_id": {
            "iban": "DE89CANARYACCTRESIBAN1",
            "other": {
                "identification": "CANARY_ACCTRES_OTHER_22",
                "scheme_name": "BBAN"
            }
        },
        "all_account_ids": [
            { "identification": "CANARY_ALL_ID_23", "scheme_name": "IBAN" },
            { "identification": "CANARY_ALL_ID_24", "scheme_name": "CPAN" }
        ],
        "account_servicer": {
            "bic_fi": "DEUTDEFFXXX",
            "name": "Example Servicer AG"
        },
        "name": "CANARY_OWNER_NAME_25",
        "details": "CANARY_OWNER_DETAILS_26",
        "usage": "PRIV",
        "cash_account_type": "CACC",
        "product": "Girokonto",
        "currency": "EUR",
        "psu_status": "CANARY_PSU_STATUS_27",
        "credit_limit": { "amount": "45678.90", "currency": "EUR" },
        "legal_age": true,
        "postal_address": {
            "street_name": "CANARY_OWNER_STREET_28",
            "town_name": "CANARY_OWNER_TOWN_29",
            "address_line": ["CANARY_OWNER_ADDR_LINE_30"]
        },
        "identification_hash": "CANARY_ACCT_HASH_PRIMARY_31",
        "identification_hashes": [
            "CANARY_ACCT_HASH_ALT_32",
            "CANARY_ACCT_HASH_ALT_33"
        ]
    }))
    .unwrap();

    assert_debug_redacted(
        &account,
        &[
            "DE89CANARYACCTRESIBAN1",
            "CANARY_ACCTRES_OTHER_22",
            "CANARY_ALL_ID_23",
            "CANARY_ALL_ID_24",
            "CANARY_OWNER_NAME_25",
            "CANARY_OWNER_DETAILS_26",
            "CANARY_PSU_STATUS_27",
            "45678.90",
            "CANARY_OWNER_STREET_28",
            "CANARY_OWNER_TOWN_29",
            "CANARY_OWNER_ADDR_LINE_30",
            "CANARY_ACCT_HASH_PRIMARY_31",
            "CANARY_ACCT_HASH_ALT_32",
            "CANARY_ACCT_HASH_ALT_33",
        ],
        &[
            "AccountResource",
            "iban: Some(Iban(****))",
            "identification: \"****\"",
            "all_account_ids_count: 2",
            "name: Some(\"****\")",
            "details: Some(\"****\")",
            "has_credit_limit: true",
            "identification_hash: IdentificationHash(****)",
            "identification_hashes_count: 2",
        ],
    );
}

#[test]
fn models_aspsp_sandbox_user_redacts_credentials() {
    let user: SandboxUser = serde_json::from_value(json!({
        "username": "CANARY_SANDBOX_USER_40",
        "password": "CANARY_SANDBOX_PASS_41",
        "otp": "CANARY_SANDBOX_OTP_42"
    }))
    .unwrap();

    assert_debug_redacted(
        &user,
        &[
            "CANARY_SANDBOX_USER_40",
            "CANARY_SANDBOX_PASS_41",
            "CANARY_SANDBOX_OTP_42",
        ],
        &[
            "SandboxUser",
            "has_username: true",
            "has_password: true",
            "has_otp: true",
        ],
    );

    let empty_user: SandboxUser = serde_json::from_value(json!({})).unwrap();
    assert_debug_redacted(
        &empty_user,
        &["CANARY"],
        &[
            "SandboxUser",
            "has_username: false",
            "has_password: false",
            "has_otp: false",
        ],
    );
}

#[test]
fn models_transaction_exchange_rate_transaction_and_counterparty_view_redact_pii() {
    let fx: ExchangeRate = serde_json::from_value(json!({
        "unit_currency": "USD",
        "exchange_rate": "1.087654",
        "rate_type": "SPOT",
        "contract_identification": "CANARY_FX_CONTRACT_50",
        "instructed_amount": { "amount": "76543.21", "currency": "USD" }
    }))
    .unwrap();

    assert_debug_redacted(
        &fx,
        &["1.087654", "CANARY_FX_CONTRACT_50", "76543.21"],
        &[
            "ExchangeRate",
            "has_exchange_rate: true",
            "rate_type: Some(Spot)",
            "has_contract_identification: true",
            "amount: \"****\"",
        ],
    );

    let empty_fx: ExchangeRate = serde_json::from_value(json!({})).unwrap();
    assert_debug_redacted(
        &empty_fx,
        &["CANARY"],
        &[
            "ExchangeRate",
            "has_exchange_rate: false",
            "has_contract_identification: false",
        ],
    );

    let tx: Transaction = serde_json::from_value(json!({
        "entry_reference": "CANARY_TX_ENTRY_REF_51",
        "transaction_id": "CANARY_TX_HANDLE_52",
        "transaction_amount": { "amount": "54321.98", "currency": "EUR" },
        "credit_debit_indicator": "DBIT",
        "status": "BOOK",
        "booking_date": "2026-12-20",
        "value_date": "2026-12-21",
        "transaction_date": "2026-12-19",
        "balance_after_transaction": { "amount": "987654.32", "currency": "EUR" },
        "reference_number": "CANARY_TX_REF_NUM_53",
        "reference_number_schema": "INTL",
        "debtor": {
            "name": "CANARY_TX_DEBTOR_NAME_54",
            "postal_address": {
                "street_name": "CANARY_TX_DEBTOR_ST_55",
                "address_line": ["CANARY_TX_DEBTOR_LINE_56"]
            },
            "contact_details": {
                "email_address": "canary.debtor@example.test",
                "phone_number": "+49-CANARY-DEBTOR-57"
            }
        },
        "debtor_account": {
            "iban": "DE44CANARYDEBTORIBAN01",
            "other": { "identification": "CANARY_TX_DEBTOR_BBAN_58" }
        },
        "debtor_account_additional_identification": [
            { "identification": "CANARY_TX_DEBTOR_ADD_59" }
        ],
        "creditor": {
            "name": "CANARY_TX_CREDITOR_NAME_60",
            "postal_address": {
                "street_name": "CANARY_TX_CREDITOR_ST_61",
                "address_line": ["CANARY_TX_CREDITOR_LINE_62"]
            },
            "contact_details": {
                "email_address": "canary.creditor@example.test",
                "phone_number": "+49-CANARY-CREDITOR-63"
            }
        },
        "creditor_account": {
            "iban": "FR76CANARYCREDITORIB01",
            "other": { "identification": "CANARY_TX_CREDITOR_BBAN_64" }
        },
        "creditor_agent": {
            "bic_fi": "BNPAFRPPXXX",
            "name": "Counterparty Bank SA"
        },
        "creditor_account_additional_identification": [
            { "identification": "CANARY_TX_CREDITOR_ADD_65" },
            { "identification": "CANARY_TX_CREDITOR_ADD_66" }
        ],
        "remittance_information": [
            "CANARY_TX_REMITTANCE_67",
            "CANARY_TX_REMITTANCE_68"
        ],
        "note": "CANARY_TX_NOTE_69",
        "exchange_rate": {
            "unit_currency": "USD",
            "exchange_rate": "1.192837",
            "rate_type": "AGRD",
            "contract_identification": "CANARY_TX_FX_CONTRACT_70",
            "instructed_amount": { "amount": "64890.12", "currency": "USD" }
        }
    }))
    .unwrap();

    let tx_canaries = [
        "CANARY_TX_ENTRY_REF_51",
        "CANARY_TX_HANDLE_52",
        "54321.98",
        "987654.32",
        "CANARY_TX_REF_NUM_53",
        "CANARY_TX_DEBTOR_NAME_54",
        "CANARY_TX_DEBTOR_ST_55",
        "CANARY_TX_DEBTOR_LINE_56",
        "canary.debtor@example.test",
        "+49-CANARY-DEBTOR-57",
        "DE44CANARYDEBTORIBAN01",
        "CANARY_TX_DEBTOR_BBAN_58",
        "CANARY_TX_DEBTOR_ADD_59",
        "CANARY_TX_CREDITOR_NAME_60",
        "CANARY_TX_CREDITOR_ST_61",
        "CANARY_TX_CREDITOR_LINE_62",
        "canary.creditor@example.test",
        "+49-CANARY-CREDITOR-63",
        "FR76CANARYCREDITORIB01",
        "CANARY_TX_CREDITOR_BBAN_64",
        "CANARY_TX_CREDITOR_ADD_65",
        "CANARY_TX_CREDITOR_ADD_66",
        "CANARY_TX_REMITTANCE_67",
        "CANARY_TX_REMITTANCE_68",
        "CANARY_TX_NOTE_69",
        "1.192837",
        "CANARY_TX_FX_CONTRACT_70",
        "64890.12",
    ];

    assert_debug_redacted(
        &tx,
        &tx_canaries,
        &[
            "Transaction",
            "has_entry_reference: true",
            "has_transaction_id: true",
            "remittance_count: 2",
            "has_note: true",
        ],
    );

    let tx_without_note: Transaction = serde_json::from_value(json!({
        "transaction_amount": { "amount": "11223.44", "currency": "EUR" },
        "credit_debit_indicator": "CRDT",
        "status": "BOOK"
    }))
    .unwrap();
    assert_debug_redacted(
        &tx_without_note,
        &["11223.44"],
        &[
            "Transaction",
            "has_entry_reference: false",
            "has_transaction_id: false",
            "remittance_count: 0",
            "has_note: false",
        ],
    );

    let counterparty = tx.counterparty().expect("debit transaction has creditor");
    assert_debug_redacted(
        &counterparty,
        &[
            "CANARY_TX_CREDITOR_NAME_60",
            "CANARY_TX_CREDITOR_ST_61",
            "CANARY_TX_CREDITOR_LINE_62",
            "canary.creditor@example.test",
            "+49-CANARY-CREDITOR-63",
            "FR76CANARYCREDITORIB01",
            "CANARY_TX_CREDITOR_BBAN_64",
            "CANARY_TX_CREDITOR_ADD_65",
            "CANARY_TX_CREDITOR_ADD_66",
        ],
        &[
            "CounterpartyView",
            "has_party: true",
            "has_account: true",
            "additional_identification_count: 2",
        ],
    );
}

#[test]
fn models_session_access_start_auth_and_session_responses_redact_secrets_and_pii() {
    let valid_until: Timestamp = "2027-03-27T00:00:00Z".parse().unwrap();

    let access: Access = serde_json::from_value(json!({
        "accounts": [
            { "iban": "DE89CANARYACCESSIBAN01" },
            { "other": { "identification": "CANARY_ACCESS_BBAN_71", "scheme_name": "BBAN" } }
        ],
        "balances": true,
        "transactions": true,
        "transactions_extended_history": false,
        "valid_until": "2027-03-27T00:00:00Z"
    }))
    .unwrap();

    assert_debug_redacted(
        &access,
        &["DE89CANARYACCESSIBAN01", "CANARY_ACCESS_BBAN_71"],
        &["Access", "accounts_count: 2", "balances: Some(true)"],
    );

    let aspsp = AspspRef::new("Dummy Bank AG", CountryCode::new("DE").unwrap()).unwrap();
    let credentials = BTreeMap::from([(
        "CANARY_CRED_FIELD_72".to_owned(),
        "CANARY_CRED_SECRET_73".to_owned(),
    )]);

    let builder = StartAuthRequest::builder(
        aspsp.clone(),
        "https://app.example.test/oauth/callback?token=CANARY_REDIRECT_TOKEN_74#frag=CANARY_REDIRECT_FRAG_75",
        valid_until,
    )
    .state("CANARY_AUTH_STATE_76")
    .psu_type(PsuType::Personal)
    .balances(true)
    .transactions(true)
    .accounts(vec![AccountIdentification::from_iban(
        Iban::new("DE89CANARYREQACCIBAN01").unwrap(),
    )])
    .auth_method("redirect_sca")
    .credentials(credentials)
    .credentials_autosubmit(false)
    .language("de")
    .psu_id("CANARY_PSU_ID_77");

    let start_auth_canaries = [
        "CANARY_CRED_FIELD_72",
        "CANARY_CRED_SECRET_73",
        "CANARY_REDIRECT_TOKEN_74",
        "CANARY_REDIRECT_FRAG_75",
        "CANARY_AUTH_STATE_76",
        "DE89CANARYREQACCIBAN01",
        "CANARY_PSU_ID_77",
    ];

    assert_debug_redacted(
        &builder,
        &start_auth_canaries,
        &[
            "StartAuthRequestBuilder",
            "redirect_url: \"https://app.example.test/oauth/callback\"",
            "accounts_count: 1",
            "has_credentials: true",
        ],
    );

    let request = builder.build().unwrap();
    assert_debug_redacted(
        &request,
        &start_auth_canaries,
        &[
            "StartAuthRequest",
            "state: \"****\"",
            "redirect_url: \"https://app.example.test/oauth/callback\"",
            "accounts_count: 1",
            "has_credentials: true",
            "has_psu_id: true",
        ],
    );

    // Invalid redirect URL on builder must still sanitize without leaking raw input.
    let invalid_url_builder = StartAuthRequest::builder(
        aspsp,
        "not-a-valid-url?secret=CANARY_INVALID_URL_SECRET_78",
        valid_until,
    );
    assert_debug_redacted(
        &invalid_url_builder,
        &["CANARY_INVALID_URL_SECRET_78"],
        &["StartAuthRequestBuilder", "redirect_url: \"<invalid-url>\""],
    );

    let start_resp: StartAuthResponse = serde_json::from_value(json!({
        "url": "https://tilisy.enablebanking.com/auth/flow?secret=CANARY_START_RESP_SECRET_79&state=CANARY_START_RESP_STATE_80#frag=CANARY_START_RESP_FRAG_81",
        "authorization_id": "auth-0001",
        "psu_id_hash": "CANARY_START_RESP_PSU_HASH_82"
    }))
    .unwrap();

    assert_debug_redacted(
        &start_resp,
        &[
            "CANARY_START_RESP_SECRET_79",
            "CANARY_START_RESP_STATE_80",
            "CANARY_START_RESP_FRAG_81",
            "CANARY_START_RESP_PSU_HASH_82",
        ],
        &[
            "StartAuthResponse",
            "url: \"https://tilisy.enablebanking.com/auth/flow\"",
            "psu_id_hash: Some(\"****\")",
        ],
    );

    let authorize_resp: AuthorizeSessionResponse = serde_json::from_value(json!({
        "session_id": "CANARY_AUTHZ_SESSION_ID_83",
        "accounts": [{
            "uid": "aaaa0001-0000-4000-8000-000000000001",
            "account_id": { "iban": "DE89CANARYAUTHZIBAN001" },
            "name": "CANARY_AUTHZ_OWNER_84",
            "details": "CANARY_AUTHZ_DETAILS_85",
            "currency": "EUR",
            "credit_limit": { "amount": "12345.67", "currency": "EUR" },
            "postal_address": { "street_name": "CANARY_AUTHZ_STREET_86" },
            "identification_hash": "CANARY_AUTHZ_ACCT_HASH_87",
            "identification_hashes": ["CANARY_AUTHZ_ACCT_HASH_88"]
        }],
        "aspsp": { "name": "Dummy Bank AG", "country": "DE" },
        "psu_type": "personal",
        "access": {
            "accounts": [{ "iban": "DE89CANARYAUTHZACCIB01" }],
            "balances": true,
            "transactions": true,
            "valid_until": "2027-03-27T00:00:00Z"
        },
        "psu_id_hash": "CANARY_AUTHZ_PSU_HASH_89"
    }))
    .unwrap();

    assert_debug_redacted(
        &authorize_resp,
        &[
            "CANARY_AUTHZ_SESSION_ID_83",
            "DE89CANARYAUTHZIBAN001",
            "CANARY_AUTHZ_OWNER_84",
            "CANARY_AUTHZ_DETAILS_85",
            "12345.67",
            "CANARY_AUTHZ_STREET_86",
            "CANARY_AUTHZ_ACCT_HASH_87",
            "CANARY_AUTHZ_ACCT_HASH_88",
            "DE89CANARYAUTHZACCIB01",
            "CANARY_AUTHZ_PSU_HASH_89",
        ],
        &[
            "AuthorizeSessionResponse",
            "session_id: SessionId(****)",
            "iban: Some(Iban(****))",
            "name: Some(\"****\")",
            "identification_hash: IdentificationHash(****)",
            "accounts_count: 1",
            "psu_id_hash: Some(\"****\")",
        ],
    );

    let get_session_resp: GetSessionResponse = serde_json::from_value(json!({
        "status": "AUTHORIZED",
        "accounts": ["aaaa0001-0000-4000-8000-000000000001"],
        "accounts_data": [{
            "uid": "aaaa0001-0000-4000-8000-000000000001",
            "identification_hash": "CANARY_GET_SESS_HASH_90",
            "identification_hashes": ["CANARY_GET_SESS_HASH_91", "CANARY_GET_SESS_HASH_92"]
        }],
        "aspsp": { "name": "Dummy Bank AG", "country": "DE" },
        "psu_type": "personal",
        "access": {
            "accounts": [{ "iban": "DE89CANARYGETSESSIB001" }],
            "balances": true,
            "transactions": true,
            "valid_until": "2027-03-27T00:00:00Z"
        },
        "created": "2026-12-27T10:00:00Z",
        "authorized": "2026-12-27T10:01:00Z",
        "psu_id_hash": "CANARY_GET_SESS_PSU_HASH_93"
    }))
    .unwrap();

    assert_debug_redacted(
        &get_session_resp,
        &[
            "CANARY_GET_SESS_HASH_90",
            "CANARY_GET_SESS_HASH_91",
            "CANARY_GET_SESS_HASH_92",
            "DE89CANARYGETSESSIB001",
            "CANARY_GET_SESS_PSU_HASH_93",
        ],
        &[
            "GetSessionResponse",
            "IdentificationHash(****)",
            "accounts_count: 1",
            "psu_id_hash: Some(\"****\")",
        ],
    );
}

#[test]
fn transport_http_request_and_response_redact_query_auth_headers_and_body() {
    let req_body =
        br#"{"code":"CANARY_HTTP_REQ_BODY_CODE_100","iban":"DE89CANARYREQBODYIB001"}"#.to_vec();
    let req_body_len = req_body.len();
    let request = HttpRequest {
        method: HttpMethod::Post,
        url: "https://api.enablebanking.com:8443/sessions?code=CANARY_HTTP_QUERY_CODE_101&token=CANARY_HTTP_QUERY_TOKEN_102#frag=CANARY_HTTP_FRAG_103".to_owned(),
        authorization: Some(BearerToken::new("CANARY_HTTP_BEARER_JWT_104").unwrap()),
        headers: vec![
            (PSU_IP_ADDRESS.to_owned(), "203.0.113.105".to_owned()),
            (
                "X-Custom-Secret".to_owned(),
                "CANARY_HTTP_REQ_HEADER_106".to_owned(),
            ),
        ],
        body: Some(req_body),
    };

    let req_body_marker = format!("body_len: {req_body_len}");
    assert_debug_redacted(
        &request,
        &[
            "CANARY_HTTP_REQ_BODY_CODE_100",
            "DE89CANARYREQBODYIB001",
            "CANARY_HTTP_QUERY_CODE_101",
            "CANARY_HTTP_QUERY_TOKEN_102",
            "CANARY_HTTP_FRAG_103",
            "CANARY_HTTP_BEARER_JWT_104",
            "203.0.113.105",
            "CANARY_HTTP_REQ_HEADER_106",
        ],
        &[
            "HttpRequest",
            "method: Post",
            "url: \"https://api.enablebanking.com:8443/sessions\"",
            "has_authorization: true",
            "header_count: 2",
            &req_body_marker,
        ],
    );

    let malformed_request = HttpRequest {
        method: HttpMethod::Get,
        url: "not a url?code=CANARY_MALFORMED_URL_107".to_owned(),
        authorization: None,
        headers: Vec::new(),
        body: None,
    };
    assert_debug_redacted(
        &malformed_request,
        &["CANARY_MALFORMED_URL_107"],
        &[
            "HttpRequest",
            "url: \"<invalid-url>\"",
            "has_authorization: false",
            "header_count: 0",
            "body_len: 0",
        ],
    );

    let no_host_request = HttpRequest {
        method: HttpMethod::Get,
        url: "data:text/plain,abc?secret=CANARY_NO_HOST_QUERY_111".to_owned(),
        authorization: None,
        headers: Vec::new(),
        body: None,
    };
    assert_debug_redacted(
        &no_host_request,
        &["CANARY_NO_HOST_QUERY_111"],
        &[
            "HttpRequest",
            "url: \"data://<no-host>text/plain,abc\"",
            "has_authorization: false",
            "header_count: 0",
            "body_len: 0",
        ],
    );

    let plain_no_host_request = HttpRequest {
        method: HttpMethod::Get,
        url: "data:text/plain,abc".to_owned(),
        authorization: None,
        headers: Vec::new(),
        body: None,
    };
    assert_debug_redacted(
        &plain_no_host_request,
        &[],
        &[
            "HttpRequest",
            "url: \"data://<no-host>text/plain,abc\"",
            "has_authorization: false",
            "header_count: 0",
            "body_len: 0",
        ],
    );

    let resp_body =
        br#"{"iban":"DE89CANARYRESPBODYIB01","name":"CANARY_HTTP_RESP_NAME_108"}"#.to_vec();
    let resp_body_len = resp_body.len();
    let response = HttpResponse {
        status: 200,
        headers: vec![
            (
                "Set-Cookie".to_owned(),
                "session=CANARY_HTTP_RESP_COOKIE_109".to_owned(),
            ),
            (
                "X-Psu-Trace".to_owned(),
                "CANARY_HTTP_RESP_HEADER_110".to_owned(),
            ),
        ],
        body: resp_body,
    };

    let resp_body_marker = format!("body_len: {resp_body_len}");
    assert_debug_redacted(
        &response,
        &[
            "DE89CANARYRESPBODYIB01",
            "CANARY_HTTP_RESP_NAME_108",
            "CANARY_HTTP_RESP_COOKIE_109",
            "CANARY_HTTP_RESP_HEADER_110",
        ],
        &[
            "HttpResponse",
            "status: 200",
            "header_count: 2",
            &resp_body_marker,
        ],
    );
}

#[test]
fn client_and_client_builder_redact_token_provider_and_transport_internals() {
    #[derive(Debug)]
    struct CanaryTokenProvider {
        secret_token: String,
    }

    impl TokenProvider for CanaryTokenProvider {
        fn bearer_token<'a>(
            &'a self,
        ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
            let token = self.secret_token.clone();
            Box::pin(async move {
                BearerToken::new(token).map_err(|e| AuthTokenError::Provider(e.to_string()))
            })
        }
    }

    #[derive(Debug)]
    struct CanaryTransport {
        _secret_endpoint_key: String,
    }

    impl Transport for CanaryTransport {
        fn send<'a>(
            &'a self,
            _request: HttpRequest,
        ) -> BoxFuture<'a, std::result::Result<HttpResponse, TransportError>> {
            Box::pin(async move {
                Err(TransportError::new(
                    TransportErrorKind::Other,
                    "unused test transport",
                ))
            })
        }
    }

    let provider = Arc::new(CanaryTokenProvider {
        secret_token: "CANARY_CLIENT_PROVIDER_SECRET_120".to_owned(),
    });
    let transport = Arc::new(CanaryTransport {
        _secret_endpoint_key: "CANARY_CLIENT_TRANSPORT_SECRET_121".to_owned(),
    });

    let builder = Client::builder(provider)
        .transport(transport)
        .base_url("https://api.enablebanking.com");

    assert_debug_redacted(
        &builder,
        &[
            "CANARY_CLIENT_PROVIDER_SECRET_120",
            "CANARY_CLIENT_TRANSPORT_SECRET_121",
        ],
        &[
            "ClientBuilder",
            "base_url: \"https://api.enablebanking.com\"",
            "has_custom_transport: true",
            "allow_insecure_redirect_urls: false",
        ],
    );

    let client = builder.build().unwrap();
    assert_debug_redacted(
        &client,
        &[
            "CANARY_CLIENT_PROVIDER_SECRET_120",
            "CANARY_CLIENT_TRANSPORT_SECRET_121",
        ],
        &["Client", "base_url: \"https://api.enablebanking.com/\""],
    );
}

#[test]
fn psu_headers_debug_emits_present_names_only_and_redacts_all_values() {
    let psu = PsuHeaders::new()
        .ip_address("203.0.113.199")
        .unwrap()
        .user_agent("CANARY_PSU_UA_BROWSER_130/9.0")
        .unwrap()
        .referer("https://portal.example.test/CANARY_PSU_REFERER_131?secret=CANARY_PSU_REF_Q_132")
        .unwrap()
        .accept("application/CANARY_PSU_ACCEPT_133")
        .unwrap()
        .accept_charset("CANARY_PSU_CHARSET_134")
        .unwrap()
        .accept_encoding("CANARY_PSU_ENCODING_135")
        .unwrap()
        .accept_language("CANARY_PSU_LANG_136")
        .unwrap()
        .geo_location_raw("48.137154,11.576124")
        .unwrap();

    assert_debug_redacted(
        &psu,
        &[
            "203.0.113.199",
            "CANARY_PSU_UA_BROWSER_130",
            "CANARY_PSU_REFERER_131",
            "CANARY_PSU_REF_Q_132",
            "CANARY_PSU_ACCEPT_133",
            "CANARY_PSU_CHARSET_134",
            "CANARY_PSU_ENCODING_135",
            "CANARY_PSU_LANG_136",
            "48.137154",
            "11.576124",
        ],
        &[
            "PsuHeaders",
            "present:",
            PSU_IP_ADDRESS,
            PSU_USER_AGENT,
            PSU_REFERER,
            PSU_ACCEPT,
            PSU_ACCEPT_CHARSET,
            PSU_ACCEPT_ENCODING,
            PSU_ACCEPT_LANGUAGE,
            PSU_GEO_LOCATION,
        ],
    );
}

#[cfg(feature = "local-jwt")]
mod local_jwt_redaction {
    use std::sync::OnceLock;
    use std::time::Duration;

    use rs_enablebanking::{
        ApplicationId, LocalRsaTokenProvider, LocalRsaTokenProviderBuilder, TokenProvider,
    };
    use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::{Generate, PrivateKey};

    use super::assert_debug_redacted;

    struct GeneratedKeyPems {
        pkcs8_pem: String,
        pkcs1_pem: String,
    }

    fn generated_pems() -> &'static GeneratedKeyPems {
        static PEMS: OnceLock<GeneratedKeyPems> = OnceLock::new();
        PEMS.get_or_init(|| {
            let key = PrivateKey::generate();
            let pkcs8_pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .expect("PKCS#8 PEM encode")
                .to_string();
            let pkcs1_pem = key
                .to_pkcs1_pem(LineEnding::LF)
                .expect("PKCS#1 PEM encode")
                .to_string();
            GeneratedKeyPems {
                pkcs8_pem,
                pkcs1_pem,
            }
        })
    }

    fn pem_material_canaries(pem: &str) -> Vec<&str> {
        let mut canaries = vec![
            "BEGIN PRIVATE KEY",
            "END PRIVATE KEY",
            "BEGIN RSA PRIVATE KEY",
            "END RSA PRIVATE KEY",
        ];
        for line in pem.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with("-----") && trimmed.len() >= 16 {
                canaries.push(trimmed);
            }
        }
        assert!(
            canaries.len() > 8,
            "expected multiple base64 key lines from generated RSA PEM"
        );
        canaries
    }

    #[tokio::test]
    async fn local_rsa_token_provider_and_builder_redact_private_key_and_cached_jwt() {
        let pems = generated_pems();
        let app_id = ApplicationId::new("11111111-2222-4333-8444-555555555555").unwrap();

        for pem in [&pems.pkcs8_pem, &pems.pkcs1_pem] {
            let key_canaries = pem_material_canaries(pem);

            let builder = LocalRsaTokenProviderBuilder::from_pem_str(app_id.clone(), pem)
                .unwrap()
                .ttl(Duration::from_secs(1800))
                .renewal_margin(Duration::from_secs(120));

            assert_debug_redacted(
                &builder,
                &key_canaries,
                &[
                    "LocalRsaTokenProviderBuilder",
                    app_id.as_str(),
                    "ttl_secs: 1800",
                    "key: \"****\"",
                ],
            );

            let provider: LocalRsaTokenProvider = builder.build().unwrap();
            assert_debug_redacted(
                &provider,
                &key_canaries,
                &[
                    "LocalRsaTokenProvider",
                    app_id.as_str(),
                    "ttl_secs: 1800",
                    "key: \"****\"",
                ],
            );

            // Issue and cache a signed JWT, then verify neither key material nor the
            // cached JWT (or any of its segments) leaks in Debug output.
            let token = provider.bearer_token().await.unwrap();
            let raw_jwt = token.expose();
            let jwt_parts: Vec<&str> = raw_jwt.split('.').collect();
            assert_eq!(jwt_parts.len(), 3);

            let mut all_canaries = key_canaries;
            all_canaries.push(raw_jwt);
            all_canaries.extend(jwt_parts);

            assert_debug_redacted(
                &provider,
                &all_canaries,
                &[
                    "LocalRsaTokenProvider",
                    app_id.as_str(),
                    "ttl_secs: 1800",
                    "key: \"****\"",
                ],
            );
        }
    }
}
