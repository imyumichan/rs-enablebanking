//! Unit tests for core validated newtypes, resilient wire serde helpers, `Unknown(String)`
//! enum preservation, outbound zero-null JSON serialization, and verbatim Enable Banking
//! payload examples.

use std::str::FromStr;

use jiff::Timestamp;
use jiff::civil::Date;
use rs_enablebanking::{
    AccountResource, AccountUid, AddressType, ApplicationId, ApplicationInfo, AspspData, AspspRef,
    AuthenticationApproach, BalanceResource, BalanceStatus, CashAccountType, CountryCode,
    CreditDebitIndicator, Currency, DateRange, EntryReference, Environment, GetSessionResponse,
    HalBalances, HalTransactions, Iban, IdentificationHash, PsuType, RateType,
    ReferenceNumberScheme, SchemeName, Service, SessionStatus, StartAuthRequest, Transaction,
    TransactionHandle, TransactionStatus, TransactionsFetchStrategy, Usage, describe_payload_shape,
};
use rust_decimal::Decimal;
use serde_json::{Value, json};

#[test]
fn validated_newtypes_normalize_and_reject_bad_inputs() {
    let app_id = ApplicationId::new("  CF589BE3-3755-465B-A8DF-A90A16A31403 \n").unwrap();
    assert_eq!(app_id.as_str(), "cf589be3-3755-465b-a8df-a90a16a31403");
    assert!(ApplicationId::new("not-a-uuid").is_err());
    assert!(ApplicationId::new("cf589be33755465ba8dfa90a16a31403").is_err());

    let uid = AccountUid::new("AAAA0001-0000-4000-8000-000000000001").unwrap();
    assert_eq!(uid.as_str(), "aaaa0001-0000-4000-8000-000000000001");
    assert!(AccountUid::new("hash-not-a-uuid").is_err());

    let hash = IdentificationHash::new("  stable-hash-123  ").unwrap();
    assert_eq!(hash.as_str(), "stable-hash-123");
    assert!(IdentificationHash::new("   ").is_err());
    assert!(IdentificationHash::new("bad\nline").is_err());

    let cur_xxx = Currency::new(" xxx ").unwrap();
    assert_eq!(cur_xxx.as_str(), "XXX");
    assert!(cur_xxx.is_unknown_or_multi());
    assert!(!Currency::new("eur").unwrap().is_unknown_or_multi());
    assert!(Currency::new("EU").is_err());
    assert!(Currency::new("123").is_err());

    let country = CountryCode::new(" de ").unwrap();
    assert_eq!(country.as_str(), "DE");
    assert!(CountryCode::new("DEU").is_err());

    let iban = Iban::new(" xx00 0000 0000 0000 0001 ").unwrap();
    assert_eq!(iban.as_str(), "XX000000000000000001");
    assert!(Iban::new("SHORT123").is_err());
    assert!(Iban::new("12AA0000000000000001").is_err());

    let from = Date::constant(2026, 12, 1);
    let to = Date::constant(2026, 12, 27);
    let range = DateRange::between(from, to).unwrap();
    assert_eq!(range.from_date(), Some(from));
    assert_eq!(range.to_date(), Some(to));
    assert!(DateRange::between(to, from).is_err());
    assert_eq!(DateRange::All.from_date(), None);
    assert_eq!(DateRange::All.to_date(), None);
    assert_eq!(DateRange::From(from).to_date(), None);

    assert!(EntryReference::new("").is_err());
    assert!(TransactionHandle::new("\t").is_err());
}

#[test]
fn wire_enums_roundtrip_unknown_values_and_drbt_alias() {
    assert_eq!(
        serde_json::from_str::<CreditDebitIndicator>(r#""DBIT""#).unwrap(),
        CreditDebitIndicator::Debit
    );
    assert_eq!(
        serde_json::from_str::<CreditDebitIndicator>(r#""DRBT""#).unwrap(),
        CreditDebitIndicator::Debit
    );
    assert_eq!(
        serde_json::to_string(&CreditDebitIndicator::Debit).unwrap(),
        r#""DBIT""#
    );

    let unknown_cd = serde_json::from_str::<CreditDebitIndicator>(r#""FUTR""#).unwrap();
    assert_eq!(unknown_cd, CreditDebitIndicator::Unknown("FUTR".into()));
    assert_eq!(serde_json::to_string(&unknown_cd).unwrap(), r#""FUTR""#);

    let unknown_bal = serde_json::from_str::<BalanceStatus>(r#""NEW_BAL""#).unwrap();
    assert_eq!(unknown_bal, BalanceStatus::Unknown("NEW_BAL".into()));
    assert_eq!(serde_json::to_string(&unknown_bal).unwrap(), r#""NEW_BAL""#);

    assert_eq!(
        Environment::from_str("STAGING").unwrap(),
        Environment::Unknown("STAGING".into())
    );
    assert_eq!(
        Service::from_str("FUTURE").unwrap(),
        Service::Unknown("FUTURE".into())
    );
    assert_eq!(
        PsuType::from_str("corporate").unwrap(),
        PsuType::Unknown("corporate".into())
    );
    assert_eq!(
        AuthenticationApproach::from_str("BIOMETRIC").unwrap(),
        AuthenticationApproach::Unknown("BIOMETRIC".into())
    );
    assert_eq!(
        SessionStatus::from_str("PENDING_REVIEW").unwrap(),
        SessionStatus::Unknown("PENDING_REVIEW".into())
    );
    assert_eq!(
        SchemeName::from_str("CUSTOM").unwrap(),
        SchemeName::Unknown("CUSTOM".into())
    );
    assert_eq!(
        CashAccountType::from_str("MORT").unwrap(),
        CashAccountType::Unknown("MORT".into())
    );
    assert_eq!(
        Usage::from_str("GOVT").unwrap(),
        Usage::Unknown("GOVT".into())
    );
    assert_eq!(
        TransactionStatus::from_str("FUTR").unwrap(),
        TransactionStatus::Unknown("FUTR".into())
    );
    assert_eq!(
        TransactionsFetchStrategy::from_str("custom").unwrap(),
        TransactionsFetchStrategy::Unknown("custom".into())
    );
    assert_eq!(
        RateType::from_str("FIXD").unwrap(),
        RateType::Unknown("FIXD".into())
    );
    assert_eq!(
        ReferenceNumberScheme::from_str("XXRF").unwrap(),
        ReferenceNumberScheme::Unknown("XXRF".into())
    );
    assert_eq!(
        AddressType::from_str("BIZZ").unwrap(),
        AddressType::Business
    );
    assert_eq!(
        AddressType::from_str("OTHER_ADDR").unwrap(),
        AddressType::Unknown("OTHER_ADDR".into())
    );
}

#[test]
fn resilient_wire_decoding_handles_all_official_schema_discrepancies() {
    // Q1, Q5, Q6, Q11: null optionals, extra additive fields, integer member_id,
    // single-object additional identification, datetime-prefixed booking date,
    // empty entry_reference / transaction_id, numeric exchange_rate.
    let tx_json = json!({
        "entry_reference": "",
        "transaction_id": "   ",
        "transaction_amount": { "amount": "-70.000000", "currency": "EUR" },
        "credit_debit_indicator": "DRBT",
        "status": "BOOK",
        "booking_date": "1970-01-01T05:00:00Z",
        "value_date": "2026-12-20",
        "transaction_date": "",
        "debtor_account_additional_identification": {
            "identification": "0000001234",
            "scheme_name": "BBAN"
        },
        "creditor_account_additional_identification": null,
        "creditor_agent": {
            "bic_fi": "DUMMYDEFFXXX",
            "clearing_system_member_id": {
                "clearing_system_id": "DEBLZ",
                "member_id": 20368
            }
        },
        "exchange_rate": {
            "unit_currency": "USD",
            "exchange_rate": 1.085,
            "rate_type": "SPOT"
        },
        "remittance_information": null,
        "future_additive_property": { "nested": true }
    });

    let tx: Transaction = serde_json::from_value(tx_json).unwrap();
    assert!(tx.entry_reference.is_none());
    assert!(tx.transaction_id.is_none());
    assert_eq!(tx.credit_debit_indicator, CreditDebitIndicator::Debit);
    assert_eq!(tx.booking_date, Some(Date::constant(1970, 1, 1)));
    assert_eq!(tx.value_date, Some(Date::constant(2026, 12, 20)));
    assert!(tx.transaction_date.is_none());
    assert_eq!(tx.debtor_account_additional_identification.len(), 1);
    assert_eq!(
        tx.debtor_account_additional_identification[0].identification,
        "0000001234"
    );
    assert!(tx.creditor_account_additional_identification.is_empty());
    assert_eq!(
        tx.creditor_agent
            .as_ref()
            .and_then(|a| a.clearing_system_member_id.as_ref())
            .and_then(|m| m.member_id.as_deref()),
        Some("20368")
    );
    assert_eq!(
        tx.exchange_rate.as_ref().and_then(|fx| fx.exchange_rate),
        Some(Decimal::from_str("1.085").unwrap())
    );
    assert!(tx.remittance_information.is_empty());

    // HalTransactions with null transactions list and empty continuation_key
    let hal_tx: HalTransactions =
        serde_json::from_value(json!({ "transactions": null, "continuation_key": "" })).unwrap();
    assert!(hal_tx.transactions.is_empty());
    assert!(hal_tx.continuation_key.is_none());

    // HalBalances with null balances list
    let hal_bal: HalBalances = serde_json::from_value(json!({ "balances": null })).unwrap();
    assert!(hal_bal.balances.is_empty());

    // GetSessionResponse omitting psu_id_hash (matches official Enable Banking example)
    let session_json = json!({
        "status": "AUTHORIZED",
        "accounts": ["aaaa0001-0000-4000-8000-000000000001"],
        "accounts_data": [
            {
                "uid": "aaaa0001-0000-4000-8000-000000000001",
                "identification_hash": "hash-1",
                "identification_hashes": null
            }
        ],
        "aspsp": { "name": "Dummy Bank", "country": "DE" },
        "psu_type": "personal",
        "access": {
            "valid_until": "2027-03-27T00:00:00Z",
            "balances": true,
            "transactions": true
        },
        "created": "2026-12-27T00:00:00Z",
        "authorized": "2026-12-27T00:01:00Z"
    });
    let session: GetSessionResponse = serde_json::from_value(session_json).unwrap();
    assert_eq!(session.status, SessionStatus::Authorized);
    assert!(session.psu_id_hash.is_none());
    assert_eq!(session.accounts.len(), 1);
    assert!(session.accounts_data[0].identification_hashes.is_empty());

    // AccountResource with uid: null and XXX currency
    let acct: AccountResource = serde_json::from_value(json!({
        "uid": null,
        "account_id": { "iban": "", "other": null },
        "all_account_ids": null,
        "currency": "XXX",
        "identification_hash": "hash-closed",
        "identification_hashes": null
    }))
    .unwrap();
    assert!(acct.uid.is_none());
    assert!(acct.currency.is_unknown_or_multi());
    assert!(acct.account_id.as_ref().unwrap().iban.is_none());

    // BalanceResource with 3-decimal currency (BHD) and negative value
    let bal: BalanceResource = serde_json::from_value(json!({
        "balance_amount": { "amount": "-12.345", "currency": "BHD" },
        "balance_type": "ITAV",
        "reference_date": "2026-12-27T12:00:00Z"
    }))
    .unwrap();
    assert_eq!(
        bal.balance_amount.amount,
        Decimal::from_str("-12.345").unwrap()
    );
    assert_eq!(bal.reference_date, Some(Date::constant(2026, 12, 27)));
}

#[test]
fn get_session_response_session_account_uid_nullability_and_serialization() {
    let valid_uid_canon = "aaaa0001-0000-4000-8000-000000000001";
    let session_json = json!({
        "status": "AUTHORIZED",
        "accounts": [valid_uid_canon],
        "accounts_data": [
            {
                "uid": "AAAA0001-0000-4000-8000-000000000001",
                "identification_hash": "hash-valid",
                "identification_hashes": ["hash-valid-alt"]
            },
            {
                "uid": null,
                "identification_hash": "hash-null-uid",
                "identification_hashes": []
            },
            {
                "uid": "",
                "identification_hash": "hash-empty-uid",
                "identification_hashes": []
            },
            {
                "uid": "  ",
                "identification_hash": "hash-whitespace-uid",
                "identification_hashes": []
            },
            {
                "identification_hash": "hash-omitted-uid",
                "identification_hashes": []
            }
        ],
        "aspsp": { "name": "Dummy Bank", "country": "DE" },
        "psu_type": "personal",
        "access": {
            "valid_until": "2027-03-27T00:00:00Z",
            "balances": true,
            "transactions": true
        },
        "created": "2026-12-27T00:00:00Z",
        "authorized": "2026-12-27T00:01:00Z"
    });

    let session: GetSessionResponse = serde_json::from_value(session_json).unwrap();
    assert_eq!(
        session.accounts,
        vec![AccountUid::new(valid_uid_canon).unwrap()]
    );
    assert_eq!(session.accounts_data.len(), 5);
    assert_eq!(
        session.accounts_data[0].uid,
        Some(AccountUid::new(valid_uid_canon).unwrap())
    );
    for (idx, expected_hash) in [
        (1usize, "hash-null-uid"),
        (2, "hash-empty-uid"),
        (3, "hash-whitespace-uid"),
        (4, "hash-omitted-uid"),
    ] {
        assert!(
            session.accounts_data[idx].uid.is_none(),
            "accounts_data[{idx}] ({expected_hash}) should deserialize uid as None"
        );
        assert_eq!(
            session.accounts_data[idx].identification_hash.as_str(),
            expected_hash
        );
    }

    // Re-serialization preserves `"uid"` for Some(...) and omits `"uid"` completely for None.
    let reserialized: Value = serde_json::to_value(&session).unwrap();
    let wire_entries = reserialized["accounts_data"].as_array().unwrap();
    assert_eq!(wire_entries.len(), 5);
    assert_eq!(wire_entries[0]["uid"], json!(valid_uid_canon));
    for (idx, entry) in wire_entries.iter().enumerate().skip(1) {
        assert!(
            entry.get("uid").is_none(),
            "accounts_data[{idx}] with uid=None must omit \"uid\" key on serialization, got {entry}"
        );
    }
}

#[test]
fn outbound_start_auth_request_omits_all_null_fields() {
    let valid_until: Timestamp = "2027-03-27T00:00:00Z".parse().unwrap();
    let req = StartAuthRequest::builder(
        AspspRef::new("Dummy Bank AG", CountryCode::new("DE").unwrap()).unwrap(),
        "https://app.example.test/callback",
        valid_until,
    )
    .psu_type(PsuType::Personal)
    .balances(true)
    .transactions(true)
    .build()
    .unwrap();

    let serialized: Value = serde_json::to_value(&req).unwrap();
    assert!(!has_any_null(&serialized), "found null in {serialized}");
    assert!(serialized.get("credentials").is_none());
    assert!(serialized.get("auth_method").is_none());
    assert!(serialized.get("language").is_none());
    assert!(serialized.get("psu_id").is_none());
    assert!(serialized.get("access").unwrap().get("accounts").is_none());
}

#[test]
fn application_and_aspsp_models_deserialize_with_null_lists() {
    let app: ApplicationInfo = serde_json::from_value(json!({
        "name": "Dummy App",
        "description": null,
        "kid": "11111111-2222-4333-8444-555555555555",
        "environment": "SANDBOX",
        "redirect_urls": null,
        "active": true,
        "countries": null,
        "services": ["AIS"]
    }))
    .unwrap();
    assert_eq!(app.environment, Environment::Sandbox);
    assert!(app.redirect_urls.is_empty());
    assert!(app.countries.is_empty());

    let aspsp: AspspData = serde_json::from_value(json!({
        "name": "Swan Business",
        "country": "FR",
        "psu_types": ["business"],
        "auth_methods": null,
        "maximum_consent_validity": 15552000,
        "beta": null,
        "required_psu_headers": null,
        "extra_future_field": 123
    }))
    .unwrap();
    assert!(aspsp.supports_psu_type(&PsuType::Business));
    assert!(!aspsp.supports_psu_type(&PsuType::Personal));
    assert!(!aspsp.beta);
    assert!(aspsp.required_psu_headers.is_empty());
}

#[test]
fn describe_payload_shape_renders_keys_and_types_with_zero_values() {
    let payload = json!({
        "session_id": "CANARY-SESSION-SECRET",
        "accounts": [
            { "iban": "XX99SECRETIBAN00001", "amount": "9999.99", "uid": null },
            { "iban": "XX99SECRETIBAN00002", "amount": "123.45", "uid": "aaaa0001-0000-4000-8000-000000000001" }
        ]
    });
    let shape = describe_payload_shape(&payload);
    assert!(shape.contains("session_id: str"));
    assert!(shape.contains("iban: str"));
    assert!(shape.contains("uid: null|str"));
    assert!(shape.contains("x 2"));
    assert!(!shape.contains("CANARY-SESSION-SECRET"));
    assert!(!shape.contains("XX99SECRETIBAN"));
    assert!(!shape.contains("9999.99"));
}

fn has_any_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(has_any_null),
        Value::Object(map) => map.values().any(has_any_null),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}
