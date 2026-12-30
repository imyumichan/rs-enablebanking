//! Integration tests for validated value types (`src/types.rs`), PSU headers (`src/psu.rs`),
//! quirk helpers (`src/helpers.rs`), and account/ASPSP model builders
//! (`src/models/account.rs`, `src/models/aspsp.rs`).

#![forbid(unsafe_code)]

use std::str::FromStr;
use std::sync::Arc;

use jiff::civil::Date;
use mockserver::MockServer;
use rs_enablebanking::{
    AccountIdentification, AccountUid, Amount, ApplicationId, AspspRef, AspspsFilter,
    AuthTokenError, AuthorizationId, BankTransactionCode, BearerToken, BoxFuture, Client,
    CountryCode, CreditDebitIndicator, Currency, EntryReference, Error,
    FinancialInstitutionIdentification, GenericIdentification, Iban, IdentificationHash,
    PSU_ACCEPT, PSU_ACCEPT_CHARSET, PSU_ACCEPT_ENCODING, PSU_ACCEPT_LANGUAGE, PSU_GEO_LOCATION,
    PSU_IP_ADDRESS, PSU_REFERER, PSU_USER_AGENT, PartyIdentification, PostalAddress, PsuHeaders,
    PsuType, SchemeName, Service, TokenProvider, Transaction, TransactionHandle,
    fingerprint_transactions,
};
use rust_decimal::Decimal;
use serde_json::{Value, json};

struct DummyTokenProvider;

impl TokenProvider for DummyTokenProvider {
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
        Box::pin(async {
            BearerToken::new("dummy-jwt-token").map_err(|e| AuthTokenError::Provider(e.to_string()))
        })
    }
}

fn test_client(server: &MockServer) -> Client {
    Client::builder(Arc::new(DummyTokenProvider))
        .transport(Arc::new(server.clone()))
        .build()
        .unwrap()
}

fn deserialize_tx(payload: Value) -> Transaction {
    serde_json::from_value(payload).unwrap()
}

fn minimal_tx(amount: &str, indicator: &str) -> Transaction {
    deserialize_tx(json!({
        "transaction_amount": { "amount": amount, "currency": "EUR" },
        "credit_debit_indicator": indicator,
        "status": "BOOK"
    }))
}

// ============================================================================
// A. Value Types (`src/types.rs`)
// ============================================================================

#[test]
fn canonical_uuid_rejects_wrong_length_bad_dash_positions_and_non_hex() {
    // Valid canonical UUID with surrounding whitespace and uppercase letters normalizes to lowercase.
    let raw_valid = "  CF589BE3-3755-465B-A8DF-A90A16A31403\t\n";
    let expected = "cf589be3-3755-465b-a8df-a90a16a31403";
    assert_eq!(ApplicationId::new(raw_valid).unwrap().as_str(), expected);
    assert_eq!(AccountUid::new(raw_valid).unwrap().as_str(), expected);

    // Wrong length (empty, 32 undashed, 35 too short, 37 too long).
    for bad_len in [
        "",
        "   ",
        "cf589be33755465ba8dfa90a16a31403",
        "cf589be3-3755-465b-a8df-a90a16a3140",
        "cf589be3-3755-465b-a8df-a90a16a314030",
    ] {
        assert!(
            matches!(ApplicationId::new(bad_len), Err(Error::InvalidConfig(_))),
            "ApplicationId::new should reject wrong-length input {bad_len:?}"
        );
        assert!(
            matches!(AccountUid::new(bad_len), Err(Error::InvalidConfig(_))),
            "AccountUid::new should reject wrong-length input {bad_len:?}"
        );
    }

    // Non-dash character at each required hyphen position (8, 13, 18, 23).
    for dash_pos in [8usize, 13, 18, 23] {
        let mut mutated = expected.as_bytes().to_vec();
        mutated[dash_pos] = b'0';
        let bad = String::from_utf8(mutated).unwrap();
        assert!(
            matches!(ApplicationId::new(&bad), Err(Error::InvalidConfig(_))),
            "ApplicationId::new should reject non-dash at index {dash_pos}: {bad}"
        );
        assert!(
            matches!(AccountUid::new(&bad), Err(Error::InvalidConfig(_))),
            "AccountUid::new should reject non-dash at index {dash_pos}: {bad}"
        );
    }

    // Non-hex characters at hex positions (start, middle, end, or extra hyphen in hex slot).
    for bad_hex in [
        "gf589be3-3755-465b-a8df-a90a16a31403",
        "cf589be3-Z755-465b-a8df-a90a16a31403",
        "cf589be3-3755-465b-a8df-!90a16a31403",
        "cf589be3-3755-465b-a8df-a90a16a3140-",
    ] {
        assert!(
            matches!(ApplicationId::new(bad_hex), Err(Error::InvalidConfig(_))),
            "ApplicationId::new should reject non-hex input {bad_hex:?}"
        );
        assert!(
            matches!(AccountUid::new(bad_hex), Err(Error::InvalidConfig(_))),
            "AccountUid::new should reject non-hex input {bad_hex:?}"
        );
    }

    // AuthorizationId enforces non-empty trimmed text without ASCII control characters.
    for bad_auth_id in ["", "   ", "auth\nid", "auth\tid", "auth\0id", "auth\x7fid"] {
        assert!(
            matches!(
                AuthorizationId::new(bad_auth_id),
                Err(Error::InvalidConfig(_))
            ),
            "AuthorizationId::new should reject {bad_auth_id:?}"
        );
    }
}

#[test]
fn all_public_id_and_code_types_roundtrip_traits_cleanly() {
    // ApplicationId
    let app_raw = "CF589BE3-3755-465B-A8DF-A90A16A31403";
    let app_canon = "cf589be3-3755-465b-a8df-a90a16a31403";
    let app = ApplicationId::new(app_raw).unwrap();
    assert_eq!(app.as_str(), app_canon);
    assert_eq!(app.to_string(), app_canon);
    assert_eq!(app_raw.parse::<ApplicationId>().unwrap(), app);
    assert_eq!(ApplicationId::try_from(app_raw.to_owned()).unwrap(), app);
    assert_eq!(String::from(app.clone()), app_canon);
    assert!(matches!(
        "bad-uuid".parse::<ApplicationId>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        ApplicationId::try_from("bad-uuid".to_owned()),
        Err(Error::InvalidConfig(_))
    ));

    // AuthorizationId
    let auth_raw = "  auth-12345  ";
    let auth_canon = "auth-12345";
    let auth = AuthorizationId::new(auth_raw).unwrap();
    assert_eq!(auth.as_str(), auth_canon);
    assert_eq!(auth.to_string(), auth_canon);
    assert_eq!(auth_raw.parse::<AuthorizationId>().unwrap(), auth);
    assert_eq!(
        AuthorizationId::try_from(auth_raw.to_owned()).unwrap(),
        auth
    );
    assert_eq!(String::from(auth.clone()), auth_canon);
    assert!(matches!(
        "".parse::<AuthorizationId>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        AuthorizationId::try_from("   ".to_owned()),
        Err(Error::InvalidConfig(_))
    ));

    // AccountUid
    let uid_raw = "AAAA0001-0000-4000-8000-000000000001";
    let uid_canon = "aaaa0001-0000-4000-8000-000000000001";
    let uid = AccountUid::new(uid_raw).unwrap();
    assert_eq!(uid.as_str(), uid_canon);
    assert_eq!(uid.to_string(), uid_canon);
    assert_eq!(uid_raw.parse::<AccountUid>().unwrap(), uid);
    assert_eq!(AccountUid::try_from(uid_raw.to_owned()).unwrap(), uid);
    assert_eq!(String::from(uid.clone()), uid_canon);
    assert!(matches!(
        "not-a-uid".parse::<AccountUid>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        AccountUid::try_from("not-a-uid".to_owned()),
        Err(Error::InvalidConfig(_))
    ));

    // IdentificationHash (redacts in Debug; no Display)
    let id_hash_raw = "  id-hash-stable-99  ";
    let id_hash_canon = "id-hash-stable-99";
    let id_hash = IdentificationHash::new(id_hash_raw).unwrap();
    assert_eq!(id_hash.as_str(), id_hash_canon);
    assert_eq!(id_hash_raw.parse::<IdentificationHash>().unwrap(), id_hash);
    assert_eq!(
        IdentificationHash::try_from(id_hash_raw.to_owned()).unwrap(),
        id_hash
    );
    assert_eq!(String::from(id_hash.clone()), id_hash_canon);
    assert_eq!(format!("{id_hash:?}"), "IdentificationHash(****)");
    assert!(matches!(
        "bad\x7fhash".parse::<IdentificationHash>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        IdentificationHash::try_from(String::new()),
        Err(Error::InvalidConfig(_))
    ));

    // EntryReference (redacts in Debug; no Display)
    let entry_raw = "  entry-ref-42  ";
    let entry_canon = "entry-ref-42";
    let entry = EntryReference::new(entry_raw).unwrap();
    assert_eq!(entry.as_str(), entry_canon);
    assert_eq!(entry_raw.parse::<EntryReference>().unwrap(), entry);
    assert_eq!(
        EntryReference::try_from(entry_raw.to_owned()).unwrap(),
        entry
    );
    assert_eq!(String::from(entry.clone()), entry_canon);
    assert_eq!(format!("{entry:?}"), "EntryReference(****)");
    assert!(matches!(
        "bad\nref".parse::<EntryReference>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        EntryReference::try_from("  ".to_owned()),
        Err(Error::InvalidConfig(_))
    ));

    // TransactionHandle (redacts in Debug; no Display)
    let handle_raw = "  tx-handle-7  ";
    let handle_canon = "tx-handle-7";
    let handle = TransactionHandle::new(handle_raw).unwrap();
    assert_eq!(handle.as_str(), handle_canon);
    assert_eq!(handle_raw.parse::<TransactionHandle>().unwrap(), handle);
    assert_eq!(
        TransactionHandle::try_from(handle_raw.to_owned()).unwrap(),
        handle
    );
    assert_eq!(String::from(handle.clone()), handle_canon);
    assert_eq!(format!("{handle:?}"), "TransactionHandle(****)");
    assert!(matches!(
        "bad\x00handle".parse::<TransactionHandle>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        TransactionHandle::try_from(String::new()),
        Err(Error::InvalidConfig(_))
    ));

    // Currency (including Currency::xxx())
    let cur = Currency::new(" eur ").unwrap();
    assert_eq!(cur.as_str(), "EUR");
    assert_eq!(cur.to_string(), "EUR");
    assert!(!cur.is_unknown_or_multi());
    assert_eq!("eur".parse::<Currency>().unwrap(), cur);
    assert_eq!(Currency::try_from("Eur".to_owned()).unwrap(), cur);
    assert_eq!(String::from(cur.clone()), "EUR");

    let xxx = Currency::xxx();
    assert_eq!(xxx.as_str(), Currency::XXX);
    assert_eq!(xxx.to_string(), "XXX");
    assert!(xxx.is_unknown_or_multi());
    assert_eq!("xxx".parse::<Currency>().unwrap(), xxx);
    assert!(matches!(
        "EU".parse::<Currency>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        Currency::try_from("EURO".to_owned()),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(Currency::new("E1R"), Err(Error::InvalidConfig(_))));

    // CountryCode
    let country = CountryCode::new(" fr ").unwrap();
    assert_eq!(country.as_str(), "FR");
    assert_eq!(country.to_string(), "FR");
    assert_eq!("fr".parse::<CountryCode>().unwrap(), country);
    assert_eq!(CountryCode::try_from("Fr".to_owned()).unwrap(), country);
    assert_eq!(String::from(country.clone()), "FR");
    assert!(matches!(
        "F".parse::<CountryCode>(),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        CountryCode::try_from("FRA".to_owned()),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        CountryCode::new("F1"),
        Err(Error::InvalidConfig(_))
    ));

    // Iban (redacts in Debug; no Display)
    let iban_raw = "  de89 3704 0044 0532 0130 00 ";
    let iban_canon = "DE89370400440532013000";
    let iban = Iban::new(iban_raw).unwrap();
    assert_eq!(iban.as_str(), iban_canon);
    assert_eq!(iban_raw.parse::<Iban>().unwrap(), iban);
    assert_eq!(Iban::try_from(iban_raw.to_owned()).unwrap(), iban);
    assert_eq!(String::from(iban.clone()), iban_canon);
    assert_eq!(format!("{iban:?}"), "Iban(****)");

    // Boundary IBAN lengths: 15 (minimum) and 34 (maximum) must succeed.
    let iban_min = Iban::new("NO9386011117947").unwrap();
    assert_eq!(iban_min.as_str().len(), 15);
    let iban_max = Iban::new("DE00123456789012345678901234567890").unwrap();
    assert_eq!(iban_max.as_str().len(), 34);
}

#[test]
fn iban_rejects_out_of_bounds_length_bad_prefix_and_invalid_body_symbols() {
    let invalid_ibans = [
        // 14 chars (< 15 min)
        "DE001234567890",
        // 35 chars (> 34 max)
        "DE001234567890123456789012345678901",
        // Bad country prefix (digits where letters required)
        "1E001234567890123456",
        "D1001234567890123456",
        // Bad check digits (letters where digits required)
        "DEAA1234567890123456",
        "DE0A1234567890123456",
        "DEA01234567890123456",
        // Invalid body symbols (non-alphanumeric)
        "DE001234567890-12345",
        "DE001234567890_12345",
        "DE001234567890!12345",
        "DE001234567890.12345",
    ];

    for raw in invalid_ibans {
        assert!(
            matches!(Iban::new(raw), Err(Error::InvalidConfig(_))),
            "Iban::new should reject {raw:?}"
        );
        assert!(
            matches!(raw.parse::<Iban>(), Err(Error::InvalidConfig(_))),
            "Iban::from_str should reject {raw:?}"
        );
        assert!(
            matches!(Iban::try_from(raw.to_owned()), Err(Error::InvalidConfig(_))),
            "Iban::try_from should reject {raw:?}"
        );
    }
}

#[test]
fn aspsp_ref_new_trims_valid_inputs_and_rejects_empty_or_control_chars() {
    let de = CountryCode::new("de").unwrap();
    let valid = AspspRef::new("  Dummy Bank AG \n", de.clone()).unwrap();
    assert_eq!(valid.name, "Dummy Bank AG");
    assert_eq!(valid.country, de);

    // Empty and whitespace-only names are rejected.
    for empty_name in ["", "   ", "\t\r\n"] {
        assert!(
            matches!(
                AspspRef::new(empty_name, de.clone()),
                Err(Error::InvalidConfig(_))
            ),
            "AspspRef::new should reject empty name {empty_name:?}"
        );
    }

    // Embedded ASCII control characters (< 0x20 and 0x7F) in ASPSP name are rejected.
    for ctrl_name in [
        "Dummy\nBank",
        "Dummy\rBank",
        "Dummy\tBank",
        "Dummy\0Bank",
        "Dummy\x7fBank",
    ] {
        assert!(
            matches!(
                AspspRef::new(ctrl_name, de.clone()),
                Err(Error::InvalidConfig(_))
            ),
            "AspspRef::new should reject control-char name {ctrl_name:?}"
        );
    }

    // CountryCode validation likewise rejects empty and control-char country inputs.
    for bad_country in ["", "  ", "D\n", "\x7fE", "D\0"] {
        assert!(
            matches!(CountryCode::new(bad_country), Err(Error::InvalidConfig(_))),
            "CountryCode::new should reject {bad_country:?}"
        );
    }
}

// ============================================================================
// B. PSU Headers (`src/psu.rs`)
// ============================================================================

#[test]
fn psu_headers_setters_emit_expected_pairs_and_reject_invalid_values() {
    assert!(PsuHeaders::background().is_empty());
    assert!(PsuHeaders::new().is_empty());

    // Verify each previously uncovered setter individually flips `is_empty()` to false
    // and emits its exact canonical header name and value.
    let only_referer = PsuHeaders::new()
        .referer("https://app.example.test/accounts")
        .unwrap();
    assert!(!only_referer.is_empty());
    assert_eq!(
        only_referer.to_header_pairs(),
        vec![(
            PSU_REFERER.to_owned(),
            "https://app.example.test/accounts".to_owned()
        )]
    );

    let only_accept = PsuHeaders::new().accept("application/json").unwrap();
    assert!(!only_accept.is_empty());
    assert_eq!(
        only_accept.to_header_pairs(),
        vec![(PSU_ACCEPT.to_owned(), "application/json".to_owned())]
    );

    let only_charset = PsuHeaders::new().accept_charset("utf-8").unwrap();
    assert!(!only_charset.is_empty());
    assert_eq!(
        only_charset.to_header_pairs(),
        vec![(PSU_ACCEPT_CHARSET.to_owned(), "utf-8".to_owned())]
    );

    let only_encoding = PsuHeaders::new().accept_encoding("gzip, br").unwrap();
    assert!(!only_encoding.is_empty());
    assert_eq!(
        only_encoding.to_header_pairs(),
        vec![(PSU_ACCEPT_ENCODING.to_owned(), "gzip, br".to_owned())]
    );

    // All 8 headers together are emitted in canonical order without leaking values in Debug.
    let all = PsuHeaders::new()
        .ip_address("203.0.113.42")
        .unwrap()
        .user_agent("BankApp/1.0")
        .unwrap()
        .referer("https://app.example.test/dashboard")
        .unwrap()
        .accept("application/json, */*;q=0.8")
        .unwrap()
        .accept_charset("utf-8")
        .unwrap()
        .accept_encoding("gzip, deflate")
        .unwrap()
        .accept_language("de-DE,en;q=0.9")
        .unwrap()
        .geo_location(52.52, 13.405)
        .unwrap();

    assert_eq!(
        all.to_header_pairs(),
        vec![
            (PSU_IP_ADDRESS.to_owned(), "203.0.113.42".to_owned()),
            (PSU_USER_AGENT.to_owned(), "BankApp/1.0".to_owned()),
            (
                PSU_REFERER.to_owned(),
                "https://app.example.test/dashboard".to_owned()
            ),
            (
                PSU_ACCEPT.to_owned(),
                "application/json, */*;q=0.8".to_owned()
            ),
            (PSU_ACCEPT_CHARSET.to_owned(), "utf-8".to_owned()),
            (PSU_ACCEPT_ENCODING.to_owned(), "gzip, deflate".to_owned()),
            (PSU_ACCEPT_LANGUAGE.to_owned(), "de-DE,en;q=0.9".to_owned()),
            (PSU_GEO_LOCATION.to_owned(), "52.52,13.405".to_owned()),
        ]
    );

    let dbg = format!("{all:?}");
    assert!(dbg.contains(PSU_REFERER));
    assert!(dbg.contains(PSU_ACCEPT));
    assert!(dbg.contains(PSU_ACCEPT_CHARSET));
    assert!(dbg.contains(PSU_ACCEPT_ENCODING));
    assert!(!dbg.contains("203.0.113.42"));
    assert!(!dbg.contains("https://app.example.test/dashboard"));

    // Empty, whitespace-only, and ASCII control-char values are rejected on every setter.
    for bad in ["", "   ", "\t", "ok\r\nEvil: 1", "ok\0val", "ok\x7fval"] {
        assert!(matches!(
            PsuHeaders::new().referer(bad),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            PsuHeaders::new().accept(bad),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            PsuHeaders::new().accept_charset(bad),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            PsuHeaders::new().accept_encoding(bad),
            Err(Error::InvalidConfig(_))
        ));
    }
}

#[test]
fn psu_geo_location_normalizes_negative_zero_and_validates_bounds() {
    // Negative zero normalizes to positive zero ("0,0") with no leading minus sign.
    let neg_zero_both = PsuHeaders::new().geo_location(-0.0, -0.0).unwrap();
    assert_eq!(
        neg_zero_both.to_header_pairs(),
        vec![(PSU_GEO_LOCATION.to_owned(), "0,0".to_owned())]
    );

    let neg_zero_lat = PsuHeaders::new().geo_location(-0.0, 13.405).unwrap();
    assert_eq!(
        neg_zero_lat.to_header_pairs(),
        vec![(PSU_GEO_LOCATION.to_owned(), "0,13.405".to_owned())]
    );

    let neg_zero_lon = PsuHeaders::new().geo_location(52.52, -0.0).unwrap();
    assert_eq!(
        neg_zero_lon.to_header_pairs(),
        vec![(PSU_GEO_LOCATION.to_owned(), "52.52,0".to_owned())]
    );

    // Inclusive boundary values succeed.
    assert_eq!(
        PsuHeaders::new()
            .geo_location(-90.0, -180.0)
            .unwrap()
            .to_header_pairs(),
        vec![(PSU_GEO_LOCATION.to_owned(), "-90,-180".to_owned())]
    );
    assert_eq!(
        PsuHeaders::new()
            .geo_location(90.0, 180.0)
            .unwrap()
            .to_header_pairs(),
        vec![(PSU_GEO_LOCATION.to_owned(), "90,180".to_owned())]
    );

    // Out-of-range and non-finite numeric coordinates are rejected.
    for (lat, lon) in [
        (90.0001, 0.0),
        (-90.0001, 0.0),
        (0.0, 180.0001),
        (0.0, -180.0001),
        (f64::NAN, 0.0),
        (0.0, f64::NAN),
        (f64::INFINITY, 0.0),
        (f64::NEG_INFINITY, 0.0),
        (0.0, f64::INFINITY),
        (0.0, f64::NEG_INFINITY),
    ] {
        assert!(
            matches!(
                PsuHeaders::new().geo_location(lat, lon),
                Err(Error::InvalidConfig(_))
            ),
            "geo_location({lat}, {lon}) should fail"
        );
    }
}

#[test]
fn psu_geo_location_raw_validates_arity_numbers_bounds_whitespace_and_non_finite() {
    // Valid raw coordinates are preserved verbatim.
    let valid = PsuHeaders::new().geo_location_raw("52.52,13.405").unwrap();
    assert_eq!(
        valid.to_header_pairs(),
        vec![(PSU_GEO_LOCATION.to_owned(), "52.52,13.405".to_owned())]
    );
    assert!(PsuHeaders::new().geo_location_raw("-90,180").is_ok());
    assert!(PsuHeaders::new().geo_location_raw("90,-180").is_ok());

    let invalid_raw = [
        // Empty, whitespace, control characters
        "",
        "52.52, 13.405",
        " 52.52,13.405",
        "52.52,13.405\t",
        "52.52,13.405\n",
        "52.52,13.405\x7f",
        // Wrong arity (1 part and 3 parts)
        "52.52",
        "52.52,13.405,0",
        // Non-numeric latitude
        "abc,13.405",
        ",13.405",
        // Non-numeric longitude
        "52.52,xyz",
        "52.52,",
        // Out-of-range latitude
        "90.1,0",
        "-90.1,0",
        // Out-of-range longitude
        "0,180.1",
        "0,-180.1",
        // NaN and +/-Inf
        "NaN,0",
        "0,NaN",
        "inf,0",
        "-inf,0",
        "0,inf",
        "0,-inf",
    ];

    for raw in invalid_raw {
        assert!(
            matches!(
                PsuHeaders::new().geo_location_raw(raw),
                Err(Error::InvalidConfig(_))
            ),
            "geo_location_raw({raw:?}) should fail"
        );
    }
}

// ============================================================================
// C. Helpers (`src/helpers.rs`)
// ============================================================================

#[test]
fn transaction_signed_amount_and_counterparty_handle_unknown_indicator() {
    let mut tx_pos = minimal_tx("42.50", "OTHER");
    assert_eq!(
        tx_pos.credit_debit_indicator,
        CreditDebitIndicator::Unknown("OTHER".to_owned())
    );
    let mut party = PartyIdentification::default();
    party.name = Some("Some Party".to_owned());
    tx_pos.creditor = Some(party.clone());
    tx_pos.debtor = Some(party);

    assert_eq!(tx_pos.signed_amount(), Decimal::from_str("42.50").unwrap());
    assert!(!tx_pos.has_sign_contradiction());
    assert!(!tx_pos.has_negative_debit_wire_amount());
    assert!(tx_pos.counterparty().is_none());

    let tx_neg = minimal_tx("-19.99", "OTHER");
    assert_eq!(tx_neg.signed_amount(), Decimal::from_str("-19.99").unwrap());
    assert!(!tx_neg.has_sign_contradiction());
    assert!(!tx_neg.has_negative_debit_wire_amount());
    assert!(tx_neg.counterparty().is_none());
}

#[test]
fn transaction_counterparty_returns_view_without_party_when_other_fields_present() {
    let iban = Iban::new("DE89370400440532013000").unwrap();
    let other_id =
        GenericIdentification::new("0000123456", Some(SchemeName::Bban), Some("DE".to_owned()));
    let mut agent = FinancialInstitutionIdentification::default();
    agent.bic_fi = Some("COBADEFFXXX".to_owned());

    // Debit with creditor: None, creditor_account: Some(...)
    let mut debit_acct = minimal_tx("15.00", "DBIT");
    debit_acct.creditor_account = Some(AccountIdentification::from_iban(iban.clone()));
    let view = debit_acct
        .counterparty()
        .expect("counterparty view expected when creditor_account is Some");
    assert!(view.party.is_none());
    assert_eq!(view.account.and_then(|a| a.iban.as_ref()), Some(&iban));
    assert_eq!(view.display_name(), None);
    let dbg = format!("{view:?}");
    assert!(dbg.contains("has_party: false"));
    assert!(dbg.contains("has_account: true"));

    // Debit with creditor: None, creditor_agent: Some(...)
    let mut debit_agent = minimal_tx("15.00", "DBIT");
    debit_agent.creditor_agent = Some(agent.clone());
    let view = debit_agent
        .counterparty()
        .expect("counterparty view expected when creditor_agent is Some");
    assert!(view.party.is_none());
    assert!(view.account.is_none());
    assert_eq!(
        view.agent.and_then(|a| a.bic_fi.as_deref()),
        Some("COBADEFFXXX")
    );
    assert_eq!(view.display_name(), None);

    // Debit with creditor: None, creditor_account_additional_identification non-empty
    let mut debit_addl = minimal_tx("15.00", "DBIT");
    debit_addl.creditor_account_additional_identification = vec![other_id.clone()];
    let view = debit_addl.counterparty().expect(
        "counterparty view expected when creditor_account_additional_identification is non-empty",
    );
    assert!(view.party.is_none());
    assert!(view.account.is_none());
    assert!(view.agent.is_none());
    assert_eq!(view.additional_identification.len(), 1);
    assert_eq!(view.display_name(), None);

    // Credit with debtor: None, debtor_account: Some(from_other)
    let mut credit_acct = minimal_tx("100.00", "CRDT");
    credit_acct.debtor_account = Some(AccountIdentification::from_other(other_id.clone()));
    let view = credit_acct
        .counterparty()
        .expect("counterparty view expected when debtor_account is Some");
    assert!(view.party.is_none());
    assert_eq!(view.account.and_then(|a| a.other.as_ref()), Some(&other_id));
    assert_eq!(view.display_name(), None);

    // Credit with debtor: None, debtor_agent: Some(...)
    let mut credit_agent = minimal_tx("100.00", "CRDT");
    credit_agent.debtor_agent = Some(agent);
    let view = credit_agent
        .counterparty()
        .expect("counterparty view expected when debtor_agent is Some");
    assert!(view.party.is_none());
    assert!(view.agent.is_some());
    assert_eq!(view.display_name(), None);

    // Credit with debtor: None, debtor_account_additional_identification non-empty
    let mut credit_addl = minimal_tx("100.00", "CRDT");
    credit_addl.debtor_account_additional_identification = vec![other_id];
    let view = credit_addl.counterparty().expect(
        "counterparty view expected when debtor_account_additional_identification is non-empty",
    );
    assert!(view.party.is_none());
    assert_eq!(view.additional_identification.len(), 1);
    assert_eq!(view.display_name(), None);

    // Party with whitespace-only name and whitespace-only address_line yields display_name() == None.
    let mut blank_party_tx = minimal_tx("12.00", "DBIT");
    let mut addr = PostalAddress::default();
    addr.address_line = vec!["   ".to_owned(), "\t".to_owned()];
    let mut party = PartyIdentification::default();
    party.name = Some("   ".to_owned());
    party.postal_address = Some(addr);
    blank_party_tx.creditor = Some(party);
    let view = blank_party_tx
        .counterparty()
        .expect("counterparty view expected when creditor is Some");
    assert_eq!(view.display_name(), None);
}

#[test]
fn transaction_fingerprint_display_and_base_digest_edge_cases() {
    // 1. Minimal transaction with all optional fields missing (dates, refs, remittance, balance, counterparty).
    let minimal = minimal_tx("9.99", "DBIT");
    assert!(minimal.booking_date.is_none());
    assert!(minimal.value_date.is_none());
    assert!(minimal.transaction_date.is_none());
    assert!(minimal.entry_reference.is_none());
    assert!(minimal.transaction_id.is_none());
    assert!(minimal.remittance_information.is_empty());

    let min_fps = fingerprint_transactions(&[minimal]);
    assert_eq!(min_fps.len(), 1);
    let fp = &min_fps[0];
    assert_eq!(format!("{fp}"), fp.as_str());
    let hex_part = fp
        .as_str()
        .strip_prefix("eb-fp1:")
        .expect("fingerprint must start with eb-fp1:");
    assert_eq!(hex_part.len(), 64);
    assert!(
        hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    // 2. Counterparty account without IBAN falls back to `other` GenericIdentification in the digest.
    let mut tx_other_a = minimal_tx("25.00", "DBIT");
    tx_other_a.creditor_account = Some(AccountIdentification::from_other(
        GenericIdentification::new("BBAN-111111", Some(SchemeName::Bban), None),
    ));

    let mut tx_other_b = minimal_tx("25.00", "DBIT");
    tx_other_b.creditor_account = Some(AccountIdentification::from_other(
        GenericIdentification::new("BBAN-222222", Some(SchemeName::Bban), None),
    ));

    // Empty `AccountIdentification` (neither IBAN nor `other`) hashes cleanly and stays distinct.
    let mut tx_empty_acct = minimal_tx("25.00", "DBIT");
    tx_empty_acct.creditor_account = Some(AccountIdentification::default());

    let fp_other_a = &fingerprint_transactions(&[tx_other_a])[0];
    let fp_other_b = &fingerprint_transactions(&[tx_other_b])[0];
    let fp_empty_acct = &fingerprint_transactions(&[tx_empty_acct])[0];
    assert_ne!(fp_other_a, fp_other_b);
    assert_ne!(fp_other_a, fp_empty_acct);

    // 3. Full transaction with dates, reference_number, remittance normalization, and balance_after_transaction.
    let eur = Currency::new("EUR").unwrap();
    let mut tx_rich_a = minimal_tx("50.00", "CRDT");
    tx_rich_a.booking_date = Some(Date::constant(2026, 12, 20));
    tx_rich_a.value_date = Some(Date::constant(2026, 12, 21));
    tx_rich_a.transaction_date = Some(Date::constant(2026, 12, 19));
    tx_rich_a.reference_number = Some("RF18539007547034".to_owned());
    tx_rich_a.remittance_information = vec![
        "  Invoice 2026-01  ".to_owned(),
        "   ".to_owned(),
        "Payment".to_owned(),
    ];
    tx_rich_a.balance_after_transaction = Some(Amount::new(
        Decimal::from_str("1000.00").unwrap(),
        eur.clone(),
    ));
    tx_rich_a.debtor_account = Some(AccountIdentification::from_iban(
        Iban::new("DE89370400440532013000").unwrap(),
    ));

    let mut tx_rich_b = tx_rich_a.clone();
    tx_rich_b.remittance_information = vec!["Invoice 2026-01".to_owned(), "Payment".to_owned()];
    tx_rich_b.balance_after_transaction =
        Some(Amount::new(Decimal::from_str("1000").unwrap(), eur.clone()));

    let fp_rich_a = &fingerprint_transactions(&[tx_rich_a.clone()])[0];
    let fp_rich_b = &fingerprint_transactions(&[tx_rich_b])[0];
    assert_eq!(fp_rich_a, fp_rich_b);
    assert_eq!(format!("{fp_rich_a}"), fp_rich_a.as_str());

    // Changing balance_after_transaction alters the fingerprint.
    let mut tx_rich_diff_bal = tx_rich_a;
    tx_rich_diff_bal.balance_after_transaction =
        Some(Amount::new(Decimal::from_str("1000.01").unwrap(), eur));
    let fp_rich_diff = &fingerprint_transactions(&[tx_rich_diff_bal])[0];
    assert_ne!(fp_rich_a, fp_rich_diff);
}

fn tx_with_note_and_btc(
    base: &Transaction,
    note: Option<&str>,
    btc: Option<[Option<&str>; 3]>,
) -> Transaction {
    let mut tx = base.clone();
    tx.note = note.map(str::to_owned);
    tx.bank_transaction_code = btc.map(|[description, code, sub_code]| {
        let mut b = BankTransactionCode::default();
        b.description = description.map(str::to_owned);
        b.code = code.map(str::to_owned);
        b.sub_code = sub_code.map(str::to_owned);
        b
    });
    tx
}

#[test]
fn transaction_fingerprint_incorporates_note_and_bank_transaction_code_fields() {
    let base = minimal_tx("49.90", "DBIT");
    let cases = [
        (None, None),
        (Some("Coffee at airport"), None),
        (Some("Coffee at station"), None),
        (None, Some([Some("Card payment"), None, None])),
        (None, Some([Some("Wire transfer"), None, None])),
        (None, Some([None, Some("PMNT"), None])),
        (None, Some([None, Some("CAMT"), None])),
        (None, Some([None, None, Some("RCDT")])),
        (None, Some([None, None, Some("ICDT")])),
    ];

    let mut unique_fps = std::collections::HashSet::new();
    for (note, btc) in cases {
        let fp = fingerprint_transactions(&[tx_with_note_and_btc(&base, note, btc)])
            .pop()
            .unwrap();
        assert!(
            unique_fps.insert(fp.clone()),
            "expected distinct eb-fp1 digest for variant, collision on {fp}"
        );
    }
    assert_eq!(unique_fps.len(), cases.len());

    // Determinism and per-slice occurrence disambiguation remain intact with note + BTC populated.
    let full_btc = Some([Some("SEPA Credit Transfer"), Some("PMNT"), Some("RCDT")]);
    let full = tx_with_note_and_btc(&base, Some("Coffee at airport"), full_btc);
    let other_note = tx_with_note_and_btc(&base, Some("Different note"), full_btc);

    let slice = [full.clone(), other_note.clone(), full];
    let fps_run1 = fingerprint_transactions(&slice);
    assert_eq!(fps_run1, fingerprint_transactions(&slice));
    assert_ne!(fps_run1[0], fps_run1[2]);
    assert_ne!(fps_run1[0], fps_run1[1]);
    // Occurrence 0 of `other_note` is unaffected by `full` preceding it in the slice.
    assert_eq!(fps_run1[1], fingerprint_transactions(&[other_note])[0]);
}

#[test]
fn transaction_fingerprint_normalizes_empty_whitespace_and_padded_note_and_btc() {
    let base = minimal_tx("18.25", "CRDT");
    let fp_of = |note, btc| {
        fingerprint_transactions(&[tx_with_note_and_btc(&base, note, btc)])
            .pop()
            .unwrap()
    };
    let base_fp = fp_of(None, None);

    // Equivalent empty / whitespace-only variants must normalize identically to None tags.
    for (label, note, btc) in [
        ("note_empty", Some(""), None),
        ("note_ws", Some("  \t\r\n  "), None),
        ("btc_default", None, Some([None, None, None])),
        (
            "btc_all_ws",
            None,
            Some([Some("   "), Some(""), Some("\t\n ")]),
        ),
        (
            "combined_ws",
            Some("   "),
            Some([Some("\t"), Some("  "), Some("")]),
        ),
    ] {
        assert_eq!(
            fp_of(note, btc),
            base_fp,
            "variant '{label}' should normalize identically to None tags"
        );
    }

    // Trimmed vs padded non-empty note and bank_transaction_code fields produce identical digests.
    assert_eq!(
        fp_of(
            Some("Monthly subscription"),
            Some([Some("Direct Debit"), Some("PMNT"), Some("IDDT")]),
        ),
        fp_of(
            Some("  \tMonthly subscription\n "),
            Some([
                Some("  Direct Debit \t"),
                Some("\nPMNT  "),
                Some(" IDDT\r\n"),
            ]),
        ),
    );
}

#[test]
fn transaction_fingerprint_domain_separates_adjacent_note_and_btc_fields() {
    let base = minimal_tx("10.00", "DBIT");
    let fp_of = |note, btc| {
        fingerprint_transactions(&[tx_with_note_and_btc(&base, note, btc)])
            .pop()
            .unwrap()
    };

    for (label, (note_a, btc_a), (note_b, btc_b)) in [
        (
            "code/sub_code",
            (None, Some([None, Some("AB"), Some("C")])),
            (None, Some([None, Some("A"), Some("BC")])),
        ),
        (
            "description/code",
            (None, Some([Some("AB"), Some("C"), None])),
            (None, Some([Some("A"), Some("BC"), None])),
        ),
        (
            "note/description",
            (Some("AB"), Some([Some("C"), None, None])),
            (Some("A"), Some([Some("BC"), None, None])),
        ),
        (
            "slot note vs description",
            (Some("SAME"), None),
            (None, Some([Some("SAME"), None, None])),
        ),
        (
            "slot code vs sub_code",
            (None, Some([None, Some("SAME"), None])),
            (None, Some([None, None, Some("SAME")])),
        ),
    ] {
        assert_ne!(
            fp_of(note_a, btc_a),
            fp_of(note_b, btc_b),
            "expected domain separation for {label}"
        );
    }
}

// ============================================================================
// D. Models (`src/models/account.rs`, `src/models/aspsp.rs`)
// ============================================================================

#[test]
fn generic_and_account_identification_builders_preserve_fields_and_redact_debug() {
    let full = GenericIdentification::new(
        "000012345678",
        Some(SchemeName::Bban),
        Some("DE-BANK".to_owned()),
    );
    assert_eq!(full.identification, "000012345678");
    assert_eq!(full.scheme_name, Some(SchemeName::Bban));
    assert_eq!(full.issuer.as_deref(), Some("DE-BANK"));

    let dbg = format!("{full:?}");
    assert!(dbg.contains("****"));
    assert!(!dbg.contains("000012345678"));

    let roundtrip: GenericIdentification =
        serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
    assert_eq!(roundtrip, full);

    let minimal = GenericIdentification::new("MASKED-4242", None, None);
    assert_eq!(minimal.identification, "MASKED-4242");
    assert!(minimal.scheme_name.is_none());
    assert!(minimal.issuer.is_none());
    let minimal_json = serde_json::to_value(&minimal).unwrap();
    assert!(minimal_json.get("scheme_name").is_none());
    assert!(minimal_json.get("issuer").is_none());

    let iban = Iban::new("DE89370400440532013000").unwrap();
    let by_iban = AccountIdentification::from_iban(iban.clone());
    assert_eq!(by_iban.iban, Some(iban));
    assert!(by_iban.other.is_none());

    let by_other = AccountIdentification::from_other(full.clone());
    assert!(by_other.iban.is_none());
    assert_eq!(by_other.other, Some(full));
}

#[tokio::test]
async fn aspsps_filter_encodes_psu_type_and_payment_type_and_omits_blank_payment_type() {
    let server = MockServer::new();
    let client = test_client(&server);

    // 1. Filter with country, psu_type(Business), service(Ais), and padded payment_type("  SEPA  ").
    let filter = AspspsFilter::new()
        .country(CountryCode::new("FR").unwrap())
        .psu_type(PsuType::Business)
        .service(Service::Ais)
        .payment_type("  SEPA  ");

    let aspsps = client.aspsps(&filter).await.unwrap();
    assert_eq!(aspsps.len(), 1);
    assert!(aspsps[0].supports_psu_type(&PsuType::Business));

    let recorded = server.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].path, "/aspsps");
    assert_eq!(
        recorded[0].query,
        vec![
            ("country".to_owned(), "FR".to_owned()),
            ("payment_type".to_owned(), "SEPA".to_owned()),
            ("psu_type".to_owned(), "business".to_owned()),
            ("service".to_owned(), "AIS".to_owned()),
        ]
    );

    // 2. Whitespace-only payment_type("   ") is omitted from the wire query string.
    server.clear_recorded_requests();
    let blank_payment_filter = AspspsFilter::new()
        .psu_type(PsuType::Business)
        .payment_type("   ");

    let business_aspsps = client.aspsps(&blank_payment_filter).await.unwrap();
    assert!(!business_aspsps.is_empty());
    assert!(
        business_aspsps
            .iter()
            .all(|a| a.supports_psu_type(&PsuType::Business))
    );

    let recorded_blank = server.recorded_requests();
    assert_eq!(recorded_blank.len(), 1);
    assert_eq!(recorded_blank[0].path, "/aspsps");
    assert_eq!(
        recorded_blank[0].query,
        vec![("psu_type".to_owned(), "business".to_owned())]
    );
    assert!(
        !recorded_blank[0]
            .query
            .iter()
            .any(|(k, _)| k == "payment_type")
    );

    // 3. Empty payment_type("") is also omitted.
    server.clear_recorded_requests();
    let empty_payment_filter = AspspsFilter::new().payment_type("");
    let _ = client.aspsps(&empty_payment_filter).await.unwrap();
    let recorded_empty = server.recorded_requests();
    assert_eq!(recorded_empty.len(), 1);
    assert!(recorded_empty[0].query.is_empty());
}
