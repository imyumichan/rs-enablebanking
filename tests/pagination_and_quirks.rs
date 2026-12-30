//! Integration and unit tests for bounded, cycle-safe, partial-result-preserving pagination
//! and all real-world 2026 European ASPSP quirk helpers (Q2–Q10).

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use mockserver::MockServer;
use mockserver::scenarios::{
    DUMMY_UID_CHECKING_S1, DUMMY_UID_MULTICURRENCY_S1, DUMMY_UID_REVOLUT_ITAV_S1,
    PaginationScenario,
};
use rs_enablebanking::{
    AccountUid, AspspsFilter, AuthCallbackOutcome, AuthTokenError, BalancePreference,
    BalanceStatus, BearerToken, BoxFuture, Client, Clock, CountryCode, Error, FetchCompleteness,
    PaginationOptions, PsuHeaders, StartAuthRequest, TokenProvider, TransactionStatus,
    TransactionsFetchStrategy, TransactionsQuery, compute_valid_until, fingerprint_transactions,
    parse_auth_callback, select_balance,
};
use rust_decimal::Decimal;

struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

struct DummyTokenProvider;

impl TokenProvider for DummyTokenProvider {
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
        Box::pin(async {
            BearerToken::new("dummy-jwt-pagination")
                .map_err(|e| AuthTokenError::Provider(e.to_string()))
        })
    }
}

async fn setup_authorized_client(server: &MockServer) -> Client {
    let now: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
    let client = Client::builder(Arc::new(DummyTokenProvider))
        .transport(Arc::new(server.clone()))
        .clock(Arc::new(FixedClock(now)))
        .build()
        .unwrap();
    let bank = &client
        .aspsps(&AspspsFilter::new().country(CountryCode::new("DE").unwrap()))
        .await
        .unwrap()[0];
    let valid_until = compute_valid_until(bank, now, SignedDuration::from_hours(1)).unwrap();
    let req = StartAuthRequest::builder(
        bank.aspsp_ref(),
        "https://app.example.test/callback",
        valid_until,
    )
    .build()
    .unwrap();
    let started = client.start_authorization(&req).await.unwrap();
    let cb = server
        .simulate_browser_approval(started.response.authorization_id.as_str())
        .unwrap();
    let AuthCallbackOutcome::Authorized { code } =
        parse_auth_callback(&cb, &started.pending.state).unwrap()
    else {
        panic!("expected authorized");
    };
    client.create_session(&code).await.unwrap();
    server.clear_recorded_requests();
    client
}

#[tokio::test]
async fn pagination_replays_query_and_psu_verbatim_and_continues_over_empty_middle_page() {
    let server = MockServer::new();
    let client = setup_authorized_client(&server).await;

    let uid = AccountUid::new(DUMMY_UID_CHECKING_S1).unwrap();
    let query = TransactionsQuery::new(
        rs_enablebanking::DateRange::between(
            Date::constant(2026, 12, 1),
            Date::constant(2026, 12, 27),
        )
        .unwrap(),
    )
    .transaction_status(TransactionStatus::Book)
    .strategy(TransactionsFetchStrategy::Default);

    let psu = PsuHeaders::new()
        .ip_address("198.51.100.7")
        .unwrap()
        .user_agent("QuirkTest/1.0")
        .unwrap();

    let page_set = client
        .transactions_all(&uid, &query, PaginationOptions::default(), &psu)
        .await
        .unwrap();

    assert!(page_set.completeness.is_complete());
    assert_eq!(page_set.pages_fetched, 3);
    assert_eq!(page_set.transactions.len(), 4);

    // Every single page carried identical query params (modulo continuation_key) and PSU headers
    let recorded = server.recorded_requests();
    assert_eq!(recorded.len(), 3);
    for req in &recorded {
        assert!(
            req.query
                .contains(&("date_from".into(), "2026-12-01".into()))
        );
        assert!(req.query.contains(&("date_to".into(), "2026-12-27".into())));
        assert!(
            req.query
                .contains(&("transaction_status".into(), "BOOK".into()))
        );
        assert!(req.query.contains(&("strategy".into(), "default".into())));
        assert!(
            req.headers
                .contains(&("Psu-Ip-Address".into(), "198.51.100.7".into()))
        );
        assert!(
            req.headers
                .contains(&("Psu-User-Agent".into(), "QuirkTest/1.0".into()))
        );
    }

    // Verify all real-bank quirks on the 4 returned dummy transactions:
    // Tx 0: Trade Republic negative DBIT (-70.000000 + DBIT -> -70), 1970-01-01 placeholder
    // booking_date -> effective_date falls back to value_date 2026-12-20, BLIK address_line payee
    let tx0 = &page_set.transactions[0];
    assert_eq!(
        tx0.signed_amount(),
        Decimal::from_str("-70.000000").unwrap()
    );
    assert!(tx0.has_negative_debit_wire_amount());
    assert!(!tx0.has_sign_contradiction());
    assert_eq!(tx0.booking_date, Some(Date::constant(1970, 1, 1)));
    assert_eq!(tx0.effective_date(), Some(Date::constant(2026, 12, 20)));
    assert_eq!(
        tx0.counterparty().and_then(|cp| cp.display_name()),
        Some("BLIK Dummy Market")
    );

    // Tx 1: ABN AMRO empty entry_reference -> None; Credit -> counterparty is debtor
    let tx1 = &page_set.transactions[1];
    assert!(tx1.entry_reference.is_none());
    assert_eq!(tx1.signed_amount(), Decimal::from_str("1500.00").unwrap());
    assert_eq!(
        tx1.counterparty().and_then(|cp| cp.display_name()),
        Some("Dummy Tenant GmbH")
    );

    // Tx 2: DRBT alias -> Debit (-12.50), creditor: null -> counterparty() MUST be None (never debtor!)
    let tx2 = &page_set.transactions[2];
    assert_eq!(tx2.signed_amount(), Decimal::from_str("-12.50").unwrap());
    assert!(!tx2.has_negative_debit_wire_amount());
    assert!(tx2.counterparty().is_none());

    // Tx 3: Negative CRDT (-5.00 + CRDT -> preserves -5.00 AND flags has_sign_contradiction)
    let tx3 = &page_set.transactions[3];
    assert_eq!(tx3.signed_amount(), Decimal::from_str("-5.00").unwrap());
    assert!(tx3.has_sign_contradiction());
    assert_eq!(tx3.effective_date(), Some(Date::constant(2026, 12, 14)));

    // Deterministic fingerprinting: identical same-day purchases produce distinct stable fingerprints
    let dup_pair = vec![tx2.clone(), tx2.clone()];
    let fps1 = fingerprint_transactions(&dup_pair);
    let fps2 = fingerprint_transactions(&dup_pair);
    assert_eq!(fps1, fps2);
    assert_ne!(fps1[0], fps1[1]);
    assert!(fps1[0].as_str().starts_with("eb-fp1:"));
}

#[tokio::test]
async fn pagination_detects_immediate_and_multistep_cycles_and_preserves_partial_results() {
    // Immediate cycle: k-loop -> k-loop
    let server_imm = MockServer::new();
    server_imm.set_pagination_scenario(PaginationScenario::ImmediateCycle);
    let client_imm = setup_authorized_client(&server_imm).await;
    let uid = AccountUid::new(DUMMY_UID_CHECKING_S1).unwrap();

    let res_imm = client_imm
        .transactions_all(
            &uid,
            &TransactionsQuery::default(),
            PaginationOptions::default(),
            &PsuHeaders::background(),
        )
        .await
        .unwrap();
    assert_eq!(res_imm.pages_fetched, 2);
    assert_eq!(res_imm.transactions.len(), 4);
    match res_imm.completeness {
        FetchCompleteness::PartialFailure {
            last_continuation_key,
            error,
        } => {
            assert_eq!(last_continuation_key.as_deref(), Some("k-loop"));
            assert!(matches!(
                *error,
                Error::PaginationCycle { pages_fetched: 2 }
            ));
        }
        other => panic!("expected PartialFailure on immediate cycle, got {other:?}"),
    }

    // Multi-step cycle: k-a -> k-b -> k-a
    let server_multi = MockServer::new();
    server_multi.set_pagination_scenario(PaginationScenario::MultiStepCycle);
    let client_multi = setup_authorized_client(&server_multi).await;

    let res_multi = client_multi
        .transactions_all(
            &uid,
            &TransactionsQuery::default(),
            PaginationOptions::default(),
            &PsuHeaders::background(),
        )
        .await
        .unwrap();
    assert_eq!(res_multi.pages_fetched, 3);
    assert_eq!(res_multi.transactions.len(), 4);
    match res_multi.completeness {
        FetchCompleteness::PartialFailure {
            last_continuation_key,
            error,
        } => {
            assert_eq!(last_continuation_key.as_deref(), Some("k-a"));
            assert!(matches!(
                *error,
                Error::PaginationCycle { pages_fetched: 3 }
            ));
        }
        other => panic!("expected PartialFailure on multi-step cycle, got {other:?}"),
    }
}

#[tokio::test]
async fn pagination_enforces_max_pages_and_preserves_page1_on_midstream_429_and_502() {
    let uid = AccountUid::new(DUMMY_UID_CHECKING_S1).unwrap();

    // max_pages = 0 rejected
    assert!(PaginationOptions::with_max_pages(0).is_err());

    // max_pages = 2 cap on infinite pages
    let server_inf = MockServer::new();
    server_inf.set_pagination_scenario(PaginationScenario::InfiniteUniquePages);
    let client_inf = setup_authorized_client(&server_inf).await;

    let capped = client_inf
        .transactions_all(
            &uid,
            &TransactionsQuery::default(),
            PaginationOptions::with_max_pages(2).unwrap(),
            &PsuHeaders::background(),
        )
        .await
        .unwrap();
    assert_eq!(capped.pages_fetched, 2);
    assert_eq!(capped.transactions.len(), 2);
    match capped.completeness {
        FetchCompleteness::PartialFailure {
            last_continuation_key,
            error,
        } => {
            assert_eq!(last_continuation_key.as_deref(), Some("k-inf-3"));
            assert!(matches!(
                *error,
                Error::PaginationLimitExceeded { max_pages: 2 }
            ));
        }
        other => panic!("expected PartialFailure on max_pages, got {other:?}"),
    }

    // Page 2 returns 429 with "exceeding the consented multiplicity per day"
    let server_429 = MockServer::new();
    server_429.set_pagination_scenario(PaginationScenario::Page2RateLimited429);
    let client_429 = setup_authorized_client(&server_429).await;

    let partial_429 = client_429
        .transactions_all(
            &uid,
            &TransactionsQuery::default(),
            PaginationOptions::default(),
            &PsuHeaders::background(),
        )
        .await
        .unwrap();
    assert_eq!(partial_429.pages_fetched, 1);
    assert_eq!(partial_429.transactions.len(), 2); // page 1 NEVER discarded!
    match partial_429.completeness {
        FetchCompleteness::PartialFailure {
            last_continuation_key,
            error,
        } => {
            assert_eq!(last_continuation_key.as_deref(), Some("k-429-next"));
            match *error {
                Error::RateLimited { retry_after, .. } => {
                    assert_eq!(retry_after, Some(Duration::from_secs(3600)));
                }
                other => panic!("expected RateLimited (NOT SessionInvalid), got {other:?}"),
            }
        }
        other => panic!("expected PartialFailure on 429, got {other:?}"),
    }

    // Page 2 returns non-JSON 502 HTML gateway error
    let server_502 = MockServer::new();
    server_502.set_pagination_scenario(PaginationScenario::Page2Gateway502Html);
    let client_502 = setup_authorized_client(&server_502).await;

    let partial_502 = client_502
        .transactions_all(
            &uid,
            &TransactionsQuery::default(),
            PaginationOptions::default(),
            &PsuHeaders::background(),
        )
        .await
        .unwrap();
    assert_eq!(partial_502.pages_fetched, 1);
    assert_eq!(partial_502.transactions.len(), 2);
    match partial_502.completeness {
        FetchCompleteness::PartialFailure { error, .. } => {
            assert!(matches!(*error, Error::AspspTransient { .. }));
        }
        other => panic!("expected PartialFailure on 502, got {other:?}"),
    }
}

#[tokio::test]
async fn select_balance_handles_revolut_itav_only_booked_vs_available_and_xxx_currency() {
    let server = MockServer::new();
    let client = setup_authorized_client(&server).await;
    let psu = PsuHeaders::background();

    // Standard account with CLBD + ITAV
    let checking_uid = AccountUid::new(DUMMY_UID_CHECKING_S1).unwrap();
    let checking_bals = client.balances(&checking_uid, &psu).await.unwrap();
    assert_eq!(
        select_balance(&checking_bals, BalancePreference::BookedFirst)
            .unwrap()
            .balance_type,
        BalanceStatus::Clbd
    );
    assert_eq!(
        select_balance(&checking_bals, BalancePreference::AvailableFirst)
            .unwrap()
            .balance_type,
        BalanceStatus::Itav
    );

    // Revolut ITAV-only account must NOT be dropped even under BookedFirst!
    let itav_uid = AccountUid::new(DUMMY_UID_REVOLUT_ITAV_S1).unwrap();
    let itav_bals = client.balances(&itav_uid, &psu).await.unwrap();
    let chosen_itav = select_balance(&itav_bals, BalancePreference::BookedFirst).unwrap();
    assert_eq!(chosen_itav.balance_type, BalanceStatus::Itav);
    assert_eq!(
        chosen_itav.balance_amount.amount,
        Decimal::from_str("412.75").unwrap()
    );

    // Multi-currency XXX credit card balance stays isolated from credit_limit
    let multi_uid = AccountUid::new(DUMMY_UID_MULTICURRENCY_S1).unwrap();
    let multi_details = client.account_details(&multi_uid, &psu).await.unwrap();
    assert!(multi_details.currency.is_unknown_or_multi());
    assert_eq!(
        multi_details.credit_limit.as_ref().unwrap().amount,
        Decimal::from_str("5000.00").unwrap()
    );
    let multi_bals = client.balances(&multi_uid, &psu).await.unwrap();
    let chosen_multi = select_balance(
        &multi_bals,
        BalancePreference::Custom(&[BalanceStatus::Clbd]),
    )
    .unwrap();
    assert_eq!(chosen_multi.balance_type, BalanceStatus::Prcd);
    assert!(chosen_multi.balance_amount.currency.is_unknown_or_multi());
    assert_eq!(
        chosen_multi.balance_amount.amount,
        Decimal::from_str("-125.50").unwrap()
    );

    // Empty slice returns None
    assert!(select_balance(&[], BalancePreference::BookedFirst).is_none());
}
