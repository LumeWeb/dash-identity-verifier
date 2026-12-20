//! Offline wiring tests using the SDK's mock client: prove that our read functions issue the
//! expected Platform queries and map results/errors, without touching a live network.

use dash_identity_verifier::read;
use dash_sdk::dpp::identity::IdentityV0;
use dash_sdk::dpp::prelude::{Identifier, Identity};
use dash_sdk::Sdk;

fn test_id() -> Identifier {
    Identifier::from_bytes(&[7u8; 32]).expect("valid identifier")
}

#[tokio::test]
async fn identity_fetch_roundtrips_through_mock() {
    let mut sdk = Sdk::new_mock();
    let id = test_id();
    let expected = Identity::from(IdentityV0 {
        id,
        ..Default::default()
    });
    sdk.mock()
        .expect_fetch(id, Some(expected))
        .await
        .expect("mock expectation set");

    let dto = read::get_identity(&sdk, &read::identifier_hex(&id))
        .await
        .expect("identity fetch");
    assert_eq!(dto.identity_id, read::identifier_hex(&id));
}

#[tokio::test]
async fn identity_not_found_maps_to_404() {
    let mut sdk = Sdk::new_mock();
    let id = test_id();
    sdk.mock()
        .expect_fetch(id, None::<Identity>)
        .await
        .expect("mock expectation set");

    let err = read::get_identity(&sdk, &read::identifier_hex(&id))
        .await
        .expect_err("missing identity must error");
    assert_eq!(err.status(), axum::http::StatusCode::NOT_FOUND);
    assert_eq!(err.code(), "not_found");
}

#[tokio::test]
async fn invalid_identifier_maps_to_400() {
    let sdk = Sdk::new_mock();
    let err = read::get_identity(&sdk, "not-a-valid-identifier")
        .await
        .expect_err("must error");
    assert_eq!(err.code(), "invalid_identifier");
    assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn key_fetch_exposes_public_key_and_metadata() {
    let mut sdk = Sdk::new_mock();
    let id = test_id();
    let data = vec![0x02u8; 33];
    let key = dash_sdk::dpp::identity::IdentityPublicKey::V0(
        dash_sdk::dpp::identity::identity_public_key::v0::IdentityPublicKeyV0 {
            id: 0,
            purpose: dash_sdk::dpp::identity::Purpose::AUTHENTICATION,
            security_level: dash_sdk::dpp::identity::SecurityLevel::HIGH,
            contract_bounds: None,
            key_type: dash_sdk::dpp::identity::KeyType::ECDSA_SECP256K1,
            read_only: false,
            data: dash_sdk::dpp::platform_value::BinaryData::new(data.clone()),
            disabled_at: None,
        },
    );
    let expected = Identity::from(IdentityV0 {
        id,
        public_keys: [(0u32, key)].into_iter().collect(),
        ..Default::default()
    });
    sdk.mock()
        .expect_fetch(id, Some(expected))
        .await
        .expect("mock expectation set");

    let dto = read::get_key(&sdk, &read::identifier_hex(&id), 0)
        .await
        .expect("key fetch");
    assert_eq!(dto.public_key, read::bytes_hex(&data));
    assert_eq!(
        dto.purpose,
        dash_sdk::dpp::identity::Purpose::AUTHENTICATION.to_string()
    );
    assert_eq!(
        dto.key_type,
        dash_sdk::dpp::identity::KeyType::ECDSA_SECP256K1.to_string()
    );
    assert!(!dto.read_only);
}

#[tokio::test]
async fn budget_fetch_returns_remaining_credits() {
    let mut sdk = Sdk::new_mock();
    let id = test_id();
    let query =
        dash_sdk::platform::identity_keys_remaining_budgets::IdentityKeysRemainingBudgetsQuery {
            identity_id: id,
            key_ids: vec![3],
        };
    let expected: dash_sdk::platform::identity_keys_remaining_budgets::IdentityKeysRemainingBudgets =
        [(3u32, Some(250_000_000u64))].into_iter().collect();
    sdk.mock()
        .expect_fetch(query, Some(expected))
        .await
        .expect("mock expectation set");

    let dto = read::get_budget(&sdk, &read::identifier_hex(&id), 3)
        .await
        .expect("budget fetch");
    assert_eq!(dto.remaining_budget, Some(250_000_000));
}
