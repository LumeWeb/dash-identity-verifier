//! Shared helpers for the registrar fixture tooling.
//!
//! Both `gen-keys` (throwaway random keys) and `derive-keys` (deterministic
//! keys from a wallet seed) emit the same env-file shape consumed by
//! `register-identity`, `register-contract`, and `fund-identity`. Keeping the
//! key encoding, env-file I/O, network parsing, and seed derivation in one
//! place means the two generators cannot drift apart.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use dash_sdk::dpp::dashcore::transaction::special_transaction::TransactionPayload;
use dash_sdk::dpp::dashcore::{Network, OutPoint, PrivateKey, PublicKey, Transaction};
use dash_sdk::dpp::identity::state_transition::asset_lock_proof::chain::ChainAssetLockProof;
use dash_sdk::dpp::prelude::AssetLockProof;
use key_wallet::bip32::{ChildNumber, DerivationPath, ExtendedPrivKey};
use key_wallet::dip9::{
    IDENTITY_AUTHENTICATION_PATH_MAINNET, IDENTITY_AUTHENTICATION_PATH_TESTNET,
};
use key_wallet::mnemonic::Mnemonic;
use secp256k1::{PublicKey as SecpPublicKey, Secp256k1, SecretKey};

/// Parse a network name (mainnet | testnet | devnet | regtest).
pub fn parse_network(s: &str) -> Result<Network, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(Network::Mainnet),
        "testnet" | "test" => Ok(Network::Testnet),
        "devnet" | "dev" => Ok(Network::Devnet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!(
            "unknown network '{other}' (expected mainnet | testnet | devnet | regtest)"
        )),
    }
}

/// Compressed (33-byte) public key hex for a 32-byte secret, via secp256k1.
pub fn compressed_pub_hex(secret: &[u8; 32]) -> Result<String, String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(secret).map_err(|e| format!("secp secret: {e}"))?;
    Ok(hex::encode(
        SecpPublicKey::from_secret_key(&secp, &sk).serialize(),
    ))
}

/// Write env-file lines to `path` (created/truncated; permissions tightened to
/// 0600 even when the path pre-exists; trailing newline).
pub fn write_env_file(path: &str, lines: &[String]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))?;
    // OpenOptions::mode only applies to newly created files; an existing path
    // keeps its previous permissions, so tighten them explicitly before writing.
    file.set_permissions(<std::fs::Permissions as PermissionsExt>::from_mode(0o600))
        .map_err(|e| format!("chmod {path}: {e}"))?;
    let mut contents = lines.join("\n");
    contents.push('\n');
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("write {path}: {e}"))
}

/// Parse a KEY=VALUE env file (blank lines and `#` comments skipped).
pub fn parse_env_file(path: &str) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let contents = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("bad line in {path}: {line}"))?;
        map.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(map)
}

/// Load an asset-lock proof file: full faucet response JSON or bare hex. The
/// result carries the `$type` discriminator rs-sdk's AssetLockProof enum
/// needs; one already present (e.g. a chain proof) passes through untouched.
pub fn load_proof_json(path: &str) -> Result<serde_json::Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let raw = raw.trim();
    let proof_hex = match serde_json::from_str::<serde_json::Value>(raw).ok() {
        Some(v) if v.is_object() => v
            .get("assetLockProof")
            .and_then(|p| p.as_str())
            .ok_or_else(|| format!("{path}: JSON object has no assetLockProof field"))?
            .to_string(),
        _ => raw.to_string(),
    };
    let proof_bytes = hex::decode(proof_hex).map_err(|e| format!("proof hex: {e}"))?;
    let mut proof_obj: serde_json::Value =
        serde_json::from_slice(&proof_bytes).map_err(|e| format!("proof json: {e}"))?;
    // The faucet stores the compact instantLock/transaction/outputIndex shape,
    // and rs-sdk's AssetLockProof enum needs an instant-type discriminator that
    // the faucet file lacks. A file already carrying one passes through untouched.
    if proof_obj.get("$type").is_none() {
        proof_obj
            .as_object_mut()
            .ok_or_else(|| "asset lock proof is not a JSON object".to_string())?
            .insert("$type".into(), serde_json::Value::String("instant".into()));
    }
    Ok(proof_obj)
}

/// Validate the credit output a chain proof will reference and return its duffs.
/// Mirrors Drive's payload/vout/P2PKH checks; the key-hash guard is extra — a
/// foreign key would otherwise pass locally and fail only after broadcast.
pub fn validate_chain_funding_output(
    transaction: &Transaction,
    vout: u32,
    owner_public_key: &PublicKey,
) -> Result<u64, String> {
    let payload = match &transaction.special_transaction_payload {
        Some(TransactionPayload::AssetLockPayloadType(payload)) => payload,
        _ => return Err("funding transaction has no asset-lock special payload".into()),
    };
    let output = payload
        .credit_outputs
        .get(vout as usize)
        .ok_or_else(|| format!("no credit output at index {vout} in the funding transaction"))?;
    if !output.script_pubkey.is_p2pkh() {
        return Err(format!("credit output {vout} is not P2PKH"));
    }
    let owner_hash = owner_public_key.pubkey_hash();
    let expected: &[u8] = owner_hash.as_ref();
    if output.script_pubkey.p2pkh_public_key_hash_bytes() != Some(expected) {
        return Err(format!(
            "credit output {vout} pays to a different key than the asset-lock public key \
             (expected hash160 {})",
            hex::encode(expected)
        ));
    }
    Ok(output.value)
}

/// Build the Chain asset-lock proof for a chain-locked funding tx's credit
/// output. `height` is the mined block height: Drive accepts a chain proof only
/// while tx_height <= core_chain_locked_height, so that is always in range.
pub fn chain_asset_lock_proof(transaction: &Transaction, vout: u32, height: u32) -> AssetLockProof {
    AssetLockProof::Chain(ChainAssetLockProof {
        core_chain_locked_height: height,
        out_point: OutPoint::new(transaction.txid(), vout),
    })
}

// --- seed derivation ---------------------------------------------------------

/// A derived key plus its provenance. `secret` is the 32-byte secp256k1 scalar.
#[derive(Debug, Clone)]
pub struct DerivedKey {
    pub slot: u32,
    pub path: String,
    pub secret: [u8; 32],
    pub public_hex: String,
    pub wif: String,
}

/// Registration material derived from one BIP-39 seed.
#[derive(Debug)]
pub struct SeedDerived {
    pub network: Network,
    /// Asset-lock key at path child 4, past the contiguous identity-key range,
    /// so seed-scanning wallet clients never derive funding material.
    pub asset_lock: DerivedKey,
    /// Env slots 0..=3 from IDENTITY_KEY_SHAPES, derived at the matching path
    /// children 0..=3: wallet clients derive registration keys contiguously,
    /// so child and slot stay 1:1 for every shape.
    pub identity_keys: Vec<DerivedKey>,
}

/// Key-type slot inside the DIP-9 identity-authentication path; 0 selects the
/// legacy secp256k1 registration tree (the only key type current Platform
/// identities register with).
const KEY_TYPE_SLOT_SECP256K1: u32 = 0;

/// Identity key shapes both generators emit, in env-slot order: MASTER auth
/// (maintenance), CRITICAL auth (contract-create), TRANSFER CRITICAL (funds),
/// and HIGH auth (portal login). Slot ids stay contiguous from 0.
pub const IDENTITY_KEY_SHAPES: [(u32, &str, &str); 4] = [
    (0, "AUTHENTICATION", "MASTER"),
    (1, "AUTHENTICATION", "CRITICAL"),
    (2, "TRANSFER", "CRITICAL"),
    (3, "AUTHENTICATION", "HIGH"),
];

/// Path child of the asset-lock key: one past the contiguous identity-key
/// range so seed-scanning wallet clients never derive it. Pre-HIGH-slot
/// registrations derived it at child 3; their material no longer re-derives.
pub const ASSET_LOCK_CHILD: u32 = 4;

/// Derive registration material from a BIP-39 mnemonic (a Dash wallet seed).
///
/// Path scheme: the DIP-9 identity-authentication branch
/// `m/9'/{coin}'/5'/0'/0'/{identity_index}'/{key_index}'`, where coin' is 5'
/// on mainnet and 1' on testnet. This is the scheme Dash wallet clients follow
/// for Platform identity keys, so one mnemonic yields the same keys in every
/// compatible client.
pub fn derive_from_seed(
    phrase: &str,
    passphrase: &str,
    network: Network,
    identity_index: u32,
) -> Result<SeedDerived, String> {
    let mnemonic =
        Mnemonic::from_phrase(phrase.trim()).map_err(|e| format!("invalid BIP-39 phrase: {e}"))?;
    let seed = mnemonic.to_seed(passphrase);

    let master = ExtendedPrivKey::new_master(network, &seed[..])
        .map_err(|e| format!("master key from seed: {e}"))?;

    let base: DerivationPath = match network {
        Network::Mainnet => IDENTITY_AUTHENTICATION_PATH_MAINNET.into(),
        _ => IDENTITY_AUTHENTICATION_PATH_TESTNET.into(),
    };

    // Derive one key at a hardened child below the identity-index node.
    let derive_at = |child: u32, slot: u32| -> Result<DerivedKey, String> {
        let path = base.extend([
            ChildNumber::from_hardened_idx(KEY_TYPE_SLOT_SECP256K1)
                .map_err(|e| format!("key-type child: {e}"))?,
            ChildNumber::from_hardened_idx(identity_index)
                .map_err(|e| format!("identity-index child ({identity_index}): {e}"))?,
            ChildNumber::from_hardened_idx(child)
                .map_err(|e| format!("key child ({child}): {e}"))?,
        ]);
        // The extended key zeroizes its secret on drop; copy what we need now.
        let ext = master
            .derive_priv(&path)
            .map_err(|e| format!("derivation failed at slot {slot}: {e}"))?;
        let secret: [u8; 32] = *ext.private_key.to_bytes();
        let key = PrivateKey::from_byte_array(&secret, network)
            .map_err(|e| format!("slot {slot}: private key encoding: {e}"))?;
        Ok(DerivedKey {
            slot,
            path: path.to_string(),
            secret,
            public_hex: compressed_pub_hex(&secret)?,
            wif: key.to_wif(),
        })
    };

    // Wallet clients derive registration keys at contiguous children 0..key_count,
    // so each shape derives at its slot's child and the asset lock sits past them.
    let mut identity_keys = Vec::with_capacity(IDENTITY_KEY_SHAPES.len());
    for &(slot, _purpose, _level) in IDENTITY_KEY_SHAPES.iter() {
        identity_keys.push(derive_at(slot, slot)?);
    }

    Ok(SeedDerived {
        network,
        asset_lock: derive_at(ASSET_LOCK_CHILD, ASSET_LOCK_CHILD)?,
        identity_keys,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use dash_sdk::dpp::dashcore::consensus::Encodable;
    use dash_sdk::dpp::dashcore::transaction::special_transaction::asset_lock::AssetLockPayload;
    use dash_sdk::dpp::dashcore::InstantLock;
    use dash_sdk::dpp::dashcore::{ScriptBuf, TxIn, TxOut};
    use dash_sdk::dpp::platform_value::BinaryData;

    // Classic BIP-39 test phrase — zero real value, safe to embed.
    const TEST_PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn derivation_is_deterministic() {
        let a = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 0).expect("derive");
        let b = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 0).expect("derive");
        assert_eq!(a.asset_lock.secret, b.asset_lock.secret);
        assert_eq!(a.asset_lock.path, b.asset_lock.path);
        for (x, y) in a.identity_keys.iter().zip(&b.identity_keys) {
            assert_eq!(x.secret, y.secret);
            assert_eq!(x.path, y.path);
            assert_eq!(x.public_hex, y.public_hex);
        }
    }

    #[test]
    fn network_selects_coin_type_path() {
        let t = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 0).expect("derive");
        let m = derive_from_seed(TEST_PHRASE, "", Network::Mainnet, 0).expect("derive");
        assert!(t.identity_keys[0].path.starts_with("m/9'/1'/5'/0'/0'/0'/"));
        assert!(m.identity_keys[0].path.starts_with("m/9'/5'/5'/0'/0'/0'/"));
        assert_ne!(t.identity_keys[0].secret, m.identity_keys[0].secret);
    }

    #[test]
    fn identity_index_changes_derivation() {
        let a = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 0).expect("derive");
        let b = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 1).expect("derive");
        assert_ne!(a.identity_keys[0].secret, b.identity_keys[0].secret);
        assert_ne!(a.asset_lock.secret, b.asset_lock.secret);
    }

    #[test]
    fn wif_and_public_key_round_trip() {
        let d = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 0).expect("derive");
        for k in std::iter::once(&d.asset_lock).chain(d.identity_keys.iter()) {
            let key = PrivateKey::from_byte_array(&k.secret, Network::Testnet).expect("rebuild");
            assert_eq!(key.to_wif(), k.wif);
            assert_eq!(compressed_pub_hex(&k.secret).expect("pub"), k.public_hex);
            assert_eq!(k.public_hex.len(), 66); // compressed hex
        }
    }

    #[test]
    fn identity_keys_derive_contiguously_asset_lock_past_the_range() {
        let d = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 0).expect("derive");
        assert_eq!(d.identity_keys.len(), IDENTITY_KEY_SHAPES.len());
        // Wallet clients scan children 0..key_count, so every slot must derive at
        // its own child; a gap would hide later keys from seed-based wallets.
        for (i, key) in d.identity_keys.iter().enumerate() {
            assert_eq!(key.slot, IDENTITY_KEY_SHAPES[i].0);
            let expected = format!("{}'", key.slot);
            assert!(
                key.path.ends_with(&expected),
                "slot {} path {}",
                key.slot,
                key.path
            );
        }
        // Scans must not collide with funding material, so pin the invariant
        // directly rather than echoing the constant: the asset-lock child must
        // exceed every identity slot and its path ends at the hard-coded 4'.
        let max_identity_slot = IDENTITY_KEY_SHAPES
            .iter()
            .map(|s| s.0)
            .max()
            .expect("shapes");
        assert!(
            ASSET_LOCK_CHILD > max_identity_slot,
            "asset-lock child {ASSET_LOCK_CHILD} collides with identity slots 0..={max_identity_slot}"
        );
        assert!(
            d.asset_lock.path.ends_with("4'"),
            "asset lock path {}",
            d.asset_lock.path
        );
    }

    #[test]
    fn generated_env_layout_scans_contiguously() {
        // register-identity reads IDENTITY_KEY_{id}_* in order until a slot is
        // missing, so the emitted layout must stay contiguous from 0. This test
        // writes the same lines derive-keys emits and scans them back.
        let d = derive_from_seed(TEST_PHRASE, "", Network::Testnet, 0).expect("derive");
        let dir = std::env::temp_dir().join(format!("dash-registrar-scan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("keys.env");
        let mut lines = vec!["NETWORK=testnet".to_string()];
        for (i, key) in d.identity_keys.iter().enumerate() {
            let (slot, purpose, level) = IDENTITY_KEY_SHAPES[i];
            lines.push(format!("IDENTITY_KEY_{slot}_ID={slot}"));
            lines.push(format!("IDENTITY_KEY_{slot}_PURPOSE={purpose}"));
            lines.push(format!("IDENTITY_KEY_{slot}_SECURITY_LEVEL={level}"));
            lines.push(format!(
                "IDENTITY_KEY_{slot}_PUBLIC_KEY_HEX={}",
                key.public_hex
            ));
            lines.push(format!(
                "IDENTITY_KEY_{slot}_PRIVATE_KEY_HEX={}",
                hex::encode(key.secret)
            ));
        }
        write_env_file(path.to_str().unwrap(), &lines).expect("write");
        let env = parse_env_file(path.to_str().unwrap()).expect("parse");
        let mut found = 0u32;
        loop {
            if !env.contains_key(&format!("IDENTITY_KEY_{found}_PUBLIC_KEY_HEX")) {
                break;
            }
            found += 1;
        }
        assert_eq!(found as usize, d.identity_keys.len());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_invalid_phrase() {
        let err = derive_from_seed("not a real mnemonic", "", Network::Testnet, 0)
            .expect_err("must fail");
        assert!(err.contains("mnemonic"), "unexpected error: {err}");
    }

    #[test]
    fn load_proof_json_accepts_faucet_envelope() {
        let dir = std::env::temp_dir().join(format!(
            "dash-registrar-proof-envelope-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("proof.json");
        let inner = serde_json::json!({
            "instantLock": "ab",
            "transaction": "cd",
            "outputIndex": 2,
        });
        let envelope = serde_json::json!({
            "assetLockProof": hex::encode(serde_json::to_vec(&inner).expect("encode")),
            "txid": "0000000000000000000000000000000000000000000000000000000000000001",
            "creditsAmount": 1000,
        });
        std::fs::write(&path, serde_json::to_string(&envelope).unwrap()).expect("seed file");

        let loaded = super::load_proof_json(path.to_str().unwrap()).expect("load");
        assert_eq!(loaded["$type"], serde_json::json!("instant"));
        assert_eq!(loaded["outputIndex"], serde_json::json!(2));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_proof_json_output_parses_as_instant_asset_lock_proof() {
        // The chain proof path accepts --proof-file by parsing the loaded object
        // into the SDK's instant variant; pin that glue here.
        let dir = std::env::temp_dir().join(format!(
            "dash-registrar-proof-roundtrip-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("proof.json");

        let owner = test_key(7);
        let tx = asset_lock_tx(&owner, 100_000_000);
        let mut tx_blob = Vec::new();
        tx.consensus_encode(&mut tx_blob)
            .expect("encode funding tx");
        let mut lock_blob = Vec::new();
        InstantLock::default()
            .consensus_encode(&mut lock_blob)
            .expect("encode instant lock");

        // BinaryData produces the same base64 wire shape RawInstantLockProof expects.
        let inner = serde_json::json!({
            "instantLock": serde_json::to_value(BinaryData::new(lock_blob)).expect("lock value"),
            "transaction": serde_json::to_value(BinaryData::new(tx_blob)).expect("tx value"),
            "outputIndex": 0,
        });
        let envelope = serde_json::json!({
            "assetLockProof": hex::encode(serde_json::to_vec(&inner).expect("encode")),
        });
        std::fs::write(&path, serde_json::to_string(&envelope).unwrap()).expect("seed file");

        let loaded = super::load_proof_json(path.to_str().unwrap()).expect("load");
        let proof: AssetLockProof = serde_json::from_value(loaded).expect("parse instant proof");
        match proof {
            AssetLockProof::Instant(instant) => {
                assert_eq!(instant.transaction.txid(), tx.txid());
                assert_eq!(instant.output_index, 0);
            }
            AssetLockProof::Chain(_) => panic!("expected the instant variant"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_proof_json_accepts_bare_hex() {
        let dir = std::env::temp_dir().join(format!(
            "dash-registrar-proof-barehex-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("proof.hex");
        let inner = serde_json::json!({"instantLock": "ab", "outputIndex": 0});
        std::fs::write(
            &path,
            format!(
                "{}\n",
                hex::encode(serde_json::to_vec(&inner).expect("encode"))
            ),
        )
        .expect("seed file");

        let loaded = super::load_proof_json(path.to_str().unwrap()).expect("load");
        assert_eq!(loaded["$type"], serde_json::json!("instant"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_proof_json_passes_through_existing_type_tag() {
        let dir = std::env::temp_dir().join(format!(
            "dash-registrar-proof-typetag-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("chain.json");
        let inner = serde_json::json!({"$type": "chain", "coreChainLockedHeight": 5});
        std::fs::write(
            &path,
            hex::encode(serde_json::to_vec(&inner).expect("encode")),
        )
        .expect("seed file");

        let loaded = super::load_proof_json(path.to_str().unwrap()).expect("load");
        assert_eq!(loaded["$type"], serde_json::json!("chain"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_proof_json_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!(
            "dash-registrar-proof-garbage-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("bad.hex");
        std::fs::write(&path, "not hex at all").expect("seed file");
        let err = super::load_proof_json(path.to_str().unwrap()).expect_err("must fail");
        assert!(err.contains("proof hex"), "unexpected error: {err}");

        let path2 = dir.join("no-field.json");
        std::fs::write(&path2, "{\"txid\": \"01\"}").expect("seed file");
        let err = super::load_proof_json(path2.to_str().unwrap()).expect_err("must fail");
        assert!(err.contains("assetLockProof"), "unexpected error: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn asset_lock_tx(owner: &PrivateKey, value: u64) -> Transaction {
        let script = ScriptBuf::new_p2pkh(&owner.public_key().pubkey_hash());
        Transaction {
            version: 3,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: 0,
                witness: Default::default(),
            }],
            output: vec![],
            special_transaction_payload: Some(TransactionPayload::AssetLockPayloadType(
                AssetLockPayload {
                    version: 1,
                    credit_outputs: vec![TxOut {
                        value,
                        script_pubkey: script,
                    }],
                },
            )),
        }
    }

    fn test_key(byte: u8) -> PrivateKey {
        PrivateKey::from_byte_array(&[byte; 32], Network::Testnet).expect("valid test key")
    }

    #[test]
    fn chain_funding_output_validation_accepts_the_owned_p2pkh_credit_output() {
        let owner = test_key(2);
        let tx = asset_lock_tx(&owner, 100_000_000);
        assert_eq!(
            super::validate_chain_funding_output(&tx, 0, &owner.public_key()),
            Ok(100_000_000)
        );
    }

    #[test]
    fn chain_funding_output_validation_rejects_a_foreign_key() {
        let owner = test_key(2);
        let tx = asset_lock_tx(&owner, 1);
        let stranger = test_key(3);
        let err = super::validate_chain_funding_output(&tx, 0, &stranger.public_key())
            .expect_err("must fail");
        assert!(err.contains("different key"), "unexpected error: {err}");
    }

    #[test]
    fn chain_funding_output_validation_rejects_bad_shapes() {
        let owner = test_key(2);
        let mut plain = asset_lock_tx(&owner, 1);
        plain.special_transaction_payload = None;
        assert!(super::validate_chain_funding_output(&plain, 0, &owner.public_key()).is_err());

        // Output index past the credit outputs.
        let tx = asset_lock_tx(&owner, 1);
        assert!(super::validate_chain_funding_output(&tx, 1, &owner.public_key()).is_err());

        let mut non_p2pkh = asset_lock_tx(&owner, 1);
        if let Some(TransactionPayload::AssetLockPayloadType(payload)) =
            &mut non_p2pkh.special_transaction_payload
        {
            payload.credit_outputs[0].script_pubkey = ScriptBuf::new_op_return(&[]);
        }
        let err = super::validate_chain_funding_output(&non_p2pkh, 0, &owner.public_key())
            .expect_err("must fail");
        assert!(err.contains("not P2PKH"), "unexpected error: {err}");
    }

    #[test]
    fn chain_proof_pins_outpoint_height_and_wire_shape() {
        let owner = test_key(4);
        let tx = asset_lock_tx(&owner, 1);
        let proof = super::chain_asset_lock_proof(&tx, 0, 12345);

        match &proof {
            AssetLockProof::Chain(chain) => {
                assert_eq!(chain.core_chain_locked_height, 12345);
                assert_eq!(chain.out_point.txid, tx.txid());
                assert_eq!(chain.out_point.vout, 0);
            }
            other => panic!("expected a chain proof, got {other:?}"),
        }

        // The wire shape the node receives: internally tagged, camelCase,
        // outPoint in dashcore's human-readable "<txid>:<vout>" string form.
        let json = serde_json::to_value(&proof).expect("serialize");
        assert_eq!(json["$type"], serde_json::json!("chain"));
        assert_eq!(json["coreChainLockedHeight"], serde_json::json!(12345));
        assert_eq!(
            json["outPoint"],
            serde_json::json!(format!("{}:0", tx.txid()))
        );
    }

    #[test]
    fn env_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("dash-registrar-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("keys.env");
        let lines: Vec<String> = vec!["A=1".into(), "# comment".into(), "B=2".into()];
        write_env_file(path.to_str().unwrap(), &lines).expect("write");
        let parsed = parse_env_file(path.to_str().unwrap()).expect("parse");
        assert_eq!(parsed.get("A").map(String::as_str), Some("1"));
        assert_eq!(parsed.get("B").map(String::as_str), Some("2"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn env_file_tightens_preexisting_permissions() {
        let dir = std::env::temp_dir().join(format!("dash-registrar-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("keys.env");
        std::fs::write(&path, "OLD=1").expect("seed file");
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as PermissionsExt>::from_mode(0o644),
        )
        .expect("loosen");
        write_env_file(path.to_str().unwrap(), &["NEW=2".to_string()]).expect("write");
        let meta = std::fs::metadata(&path).expect("stat");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).ok();
    }
}
