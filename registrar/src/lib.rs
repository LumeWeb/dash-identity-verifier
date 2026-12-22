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

use dash_sdk::dpp::dashcore::{Network, PrivateKey};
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
    /// Identity-path slot 3 — reserved for the asset-lock key so the
    /// faucet-funding material is seed-deterministic too.
    pub asset_lock: DerivedKey,
    /// Slots 0..=2 — the three identity registration keys.
    pub identity_keys: Vec<DerivedKey>,
}

/// Key-type slot inside the DIP-9 identity-authentication path; 0 selects the
/// legacy secp256k1 registration tree (the only key type current Platform
/// identities register with).
const KEY_TYPE_SLOT_SECP256K1: u32 = 0;

/// The three identity-registration key shapes, matching what wallet clients
/// derive for a new identity and what `gen-keys` emits: AUTHENTICATION+MASTER
/// (identity maintenance), AUTHENTICATION+CRITICAL (the only shape DPP accepts
/// for a contract-create signature), and TRANSFER+CRITICAL (DPP allows only
/// CRITICAL for the TRANSFER purpose).
pub const IDENTITY_KEY_SHAPES: [(u32, &str, &str); 3] = [
    (0, "AUTHENTICATION", "MASTER"),
    (1, "AUTHENTICATION", "CRITICAL"),
    (2, "TRANSFER", "CRITICAL"),
];

/// Asset-lock key slot. Wallets do not scan this slot when discovering
/// identities, so it stays collision-free with wallet-derived keys.
pub const ASSET_LOCK_SLOT: u32 = 3;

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

    let mut identity_keys = Vec::with_capacity(IDENTITY_KEY_SHAPES.len());
    let mut asset_lock: Option<DerivedKey> = None;
    for slot in 0..=ASSET_LOCK_SLOT {
        let path = base.extend([
            ChildNumber::from_hardened_idx(KEY_TYPE_SLOT_SECP256K1)
                .map_err(|e| format!("key-type child: {e}"))?,
            ChildNumber::from_hardened_idx(identity_index)
                .map_err(|e| format!("identity-index child ({identity_index}): {e}"))?,
            ChildNumber::from_hardened_idx(slot).map_err(|e| format!("key child ({slot}): {e}"))?,
        ]);
        // The extended key zeroizes its secret on drop; copy what we need now.
        let ext = master
            .derive_priv(&path)
            .map_err(|e| format!("derivation failed at slot {slot}: {e}"))?;
        let secret: [u8; 32] = *ext.private_key.to_bytes();
        let key = PrivateKey::from_byte_array(&secret, network)
            .map_err(|e| format!("slot {slot}: private key encoding: {e}"))?;
        let derived = DerivedKey {
            slot,
            path: path.to_string(),
            secret,
            public_hex: compressed_pub_hex(&secret)?,
            wif: key.to_wif(),
        };
        if slot == ASSET_LOCK_SLOT {
            asset_lock = Some(derived);
        } else {
            identity_keys.push(derived);
        }
    }

    Ok(SeedDerived {
        network,
        asset_lock: asset_lock.expect("slot 3 always produces the asset-lock key"),
        identity_keys,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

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
    fn rejects_invalid_phrase() {
        let err = derive_from_seed("not a real mnemonic", "", Network::Testnet, 0)
            .expect_err("must fail");
        assert!(err.contains("mnemonic"), "unexpected error: {err}");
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
