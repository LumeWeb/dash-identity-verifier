//! Generates throwaway testnet key material for end-to-end fixture registration.
//!
//! Produces one asset-lock key (the faucet locks tDASH to its public key; we hold
//! the WIF) and three identity keys, and writes a mode-600 env file. Private
//! material is never printed — only the asset-lock public key goes to stdout.
//!
//! Key shapes follow DPP rules:
//! - identity maintenance needs at least one MASTER key;
//! - contract-create signatures require AUTHENTICATION + CRITICAL;
//! - TRANSFER-purpose keys must be CRITICAL.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use clap::Parser;
use dash_sdk::dpp::dashcore::{Network, PrivateKey};
use rand::Rng;
use secp256k1::{PublicKey as SecpPublicKey, Secp256k1, SecretKey};

/// Compressed (33-byte) public key hex for a 32-byte secret, via secp256k1.
fn compressed_pub_hex(secret: &[u8; 32]) -> Result<String, String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(secret).map_err(|e| format!("secp secret: {e}"))?;
    Ok(hex::encode(
        SecpPublicKey::from_secret_key(&secp, &sk).serialize(),
    ))
}

#[derive(Parser, Debug)]
#[command(
    name = "gen-keys",
    about = "Generate throwaway testnet key material for identity + contract registration"
)]
struct Args {
    /// Output env file (created/truncated, mode 600).
    #[arg(short, long)]
    out: String,

    /// Network: testnet only. Mainnet is deferred pending funding approval.
    #[arg(long, default_value = "testnet")]
    network: String,

    /// Reuse the asset-lock keypair from an existing env file instead of
    /// generating a new one (keeps an already-obtained faucet proof valid).
    #[arg(long)]
    preserve_asset_lock: Option<String>,
}

fn main() -> Result<(), String> {
    let args = Args::parse();
    let network = match args.network.to_ascii_lowercase().as_str() {
        "testnet" | "test" => Network::Testnet,
        other => {
            return Err(format!(
                "gen-keys supports testnet only (got '{other}'); mainnet is deferred"
            ));
        }
    };

    let mut rng = rand::thread_rng();
    let mut secret = [0u8; 32];

    // Asset-lock key: the faucet locks tDASH to this public key; we keep the WIF.
    // With --preserve-asset-lock, reuse an existing pair so a previously
    // obtained proof stays valid (identity_create only needs the master key added).
    let (asset_lock_wif, asset_lock_pub_hex) = match args.preserve_asset_lock.as_deref() {
        Some(path) => {
            let contents =
                std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path))?;
            let wif = contents
                .lines()
                .find_map(|l| l.strip_prefix("ASSET_LOCK_PRIVATE_KEY_WIF="))
                .map(str::to_string)
                .ok_or_else(|| format!("{path}: missing ASSET_LOCK_PRIVATE_KEY_WIF"))?;
            let pub_hex = contents
                .lines()
                .find_map(|l| l.strip_prefix("ASSET_LOCK_PUBLIC_KEY_HEX="))
                .map(str::to_string)
                .ok_or_else(|| format!("{path}: missing ASSET_LOCK_PUBLIC_KEY_HEX"))?;
            (wif, pub_hex)
        }
        None => {
            rng.fill(&mut secret);
            let asset_lock_key = PrivateKey::from_byte_array(&secret, network)
                .map_err(|e| format!("asset lock key: {e}"))?;
            (asset_lock_key.to_wif(), compressed_pub_hex(&secret)?)
        }
    };

    // Identity keys. identity_create requires at least one MASTER key
    // ("Identity doesn't contain any master key, thus can not be updated").
    // Key 0: AUTHENTICATION + MASTER (identity maintenance).
    // Key 1: AUTHENTICATION + CRITICAL — the only key shape DPP accepts for a
    // contract-create signature.
    // Key 2: TRANSFER + CRITICAL (DPP rule: TRANSFER purpose allows only
    // CRITICAL) so funds can move off this identity later.
    let mut lines = vec![
        format!("NETWORK={network}"),
        format!("ASSET_LOCK_PRIVATE_KEY_WIF={asset_lock_wif}"),
        format!("ASSET_LOCK_PUBLIC_KEY_HEX={asset_lock_pub_hex}"),
    ];
    for (id, purpose, level) in [
        (0u32, "AUTHENTICATION", "MASTER"),
        (1, "AUTHENTICATION", "CRITICAL"),
        (2, "TRANSFER", "CRITICAL"),
    ] {
        rng.fill(&mut secret);
        let key = PrivateKey::from_byte_array(&secret, network)
            .map_err(|e| format!("identity key {id}: {e}"))?;
        lines.push(format!("IDENTITY_KEY_{id}_ID={id}"));
        lines.push(format!("IDENTITY_KEY_{id}_PURPOSE={purpose}"));
        lines.push(format!("IDENTITY_KEY_{id}_SECURITY_LEVEL={level}"));
        lines.push(format!(
            "IDENTITY_KEY_{id}_PRIVATE_KEY_HEX={}",
            hex::encode(secret)
        ));
        lines.push(format!(
            "IDENTITY_KEY_{id}_PUBLIC_KEY_HEX={}",
            compressed_pub_hex(&secret)?
        ));
        lines.push(format!("IDENTITY_KEY_{id}_WIF={}", key.to_wif()));
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&args.out)
        .map_err(|e| format!("open {}: {e}", args.out))?;
    file.write_all(lines.join("\n").as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|e| format!("write {}: {e}", args.out))?;

    println!("ASSET_LOCK_PUBLIC_KEY_HEX={asset_lock_pub_hex}");
    println!("key material written to {} (mode 600)", args.out);
    Ok(())
}
