//! Generates throwaway testnet key material for end-to-end fixture registration.
//! For keys derived from a real wallet seed, see `derive-keys`.
//!
//! Produces one asset-lock key (the faucet locks tDASH to its public key; we hold
//! the WIF) and four identity keys, and writes a mode-600 env file. Private
//! material is never printed — only the asset-lock public key goes to stdout.
//!
//! Key shapes follow DPP rules:
//! - identity maintenance needs at least one MASTER key;
//! - contract-create signatures require AUTHENTICATION + CRITICAL;
//! - TRANSFER-purpose keys must be CRITICAL.
//! - AUTHENTICATION + HIGH is the login shape portal policy accepts (it refuses
//!   MASTER/CRITICAL auth keys at login).

use clap::Parser;
use dash_registrar::{
    compressed_pub_hex, parse_env_file, parse_network, write_env_file, IDENTITY_KEY_SHAPES,
};
use dash_sdk::dpp::dashcore::{Network, PrivateKey};
use rand::Rng;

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
    let network = parse_network(&args.network)?;
    if !matches!(network, Network::Testnet) {
        return Err(format!(
            "gen-keys supports testnet only (got '{}'); mainnet is deferred",
            args.network
        ));
    }

    let mut rng = rand::thread_rng();
    let mut secret = [0u8; 32];

    // Asset-lock key: the faucet locks tDASH to this public key; we keep the WIF.
    // With --preserve-asset-lock, reuse an existing pair so a previously
    // obtained proof stays valid (identity_create only needs the master key added).
    let (asset_lock_wif, asset_lock_pub_hex) = match args.preserve_asset_lock.as_deref() {
        Some(path) => {
            let env = parse_env_file(path)?;
            let wif = env
                .get("ASSET_LOCK_PRIVATE_KEY_WIF")
                .cloned()
                .ok_or_else(|| format!("{path}: missing ASSET_LOCK_PRIVATE_KEY_WIF"))?;
            let pub_hex = env
                .get("ASSET_LOCK_PUBLIC_KEY_HEX")
                .cloned()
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
    // Key 3: AUTHENTICATION + HIGH — the login shape portal policy requires.
    let mut lines = vec![
        format!("NETWORK={network}"),
        format!("ASSET_LOCK_PRIVATE_KEY_WIF={asset_lock_wif}"),
        format!("ASSET_LOCK_PUBLIC_KEY_HEX={asset_lock_pub_hex}"),
    ];
    for (slot, purpose, level) in IDENTITY_KEY_SHAPES {
        rng.fill(&mut secret);
        let key = PrivateKey::from_byte_array(&secret, network)
            .map_err(|e| format!("identity key {slot}: {e}"))?;
        lines.push(format!("IDENTITY_KEY_{slot}_ID={slot}"));
        lines.push(format!("IDENTITY_KEY_{slot}_PURPOSE={purpose}"));
        lines.push(format!("IDENTITY_KEY_{slot}_SECURITY_LEVEL={level}"));
        lines.push(format!(
            "IDENTITY_KEY_{slot}_PRIVATE_KEY_HEX={}",
            hex::encode(secret)
        ));
        lines.push(format!(
            "IDENTITY_KEY_{slot}_PUBLIC_KEY_HEX={}",
            compressed_pub_hex(&secret)?
        ));
        lines.push(format!("IDENTITY_KEY_{slot}_WIF={}", key.to_wif()));
    }

    write_env_file(&args.out, &lines)?;

    println!("ASSET_LOCK_PUBLIC_KEY_HEX={asset_lock_pub_hex}");
    println!("key material written to {} (mode 600)", args.out);
    Ok(())
}
