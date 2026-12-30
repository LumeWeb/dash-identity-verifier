//! Derives Platform registration keys from a Dash wallet seed (BIP-39).
//!
//! Instead of `gen-keys`' throwaway randomness, this derives deterministic
//! keys via the DIP-9 identity-authentication path scheme that wallet clients
//! follow, so a funded, backed-up wallet seed can own the identity and the
//! contract this tooling registers — on testnet or mainnet.
//!
//! The seed never appears in argv or stdout: pass it through an environment
//! variable (`--seed-env`, default DASH_SEED) or a file (`--seed-file`).
//! Private material stays in the mode-600 env file; stdout shows only the
//! derivation paths and public keys, which you can compare against your
//! wallet's derived identity keys to confirm compatibility.

use std::path::PathBuf;

use clap::Parser;
use dash_registrar::{
    derive_from_seed, parse_network, write_env_file, ASSET_LOCK_CHILD, IDENTITY_KEY_SHAPES,
};
use dash_sdk::dpp::dashcore::Network;

#[derive(Parser, Debug)]
#[command(
    name = "derive-keys",
    about = "Derive identity + asset-lock keys from a Dash wallet seed (BIP-39)"
)]
struct Args {
    /// Output env file (created/truncated, mode 600), same shape as gen-keys.
    #[arg(short, long)]
    out: String,

    /// Network: testnet | mainnet. The DIP-9 path coin type differs per network.
    #[arg(long, default_value = "testnet")]
    network: String,

    /// Identity index within the seed's derivation tree (wallets increment
    /// this per identity they create; 0 is the first).
    #[arg(long, default_value_t = 0)]
    identity_index: u32,

    /// Environment variable holding the BIP-39 phrase (default: DASH_SEED).
    #[arg(long)]
    seed_env: Option<String>,

    /// File holding the BIP-39 phrase (alternative to --seed-env).
    #[arg(long)]
    seed_file: Option<PathBuf>,

    /// Environment variable holding an optional BIP-39 passphrase. Dash wallet
    /// seeds typically use none; set this only if your wallet seeded with one.
    #[arg(long)]
    passphrase_env: Option<String>,
}

fn resolve_phrase(args: &Args) -> Result<String, String> {
    match (&args.seed_file, args.seed_env.as_deref()) {
        (Some(_), Some(_)) => Err("provide exactly one of --seed-env or --seed-file".to_string()),
        (Some(path), None) => {
            let contents = std::fs::read_to_string(path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            Ok(contents.trim().to_string())
        }
        (None, Some(name)) => std::env::var(name).map_err(|_| {
            format!("environment variable {name} is not set (expected the BIP-39 phrase)")
        }),
        (None, None) => std::env::var("DASH_SEED").map_err(|_| {
            "no seed source: set DASH_SEED, or pass --seed-env NAME / --seed-file PATH".to_string()
        }),
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse();

    let network = parse_network(&args.network)?;
    if !matches!(network, Network::Mainnet | Network::Testnet) {
        return Err(format!(
            "derive-keys supports testnet | mainnet (got '{}')",
            args.network
        ));
    }

    let phrase = resolve_phrase(&args)?;
    let passphrase = match &args.passphrase_env {
        Some(name) => {
            std::env::var(name).map_err(|_| format!("environment variable {name} is not set"))?
        }
        None => String::new(),
    };

    let derived = derive_from_seed(&phrase, &passphrase, network, args.identity_index)?;

    let mut lines = vec![
        format!("NETWORK={network}"),
        "# Derived from a BIP-39 seed via the DIP-9 identity-authentication path scheme."
            .to_string(),
        format!("ASSET_LOCK_PRIVATE_KEY_WIF={}", derived.asset_lock.wif),
        format!(
            "ASSET_LOCK_PUBLIC_KEY_HEX={}",
            derived.asset_lock.public_hex
        ),
    ];
    for (i, key) in derived.identity_keys.iter().enumerate() {
        let (slot, purpose, level) = IDENTITY_KEY_SHAPES[i];
        lines.push(format!("IDENTITY_KEY_{slot}_ID={slot}"));
        lines.push(format!("IDENTITY_KEY_{slot}_PURPOSE={purpose}"));
        lines.push(format!("IDENTITY_KEY_{slot}_SECURITY_LEVEL={level}"));
        lines.push(format!(
            "IDENTITY_KEY_{slot}_PRIVATE_KEY_HEX={}",
            hex::encode(key.secret)
        ));
        lines.push(format!(
            "IDENTITY_KEY_{slot}_PUBLIC_KEY_HEX={}",
            key.public_hex
        ));
        lines.push(format!("IDENTITY_KEY_{slot}_WIF={}", key.wif));
    }
    write_env_file(&args.out, &lines)?;

    // stdout: provenance only — never private material.
    println!(
        "network: {network} (identity index {})",
        args.identity_index
    );
    println!(
        "asset-lock key (child {ASSET_LOCK_CHILD}): {}",
        derived.asset_lock.path
    );
    println!(
        "  ASSET_LOCK_PUBLIC_KEY_HEX={}",
        derived.asset_lock.public_hex
    );
    for key in &derived.identity_keys {
        println!("identity key {}: {}", key.slot, key.path);
        println!(
            "  IDENTITY_KEY_{}_PUBLIC_KEY_HEX={}",
            key.slot, key.public_hex
        );
    }
    println!("key material written to {} (mode 600)", args.out);
    println!(
        "compare the public keys above with your wallet's derived identity keys \
         to confirm compatibility."
    );
    Ok(())
}

fn main() -> Result<(), String> {
    run()
}
