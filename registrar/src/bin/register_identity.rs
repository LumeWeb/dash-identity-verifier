//! Registers a faucet-funded Platform identity (testnet by default; mainnet
//! with --network once a real funded asset-lock proof exists).
//!
//! Flow: `gen-keys` (or `derive-keys`) produces the key material; the faucet's asset-lock
//! (InstantSend) flow locks tDASH to the asset-lock public key and returns a
//! proof JSON; this tool turns that proof into an AssetLockProof and calls
//! PutIdentity::put_to_platform_and_wait_for_response_with_private_key.
//!
//! The identity's `id` field is a placeholder: the platform derives the real id
//! from the asset-lock input addresses (platform issue #3095), so whatever value
//! we put there is discarded.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::num::NonZeroUsize;

use clap::Parser;
use dash_registrar::parse_env_file;
use dash_sdk::dpp::dashcore::{Network, PrivateKey};
use dash_sdk::dpp::identity::identity_public_key::v0::IdentityPublicKeyV0;
use dash_sdk::dpp::identity::{
    Identity, IdentityPublicKey, IdentityV0, KeyType, Purpose, SecurityLevel,
};
use dash_sdk::dpp::platform_value::string_encoding::Encoding;
use dash_sdk::dpp::platform_value::{BinaryData, Identifier};
use dash_sdk::dpp::prelude::AssetLockProof;
use dash_sdk::platform::transition::put_identity::PutIdentity;
use dash_sdk::{RequestSettings, Sdk, SdkBuilder};
use rand::Rng;
use rs_dapi_client::AddressList;
use rs_sdk_trusted_context_provider::TrustedHttpContextProvider;
use simple_signer::signer::SimpleSigner;

#[derive(Parser, Debug)]
#[command(
    name = "register-identity",
    about = "Register a faucet-funded testnet Platform identity"
)]
struct Args {
    /// Env file produced by gen-keys.
    #[arg(short, long)]
    keys: String,

    /// File containing the faucet response JSON (or the raw proof hex).
    #[arg(short, long)]
    proof_file: String,

    /// Optional explicit DAPI address; omit for SDK default seeds of --network.
    #[arg(short, long)]
    address: Option<String>,

    /// Network: testnet | mainnet (devnet/regtest require --address).
    #[arg(short = 'n', long = "network", default_value = "testnet")]
    network: String,

    /// Per-request deadline in seconds for DAPI calls. State-transition
    /// confirmation can exceed the client default on loaded networks; unset
    /// uses the SDK default.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    request_timeout_secs: Option<u64>,
}

fn parse_purpose(s: &str) -> Result<Purpose, String> {
    match s.to_ascii_uppercase().as_str() {
        "AUTHENTICATION" => Ok(Purpose::AUTHENTICATION),
        "TRANSFER" => Ok(Purpose::TRANSFER),
        "VOTING" => Ok(Purpose::VOTING),
        other => Err(format!("unknown purpose '{other}'")),
    }
}

fn parse_security_level(s: &str) -> Result<SecurityLevel, String> {
    match s.to_ascii_uppercase().as_str() {
        "MASTER" => Ok(SecurityLevel::MASTER),
        "CRITICAL" => Ok(SecurityLevel::CRITICAL),
        "HIGH" => Ok(SecurityLevel::HIGH),
        "MEDIUM" => Ok(SecurityLevel::MEDIUM),
        other => Err(format!("unknown security level '{other}'")),
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();
    let network = dash_registrar::parse_network(&args.network)?;
    let env = parse_env_file(&args.keys)?;

    // --- faucet proof -> AssetLockProof -------------------------------------
    let raw = fs::read_to_string(&args.proof_file)
        .map_err(|e| format!("read {}: {e}", args.proof_file))?;
    // Accept either the full faucet response JSON ({"assetLockProof": "<hex>"})
    // or the bare proof hex.
    let proof_hex = serde_json::from_str::<serde_json::Value>(raw.trim())
        .ok()
        .and_then(|v| {
            v.get("assetLockProof")
                .and_then(|p| p.as_str())
                .map(String::from)
        })
        .unwrap_or_else(|| raw.trim().to_string());
    let proof_bytes = hex::decode(proof_hex).map_err(|e| format!("proof hex: {e}"))?;
    let mut proof_obj: serde_json::Value =
        serde_json::from_slice(&proof_bytes).map_err(|e| format!("proof json: {e}"))?;
    // The faucet stores the compact {"instantLock","transaction","outputIndex"}
    // shape; rs-sdk's AssetLockProof enum needs the "$type":"instant" tag.
    proof_obj
        .as_object_mut()
        .ok_or_else(|| "asset lock proof is not a JSON object".to_string())?
        .insert("$type".into(), serde_json::Value::String("instant".into()));
    let asset_lock_proof: AssetLockProof =
        serde_json::from_value(proof_obj).map_err(|e| format!("AssetLockProof parse: {e}"))?;

    let asset_lock_wif = env
        .get("ASSET_LOCK_PRIVATE_KEY_WIF")
        .ok_or("keys.env: missing ASSET_LOCK_PRIVATE_KEY_WIF")?;
    let asset_lock_privkey =
        PrivateKey::from_wif(asset_lock_wif).map_err(|e| format!("asset lock WIF: {e}"))?;

    // --- identity ------------------------------------------------------------
    let mut public_keys: BTreeMap<u32, IdentityPublicKey> = BTreeMap::new();
    let mut sign_material: Vec<(IdentityPublicKey, [u8; 32])> = Vec::new();
    let mut id = 0u32;
    loop {
        let pfx = format!("IDENTITY_KEY_{id}_");
        let get = |suffix: &str| env.get(&format!("{pfx}{suffix}")).cloned();
        let (Some(pub_hex), Some(priv_hex), Some(purpose), Some(level)) = (
            get("PUBLIC_KEY_HEX"),
            get("PRIVATE_KEY_HEX"),
            get("PURPOSE"),
            get("SECURITY_LEVEL"),
        ) else {
            break;
        };
        let pubkey_bytes = hex::decode(pub_hex).map_err(|e| format!("key {id} pub hex: {e}"))?;
        let priv_bytes: [u8; 32] = hex::decode(priv_hex)
            .map_err(|e| format!("key {id} priv hex: {e}"))?
            .try_into()
            .map_err(|_| format!("key {id} private hex must be exactly 32 bytes"))?;
        let pk = IdentityPublicKey::V0(IdentityPublicKeyV0 {
            id,
            purpose: parse_purpose(&purpose)?,
            security_level: parse_security_level(&level)?,
            contract_bounds: None,
            key_type: KeyType::ECDSA_SECP256K1,
            read_only: false,
            disabled_at: None,
            data: BinaryData::from(pubkey_bytes),
        });
        sign_material.push((pk.clone(), priv_bytes));
        public_keys.insert(id, pk);
        id += 1;
    }
    if public_keys.is_empty() {
        return Err("keys.env has no IDENTITY_KEY_* entries".to_string());
    }

    // Placeholder id — the platform derives the real one from the asset-lock
    // input addresses (issue #3095), so this value is discarded.
    let mut rng = rand::thread_rng();
    let placeholder_id = Identifier::new(rng.gen::<[u8; 32]>());
    let identity: Identity = Identity::V0(IdentityV0 {
        id: placeholder_id,
        public_keys,
        balance: 0,
        revision: 0,
    });

    let mut signer = SimpleSigner::default();
    signer.add_identity_public_keys(sign_material);

    // --- sdk -----------------------------------------------------------------
    let context_provider = TrustedHttpContextProvider::new(
        network,
        None,
        NonZeroUsize::new(100).expect("non-zero cache size"),
    )
    .map_err(|e| format!("context provider: {e}"))?;
    let mut builder = match args.address.as_deref() {
        Some(addr) => SdkBuilder::new(AddressList::from_iter([addr
            .parse()
            .map_err(|e| format!("failed to parse --address {addr}: {e}"))?]))
        .with_network(network),
        None => match network {
            Network::Mainnet => SdkBuilder::new_mainnet(),
            Network::Testnet => SdkBuilder::new_testnet(),
            other => {
                return Err(format!(
                    "no SDK default seeds for {other}; provide --address explicitly"
                ));
            }
        },
    };
    if let Some(secs) = args.request_timeout_secs {
        builder = builder.with_settings(RequestSettings {
            retries: Some(3),
            timeout: Some(std::time::Duration::from_secs(secs)),
            ..Default::default()
        });
    }

    let sdk: Sdk = builder
        .with_context_provider(context_provider)
        .build()
        .map_err(|e| format!("failed to build SDK: {e}"))?;

    eprintln!("Registering identity via asset lock proof over {network} DAPI...");
    let registered = identity
        .put_to_platform_and_wait_for_response_with_private_key(
            &sdk,
            asset_lock_proof,
            &asset_lock_privkey,
            &signer,
            None,
        )
        .await
        .map_err(|e| format!("identity registration failed: {e}"))?;

    let (id_hex, id_base58, balance) = match &registered {
        Identity::V0(v0) => (
            v0.id.to_string(Encoding::Hex),
            v0.id.to_string(Encoding::Base58),
            v0.balance,
        ),
    };

    println!("Identity registered.");
    println!("IDENTITY_ID_HEX={id_hex}");
    println!("IDENTITY_ID_BASE58={id_base58}");
    println!("BALANCE_DUFFS={balance}");

    // Record the id next to the key material for downstream tools.
    let mut record = fs::OpenOptions::new()
        .append(true)
        .open(&args.keys)
        .map_err(|e| format!("append {}: {e}", args.keys))?;
    writeln!(record, "IDENTITY_ID_HEX={id_hex}")
        .and_then(|_| writeln!(record, "IDENTITY_ID_BASE58={id_base58}"))
        .map_err(|e| format!("append {}: {e}", args.keys))?;

    Ok(())
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
