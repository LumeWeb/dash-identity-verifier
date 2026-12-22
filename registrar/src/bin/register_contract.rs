//! Registers a minimal data contract on Dash Platform for end-to-end checks.
//!
//! Reads a contract JSON fixture, takes the identity that should own it, reads
//! the signing private key from an environment variable (kept out of process
//! listings), fetches the identity from Platform, and finds which of its public
//! keys matches the supplied private key (AUTHENTICATION + CRITICAL +
//! ECDSA_SECP256K1 — the only key shape DPP accepts for a contract-create
//! signature), and broadcasts a DataContractCreate state transition.
//!
//! The `id` and `ownerId` in the fixture are intentionally overridden: the
//! on-chain contract id is regenerated deterministically from
//! (owner_identity_id, identity_nonce) and the owner is set to the supplied
//! identity, so any values in the file are dropped.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use dash_registrar::parse_network;
use dash_sdk::platform::transition::put_contract::PutContract;
use dash_sdk::platform::Fetch;
use dash_sdk::{RequestSettings, Sdk, SdkBuilder};
use dpp::dashcore::Network;
use dpp::data_contract::accessors::v0::{DataContractV0Getters, DataContractV0Setters};
use dpp::identity::accessors::IdentityGettersV0;
use dpp::identity::identity_public_key::accessors::v0::IdentityPublicKeyGettersV0;
use dpp::identity::signer::Signer;
use dpp::identity::{Identity, IdentityPublicKey, KeyType, Purpose, SecurityLevel};
use dpp::platform_value::string_encoding::Encoding;
use dpp::platform_value::Identifier;
use dpp::prelude::DataContract;
use rs_dapi_client::AddressList;
use rs_sdk_trusted_context_provider::TrustedHttpContextProvider;
use simple_signer::single_key_signer::SingleKeySigner;

#[derive(Parser, Debug)]
#[command(
    name = "register-contract",
    about = "Register a data contract on Dash Platform.\n\
             \n\
             The contract JSON's `id` and `ownerId` fields are\n\
             overridden — the on-chain contract id is regenerated\n\
             from (identity_id, identity_nonce) and the owner is\n\
             set to the supplied --identity."
)]
struct Args {
    /// Path to the contract JSON fixture.
    #[arg(short = 'c', long = "contract")]
    contract_file: PathBuf,

    /// Identity id (base58) that will own the new contract.
    #[arg(short = 'i', long = "identity")]
    identity_id: String,

    /// Name of the environment variable holding the identity's private
    /// signing key (WIF or 64-char hex). Reading the key from the environment
    /// instead of argv keeps it out of process listings (ps, /proc/<pid>/cmdline).
    /// Must correspond to a CRITICAL + AUTHENTICATION + ECDSA_SECP256K1 key
    /// on the identity (the only key shape DPP accepts on a contract-create
    /// signature).
    #[arg(long = "private-key-env", default_value = "CONTRACT_PRIVATE_KEY")]
    private_key_env: String,

    /// Optional explicit DAPI address. Omit to use the SDK's default
    /// seed list for --network (mainnet/testnet).
    #[arg(short = 'a', long = "address")]
    address: Option<String>,

    /// Network: mainnet | testnet | devnet | regtest. Defaults
    /// to testnet.
    #[arg(short = 'n', long = "network", default_value = "testnet")]
    network: String,

    /// Per-request deadline in seconds for DAPI calls. State-transition
    /// confirmation can exceed the client default on loaded networks; unset
    /// uses the SDK default.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    request_timeout_secs: Option<u64>,

    /// Optional devnet name (only when --network devnet).
    #[arg(long = "devnet")]
    devnet_name: Option<String>,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();

    let network = parse_network(&args.network)?;

    let identity_id = Identifier::from_string(&args.identity_id, Encoding::Base58)
        .map_err(|e| format!("invalid --identity (expected base58): {e}"))?;

    let private_key_raw = std::env::var(&args.private_key_env).map_err(|_| {
        format!(
            "environment variable {} is not set (expected the identity's private signing key)",
            args.private_key_env
        )
    })?;
    let signer = SingleKeySigner::from_string(private_key_raw.trim(), network)
        .map_err(|e| format!("invalid private key in {}: {e}", args.private_key_env))?;

    let json_bytes = std::fs::read(&args.contract_file)
        .map_err(|e| format!("failed to read {}: {e}", args.contract_file.display()))?;
    let json_value: serde_json::Value = serde_json::from_slice(&json_bytes).map_err(|e| {
        format!(
            "failed to parse {} as JSON: {e}",
            args.contract_file.display()
        )
    })?;

    // Non-validating deserialization: the file may carry an `id` /
    // `ownerId` from a fixture that we're about to overwrite, and
    // strict id-vs-owner checks would reject otherwise-valid
    // contracts. The schema itself is still parsed and shape-
    // checked. The on-chain `validate_basic_structure` runs server-
    // side during state-transition validation anyway.
    let mut data_contract: DataContract = serde_json::from_value(json_value)
        .map_err(|e| format!("failed to build DataContract from JSON: {e}"))?;

    // Set owner so the SDK's PutContract path fetches the right
    // identity nonce. `new_from_data_contract` will also re-set
    // owner_id and regenerate the contract id from
    // (owner_id, identity_nonce) — but that runs after the nonce
    // fetch, so the owner must already be correct here.
    data_contract.set_owner_id(identity_id);

    let mut builder = match args.address.as_deref() {
        Some(addr) => {
            let address = addr
                .parse()
                .map_err(|e| format!("failed to parse --address {addr}: {e}"))?;
            SdkBuilder::new(AddressList::from_iter([address])).with_network(network)
        }
        // Default seeds per network; explicit --address is required where the
        // SDK ships none (devnet/regtest).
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

    let context_provider = TrustedHttpContextProvider::new(
        network,
        args.devnet_name.clone(),
        NonZeroUsize::new(100).expect("non-zero cache size"),
    )
    .map_err(|e| format!("failed to build context provider: {e}"))?;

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

    let seeds_label = args
        .address
        .as_deref()
        .map(String::from)
        .unwrap_or_else(|| format!("default {network} seeds"));
    eprintln!(
        "Fetching identity {} from {}...",
        args.identity_id, seeds_label
    );
    let identity = Identity::fetch(&sdk, identity_id)
        .await
        .map_err(|e| format!("failed to fetch identity: {e}"))?
        .ok_or_else(|| format!("identity {} not found", args.identity_id))?;

    let signing_key = select_signing_key(&identity, &signer)?;

    eprintln!(
        "Signing with key id {} (purpose={:?}, security_level={:?}, key_type={:?})",
        signing_key.id(),
        signing_key.purpose(),
        signing_key.security_level(),
        signing_key.key_type()
    );

    eprintln!("Broadcasting contract create transition...");
    let confirmed = data_contract
        .put_to_platform_and_wait_for_response(&sdk, signing_key, &signer, None)
        .await
        .map_err(|e| format!("failed to register contract: {e}"))?;

    println!("Contract registered successfully.");
    println!("  contract_id: {}", confirmed.id());
    println!(
        "  contract_id_hex: {}",
        confirmed.id().to_string(Encoding::Hex)
    );
    println!("  owner_id:    {}", confirmed.owner_id());
    println!("  version:     {}", confirmed.version());

    Ok(())
}

/// Find the identity's first public key that:
///   1. matches the supplied private key (so we can sign with it), AND
///   2. satisfies the DPP-mandated triple for a contract-create
///      signature: AUTHENTICATION purpose, CRITICAL security level,
///      ECDSA_SECP256K1 key type.
///
/// Disabled keys are skipped.
fn select_signing_key(
    identity: &Identity,
    signer: &SingleKeySigner,
) -> Result<IdentityPublicKey, String> {
    let mut matched_but_unusable: Vec<&IdentityPublicKey> = Vec::new();

    for public_key in identity.public_keys().values() {
        if !signer.can_sign_with(public_key) {
            continue;
        }
        if public_key.is_disabled() {
            matched_but_unusable.push(public_key);
            continue;
        }
        if public_key.purpose() == Purpose::AUTHENTICATION
            && public_key.security_level() == SecurityLevel::CRITICAL
            && public_key.key_type() == KeyType::ECDSA_SECP256K1
        {
            return Ok(public_key.clone());
        }
        matched_but_unusable.push(public_key);
    }

    if matched_but_unusable.is_empty() {
        Err(format!(
            "private key does not match any public key on identity {}",
            identity.id()
        ))
    } else {
        let details = matched_but_unusable
            .iter()
            .map(|pk| {
                format!(
                    "  id={} purpose={:?} security_level={:?} key_type={:?} disabled={}",
                    pk.id(),
                    pk.purpose(),
                    pk.security_level(),
                    pk.key_type(),
                    pk.is_disabled()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        Err(format!(
            "private key matched a key on identity {} but no key meets the\n\
             contract-create requirements (AUTHENTICATION + CRITICAL + ECDSA_SECP256K1).\n\
             Matched keys:\n{}",
            identity.id(),
            details
        ))
    }
}
