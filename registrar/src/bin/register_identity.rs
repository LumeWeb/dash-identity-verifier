//! Registers a Platform identity funded by an asset lock.
//!
//! Faucet `instant` proofs stop verifying once their signing quorum rotates —
//! typically within hours, not days. `--proof-kind chain` builds a permanent proof from
//! the mined, chain-locked funding tx instead (including --txid sources).
//!
//! The identity's `id` field is a placeholder: the platform derives the real id
//! from the asset-lock input addresses (platform issue #3095), so whatever value
//! we put there is discarded.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use dash_registrar::parse_env_file;
use dash_sdk::core::FetchedCoreTransaction;
use dash_sdk::dpp::dashcore::{Network, PrivateKey};
use dash_sdk::dpp::identity::identity_public_key::v0::IdentityPublicKeyV0;
use dash_sdk::dpp::identity::{
    Identity, IdentityPublicKey, IdentityV0, KeyType, Purpose, SecurityLevel,
};
use dash_sdk::dpp::platform_value::string_encoding::Encoding;
use dash_sdk::dpp::platform_value::{BinaryData, Identifier};
use dash_sdk::dpp::prelude::AssetLockProof;
use dash_sdk::platform::transition::asset_lock_submission::submit_with_cl_height_retry;
use dash_sdk::platform::transition::put_identity::PutIdentity;
use dash_sdk::platform::transition::put_settings::PutSettings;
use dash_sdk::{RequestSettings, Sdk, SdkBuilder};
use rand::Rng;
use rs_dapi_client::AddressList;
use rs_sdk_trusted_context_provider::TrustedHttpContextProvider;
use simple_signer::signer::SimpleSigner;

/// How long to wait for the funding transaction to be mined and chain-locked.
const DEFAULT_CHAIN_WAIT_TIMEOUT_SECS: u64 = 900;
const CHAIN_LOCK_POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ProofKind {
    /// Faucet InstantSend proof — fast, but expires with its signing quorum.
    Instant,
    /// Chain proof over the mined, chain-locked funding transaction — permanent.
    Chain,
}

#[derive(Parser, Debug)]
#[command(
    name = "register-identity",
    about = "Register a Platform identity funded by an asset lock (instant or chain proof)"
)]
struct Args {
    /// Env file produced by gen-keys or derive-keys.
    #[arg(short, long)]
    keys: String,

    /// Asset-lock proof kind: "instant" uses the faucet's InstantSend signature
    /// (good for hours, not days: fund and register back-to-back); "chain"
    /// builds a permanent proof from the mined, chain-locked funding transaction.
    #[arg(long, value_enum, default_value = "instant")]
    proof_kind: ProofKind,

    /// File containing the faucet response JSON (or the raw proof hex).
    /// Required for instant proofs; for chain proofs it names the funding tx
    /// unless --txid is given. Instant proof files go stale within hours:
    /// never reuse one from an earlier session.
    #[arg(short, long)]
    proof_file: Option<String>,

    /// Chain proofs only: asset-lock transaction id (64 hex chars) of a funding
    /// tx locked outside the faucet. Mutually exclusive with --proof-file.
    #[arg(long)]
    txid: Option<String>,

    /// Chain proofs only: index of the credit output inside the asset-lock
    /// payload (the faucet locks to output 0). Only valid with --txid; a proof
    /// file supplies its own output index.
    #[arg(long)]
    vout: Option<u32>,

    /// Chain proofs only: seconds to wait for the funding tx to be mined and
    /// chain-locked before failing (default 900).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    chain_wait_timeout_secs: Option<u64>,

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

/// Slot index encoded in an IDENTITY_KEY_{id}_{field} env key, if any.
fn slot_id_from_key(key: &str) -> Option<u32> {
    let rest = key.strip_prefix("IDENTITY_KEY_")?;
    let (id, _) = rest.split_once('_')?;
    id.parse().ok()
}

/// Collected registration material: keys by id plus signing pairs per slot.
type IdentityKeys = (
    BTreeMap<u32, IdentityPublicKey>,
    Vec<(IdentityPublicKey, [u8; 32])>,
);

/// Collect identity keys, requiring contiguous slots from 0 and all four fields
/// per slot. Stopping at the first incomplete slot would silently register fewer
/// keys than the file contains.
fn collect_identity_keys(env: &HashMap<String, String>) -> Result<IdentityKeys, String> {
    let mut ids: Vec<u32> = env.keys().filter_map(|key| slot_id_from_key(key)).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Err("keys.env has no IDENTITY_KEY_* entries".to_string());
    }
    // Sorted positions must equal slot indices, so a gap names its first hole.
    for (position, &id) in ids.iter().enumerate() {
        if id as usize != position {
            return Err(format!(
                "keys.env: identity key slot {position} is missing; \
                 identity key slots must be contiguous from 0"
            ));
        }
    }

    const REQUIRED: [&str; 4] = [
        "PUBLIC_KEY_HEX",
        "PRIVATE_KEY_HEX",
        "PURPOSE",
        "SECURITY_LEVEL",
    ];
    let mut public_keys: BTreeMap<u32, IdentityPublicKey> = BTreeMap::new();
    let mut sign_material: Vec<(IdentityPublicKey, [u8; 32])> = Vec::new();
    for &id in ids.iter() {
        let pfx = format!("IDENTITY_KEY_{id}_");
        let get = |suffix: &str| env.get(&format!("{pfx}{suffix}")).cloned();
        let present: BTreeMap<&str, String> = REQUIRED
            .iter()
            .filter_map(|&suffix| get(suffix).map(|v| (suffix, v)))
            .collect();
        let mut missing: Vec<String> = Vec::new();
        for suffix in REQUIRED {
            if !present.contains_key(suffix) {
                missing.push(format!("{pfx}{suffix}"));
            }
        }
        if !missing.is_empty() {
            return Err(format!(
                "keys.env: identity key slot {id} is incomplete (missing {}); \
                 identity key slots must be contiguous from 0",
                missing.join(", ")
            ));
        }
        let pubkey_bytes = hex::decode(&present["PUBLIC_KEY_HEX"])
            .map_err(|e| format!("key {id} pub hex: {e}"))?;
        let priv_bytes: [u8; 32] = hex::decode(&present["PRIVATE_KEY_HEX"])
            .map_err(|e| format!("key {id} priv hex: {e}"))?
            .try_into()
            .map_err(|_| format!("key {id} private hex must be exactly 32 bytes"))?;
        let pk = IdentityPublicKey::V0(IdentityPublicKeyV0 {
            id,
            purpose: parse_purpose(&present["PURPOSE"])?,
            security_level: parse_security_level(&present["SECURITY_LEVEL"])?,
            contract_bounds: None,
            key_type: KeyType::ECDSA_SECP256K1,
            read_only: false,
            disabled_at: None,
            data: BinaryData::from(pubkey_bytes),
        });
        sign_material.push((pk.clone(), priv_bytes));
        public_keys.insert(id, pk);
    }
    Ok((public_keys, sign_material))
}

fn build_sdk(args: &Args, network: Network) -> Result<Sdk, String> {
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
            timeout: Some(Duration::from_secs(secs)),
            ..Default::default()
        });
    }
    builder
        .with_context_provider(context_provider)
        .build()
        .map_err(|e| format!("failed to build SDK: {e}"))
}

fn instant_proof_from_file(args: &Args) -> Result<AssetLockProof, String> {
    let path = args
        .proof_file
        .as_deref()
        .ok_or("--proof-file is required for --proof-kind instant")?;
    let proof_json = dash_registrar::load_proof_json(path)?;
    serde_json::from_value(proof_json).map_err(|e| format!("AssetLockProof parse: {e}"))
}

/// Flip a display-form txid's byte order — the internal form some DAPI nodes
/// resolve that the display form misses.
fn reverse_txid_hex(txid_hex: &str) -> String {
    let mut bytes = hex::decode(txid_hex).expect("txid validated as 64 hex chars");
    bytes.reverse();
    hex::encode(bytes)
}

/// Poll DAPI until the tx is mined and chain-locked or the timeout hits, trying
/// both txid byte orders each round like the SDK's own funding-tx fetch: nodes
/// differ in which form they resolve, and a miss means "not seen yet".
async fn wait_for_chain_locked(
    sdk: &Sdk,
    txid_hex: &str,
    timeout: Duration,
) -> Result<FetchedCoreTransaction, String> {
    let reversed_hex = reverse_txid_hex(txid_hex);
    let started = Instant::now();
    let mut last_status = String::new();
    loop {
        for candidate in [txid_hex, reversed_hex.as_str()] {
            match sdk.get_transaction(candidate).await {
                Ok(Some(fetched)) => {
                    let status = format!(
                        "height={} chain_locked={} instant_locked={}",
                        fetched.height, fetched.is_chain_locked, fetched.is_instant_locked
                    );
                    if status != last_status {
                        eprintln!("funding tx {txid_hex}: {status}");
                        last_status = status;
                    }
                    // A height of 0 means the node reports the tx as mined but
                    // has no block placement — not usable for a chain proof.
                    if fetched.is_chain_locked && fetched.height > 0 {
                        return Ok(fetched);
                    }
                }
                Ok(None) => {
                    if last_status.is_empty() {
                        eprintln!("funding tx {txid_hex}: not yet visible to the DAPI node");
                        last_status = "pending".to_string();
                    }
                }
                Err(e) => eprintln!("warning: getTransaction({candidate}) failed: {e}"),
            }
        }
        if started.elapsed() >= timeout {
            return Err(format!(
                "timed out after {}s waiting for {txid_hex} to be mined and chain-locked",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(CHAIN_LOCK_POLL_INTERVAL).await;
    }
}

async fn chain_proof_from_tx(
    sdk: &Sdk,
    args: &Args,
    asset_lock_privkey: &PrivateKey,
) -> Result<AssetLockProof, String> {
    let txid_hex: String;
    let vout: u32;
    if let Some(txid) = &args.txid {
        let trimmed = txid.trim().to_ascii_lowercase();
        if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("--txid must be 64 hex characters, got '{trimmed}'"));
        }
        txid_hex = trimmed;
        vout = args.vout.unwrap_or(0);
    } else {
        let path = args
            .proof_file
            .as_deref()
            .expect("flag coherence checked in run()");
        let proof_json = dash_registrar::load_proof_json(path)?;
        match serde_json::from_value::<AssetLockProof>(proof_json) {
            Ok(AssetLockProof::Instant(instant)) => {
                txid_hex = instant.transaction().txid().to_string();
                vout = instant.output_index();
            }
            Ok(AssetLockProof::Chain(_)) => {
                return Err(
                    "the proof file already carries a chain proof; pass --txid for the mined \
                     funding transaction instead"
                        .into(),
                );
            }
            Err(e) => return Err(format!("AssetLockProof parse: {e}")),
        }
    }

    let timeout = Duration::from_secs(
        args.chain_wait_timeout_secs
            .unwrap_or(DEFAULT_CHAIN_WAIT_TIMEOUT_SECS),
    );
    eprintln!(
        "Waiting up to {}s for funding tx {txid_hex} to be mined and chain-locked...",
        timeout.as_secs()
    );
    let fetched = wait_for_chain_locked(sdk, &txid_hex, timeout).await?;

    let duffs = dash_registrar::validate_chain_funding_output(
        &fetched.transaction,
        vout,
        &asset_lock_privkey.public_key(),
    )?;
    eprintln!(
        "Funding tx chain-locked at height {} (credit output {vout} locks {duffs} duffs); \
         building chain proof.",
        fetched.height
    );
    Ok(dash_registrar::chain_asset_lock_proof(
        &fetched.transaction,
        vout,
        fetched.height,
    ))
}

/// The SDK's unconfirmed error says "reconcile" without saying how; append the
/// existence check, since blind re-funding is the costly testnet mistake.
fn registration_error_message(err: &str) -> String {
    let msg = format!("identity registration failed: {err}");
    if msg.contains("unconfirmed") {
        format!(
            "{msg}; check whether the identity already exists before retrying: \
             the id derives deterministically from the asset-lock input, so \
             resubmitting cannot create a second identity"
        )
    } else {
        msg
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();
    let network = dash_registrar::parse_network(&args.network)?;
    let env = parse_env_file(&args.keys)?;

    if args.proof_kind == ProofKind::Instant {
        if args.txid.is_some() {
            return Err("--txid is only valid with --proof-kind chain".into());
        }
        if args.vout.is_some() {
            return Err("--vout is only valid with --proof-kind chain".into());
        }
        if args.chain_wait_timeout_secs.is_some() {
            return Err("--chain-wait-timeout-secs is only valid with --proof-kind chain".into());
        }
    } else {
        match (&args.proof_file, &args.txid) {
            (Some(_), Some(_)) => {
                return Err(
                    "--proof-file and --txid are mutually exclusive for chain proofs".into(),
                )
            }
            (None, None) => {
                return Err(
                    "chain proofs need --txid, or --proof-file pointing at the faucet response \
                     that funded the identity"
                        .into(),
                )
            }
            _ => {}
        }
        if args.vout.is_some() && args.txid.is_none() {
            return Err(
                "--vout is only valid with --txid; a proof file supplies its own output \
                        index"
                    .into(),
            );
        }
    }

    let asset_lock_wif = env
        .get("ASSET_LOCK_PRIVATE_KEY_WIF")
        .ok_or("keys.env: missing ASSET_LOCK_PRIVATE_KEY_WIF")?;
    let asset_lock_privkey =
        PrivateKey::from_wif(asset_lock_wif).map_err(|e| format!("asset lock WIF: {e}"))?;

    // --- identity ------------------------------------------------------------
    let (public_keys, sign_material) = collect_identity_keys(&env)?;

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
    let sdk = build_sdk(&args, network)?;

    let kind_label = match args.proof_kind {
        ProofKind::Instant => "instant",
        ProofKind::Chain => "chain",
    };
    let asset_lock_proof = match args.proof_kind {
        ProofKind::Instant => instant_proof_from_file(&args)?,
        ProofKind::Chain => chain_proof_from_tx(&sdk, &args, &asset_lock_privkey).await?,
    };

    eprintln!("Registering identity via {kind_label} asset lock proof over {network} DAPI...");
    let registered = match args.proof_kind {
        ProofKind::Instant => {
            identity
                .put_to_platform_and_wait_for_response_with_private_key(
                    &sdk,
                    asset_lock_proof,
                    &asset_lock_privkey,
                    &signer,
                    None,
                )
                .await
        }
        // A chain proof can race Platform's own Core view: a proof height ahead
        // of the node's tip is rejected with consensus 10506 until it catches
        // up, so re-submit with a bumped fee while that settles.
        ProofKind::Chain => {
            submit_with_cl_height_retry(Some(PutSettings::default()), |settings| {
                identity.put_to_platform_and_wait_for_response_with_private_key(
                    &sdk,
                    asset_lock_proof.clone(),
                    &asset_lock_privkey,
                    &signer,
                    settings,
                )
            })
            .await
        }
    }
    .map_err(|e| registration_error_message(&e.to_string()))?;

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
    // SDK diagnostics vanish without a subscriber; RUST_LOG gates verbosity
    // (errors by default) and stderr keeps the KEY=VALUE stdout contract clean.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::registration_error_message;

    #[test]
    fn unconfirmed_failure_points_at_existence_check() {
        let msg = registration_error_message(
            "state transition outcome is unconfirmed: reconcile the original operation",
        );
        assert!(msg.contains("identity registration failed:"));
        assert!(msg.contains("check whether the identity already exists before retrying"));
    }

    #[test]
    fn other_failures_stay_verbatim() {
        assert_eq!(
            registration_error_message("boom"),
            "identity registration failed: boom"
        );
    }

    #[test]
    fn every_generated_key_shape_parses_as_platform_attributes() {
        // The env slots register-identity scans must all be shapes the Platform
        // parsers accept, including the HIGH login slot (slot 3).
        for &(slot, purpose, level) in dash_registrar::IDENTITY_KEY_SHAPES.iter() {
            assert!(super::parse_purpose(purpose).is_ok(), "slot {slot} purpose");
            assert!(
                super::parse_security_level(level).is_ok(),
                "slot {slot} level"
            );
        }
    }

    fn env_with(slots: &[(u32, &str, &str)]) -> HashMap<String, String> {
        let mut env = HashMap::new();
        for &(id, purpose, level) in slots {
            let pfx = format!("IDENTITY_KEY_{id}_");
            env.insert(
                format!("{pfx}PUBLIC_KEY_HEX"),
                format!("02{}", "ab".repeat(32)),
            );
            env.insert(format!("{pfx}PRIVATE_KEY_HEX"), "cd".repeat(32));
            env.insert(format!("{pfx}PURPOSE"), purpose.to_string());
            env.insert(format!("{pfx}SECURITY_LEVEL"), level.to_string());
        }
        env
    }

    #[test]
    fn complete_slots_collect_in_order_with_generator_shapes() {
        let slots: Vec<(u32, &str, &str)> = dash_registrar::IDENTITY_KEY_SHAPES
            .iter()
            .map(|&(slot, purpose, level)| (slot, purpose, level))
            .collect();
        let (public_keys, sign_material) =
            super::collect_identity_keys(&env_with(&slots)).expect("collect");
        assert_eq!(public_keys.len(), 4);
        assert_eq!(sign_material.len(), 4);
        assert_eq!(
            public_keys.keys().copied().collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
    }

    #[test]
    fn incomplete_middle_slot_names_slot_and_missing_field() {
        let mut env = env_with(&[
            (0, "AUTHENTICATION", "MASTER"),
            (1, "AUTHENTICATION", "CRITICAL"),
            (2, "TRANSFER", "CRITICAL"),
        ]);
        // Simulate a partially edited file: slot 1 lost its private key.
        env.remove("IDENTITY_KEY_1_PRIVATE_KEY_HEX");
        let err = super::collect_identity_keys(&env).expect_err("incomplete slot must fail");
        assert!(err.contains("slot 1"), "{err}");
        assert!(err.contains("IDENTITY_KEY_1_PRIVATE_KEY_HEX"), "{err}");
        assert!(err.contains("contiguous from 0"), "{err}");
    }

    #[test]
    fn gap_after_complete_slot_fails_instead_of_truncating() {
        let env = env_with(&[(0, "AUTHENTICATION", "MASTER"), (2, "TRANSFER", "CRITICAL")]);
        let err = super::collect_identity_keys(&env).expect_err("gap must fail");
        assert!(err.contains("slot 1"), "{err}");
    }

    #[test]
    fn missing_slot_zero_states_contiguity_rule() {
        let env = env_with(&[
            (1, "AUTHENTICATION", "CRITICAL"),
            (2, "TRANSFER", "CRITICAL"),
        ]);
        let err = super::collect_identity_keys(&env).expect_err("slot 0 missing must fail");
        assert!(err.contains("slot 0"), "{err}");
        assert!(err.contains("contiguous from 0"), "{err}");
        assert!(!err.contains("no IDENTITY_KEY_* entries"), "{err}");
    }

    #[test]
    fn env_without_identity_keys_keeps_no_entries_message() {
        let err = super::collect_identity_keys(&HashMap::new()).expect_err("empty must fail");
        assert_eq!(err, "keys.env has no IDENTITY_KEY_* entries");
    }
}
