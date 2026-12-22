//! fund-identity — headless faucet funding for the end-to-end fixtures.
//!
//! Solves the faucet's cap.js proof-of-work captcha without a browser and asks
//! the faucet to lock testnet credits to an asset-lock public key that was
//! already generated locally (gen-keys). The proof JSON written here is what
//! register-identity consumes.
//!
//! Wire protocol (verified live against faucet.testnet.networks.dash.org):
//!   GET  {faucet}/api/status                 -> {"capEndpoint": ".../"}
//!   POST {capEndpoint}challenge {}           -> {"challenge":{"c","s","d"},"token","expires"}
//!   For sub-challenge i (1-based):
//!     salt   = prng(token ++ i,   s)
//!     target = prng(token ++ i ++ "d", d)
//!     find a nonce whose sha256(salt ++ decimal(nonce)) hex starts with target
//!   POST {capEndpoint}redeem {token, solutions:[nonces]} -> {"success":true,"token":<capToken>,...}
//!   POST {faucet}/api/asset-lock-proof {assetLockPublicKey, capToken}
//!                                             -> {"assetLockProof","txid","creditsAmount"}
//!
//! The prng is cap.js' seeded generator (FNV-1a over the seed, then xorshift32,
//! emitted as lowercase hex); it must stay bit-identical to @cap.js/widget.
//! Work for the faucet's soft tier is c * 16^d (~5-7M hashes), a few seconds
//! single-threaded here.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;
use sha2::{Digest, Sha256};

#[derive(Parser)]
struct Args {
    /// keys.env file to read ASSET_LOCK_PUBLIC_KEY_HEX from (as written by gen-keys)
    #[arg(long, conflicts_with = "pubkey")]
    keys: Option<PathBuf>,

    /// asset-lock public key as hex (33 bytes compressed); alternative to --keys
    #[arg(long)]
    pubkey: Option<String>,

    /// faucet base URL (must expose /api/status and /api/asset-lock-proof)
    #[arg(long, default_value = "https://faucet.testnet.networks.dash.org")]
    faucet_url: String,

    /// where to write the proof JSON (required unless --solve-only)
    #[arg(long, required_unless_present = "solve_only")]
    out: Option<PathBuf>,

    /// solve the captcha and print the capToken without asking the faucet to fund
    /// (consumes no faucet credit; useful for solver checks)
    #[arg(long)]
    solve_only: bool,
}

fn fail(msg: impl AsRef<str>) -> ExitCode {
    eprintln!("error: {}", msg.as_ref());
    ExitCode::FAILURE
}

/// cap.js' seeded PRNG: FNV-1a over the seed bytes, then xorshift32, emitting
/// `length` lowercase hex characters. Bit-identical to @cap.js/widget.
fn prng(seed: &str, length: usize) -> String {
    let mut state: u32 = 0x811c9dc5;
    for b in seed.as_bytes() {
        state ^= u32::from(*b);
        state = state.wrapping_mul(0x0100_0193);
    }
    let mut out = String::with_capacity(length.max(8));
    while out.len() < length {
        state ^= state.wrapping_shl(13);
        state ^= state >> 17;
        state ^= state.wrapping_shl(5);
        out.push_str(&format!("{state:08x}"));
    }
    out.truncate(length);
    out
}

/// True when the lowercase-hex rendering of sha256(salt ++ nonce) starts with
/// `target`. Only the leading ceil(d/2) bytes are rendered (cap.js renders at
/// most 3 for d <= 6); longer targets fall back to the generic path.
fn hex_prefix_matches(salt: &str, target: &str, nonce: u64) -> bool {
    let digest = Sha256::digest(format!("{salt}{nonce}").as_bytes());
    let bytes = target.len().div_ceil(2);
    if bytes <= 3 {
        let mut head = [0u8; 3];
        head[..bytes].copy_from_slice(&digest[..bytes]);
        return hex::encode(head).starts_with(target);
    }
    hex::encode(&digest[..bytes]).starts_with(target)
}

/// Solve all `c` sub-challenges of a challenge token, returning the nonces.
fn solve_challenge(token: &str, c: u64, s: usize, d: usize) -> Vec<u64> {
    let mut solutions = Vec::with_capacity(usize::try_from(c).unwrap_or_default());
    for i in 1..=c {
        let salt = prng(&format!("{token}{i}"), s);
        let target = prng(&format!("{token}{i}d"), d);
        let mut nonce: u64 = 0;
        loop {
            if hex_prefix_matches(&salt, &target, nonce) {
                solutions.push(nonce);
                break;
            }
            nonce += 1;
        }
    }
    solutions
}

async fn get_json(client: &reqwest::Client, url: &str) -> Result<serde_json::Value, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("GET {url}: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| format!("GET {url}: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "GET {url} -> HTTP {}: {}",
            status.as_u16(),
            text.trim()
        ));
    }
    serde_json::from_str(&text).map_err(|e| format!("GET {url}: non-JSON response: {e}"))
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let resp = client
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("POST {url}: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| format!("POST {url}: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "POST {url} -> HTTP {}: {}",
            status.as_u16(),
            text.trim()
        ));
    }
    serde_json::from_str(&text).map_err(|e| format!("POST {url}: non-JSON response: {e}"))
}

fn resolve_pubkey(args: &Args) -> Result<String, String> {
    let raw = match (&args.keys, &args.pubkey) {
        (Some(path), None) => {
            let text = fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            text.lines()
                .find_map(|line| line.strip_prefix("ASSET_LOCK_PUBLIC_KEY_HEX="))
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    format!(
                        "{} has no ASSET_LOCK_PUBLIC_KEY_HEX (run gen-keys first)",
                        path.display()
                    )
                })?
                .to_owned()
        }
        (None, Some(key)) => key.trim().to_owned(),
        _ => return Err("provide exactly one of --keys or --pubkey".into()),
    };
    if raw.len() != 66 {
        return Err(format!(
            "public key must be 66 hex chars (33 bytes compressed), got {}",
            raw.len()
        ));
    }
    hex::decode(&raw).map_err(|e| format!("public key is not valid hex: {e}"))?;
    Ok(raw.to_lowercase())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();

    // The public key is only needed for the faucet funding call; --solve-only
    // exercises the captcha solver on its own.
    let pubkey = if args.solve_only {
        String::new()
    } else {
        match resolve_pubkey(&args) {
            Ok(v) => v,
            Err(e) => return fail(e),
        }
    };

    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(90))
        .build()
    {
        Ok(c) => c,
        Err(e) => return fail(format!("http client: {e}")),
    };

    let base = args.faucet_url.trim_end_matches('/').to_owned();

    let status = match get_json(&client, &format!("{base}/api/status")).await {
        Ok(v) => v,
        Err(e) => return fail(format!("faucet status: {e}")),
    };
    let cap_endpoint = match status
        .get("capEndpoint")
        .and_then(serde_json::Value::as_str)
    {
        Some(v) if !v.is_empty() => {
            if v.ends_with('/') {
                v.to_owned()
            } else {
                format!("{v}/")
            }
        }
        _ => return fail("faucet /api/status has no capEndpoint (captcha not configured?)"),
    };
    eprintln!("faucet: {base}");
    eprintln!("cap endpoint: {cap_endpoint}");

    let challenge = match post_json(
        &client,
        &format!("{cap_endpoint}challenge"),
        serde_json::json!({}),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return fail(format!("challenge: {e}")),
    };
    let params = match challenge.get("challenge") {
        Some(p) => p,
        None => return fail("challenge response has no challenge params"),
    };
    let c = match params.get("c").and_then(serde_json::Value::as_u64) {
        Some(v) if (1..=10_000).contains(&v) => v,
        _ => return fail("challenge has invalid sub-challenge count"),
    };
    let s = match params.get("s").and_then(serde_json::Value::as_u64) {
        Some(v) if (1..=256).contains(&v) => v as usize,
        _ => return fail("challenge has invalid salt length"),
    };
    let d = match params.get("d").and_then(serde_json::Value::as_u64) {
        Some(v) if v <= 8 => v as usize,
        _ => return fail("challenge has invalid difficulty"),
    };
    let token = match challenge.get("token").and_then(serde_json::Value::as_str) {
        Some(v) if !v.is_empty() => v.to_owned(),
        _ => return fail("challenge response has no token"),
    };
    eprintln!("challenge: c={c} s={s} d={d}");

    let started = Instant::now();
    let solutions = solve_challenge(&token, c, s, d);
    eprintln!(
        "solved {c} sub-challenges (~{} hashes) in {:.1}s",
        c.saturating_mul(16u64.saturating_pow(d as u32)),
        started.elapsed().as_secs_f64()
    );

    let redeemed = match post_json(
        &client,
        &format!("{cap_endpoint}redeem"),
        serde_json::json!({ "token": token, "solutions": solutions }),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return fail(format!("redeem: {e}")),
    };
    if redeemed.get("success").and_then(serde_json::Value::as_bool) != Some(true) {
        return fail(format!(
            "redeem rejected: {}",
            serde_json::to_string(&redeemed).unwrap_or_default()
        ));
    }
    let cap_token = redeemed
        .get("token")
        .or_else(|| redeemed.get("capToken"))
        .and_then(serde_json::Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let Some(cap_token) = cap_token else {
        return fail("redeem response carries no capToken");
    };

    if args.solve_only {
        println!("{cap_token}");
        eprintln!("solve-only: capToken printed, no faucet credit consumed");
        return ExitCode::SUCCESS;
    }

    let out = match &args.out {
        Some(p) => p.clone(),
        None => return fail("--out is required unless --solve-only"),
    };

    let proof = match post_json(
        &client,
        &format!("{base}/api/asset-lock-proof"),
        serde_json::json!({ "assetLockPublicKey": pubkey, "capToken": cap_token }),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            return fail(format!(
                "asset-lock-proof (faucet may lack this endpoint or rate-limit per IP): {e}"
            ))
        }
    };
    if proof
        .get("assetLockProof")
        .and_then(serde_json::Value::as_str)
        .is_none()
        || proof
            .get("txid")
            .and_then(serde_json::Value::as_str)
            .is_none()
    {
        return fail(format!(
            "proof response missing assetLockProof/txid: {proof}"
        ));
    }

    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                return fail(format!("cannot create {}: {e}", parent.display()));
            }
        }
    }
    let body = match serde_json::to_string(&proof) {
        Ok(b) => b,
        Err(e) => return fail(format!("serialize proof: {e}")),
    };
    match fs::write(&out, format!("{body}\n")) {
        Ok(()) => {}
        Err(e) => return fail(format!("cannot write {}: {e}", out.display())),
    }

    let txid = proof
        .get("txid")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("?");
    let credits = proof
        .get("creditsAmount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    eprintln!("funded {credits} duffs to {pubkey} (txid {txid})");
    eprintln!("proof written to {}", out.display());
    ExitCode::SUCCESS
}
