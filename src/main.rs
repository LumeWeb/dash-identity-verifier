//! Stateless REST facade: verifies Dash identities, keys and DPNS names against the Dash
//! Platform with proof-enabled trusted-quorum light clients. No DB, no secrets, no wallet keys;
//! outbound HTTPS/gRPC only; intended for an isolated internal network.

use std::sync::Arc;

use dash_identity_verifier::{api, config::Config, sdk::SdkRegistry};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Fail fast on invalid configuration; print the effective (non-secret) settings.
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "invalid configuration");
            std::process::exit(2);
        }
    };
    tracing::info!(
        network = ?config.default_network,
        listen_addr = %config.listen_addr,
        request_timeout_secs = config.request_timeout.as_secs(),
        dapi_endpoints = config
            .dapi_endpoints
            .as_ref()
            .map(|_| "custom")
            .unwrap_or("sdk-defaults"),
        "dash-identity-verifier starting"
    );

    let state = Arc::new(api::AppState {
        registry: SdkRegistry::new(&config),
        config,
    });

    let app = api::router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind(state.config.listen_addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutdown signal received");
        })
        .await?;
    Ok(())
}
