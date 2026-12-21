//! HTTP surface: five proof-enabled read endpoints plus liveness. No inbound auth (internal
//! network only), no business logic, no persistence. Every handler is bounded by the configured
//! request timeout and fails closed with a stable reason code.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use dash_sdk::dpp::dashcore::Network;
use serde::Deserialize;
use serde_json::json;

use crate::config::Config;
use crate::error::VerifierError;
use crate::read;
use crate::sdk::SdkRegistry;

pub struct AppState {
    pub registry: SdkRegistry,
    pub config: Config,
}

#[derive(Debug, Deserialize)]
pub struct NetworkQuery {
    /// Optional; defaults to DASH_NETWORK from config.
    pub network: Option<String>,
}

impl NetworkQuery {
    fn resolve(&self, default: Network) -> Result<Network, VerifierError> {
        match self.network.as_deref().map(|s| s.to_ascii_lowercase()) {
            None => Ok(default),
            Some(s) if s == "mainnet" => Ok(Network::Mainnet),
            Some(s) if s == "testnet" => Ok(Network::Testnet),
            Some(other) => Err(VerifierError::InvalidNetwork(other)),
        }
    }
}

/// Query parameters for the generic documents endpoint. `limit` is kept as a string so parse
/// errors go through our error envelope instead of axum's query rejection.
#[derive(Debug, Deserialize)]
pub struct DocumentsQuery {
    /// Optional; defaults to DASH_NETWORK from config.
    pub network: Option<String>,
    /// Required document type name (e.g. `loginKeyResponse`).
    pub document_type: Option<String>,
    /// Optional flat JSON object of ANDed equality filters; see `read::parse_filter`.
    pub filter: Option<String>,
    /// Optional limit (1..=100); default 20.
    pub limit: Option<String>,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/identities/{identity_id}", get(get_identity))
        .route("/v1/identities/{identity_id}/keys", get(list_keys))
        .route("/v1/identities/{identity_id}/keys/{key_id}", get(get_key))
        .route(
            "/v1/identities/{identity_id}/keys/{key_id}/budget",
            get(get_budget),
        )
        .route("/v1/names/{name}", get(resolve_name))
        .route("/v1/contracts/{contract_id}/documents", get(list_documents))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

/// Run one Platform read under the configured timeout. Elapsed time is logged for latency
/// visibility; expiry maps to 504 request_timeout (fail closed).
async fn bounded<T, F>(state: &AppState, network: Network, fut: F) -> Result<T, VerifierError>
where
    F: std::future::Future<Output = Result<T, VerifierError>>,
{
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(state.config.request_timeout, fut).await;
    match result {
        Ok(value) => {
            tracing::debug!(elapsed_ms = started.elapsed().as_millis(), network = ?network, "read ok");
            value
        }
        Err(_elapsed) => {
            tracing::warn!(elapsed_ms = started.elapsed().as_millis(), network = ?network, "read timed out");
            Err(VerifierError::Timeout)
        }
    }
}

async fn get_identity(
    State(state): State<Arc<AppState>>,
    Query(query): Query<NetworkQuery>,
    Path(identity_id): Path<String>,
) -> Result<Json<read::IdentityDto>, VerifierError> {
    let network = query.resolve(state.config.default_network)?;
    let sdk = state.registry.get(network)?;
    let dto = bounded(&state, network, read::get_identity(&sdk, &identity_id)).await?;
    Ok(Json(dto))
}

async fn get_key(
    State(state): State<Arc<AppState>>,
    Query(query): Query<NetworkQuery>,
    Path((identity_id, key_id)): Path<(String, String)>,
) -> Result<Json<read::KeyDto>, VerifierError> {
    let network = query.resolve(state.config.default_network)?;
    let sdk = state.registry.get(network)?;
    let key_id: u32 = key_id
        .parse()
        .map_err(|_| VerifierError::InvalidIdentifier(format!("key id {key_id:?}")))?;
    let dto = bounded(&state, network, read::get_key(&sdk, &identity_id, key_id)).await?;
    Ok(Json(dto))
}

/// Full key listing for an identity: ascending key id, disabled keys included, never paginated.
async fn list_keys(
    State(state): State<Arc<AppState>>,
    Query(query): Query<NetworkQuery>,
    Path(identity_id): Path<String>,
) -> Result<Json<read::KeysDto>, VerifierError> {
    let network = query.resolve(state.config.default_network)?;
    let sdk = state.registry.get(network)?;
    let dto = bounded(&state, network, read::list_keys(&sdk, &identity_id)).await?;
    Ok(Json(dto))
}

async fn get_budget(
    State(state): State<Arc<AppState>>,
    Query(query): Query<NetworkQuery>,
    Path((identity_id, key_id)): Path<(String, String)>,
) -> Result<Json<read::BudgetDto>, VerifierError> {
    let network = query.resolve(state.config.default_network)?;
    let sdk = state.registry.get(network)?;
    let key_id: u32 = key_id
        .parse()
        .map_err(|_| VerifierError::InvalidIdentifier(format!("key id {key_id:?}")))?;
    let dto = bounded(
        &state,
        network,
        read::get_budget(&sdk, &identity_id, key_id),
    )
    .await?;
    Ok(Json(dto))
}

async fn resolve_name(
    State(state): State<Arc<AppState>>,
    Query(query): Query<NetworkQuery>,
    Path(name): Path<String>,
) -> Result<Json<read::NameDto>, VerifierError> {
    let network = query.resolve(state.config.default_network)?;
    let sdk = state.registry.get(network)?;
    let dto = bounded(&state, network, read::resolve_name(&sdk, &name)).await?;
    Ok(Json(dto))
}

async fn list_documents(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DocumentsQuery>,
    Path(contract_id): Path<String>,
) -> Result<Json<read::DocumentsDto>, VerifierError> {
    let network = NetworkQuery {
        network: query.network,
    }
    .resolve(state.config.default_network)?;
    let sdk = state.registry.get(network)?;
    let document_type = query
        .document_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VerifierError::InvalidRequest("document_type is required".into()))?;
    let filter = read::parse_filter(query.filter.as_deref())?;
    let limit: u32 = match query.limit.as_deref() {
        None => read::DEFAULT_DOCUMENTS_LIMIT,
        Some(raw) => raw.parse::<u32>().map_err(|_| {
            VerifierError::InvalidRequest(format!("limit {raw:?} is not an integer"))
        })?,
    };
    if limit == 0 || limit > read::MAX_DOCUMENTS_LIMIT {
        return Err(VerifierError::InvalidRequest(format!(
            "limit must be between 1 and {}",
            read::MAX_DOCUMENTS_LIMIT
        )));
    }
    let dto = bounded(
        &state,
        network,
        read::list_documents(&sdk, &contract_id, document_type, filter, limit),
    )
    .await?;
    Ok(Json(dto))
}
