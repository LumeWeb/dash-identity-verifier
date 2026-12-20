//! Error contract: every failure maps to a stable machine-readable reason code so the plugin
//! can log and branch without guessing. All errors fail closed (no unproved data is ever served).

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use dash_sdk::Error as SdkError;
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum VerifierError {
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(String),
    /// Malformed request parameters (bad query string, wrong filter shape, out-of-range limit).
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("invalid network: {0}")]
    InvalidNetwork(String),
    #[error("{0} not found")]
    NotFound(&'static str),
    /// Platform or quorum could not be reached; plugin must retry later, never treat as valid.
    #[error("platform unreachable: {0}")]
    Unreachable(String),
    /// Data was returned but its proof did not verify (or the response was invalid).
    #[error("proof verification failed: {0}")]
    ProofFailed(String),
    #[error("request timed out")]
    Timeout,
    #[error("internal error: {0}")]
    Internal(String),
}

impl VerifierError {
    pub fn code(&self) -> &'static str {
        match self {
            VerifierError::InvalidIdentifier(_) => "invalid_identifier",
            VerifierError::InvalidRequest(_) => "invalid_request",
            VerifierError::InvalidNetwork(_) => "invalid_network",
            VerifierError::NotFound(_) => "not_found",
            VerifierError::Unreachable(_) => "platform_unreachable",
            VerifierError::ProofFailed(_) => "proof_verification_failed",
            VerifierError::Timeout => "request_timeout",
            VerifierError::Internal(_) => "internal_error",
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            VerifierError::InvalidIdentifier(_) => StatusCode::BAD_REQUEST,
            VerifierError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            VerifierError::InvalidNetwork(_) => StatusCode::BAD_REQUEST,
            VerifierError::NotFound(_) => StatusCode::NOT_FOUND,
            VerifierError::Unreachable(_) => StatusCode::SERVICE_UNAVAILABLE,
            // Distinct from 503: the platform answered, but we could not trust it.
            VerifierError::ProofFailed(_) => StatusCode::UNPROCESSABLE_ENTITY,
            VerifierError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            VerifierError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<SdkError> for VerifierError {
    fn from(err: SdkError) -> Self {
        match err {
            SdkError::DapiClientError(_)
            | SdkError::CoreClientError(_)
            | SdkError::CoreError(_) => VerifierError::Unreachable(err.to_string()),
            SdkError::TimeoutReached(_, _) => VerifierError::Timeout,
            SdkError::Proof(_)
            | SdkError::DriveProofError(..)
            | SdkError::InvalidProvedResponse(_)
            | SdkError::ExecutionNotProved(_) => VerifierError::ProofFailed(err.to_string()),
            other => {
                tracing::error!(error = %other, "unmapped SDK error");
                VerifierError::Internal(other.to_string())
            }
        }
    }
}

impl IntoResponse for VerifierError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": { "code": self.code(), "message": self.to_string() }
        }));
        (self.status(), body).into_response()
    }
}
