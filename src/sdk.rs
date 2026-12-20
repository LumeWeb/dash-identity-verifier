//! SDK construction: one proof-enabled `Sdk` per network, built lazily and cached.
//! Quorum keys are supplied by the trusted context provider (the only cacheable state);
//! identity/key/budget reads are never cached here.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use dash_sdk::{dpp::dashcore::Network, Sdk, SdkBuilder};
use rs_sdk_trusted_context_provider::TrustedHttpContextProvider;

use crate::config::Config;
use crate::error::VerifierError;

const QUORUM_CACHE_SIZE: usize = 100;

#[derive(Debug, thiserror::Error)]
pub enum SdkSetupError {
    #[error("context provider setup failed for network {network}: {source}")]
    ContextProvider {
        network: String,
        source: rs_sdk_trusted_context_provider::TrustedContextProviderError,
    },
    #[error("SDK build failed for network {network}: {source}")]
    Build {
        network: String,
        source: dash_sdk::Error,
    },
}

impl From<SdkSetupError> for VerifierError {
    fn from(err: SdkSetupError) -> Self {
        tracing::error!(error = %err, "SDK setup failed");
        VerifierError::Unreachable(err.to_string())
    }
}

pub struct SdkRegistry {
    endpoints: Option<dash_sdk::dapi_client::AddressList>,
    cache: Mutex<HashMap<Network, Arc<Sdk>>>,
}

impl SdkRegistry {
    pub fn new(config: &Config) -> Self {
        SdkRegistry {
            endpoints: config.dapi_endpoints.clone(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Return the SDK for `network`, building it on first use. Construction is cheap and
    /// offline-safe (quorum data is fetched lazily by the context provider); a failure here
    /// fails closed as 503.
    pub fn get(&self, network: Network) -> Result<Arc<Sdk>, VerifierError> {
        if let Some(sdk) = self.cache.lock().expect("sdk cache lock").get(&network) {
            return Ok(Arc::clone(sdk));
        }

        let provider = TrustedHttpContextProvider::new(
            network,
            None,
            NonZeroUsize::new(QUORUM_CACHE_SIZE).expect("non-zero"),
        )
        .map_err(|source| SdkSetupError::ContextProvider {
            network: format!("{network:?}"),
            source,
        })?;

        let mut builder = match network {
            Network::Mainnet => SdkBuilder::new_mainnet(),
            Network::Testnet => SdkBuilder::new_testnet(),
            other => {
                return Err(VerifierError::Internal(format!(
                    "unsupported network {other:?}"
                )))
            }
        };
        if let Some(endpoints) = &self.endpoints {
            builder = builder.with_address_list(endpoints.clone());
        }

        // Proofs stay enabled (SDK default); we never construct an unproved SDK.
        let sdk = builder
            .with_context_provider(provider)
            .build()
            .map_err(|source| SdkSetupError::Build {
                network: format!("{network:?}"),
                source,
            })?;

        tracing::info!(network = ?network, "SDK ready");
        let arc = Arc::new(sdk);
        self.cache
            .lock()
            .expect("sdk cache lock")
            .insert(network, Arc::clone(&arc));
        Ok(arc)
    }
}
