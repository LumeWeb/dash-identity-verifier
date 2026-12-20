//! Environment configuration. Fail fast on invalid values; no secrets, no persistence.

use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

use dash_sdk::dapi_client::AddressList;
use dash_sdk::dpp::dashcore::Network;

#[derive(Debug, Clone)]
pub struct Config {
    /// Network used when a request does not specify `?network=`.
    pub default_network: Network,
    /// Operator-supplied DAPI endpoints; `None` means SDK per-network defaults.
    pub dapi_endpoints: Option<AddressList>,
    pub listen_addr: SocketAddr,
    /// Per-request bound on a single Platform read (fail closed on expiry).
    pub request_timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid DASH_NETWORK {value:?}: expected one of mainnet, testnet")]
    InvalidNetwork { value: String },
    #[error("invalid DASH_DAPI_ENDPOINTS {value:?}: {reason}")]
    InvalidEndpoints { value: String, reason: String },
    #[error("invalid LISTEN_ADDR {value:?}: {source}")]
    InvalidListenAddr {
        value: String,
        source: std::net::AddrParseError,
    },
    #[error("invalid DASH_REQUEST_TIMEOUT_SECS {value:?}: {source}")]
    InvalidTimeout {
        value: String,
        source: std::num::ParseIntError,
    },
    #[error("invalid DASH_REQUEST_TIMEOUT_SECS {value:?}: must be at least 1 second")]
    ZeroTimeout { value: String },
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let network_raw = std::env::var("DASH_NETWORK").unwrap_or_else(|_| "testnet".to_string());
        let default_network = match network_raw.to_ascii_lowercase().as_str() {
            "mainnet" => Network::Mainnet,
            "testnet" => Network::Testnet,
            _ => {
                return Err(ConfigError::InvalidNetwork { value: network_raw });
            }
        };

        let endpoints_raw = std::env::var("DASH_DAPI_ENDPOINTS").unwrap_or_default();
        let dapi_endpoints = if endpoints_raw.trim().is_empty() {
            None
        } else {
            Some(AddressList::from_str(&endpoints_raw).map_err(|e| {
                ConfigError::InvalidEndpoints {
                    value: endpoints_raw.clone(),
                    reason: e.to_string(),
                }
            })?)
        };

        let listen_raw =
            std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
        let listen_addr = listen_raw
            .parse()
            .map_err(|e| ConfigError::InvalidListenAddr {
                value: listen_raw.clone(),
                source: e,
            })?;

        let timeout_raw =
            std::env::var("DASH_REQUEST_TIMEOUT_SECS").unwrap_or_else(|_| "10".to_string());
        let request_timeout = parse_request_timeout(&timeout_raw)?;

        Ok(Config {
            default_network,
            dapi_endpoints,
            listen_addr,
            request_timeout,
        })
    }
}

/// Parses `DASH_REQUEST_TIMEOUT_SECS`; zero would expire every read at once, so it is rejected.
fn parse_request_timeout(raw: &str) -> Result<Duration, ConfigError> {
    let secs = raw
        .parse::<u64>()
        .map_err(|e| ConfigError::InvalidTimeout {
            value: raw.to_string(),
            source: e,
        })?;
    if secs == 0 {
        return Err(ConfigError::ZeroTimeout {
            value: raw.to_string(),
        });
    }
    Ok(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_must_be_positive() {
        assert!(matches!(
            parse_request_timeout("0"),
            Err(ConfigError::ZeroTimeout { .. })
        ));
        assert!(parse_request_timeout("-1").is_err());
        assert!(parse_request_timeout("abc").is_err());
        assert_eq!(
            parse_request_timeout("10").unwrap(),
            Duration::from_secs(10)
        );
    }
}
