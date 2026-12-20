//! Stateless REST facade over Dash Platform for proof-enabled identity and document verification.
//!
//! v1 serves read-only endpoints (identity, key, budget, DPNS name) through the
//! official Rust SDK with proofs enabled and a trusted quorum context provider. No auth, no
//! business logic, no persistence.

pub mod api;
pub mod config;
pub mod error;
pub mod read;
pub mod sdk;
