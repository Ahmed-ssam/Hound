//! Provider-agnostic AI layer for HOUND: Free-first · Local-capable · Provider-agnostic.
//!
//! AI is an intelligence layer, never the security authority: nothing in this
//! crate can authorize an operation, and `hound-gateway` must not depend on it
//! (ADR-0003, checked by scripts/check-deps.mjs).
#![forbid(unsafe_code)]

pub mod fit;
pub mod keys;
pub mod provider;
pub mod redact;
pub mod router;
