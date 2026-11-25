//! Policy intelligence for HOUND (Phase 2): parse documents, extract typed
//! rules with source evidence, detect conflicts, compile an immutable policy.
//!
//! This crate never authorizes anything. It produces a `CompiledPolicy`; the
//! enforcement gateway (Phase 3) is the only consumer that makes decisions.
#![forbid(unsafe_code)]

pub mod ai_extract;
pub mod compile;
pub mod conflicts;
pub mod extract;
pub mod parse;
pub mod service;
/// Scope canonicalization and matching live in `hound-scope` (shared with the gateway).
pub use hound_scope as target;
