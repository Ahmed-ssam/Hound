//! Shared identifiers, domain types and validation for HOUND.
//!
//! Every type that crosses the IPC boundary derives [`ts_rs::TS`]; running
//! `cargo test -p hound-types` regenerates `apps/desktop/src/bindings/`.
#![forbid(unsafe_code)]

pub mod activity;
pub mod ai;
pub mod enforcement;
pub mod error;
pub mod findings;
pub mod hunt;
pub mod ids;
pub mod policy;
pub mod project;
pub mod report_draft;
pub mod settings;
pub mod surface;
pub mod system;
pub mod time;

pub use error::{HoundError, ValidationError};
pub use ids::new_id;
