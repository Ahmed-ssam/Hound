use serde::Serialize;
use ts_rs::TS;

/// A single field-level validation problem, shown next to the form field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ValidationError {
    pub field: String,
    pub message: String,
}

impl ValidationError {
    pub fn new(field: &str, message: impl Into<String>) -> Self {
        Self {
            field: field.to_owned(),
            message: message.into(),
        }
    }
}

/// Error returned across the IPC boundary. Messages never contain secrets.
#[derive(Debug, thiserror::Error, Serialize, TS)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
#[ts(export)]
pub enum HoundError {
    #[error("validation failed")]
    Validation(Vec<ValidationError>),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl HoundError {
    pub fn validation(errors: Vec<ValidationError>) -> Self {
        Self::Validation(errors)
    }
}
