//! DeepHat — Custom error types.

use thiserror::Error;

#[derive(Error, Debug)]
pub enum DeepHatError {
    #[error("Capture error: {0}")]
    CaptureError(String),

    #[error("Interface not found: {0}")]
    InterfaceNotFound(String),

    #[error("Invalid BPF filter: {0}")]
    InvalidFilter(String),

    #[error("Protocol decode error: {0}")]
    DecodeError(String),

    #[error("Storage error: {0}")]
    StorageError(String),

    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("API error: {0}")]
    ApiError(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, DeepHatError>;
