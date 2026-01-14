//! Error types for the strictly library.
//!
//! This module defines the error types that can occur during HSTS checking
//! and result output operations.

use thiserror::Error;

/// Error type for strictly operations.
///
/// This enum covers all errors that can occur during URL checking and
/// result formatting. It implements [`std::error::Error`] and provides
/// automatic conversion from underlying error types.
///
/// # Examples
///
/// ```
/// use strictly::{StrictlyError, Result};
///
/// fn example() -> Result<()> {
///     // IO errors are automatically converted
///     let file = std::fs::File::open("nonexistent.txt")?;
///     Ok(())
/// }
/// ```
#[derive(Error, Debug)]
pub enum StrictlyError {
    /// HTTP request failed (network error, timeout, TLS error, etc.).
    #[error("HTTP request failed: {0}")]
    Request(#[from] reqwest::Error),

    /// File or stream I/O operation failed.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// URL was malformed or invalid.
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),

    /// CSV output formatting or writing failed.
    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),

    /// JSON serialization or writing failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// A `Result` type alias using [`StrictlyError`].
///
/// This is the standard result type returned by fallible operations
/// in the strictly library.
pub type Result<T> = std::result::Result<T, StrictlyError>;
