//! # Strictly
//!
//! A fast, concurrent HTTP Strict Transport Security (HSTS) checker library for bulk URL validation.
//!
//! strictly allows you to check whether websites have properly configured HSTS headers,
//! which help protect against man-in-the-middle attacks by ensuring browsers always
//! use HTTPS connections.
//!
//! ## Features
//!
//! - **Concurrent checking**: Check multiple URLs simultaneously with configurable concurrency
//! - **Rate limiting**: Optional rate limiting to avoid overwhelming targets
//! - **Multiple output formats**: Text, JSON, and CSV output support
//! - **Detailed policy parsing**: Extract max-age, includeSubDomains, and preload directives
//!
//! ## Quick Start
//!
//! ```no_run
//! use strictly::{HstsChecker, HstsResult};
//!
//! #[tokio::main]
//! async fn main() {
//!     // Create a checker with a 10-second timeout
//!     let checker = HstsChecker::new(10).expect("Failed to create checker");
//!
//!     // Check a single URL
//!     let result = checker.check_url("https://example.com").await;
//!     println!("Has HSTS: {}", result.has_hsts);
//!
//!     // Check multiple URLs concurrently
//!     let urls = vec![
//!         "https://google.com".to_string(),
//!         "https://github.com".to_string(),
//!     ];
//!     let results = checker.check_urls(urls, 10).await;
//!
//!     for result in results {
//!         println!("{}: HSTS={}", result.url, result.has_hsts);
//!     }
//! }
//! ```
//!
//! ## Rate Limiting
//!
//! For large-scale checks, you can limit request rate to avoid being blocked:
//!
//! ```no_run
//! use strictly::HstsChecker;
//!
//! #[tokio::main]
//! async fn main() {
//!     let checker = HstsChecker::new(10).unwrap();
//!     let urls = vec!["https://example.com".to_string()];
//!
//!     // Check with rate limit of 5 requests per second
//!     let results = checker
//!         .check_urls_with_rate_limit(urls, 10, Some(5.0))
//!         .await;
//! }
//! ```
//!
//! ## Output Formatting
//!
//! Results can be formatted as text, JSON, or CSV:
//!
//! ```no_run
//! use strictly::{HstsChecker, OutputFormat, write_results};
//!
//! #[tokio::main]
//! async fn main() {
//!     let checker = HstsChecker::new(10).unwrap();
//!     let results = checker.check_url("https://example.com").await;
//!
//!     let mut output = Vec::new();
//!     write_results(&mut output, &[results], OutputFormat::Json).unwrap();
//!     println!("{}", String::from_utf8_lossy(&output));
//! }
//! ```
//!
//! ## HSTS Background
//!
//! HTTP Strict Transport Security (HSTS) is defined in [RFC 6797](https://tools.ietf.org/html/rfc6797).
//! When a browser receives an HSTS header, it will:
//!
//! - Automatically convert any HTTP links to HTTPS
//! - Refuse to connect if the certificate is invalid
//! - Remember this policy for the specified `max-age` duration
//!
//! A typical HSTS header looks like:
//! ```text
//! Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
//! ```

pub mod checker;
pub mod error;
pub mod output;
pub mod parser;

pub use checker::{HstsChecker, HstsResult};
pub use error::{Result, StrictlyError};
pub use output::{OutputFormat, write_results};
pub use parser::HstsPolicy;
