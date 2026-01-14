//! HSTS checking functionality.
//!
//! This module provides the core functionality for checking URLs for HSTS headers.

use std::time::Duration;

use futures::stream::{self, StreamExt};
use reqwest::Client;
use serde::Serialize;
use tracing::{debug, instrument, trace};

use crate::parser::HstsPolicy;

const HSTS_HEADER: &str = "strict-transport-security";

/// The result of checking a single URL for HSTS.
///
/// Contains information about whether HSTS is enabled, the parsed policy
/// details, and any errors that occurred during the check.
///
/// # Examples
///
/// ```no_run
/// use strictly::HstsChecker;
///
/// #[tokio::main]
/// async fn main() {
///     let checker = HstsChecker::new(10).unwrap();
///     let result = checker.check_url("https://example.com").await;
///
///     if result.has_hsts {
///         println!("HSTS enabled with max-age: {:?}", result.policy.max_age);
///     } else if let Some(error) = &result.error {
///         println!("Check failed: {}", error);
///     } else {
///         println!("No HSTS header present");
///     }
/// }
/// ```
#[derive(Debug, Clone, Serialize)]
pub struct HstsResult {
    /// The URL that was checked (normalized to include scheme).
    pub url: String,

    /// Whether the URL has a valid HSTS header.
    pub has_hsts: bool,

    /// The parsed HSTS policy details.
    #[serde(flatten)]
    pub policy: HstsPolicy,

    /// The raw HSTS header value, if present.
    pub raw_header: Option<String>,

    /// Error message if the check failed.
    pub error: Option<String>,
}

impl HstsResult {
    fn success(url: String, raw_header: String) -> Self {
        let policy = HstsPolicy::parse(&raw_header);
        Self {
            url,
            has_hsts: true,
            policy,
            raw_header: Some(raw_header),
            error: None,
        }
    }

    fn no_hsts(url: String) -> Self {
        Self {
            url,
            has_hsts: false,
            policy: HstsPolicy::default(),
            raw_header: None,
            error: None,
        }
    }

    fn error(url: String, error: String) -> Self {
        Self {
            url,
            has_hsts: false,
            policy: HstsPolicy::default(),
            raw_header: None,
            error: Some(error),
        }
    }
}

/// An HTTP client for checking HSTS headers on URLs.
///
/// `HstsChecker` provides methods for checking single URLs or batches of URLs
/// concurrently. It handles URL normalization, follows redirects, and extracts
/// HSTS policy information.
///
/// # Examples
///
/// ```no_run
/// use strictly::HstsChecker;
///
/// #[tokio::main]
/// async fn main() {
///     let checker = HstsChecker::new(10).expect("Failed to create checker");
///
///     // Check a single URL
///     let result = checker.check_url("example.com").await;
///     println!("{}: {}", result.url, result.has_hsts);
///
///     // Check multiple URLs concurrently
///     let urls = vec!["google.com".to_string(), "github.com".to_string()];
///     let results = checker.check_urls(urls, 5).await;
/// }
/// ```
pub struct HstsChecker {
    client: Client,
}

impl HstsChecker {
    /// Creates a new `HstsChecker` with the specified request timeout.
    ///
    /// The checker will follow up to 10 redirects and use TLS for HTTPS connections.
    ///
    /// # Arguments
    ///
    /// * `timeout_secs` - Request timeout in seconds
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client cannot be built.
    ///
    /// # Examples
    ///
    /// ```
    /// use strictly::HstsChecker;
    ///
    /// let checker = HstsChecker::new(30).expect("Failed to create checker");
    /// ```
    pub fn new(timeout_secs: u64) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()?;

        Ok(Self { client })
    }

    /// Checks a single URL for an HSTS header.
    ///
    /// URLs without a scheme will have `https://` prepended automatically.
    /// The method follows redirects and extracts the HSTS header from the final response.
    ///
    /// # Arguments
    ///
    /// * `url` - The URL to check (scheme optional)
    ///
    /// # Returns
    ///
    /// An [`HstsResult`] containing the check results, including whether HSTS
    /// is enabled and the parsed policy details.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use strictly::HstsChecker;
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let checker = HstsChecker::new(10).unwrap();
    ///
    ///     // These are equivalent
    ///     let result1 = checker.check_url("example.com").await;
    ///     let result2 = checker.check_url("https://example.com").await;
    /// }
    /// ```
    #[instrument(skip(self), fields(url = %url))]
    pub async fn check_url(&self, url: &str) -> HstsResult {
        let url = normalize_url(url);
        trace!(normalized_url = %url, "Sending request");

        match self.client.get(&url).send().await {
            Ok(response) => {
                let status = response.status();
                debug!(status = %status, "Received response");

                if let Some(header_value) = response.headers().get(HSTS_HEADER) {
                    if let Ok(value) = header_value.to_str() {
                        debug!(header = %value, "Found HSTS header");
                        HstsResult::success(url, value.to_string())
                    } else {
                        debug!("Invalid HSTS header encoding");
                        HstsResult::error(url, "Invalid HSTS header encoding".to_string())
                    }
                } else {
                    debug!("No HSTS header present");
                    HstsResult::no_hsts(url)
                }
            }
            Err(e) => {
                debug!(error = %e, "Request failed");
                HstsResult::error(url, e.to_string())
            }
        }
    }

    /// Checks multiple URLs concurrently.
    ///
    /// This is a convenience method that calls [`check_urls_with_rate_limit`](Self::check_urls_with_rate_limit)
    /// with no rate limit.
    ///
    /// # Arguments
    ///
    /// * `urls` - Vector of URLs to check
    /// * `concurrency` - Maximum number of concurrent requests
    ///
    /// # Returns
    ///
    /// A vector of [`HstsResult`]s. Note that results may not be in the same
    /// order as the input URLs due to concurrent execution.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use strictly::HstsChecker;
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let checker = HstsChecker::new(10).unwrap();
    ///     let urls = vec![
    ///         "google.com".to_string(),
    ///         "github.com".to_string(),
    ///         "rust-lang.org".to_string(),
    ///     ];
    ///
    ///     // Check up to 10 URLs at a time
    ///     let results = checker.check_urls(urls, 10).await;
    ///     println!("Checked {} URLs", results.len());
    /// }
    /// ```
    pub async fn check_urls(&self, urls: Vec<String>, concurrency: usize) -> Vec<HstsResult> {
        self.check_urls_with_rate_limit(urls, concurrency, None)
            .await
    }

    /// Checks multiple URLs concurrently with optional rate limiting.
    ///
    /// When rate limiting is enabled, requests are staggered to not exceed
    /// the specified rate, regardless of the concurrency setting. This is
    /// useful for avoiding being blocked by rate-limiting servers.
    ///
    /// # Arguments
    ///
    /// * `urls` - Vector of URLs to check
    /// * `concurrency` - Maximum number of concurrent requests
    /// * `rate_limit` - Optional maximum requests per second (e.g., `Some(10.0)` for 10 req/sec)
    ///
    /// # Returns
    ///
    /// A vector of [`HstsResult`]s. Note that results may not be in the same
    /// order as the input URLs due to concurrent execution.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use strictly::HstsChecker;
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let checker = HstsChecker::new(10).unwrap();
    ///     let urls = vec!["example.com".to_string(); 100];
    ///
    ///     // Check with rate limit of 5 requests per second
    ///     let results = checker
    ///         .check_urls_with_rate_limit(urls, 10, Some(5.0))
    ///         .await;
    /// }
    /// ```
    pub async fn check_urls_with_rate_limit(
        &self,
        urls: Vec<String>,
        concurrency: usize,
        rate_limit: Option<f64>,
    ) -> Vec<HstsResult> {
        self.check_urls_with_progress(urls, concurrency, rate_limit, |_| {})
            .await
    }

    /// Checks multiple URLs concurrently with progress reporting.
    ///
    /// Similar to [`check_urls_with_rate_limit`](Self::check_urls_with_rate_limit),
    /// but calls a callback function after each URL is checked. This is useful
    /// for updating progress bars or other UI elements.
    ///
    /// # Arguments
    ///
    /// * `urls` - Vector of URLs to check
    /// * `concurrency` - Maximum number of concurrent requests
    /// * `rate_limit` - Optional maximum requests per second
    /// * `on_progress` - Callback called with each result as it completes
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use strictly::HstsChecker;
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let checker = HstsChecker::new(10).unwrap();
    ///     let urls = vec!["example.com".to_string(); 10];
    ///
    ///     let results = checker
    ///         .check_urls_with_progress(urls, 5, None, |result| {
    ///             println!("Checked: {}", result.url);
    ///         })
    ///         .await;
    /// }
    /// ```
    pub async fn check_urls_with_progress<F>(
        &self,
        urls: Vec<String>,
        concurrency: usize,
        rate_limit: Option<f64>,
        mut on_progress: F,
    ) -> Vec<HstsResult>
    where
        F: FnMut(&HstsResult),
    {
        let delay = rate_limit.map(|rps| Duration::from_secs_f64(1.0 / rps));

        let mut results = Vec::with_capacity(urls.len());
        let mut stream = stream::iter(urls.into_iter().enumerate())
            .map(|(i, url)| async move {
                if let Some(delay) = delay {
                    // Stagger request starts based on rate limit
                    // For very large lists, cap at u32::MAX iterations
                    let multiplier = u32::try_from(i).unwrap_or(u32::MAX);
                    let wait = delay.saturating_mul(multiplier);
                    tokio::time::sleep(wait).await;
                }
                self.check_url(&url).await
            })
            .buffer_unordered(concurrency);

        while let Some(result) = stream.next().await {
            on_progress(&result);
            results.push(result);
        }

        results
    }
}

/// Normalize URL to ensure it has a scheme.
fn normalize_url(url: &str) -> String {
    let url = url.trim();
    if url.starts_with("http://") || url.starts_with("https://") {
        url.to_string()
    } else {
        format!("https://{url}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_adds_https() {
        assert_eq!(normalize_url("example.com"), "https://example.com");
        assert_eq!(normalize_url("  example.com  "), "https://example.com");
    }

    #[test]
    fn normalize_preserves_existing_scheme() {
        assert_eq!(normalize_url("https://example.com"), "https://example.com");
        assert_eq!(normalize_url("http://example.com"), "http://example.com");
    }
}
