use std::time::Duration;

use futures::stream::{self, StreamExt};
use reqwest::Client;
use serde::Serialize;
use tracing::{debug, instrument, trace};

use crate::parser::HstsPolicy;

const HSTS_HEADER: &str = "strict-transport-security";

#[derive(Debug, Clone, Serialize)]
pub struct HstsResult {
    pub url: String,
    pub has_hsts: bool,
    #[serde(flatten)]
    pub policy: HstsPolicy,
    pub raw_header: Option<String>,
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

pub struct HstsChecker {
    client: Client,
}

impl HstsChecker {
    /// # Errors
    /// Returns an error if the HTTP client cannot be built.
    pub fn new(timeout_secs: u64) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()?;

        Ok(Self { client })
    }

    /// Check a single URL for HSTS header.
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

    /// Check multiple URLs concurrently.
    pub async fn check_urls(&self, urls: Vec<String>, concurrency: usize) -> Vec<HstsResult> {
        self.check_urls_with_rate_limit(urls, concurrency, None)
            .await
    }

    /// Check multiple URLs concurrently with optional rate limiting.
    ///
    /// Rate limit is specified in requests per second. When set, requests are
    /// paced to not exceed this rate regardless of concurrency setting.
    pub async fn check_urls_with_rate_limit(
        &self,
        urls: Vec<String>,
        concurrency: usize,
        rate_limit: Option<f64>,
    ) -> Vec<HstsResult> {
        let delay = rate_limit.map(|rps| Duration::from_secs_f64(1.0 / rps));

        stream::iter(urls.into_iter().enumerate())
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
            .buffer_unordered(concurrency)
            .collect()
            .await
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
