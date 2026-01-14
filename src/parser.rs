//! HSTS header parsing functionality.
//!
//! This module provides parsing for the `Strict-Transport-Security` HTTP header
//! as defined in [RFC 6797](https://tools.ietf.org/html/rfc6797).

use serde::Serialize;

/// A parsed HSTS (HTTP Strict Transport Security) policy.
///
/// This struct represents the directives found in a `Strict-Transport-Security`
/// HTTP header. The three standard directives are:
///
/// - `max-age`: How long (in seconds) the browser should remember this policy
/// - `includeSubDomains`: Whether the policy applies to all subdomains
/// - `preload`: Whether the site consents to being included in browser preload lists
///
/// # Examples
///
/// ```
/// use strictly::HstsPolicy;
///
/// // Parse a typical HSTS header
/// let policy = HstsPolicy::parse("max-age=31536000; includeSubDomains; preload");
/// assert_eq!(policy.max_age, Some(31536000));
/// assert!(policy.include_subdomains);
/// assert!(policy.preload);
///
/// // Parse a minimal header
/// let policy = HstsPolicy::parse("max-age=3600");
/// assert_eq!(policy.max_age, Some(3600));
/// assert!(!policy.include_subdomains);
/// assert!(!policy.preload);
/// ```
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct HstsPolicy {
    /// The max-age directive value in seconds.
    ///
    /// This specifies how long the browser should remember to only access
    /// the site via HTTPS. Common values:
    /// - 31536000 (1 year) - Minimum recommended for production
    /// - 63072000 (2 years) - Required for HSTS preload submission
    pub max_age: Option<u64>,

    /// Whether the `includeSubDomains` directive is present.
    ///
    /// When true, the HSTS policy applies to all subdomains of the host.
    pub include_subdomains: bool,

    /// Whether the `preload` directive is present.
    ///
    /// When true, the site consents to being included in browser HSTS preload
    /// lists (e.g., Chrome's preload list). Note that inclusion requires
    /// submission to <https://hstspreload.org/>.
    pub preload: bool,
}

impl HstsPolicy {
    /// Parses an HSTS header value into a structured policy.
    ///
    /// The parser is case-insensitive and tolerant of whitespace around
    /// directives and values.
    ///
    /// # Arguments
    ///
    /// * `header_value` - The value of the `Strict-Transport-Security` header
    ///
    /// # Returns
    ///
    /// An [`HstsPolicy`] with parsed directive values. Unknown directives
    /// are ignored per RFC 6797.
    ///
    /// # Examples
    ///
    /// ```
    /// use strictly::HstsPolicy;
    ///
    /// // Standard header
    /// let policy = HstsPolicy::parse("max-age=31536000; includeSubDomains");
    /// assert_eq!(policy.max_age, Some(31536000));
    /// assert!(policy.include_subdomains);
    ///
    /// // Case-insensitive parsing
    /// let policy = HstsPolicy::parse("MAX-AGE=100; INCLUDESUBDOMAINS");
    /// assert_eq!(policy.max_age, Some(100));
    ///
    /// // Whitespace tolerance
    /// let policy = HstsPolicy::parse("max-age = 86400 ; preload");
    /// assert_eq!(policy.max_age, Some(86400));
    /// assert!(policy.preload);
    ///
    /// // Empty or invalid returns defaults
    /// let policy = HstsPolicy::parse("");
    /// assert_eq!(policy.max_age, None);
    /// ```
    #[must_use]
    pub fn parse(header_value: &str) -> Self {
        let mut policy = Self::default();

        for directive in header_value.split(';') {
            let directive = directive.trim().to_lowercase();

            if directive.starts_with("max-age") {
                if let Some(value) = directive.strip_prefix("max-age") {
                    let value = value.trim_start_matches(['=', ' ']);
                    policy.max_age = value.parse().ok();
                }
            } else if directive == "includesubdomains" {
                policy.include_subdomains = true;
            } else if directive == "preload" {
                policy.preload = true;
            }
        }

        policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_header() {
        let policy = HstsPolicy::parse("max-age=31536000; includeSubDomains; preload");
        assert_eq!(policy.max_age, Some(31_536_000));
        assert!(policy.include_subdomains);
        assert!(policy.preload);
    }

    #[test]
    fn parse_max_age_only() {
        let policy = HstsPolicy::parse("max-age=3600");
        assert_eq!(policy.max_age, Some(3600));
        assert!(!policy.include_subdomains);
        assert!(!policy.preload);
    }

    #[test]
    fn parse_with_spaces() {
        let policy = HstsPolicy::parse("max-age = 86400 ; includeSubDomains");
        assert_eq!(policy.max_age, Some(86400));
        assert!(policy.include_subdomains);
        assert!(!policy.preload);
    }

    #[test]
    fn parse_empty() {
        let policy = HstsPolicy::parse("");
        assert_eq!(policy.max_age, None);
        assert!(!policy.include_subdomains);
        assert!(!policy.preload);
    }

    #[test]
    fn parse_case_insensitive() {
        let policy = HstsPolicy::parse("MAX-AGE=100; INCLUDESUBDOMAINS; PRELOAD");
        assert_eq!(policy.max_age, Some(100));
        assert!(policy.include_subdomains);
        assert!(policy.preload);
    }

    #[test]
    fn parse_zero_max_age() {
        // max-age=0 is valid and means "delete the HSTS policy"
        let policy = HstsPolicy::parse("max-age=0");
        assert_eq!(policy.max_age, Some(0));
    }

    #[test]
    fn parse_large_max_age() {
        // Test very large max-age values
        let policy = HstsPolicy::parse("max-age=63072000"); // 2 years
        assert_eq!(policy.max_age, Some(63_072_000));
    }

    #[test]
    fn parse_invalid_max_age() {
        // Non-numeric max-age should result in None
        let policy = HstsPolicy::parse("max-age=abc");
        assert_eq!(policy.max_age, None);
    }

    #[test]
    fn parse_negative_max_age() {
        // Negative max-age is invalid
        let policy = HstsPolicy::parse("max-age=-100");
        assert_eq!(policy.max_age, None);
    }

    #[test]
    fn parse_unknown_directives_ignored() {
        // Unknown directives should be ignored per RFC 6797
        let policy = HstsPolicy::parse("max-age=100; unknownDirective; preload");
        assert_eq!(policy.max_age, Some(100));
        assert!(policy.preload);
    }

    #[test]
    fn parse_duplicate_directives() {
        // Last max-age wins
        let policy = HstsPolicy::parse("max-age=100; max-age=200");
        assert_eq!(policy.max_age, Some(200));
    }

    #[test]
    fn parse_only_preload() {
        let policy = HstsPolicy::parse("preload");
        assert_eq!(policy.max_age, None);
        assert!(!policy.include_subdomains);
        assert!(policy.preload);
    }

    #[test]
    fn parse_only_include_subdomains() {
        let policy = HstsPolicy::parse("includeSubDomains");
        assert_eq!(policy.max_age, None);
        assert!(policy.include_subdomains);
        assert!(!policy.preload);
    }

    #[test]
    fn parse_mixed_case_directives() {
        let policy = HstsPolicy::parse("Max-Age=100; IncludeSubDomains; Preload");
        assert_eq!(policy.max_age, Some(100));
        assert!(policy.include_subdomains);
        assert!(policy.preload);
    }

    #[test]
    fn parse_extra_semicolons() {
        let policy = HstsPolicy::parse(";;max-age=100;;;preload;;");
        assert_eq!(policy.max_age, Some(100));
        assert!(policy.preload);
    }

    #[test]
    fn parse_quoted_max_age() {
        // Some servers incorrectly quote the value
        let policy = HstsPolicy::parse("max-age=\"31536000\"");
        // This should fail to parse as the quotes are included
        assert_eq!(policy.max_age, None);
    }

    #[test]
    fn default_policy() {
        let policy = HstsPolicy::default();
        assert_eq!(policy.max_age, None);
        assert!(!policy.include_subdomains);
        assert!(!policy.preload);
    }

    #[test]
    fn policy_equality() {
        let policy1 = HstsPolicy::parse("max-age=100; preload");
        let policy2 = HstsPolicy::parse("max-age=100; preload");
        let policy3 = HstsPolicy::parse("max-age=200; preload");

        assert_eq!(policy1, policy2);
        assert_ne!(policy1, policy3);
    }
}
