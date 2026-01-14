use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct HstsPolicy {
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub preload: bool,
}

impl HstsPolicy {
    /// Parse an HSTS header value into a structured policy.
    ///
    /// Example header: "max-age=31536000; includeSubDomains; preload"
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
}
