//! Output formatting for HSTS check results.
//!
//! This module provides functions to format and write HSTS check results
//! in various formats (text, JSON, CSV).

use std::io::Write;

use crate::checker::HstsResult;
use crate::error::Result;

/// Output format for HSTS check results.
///
/// # Variants
///
/// - `Text` - Human-readable table format (default)
/// - `Json` - Pretty-printed JSON array
/// - `Csv` - Standard CSV with headers
///
/// # Examples
///
/// ```
/// use strictly::OutputFormat;
///
/// let format = OutputFormat::Text;
/// let format: OutputFormat = Default::default(); // Also Text
/// ```
#[derive(Debug, Clone, Copy, Default, clap::ValueEnum, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable table format with aligned columns.
    #[default]
    Text,

    /// Pretty-printed JSON array.
    Json,

    /// Standard CSV format with headers.
    Csv,
}

/// Writes HSTS check results to a writer in the specified format.
///
/// # Arguments
///
/// * `writer` - Any type implementing [`Write`](std::io::Write)
/// * `results` - Slice of [`HstsResult`]s to format
/// * `format` - The desired output format
///
/// # Errors
///
/// Returns an error if writing to the output fails.
///
/// # Examples
///
/// ```
/// use strictly::{HstsResult, HstsPolicy, OutputFormat, write_results};
///
/// let results = vec![]; // Your HstsResults here
/// let mut output = Vec::new();
///
/// write_results(&mut output, &results, OutputFormat::Json).unwrap();
/// println!("{}", String::from_utf8_lossy(&output));
/// ```
pub fn write_results<W: Write>(
    writer: &mut W,
    results: &[HstsResult],
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Text => write_text(writer, results),
        OutputFormat::Json => write_json(writer, results),
        OutputFormat::Csv => write_csv(writer, results),
    }
}

fn write_text<W: Write>(writer: &mut W, results: &[HstsResult]) -> Result<()> {
    // Calculate column widths
    let url_width = results
        .iter()
        .map(|r| r.url.len())
        .max()
        .unwrap_or(3)
        .max(3);

    // Header
    writeln!(
        writer,
        "{:<url_width$}  {:>6}  {:>10}  {:>12}  {:>7}  ERROR",
        "URL", "HSTS", "MAX-AGE", "SUBDOMAINS", "PRELOAD"
    )?;
    writeln!(writer, "{}", "-".repeat(url_width + 50))?;

    // Rows
    for result in results {
        let hsts = if result.has_hsts { "YES" } else { "NO" };
        let max_age = result
            .policy
            .max_age
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        let subdomains = if result.policy.include_subdomains {
            "YES"
        } else {
            "-"
        };
        let preload = if result.policy.preload { "YES" } else { "-" };
        let error = result.error.as_deref().unwrap_or("-");

        writeln!(
            writer,
            "{:<url_width$}  {:>6}  {:>10}  {:>12}  {:>7}  {}",
            result.url, hsts, max_age, subdomains, preload, error
        )?;
    }

    Ok(())
}

fn write_json<W: Write>(writer: &mut W, results: &[HstsResult]) -> Result<()> {
    serde_json::to_writer_pretty(&mut *writer, results)?;
    writeln!(writer)?;
    Ok(())
}

fn write_csv<W: Write>(writer: &mut W, results: &[HstsResult]) -> Result<()> {
    let mut csv_writer = csv::Writer::from_writer(writer);

    // Write header
    csv_writer.write_record([
        "url",
        "has_hsts",
        "max_age",
        "include_subdomains",
        "preload",
        "raw_header",
        "error",
    ])?;

    // Write rows
    for result in results {
        csv_writer.write_record([
            &result.url,
            &result.has_hsts.to_string(),
            &result
                .policy
                .max_age
                .map(|v| v.to_string())
                .unwrap_or_default(),
            &result.policy.include_subdomains.to_string(),
            &result.policy.preload.to_string(),
            result.raw_header.as_deref().unwrap_or(""),
            result.error.as_deref().unwrap_or(""),
        ])?;
    }

    csv_writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::HstsPolicy;

    fn make_result(url: &str, has_hsts: bool, max_age: Option<u64>) -> HstsResult {
        HstsResult {
            url: url.to_string(),
            has_hsts,
            policy: HstsPolicy {
                max_age,
                include_subdomains: has_hsts,
                preload: false,
            },
            raw_header: max_age.map(|age| format!("max-age={age}; includeSubDomains")),
            error: None,
        }
    }

    fn make_error_result(url: &str, error: &str) -> HstsResult {
        HstsResult {
            url: url.to_string(),
            has_hsts: false,
            policy: HstsPolicy::default(),
            raw_header: None,
            error: Some(error.to_string()),
        }
    }

    #[test]
    fn text_output_with_hsts() {
        let results = vec![make_result("https://example.com", true, Some(31_536_000))];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Text).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        assert!(output_str.contains("https://example.com"));
        assert!(output_str.contains("YES"));
        assert!(output_str.contains("31536000"));
    }

    #[test]
    fn text_output_without_hsts() {
        let results = vec![make_result("https://example.com", false, None)];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Text).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        assert!(output_str.contains("https://example.com"));
        assert!(output_str.contains("NO"));
    }

    #[test]
    fn text_output_with_error() {
        let results = vec![make_error_result(
            "https://example.com",
            "Connection timeout",
        )];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Text).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        assert!(output_str.contains("Connection timeout"));
    }

    #[test]
    fn text_output_empty_results() {
        let results: Vec<HstsResult> = vec![];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Text).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        // Should still have header
        assert!(output_str.contains("URL"));
        assert!(output_str.contains("HSTS"));
    }

    #[test]
    fn json_output_structure() {
        let results = vec![make_result("https://example.com", true, Some(3600))];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Json).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        // Verify it's valid JSON
        let parsed: serde_json::Value = serde_json::from_str(&output_str).unwrap();
        assert!(parsed.is_array());

        let first = &parsed[0];
        assert_eq!(first["url"], "https://example.com");
        assert_eq!(first["has_hsts"], true);
        assert_eq!(first["max_age"], 3600);
    }

    #[test]
    fn json_output_empty_results() {
        let results: Vec<HstsResult> = vec![];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Json).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&output_str).unwrap();
        assert!(parsed.is_array());
        assert_eq!(parsed.as_array().unwrap().len(), 0);
    }

    #[test]
    fn csv_output_headers() {
        let results: Vec<HstsResult> = vec![];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Csv).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        assert!(
            output_str.contains("url,has_hsts,max_age,include_subdomains,preload,raw_header,error")
        );
    }

    #[test]
    fn csv_output_with_data() {
        let results = vec![make_result("https://example.com", true, Some(86400))];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Csv).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        let lines: Vec<&str> = output_str.lines().collect();
        assert_eq!(lines.len(), 2); // Header + 1 row

        assert!(lines[1].contains("https://example.com"));
        assert!(lines[1].contains("true"));
        assert!(lines[1].contains("86400"));
    }

    #[test]
    fn csv_output_escapes_special_chars() {
        let mut result = make_result("https://example.com", true, Some(100));
        result.error = Some("Error with, comma".to_string());

        let results = vec![result];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Csv).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        // CSV should properly escape the comma
        assert!(output_str.contains("\"Error with, comma\""));
    }

    #[test]
    fn output_format_default() {
        assert_eq!(OutputFormat::default(), OutputFormat::Text);
    }

    #[test]
    fn output_format_equality() {
        assert_eq!(OutputFormat::Text, OutputFormat::Text);
        assert_eq!(OutputFormat::Json, OutputFormat::Json);
        assert_eq!(OutputFormat::Csv, OutputFormat::Csv);
        assert_ne!(OutputFormat::Text, OutputFormat::Json);
    }

    #[test]
    fn multiple_results_text() {
        let results = vec![
            make_result("https://a.com", true, Some(100)),
            make_result("https://b.com", false, None),
            make_error_result("https://c.com", "timeout"),
        ];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Text).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        assert!(output_str.contains("https://a.com"));
        assert!(output_str.contains("https://b.com"));
        assert!(output_str.contains("https://c.com"));
    }

    #[test]
    fn multiple_results_json() {
        let results = vec![
            make_result("https://a.com", true, Some(100)),
            make_result("https://b.com", false, None),
        ];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Json).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&output_str).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 2);
    }

    #[test]
    fn multiple_results_csv() {
        let results = vec![
            make_result("https://a.com", true, Some(100)),
            make_result("https://b.com", false, None),
        ];
        let mut output = Vec::new();

        write_results(&mut output, &results, OutputFormat::Csv).unwrap();
        let output_str = String::from_utf8(output).unwrap();

        assert_eq!(output_str.lines().count(), 3); // Header + 2 rows
    }
}
