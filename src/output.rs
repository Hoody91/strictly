use std::io::Write;

use crate::checker::HstsResult;
use crate::error::Result;

#[derive(Debug, Clone, Copy, Default, clap::ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Csv,
}

/// # Errors
/// Returns an error if writing to the output fails.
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
