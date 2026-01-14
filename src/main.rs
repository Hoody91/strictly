use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::PathBuf;

use clap::Parser;
use indicatif::{ProgressBar, ProgressStyle};
use tracing::{Level, debug, info};
use tracing_subscriber::FmtSubscriber;

use strictly::{HstsChecker, HstsResult, OutputFormat, Result, write_results};

/// One year in seconds - commonly recommended minimum for HSTS max-age
const ONE_YEAR_SECS: u64 = 31_536_000;

#[derive(Parser)]
#[command(name = "strictly")]
#[command(about = "HSTS (HTTP Strict Transport Security) checker for bulk URL validation")]
#[command(version)]
#[allow(clippy::struct_excessive_bools)]
struct Cli {
    /// Path to file containing URLs (one per line), or "-" for stdin
    file: PathBuf,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Maximum concurrent requests
    #[arg(short, long, default_value_t = 10)]
    concurrency: usize,

    /// Request timeout in seconds
    #[arg(short, long, default_value_t = 10)]
    timeout: u64,

    /// Write output to file instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Enable verbose output (-v for info, -vv for debug)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Only show URLs missing HSTS headers
    #[arg(long)]
    only_missing: bool,

    /// Only show URLs with insecure HSTS policies (max-age below threshold)
    #[arg(long)]
    only_insecure: bool,

    /// Minimum max-age in seconds to be considered secure (default: 1 year)
    #[arg(long, default_value_t = ONE_YEAR_SECS)]
    min_max_age: u64,

    /// Rate limit requests per second (e.g., 10.0 for 10 req/sec)
    #[arg(short = 'r', long)]
    rate_limit: Option<f64>,

    /// Print summary statistics after completion
    #[arg(long)]
    summary: bool,

    /// Suppress progress bar output
    #[arg(short, long)]
    quiet: bool,
}

fn read_urls(path: &PathBuf) -> Result<Vec<String>> {
    let reader: Box<dyn BufRead> = if path.as_os_str() == "-" {
        Box::new(BufReader::new(io::stdin()))
    } else {
        Box::new(BufReader::new(File::open(path)?))
    };

    let urls: Vec<String> = reader
        .lines()
        .map_while(std::result::Result::ok)
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    Ok(urls)
}

fn filter_results(results: Vec<HstsResult>, cli: &Cli) -> Vec<HstsResult> {
    results
        .into_iter()
        .filter(|r| {
            // If --only-missing, keep only results without HSTS
            if cli.only_missing && r.has_hsts {
                return false;
            }

            // If --only-insecure, keep results that are missing HSTS or have weak max-age
            if cli.only_insecure {
                let dominated =
                    r.has_hsts && r.policy.max_age.is_some_and(|age| age >= cli.min_max_age);
                if dominated {
                    return false;
                }
            }

            true
        })
        .collect()
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize tracing based on verbosity level
    if cli.verbose > 0 {
        let level = match cli.verbose {
            1 => Level::INFO,
            _ => Level::DEBUG,
        };
        let subscriber = FmtSubscriber::builder()
            .with_max_level(level)
            .with_target(false)
            .with_writer(std::io::stderr)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("Failed to set tracing subscriber");
    }

    let reading_stdin = cli.file.as_os_str() == "-";
    if reading_stdin {
        debug!("Reading URLs from stdin");
    } else {
        debug!(file = ?cli.file, "Reading URLs from file");
    }

    // Read URLs from file or stdin
    let urls = read_urls(&cli.file)?;

    if urls.is_empty() {
        eprintln!("No URLs found in input");
        return Ok(());
    }

    info!(
        count = urls.len(),
        concurrency = cli.concurrency,
        timeout = cli.timeout,
        "Starting HSTS checks"
    );

    // Determine if we should show the progress bar
    // Show it if: not quiet, stderr is a terminal, and output is not to stdout (or is to a file)
    let show_progress = !cli.quiet && std::io::stderr().is_terminal();

    // Create checker and run checks
    let checker = HstsChecker::new(cli.timeout).expect("Failed to create HTTP client");
    let url_count = urls.len();

    let results = if show_progress {
        let pb = ProgressBar::new(url_count as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({per_sec}, ETA: {eta})")
                .expect("Invalid progress bar template")
                .progress_chars("=>-"),
        );

        if let Some(rate) = cli.rate_limit {
            pb.set_message(format!("rate limit: {rate:.1} req/sec"));
        }

        let results = checker
            .check_urls_with_progress(urls, cli.concurrency, cli.rate_limit, |_| {
                pb.inc(1);
            })
            .await;

        pb.finish_with_message("done");
        results
    } else {
        if !cli.quiet {
            if let Some(rate) = cli.rate_limit {
                eprintln!(
                    "Checking {} URLs with concurrency {}, rate limit {:.1} req/sec...",
                    url_count, cli.concurrency, rate
                );
            } else {
                eprintln!(
                    "Checking {} URLs with concurrency {}...",
                    url_count, cli.concurrency
                );
            }
        }

        checker
            .check_urls_with_rate_limit(urls, cli.concurrency, cli.rate_limit)
            .await
    };

    let total_count = results.len();
    let hsts_count = results.iter().filter(|r| r.has_hsts).count();
    let error_count = results.iter().filter(|r| r.error.is_some()).count();
    let preload_count = results
        .iter()
        .filter(|r| r.has_hsts && r.policy.preload)
        .count();
    let subdomains_count = results
        .iter()
        .filter(|r| r.has_hsts && r.policy.include_subdomains)
        .count();

    info!(
        total = total_count,
        with_hsts = hsts_count,
        errors = error_count,
        "HSTS checks completed"
    );

    // Apply filters
    let results = filter_results(results, &cli);

    if cli.only_missing || cli.only_insecure {
        debug!(
            filtered_count = results.len(),
            only_missing = cli.only_missing,
            only_insecure = cli.only_insecure,
            "Applied filters"
        );
    }

    // Write output
    let mut writer: Box<dyn Write> = match &cli.output {
        Some(path) => {
            debug!(path = ?path, "Writing results to file");
            Box::new(File::create(path)?)
        }
        None => Box::new(io::stdout()),
    };

    write_results(&mut writer, &results, cli.format)?;

    // Print summary if requested
    if cli.summary {
        let missing_count = total_count - hsts_count - error_count;
        eprintln!();
        eprintln!("Summary:");
        eprintln!("  Total URLs checked: {total_count}");
        eprintln!("  With HSTS:          {hsts_count}");
        eprintln!("  Missing HSTS:       {missing_count}");
        eprintln!("  Errors:             {error_count}");

        if hsts_count > 0 {
            eprintln!();
            eprintln!("  HSTS Details:");
            eprintln!("    With includeSubDomains: {subdomains_count}");
            eprintln!("    With preload:           {preload_count}");
        }
    }

    Ok(())
}
