use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;

use clap::Parser;

use cardio::{HstsChecker, OutputFormat, Result, write_results};

#[derive(Parser)]
#[command(name = "cardio")]
#[command(about = "HSTS (HTTP Strict Transport Security) checker for bulk URL validation")]
#[command(version)]
struct Cli {
    /// Path to file containing URLs (one per line)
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
}

fn read_urls(path: &PathBuf) -> Result<Vec<String>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);

    let urls: Vec<String> = reader
        .lines()
        .map_while(std::result::Result::ok)
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    Ok(urls)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Read URLs from file
    let urls = read_urls(&cli.file)?;

    if urls.is_empty() {
        eprintln!("No URLs found in file");
        return Ok(());
    }

    eprintln!(
        "Checking {} URLs with concurrency {}...",
        urls.len(),
        cli.concurrency
    );

    // Create checker and run checks
    let checker = HstsChecker::new(cli.timeout).expect("Failed to create HTTP client");
    let results = checker.check_urls(urls, cli.concurrency).await;

    // Write output
    let mut writer: Box<dyn Write> = match &cli.output {
        Some(path) => Box::new(File::create(path)?),
        None => Box::new(io::stdout()),
    };

    write_results(&mut writer, &results, cli.format)?;

    Ok(())
}
