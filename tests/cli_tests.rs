use std::io::Write;

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use tempfile::NamedTempFile;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn strictly_cmd() -> Command {
    cargo_bin_cmd!("strictly")
}

#[tokio::test]
async fn test_stdin_support() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    strictly_cmd()
        .arg("-")
        .write_stdin(format!("{}\n", mock_server.uri()))
        .assert()
        .success()
        .stdout(predicate::str::contains("31536000"));
}

#[tokio::test]
async fn test_only_missing_filter() {
    let mock_server = MockServer::start().await;

    // One URL with HSTS
    Mock::given(method("GET"))
        .and(path("/secure"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    // One URL without HSTS
    Mock::given(method("GET"))
        .and(path("/insecure"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    let input = format!(
        "{}/secure\n{}/insecure\n",
        mock_server.uri(),
        mock_server.uri()
    );

    // Without filter - should show both
    strictly_cmd()
        .arg("-")
        .write_stdin(input.clone())
        .assert()
        .success()
        .stdout(predicate::str::contains("/secure"))
        .stdout(predicate::str::contains("/insecure"));

    // With --only-missing - should only show insecure
    strictly_cmd()
        .arg("-")
        .arg("--only-missing")
        .write_stdin(input)
        .assert()
        .success()
        .stdout(predicate::str::contains("/insecure"))
        .stdout(predicate::str::contains("/secure").not());
}

#[tokio::test]
async fn test_only_insecure_filter() {
    let mock_server = MockServer::start().await;

    // Strong HSTS (2 years)
    Mock::given(method("GET"))
        .and(path("/strong"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=63072000"),
        )
        .mount(&mock_server)
        .await;

    // Weak HSTS (1 day)
    Mock::given(method("GET"))
        .and(path("/weak"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("strict-transport-security", "max-age=86400"),
        )
        .mount(&mock_server)
        .await;

    // No HSTS
    Mock::given(method("GET"))
        .and(path("/none"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    let input = format!(
        "{}/strong\n{}/weak\n{}/none\n",
        mock_server.uri(),
        mock_server.uri(),
        mock_server.uri()
    );

    // With --only-insecure - should show weak and none, but not strong
    strictly_cmd()
        .arg("-")
        .arg("--only-insecure")
        .write_stdin(input)
        .assert()
        .success()
        .stdout(predicate::str::contains("/weak"))
        .stdout(predicate::str::contains("/none"))
        .stdout(predicate::str::contains("/strong").not());
}

#[tokio::test]
async fn test_custom_min_max_age() {
    let mock_server = MockServer::start().await;

    // HSTS with 1 week max-age
    Mock::given(method("GET"))
        .and(path("/week"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("strict-transport-security", "max-age=604800"),
        )
        .mount(&mock_server)
        .await;

    // HSTS with 1 day max-age
    Mock::given(method("GET"))
        .and(path("/day"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("strict-transport-security", "max-age=86400"),
        )
        .mount(&mock_server)
        .await;

    let input = format!("{}/week\n{}/day\n", mock_server.uri(), mock_server.uri());

    // With custom threshold of 1 week (604800 seconds)
    // Should only show /day as insecure
    strictly_cmd()
        .arg("-")
        .arg("--only-insecure")
        .arg("--min-max-age")
        .arg("604800")
        .write_stdin(input)
        .assert()
        .success()
        .stdout(predicate::str::contains("/day"))
        .stdout(predicate::str::contains("/week").not());
}

#[tokio::test]
async fn test_file_input() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    let mut temp_file = NamedTempFile::new().unwrap();
    writeln!(temp_file, "{}", mock_server.uri()).unwrap();

    strictly_cmd()
        .arg(temp_file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("31536000"));
}

#[tokio::test]
async fn test_json_output_format() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).insert_header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        ))
        .mount(&mock_server)
        .await;

    strictly_cmd()
        .arg("-")
        .arg("--format")
        .arg("json")
        .write_stdin(format!("{}\n", mock_server.uri()))
        .assert()
        .success()
        .stdout(predicate::str::contains("\"has_hsts\": true"))
        .stdout(predicate::str::contains("\"max_age\": 31536000"))
        .stdout(predicate::str::contains("\"include_subdomains\": true"));
}

#[tokio::test]
async fn test_csv_output_format() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    strictly_cmd()
        .arg("-")
        .arg("--format")
        .arg("csv")
        .write_stdin(format!("{}\n", mock_server.uri()))
        .assert()
        .success()
        .stdout(predicate::str::contains("url,has_hsts,max_age"));
}

#[test]
fn test_help_shows_new_options() {
    strictly_cmd()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("--only-missing"))
        .stdout(predicate::str::contains("--only-insecure"))
        .stdout(predicate::str::contains("--min-max-age"))
        .stdout(predicate::str::contains("--rate-limit"))
        .stdout(predicate::str::contains("--summary"))
        .stdout(predicate::str::contains("stdin"));
}

#[tokio::test]
async fn test_summary_flag() {
    let mock_server = MockServer::start().await;

    // URL with HSTS including preload and subdomains
    Mock::given(method("GET"))
        .and(path("/secure"))
        .respond_with(ResponseTemplate::new(200).insert_header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains; preload",
        ))
        .mount(&mock_server)
        .await;

    // URL without HSTS
    Mock::given(method("GET"))
        .and(path("/insecure"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    let input = format!(
        "{}/secure\n{}/insecure\n",
        mock_server.uri(),
        mock_server.uri()
    );

    strictly_cmd()
        .arg("-")
        .arg("--summary")
        .write_stdin(input)
        .assert()
        .success()
        .stderr(predicate::str::contains("Summary:"))
        .stderr(predicate::str::contains("Total URLs checked: 2"))
        .stderr(predicate::str::contains("With HSTS:          1"))
        .stderr(predicate::str::contains("Missing HSTS:       1"))
        .stderr(predicate::str::contains("With includeSubDomains: 1"))
        .stderr(predicate::str::contains("With preload:           1"));
}

#[tokio::test]
async fn test_rate_limit_flag() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    // Test that rate limit flag is accepted and mentioned in output
    strictly_cmd()
        .arg("-")
        .arg("--rate-limit")
        .arg("100")
        .write_stdin(format!("{}\n", mock_server.uri()))
        .assert()
        .success()
        .stderr(predicate::str::contains("rate limit 100.0 req/sec"));
}

#[tokio::test]
async fn test_rate_limit_short_flag() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    // Test short flag -r
    strictly_cmd()
        .arg("-")
        .arg("-r")
        .arg("50")
        .write_stdin(format!("{}\n", mock_server.uri()))
        .assert()
        .success()
        .stderr(predicate::str::contains("rate limit 50.0 req/sec"));
}

#[tokio::test]
async fn test_quiet_flag() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    // With --quiet, stderr should be empty (no progress messages)
    strictly_cmd()
        .arg("-")
        .arg("--quiet")
        .write_stdin(format!("{}\n", mock_server.uri()))
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
}

#[tokio::test]
async fn test_quiet_short_flag() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    // With -q, stderr should be empty
    strictly_cmd()
        .arg("-")
        .arg("-q")
        .write_stdin(format!("{}\n", mock_server.uri()))
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
}
