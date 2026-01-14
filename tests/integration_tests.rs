use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use strictly::HstsChecker;

#[tokio::test]
async fn test_detects_hsts_header() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).insert_header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        ))
        .mount(&mock_server)
        .await;

    let checker = HstsChecker::new(5).unwrap();
    let result = checker.check_url(&mock_server.uri()).await;

    assert!(result.has_hsts);
    assert_eq!(result.policy.max_age, Some(31_536_000));
    assert!(result.policy.include_subdomains);
    assert!(!result.policy.preload);
    assert!(result.error.is_none());
}

#[tokio::test]
async fn test_detects_missing_hsts() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    let checker = HstsChecker::new(5).unwrap();
    let result = checker.check_url(&mock_server.uri()).await;

    assert!(!result.has_hsts);
    assert!(result.policy.max_age.is_none());
    assert!(!result.policy.include_subdomains);
    assert!(!result.policy.preload);
    assert!(result.error.is_none());
}

#[tokio::test]
async fn test_detects_hsts_with_preload() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).insert_header(
            "strict-transport-security",
            "max-age=63072000; includeSubDomains; preload",
        ))
        .mount(&mock_server)
        .await;

    let checker = HstsChecker::new(5).unwrap();
    let result = checker.check_url(&mock_server.uri()).await;

    assert!(result.has_hsts);
    assert_eq!(result.policy.max_age, Some(63_072_000));
    assert!(result.policy.include_subdomains);
    assert!(result.policy.preload);
}

#[tokio::test]
async fn test_handles_connection_error() {
    let checker = HstsChecker::new(1).unwrap();
    // Use a non-routable IP to trigger connection error
    let result = checker.check_url("http://192.0.2.1:12345").await;

    assert!(!result.has_hsts);
    assert!(result.error.is_some());
}

#[tokio::test]
async fn test_concurrent_checks() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/with-hsts"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("strict-transport-security", "max-age=86400"),
        )
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/without-hsts"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    let urls = vec![
        format!("{}/with-hsts", mock_server.uri()),
        format!("{}/without-hsts", mock_server.uri()),
    ];

    let checker = HstsChecker::new(5).unwrap();
    let results = checker.check_urls(urls, 2).await;

    assert_eq!(results.len(), 2);

    let with_hsts = results
        .iter()
        .find(|r| r.url.contains("with-hsts"))
        .unwrap();
    let without_hsts = results
        .iter()
        .find(|r| r.url.contains("without-hsts"))
        .unwrap();

    assert!(with_hsts.has_hsts);
    assert_eq!(with_hsts.policy.max_age, Some(86400));
    assert!(!without_hsts.has_hsts);
}

#[tokio::test]
async fn test_handles_redirect() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(
            ResponseTemplate::new(301)
                .insert_header("location", format!("{}/final", mock_server.uri())),
        )
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/final"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000"),
        )
        .mount(&mock_server)
        .await;

    let checker = HstsChecker::new(5).unwrap();
    let result = checker
        .check_url(&format!("{}/redirect", mock_server.uri()))
        .await;

    assert!(result.has_hsts);
    assert_eq!(result.policy.max_age, Some(31_536_000));
}

#[tokio::test]
async fn test_handles_various_status_codes() {
    let mock_server = MockServer::start().await;

    // HSTS can be present even on error pages
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(404).insert_header("strict-transport-security", "max-age=3600"),
        )
        .mount(&mock_server)
        .await;

    let checker = HstsChecker::new(5).unwrap();
    let result = checker.check_url(&mock_server.uri()).await;

    assert!(result.has_hsts);
    assert_eq!(result.policy.max_age, Some(3600));
}

#[tokio::test]
async fn test_url_normalization_with_mock() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200).insert_header("strict-transport-security", "max-age=1000"),
        )
        .mount(&mock_server)
        .await;

    let uri = mock_server.uri();

    let checker = HstsChecker::new(5).unwrap();
    let result = checker.check_url(&uri).await;

    assert!(result.has_hsts);
    assert_eq!(result.policy.max_age, Some(1000));
}
