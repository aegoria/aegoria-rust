// the http api against real log files

use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use aegoria_rust::api::server::{AppState, router};
use aegoria_rust::utils::config::Config;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

fn app(dir: &Path) -> axum::Router {
    app_with(dir, Config::default())
}

fn app_with_token(dir: &Path, token: Option<&str>) -> axum::Router {
    app_with(dir, Config { service_token: token.map(String::from), ..Config::default() })
}

fn app_with(dir: &Path, config: Config) -> axum::Router {
    let config = Config {
        syslog_path: dir.join("syslog").display().to_string(),
        authlog_path: dir.join("auth.log").display().to_string(),
        ..config
    };
    router(AppState::new(config).unwrap())
}

async fn status(app: &axum::Router, method: &str, path: &str, headers: &[(&str, &str)]) -> u16 {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    app.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap().status().as_u16()
}

async fn call(app: &axum::Router, method: &str, path: &str) -> (StatusCode, Value) {
    let request = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn failures(count: u32) -> String {
    (0..count)
        .map(|i| format!("Mar 10 10:00:{i:02} web sshd[{i}]: Failed password for root from 9.9.9.9 port 1 ssh2\n"))
        .collect()
}

#[tokio::test]
async fn scan_then_read() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("auth.log"), failures(8)).unwrap();
    let app = app(dir.path());

    assert_eq!(call(&app, "GET", "/report").await.0, StatusCode::NOT_FOUND);
    let (status, scan) = call(&app, "POST", "/scan").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(scan["incidents"], 1);
    // there is no syslog here, and that must not look like a quiet one
    let missing = dir.path().join("syslog").display().to_string();
    assert_eq!(scan["unreadable"], serde_json::json!([missing]));

    let (_, report) = call(&app, "GET", "/report").await;
    assert_eq!(report["detected_threats"]["failed_login_bursts"], 1);
    let (_, incidents) = call(&app, "GET", "/incidents").await;
    assert_eq!(incidents[0]["source_ips"][0], "9.9.9.9");
}

#[tokio::test]
async fn a_scan_reads_the_extra_logs() {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.log");
    fs::write(&access, "9.9.9.9 - - [10/Mar/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 5\n")
        .unwrap();
    let app = app_with(
        dir.path(),
        Config { extra_logs: vec![access.display().to_string()], ..Config::default() },
    );
    let (status, scan) = call(&app, "POST", "/scan").await;
    assert_eq!((status, &scan["events_collected"]), (StatusCode::OK, &Value::from(1)));
    let (_, report) = call(&app, "GET", "/report").await;
    assert_eq!(report["event_distribution"]["webrequest"], 1);
}

#[tokio::test]
async fn a_web_page_cannot_use_an_engine_without_a_token() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("auth.log"), failures(8)).unwrap();
    let app = app(dir.path());
    // a page on another site can make a browser send this
    let page = [("host", "127.0.0.1:3000"), ("origin", "https://evil.example")];
    assert_eq!(status(&app, "POST", "/scan", &page).await, 403);
    assert_eq!(status(&app, "POST", "/stream/stop", &page).await, 403);
    // and one that points its own name at this machine could read the answer
    assert_eq!(status(&app, "GET", "/docs", &[("host", "evil.example:3000")]).await, 403);

    assert_eq!(status(&app, "POST", "/scan", &[("host", "localhost:3000")]).await, 200);
    assert_eq!(status(&app, "GET", "/report", &[("host", "[::1]:3000")]).await, 200);
}

#[tokio::test]
async fn with_a_token_nothing_but_health_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_with_token(dir.path(), Some("0123456789abcdef"));
    let paths = [
        ("POST", "/scan"),
        ("GET", "/docs"),
        ("GET", "/report"),
        ("GET", "/incidents"),
        ("GET", "/findings"),
        ("GET", "/timeline"),
        ("POST", "/stream/start"),
        ("POST", "/stream/stop"),
        ("GET", "/stream/status"),
        ("GET", "/no/such/path"),
    ];
    for (method, path) in paths {
        for sent in
            ["", "Bearer", "Bearer 0123456789abcde", "Bearer 0123456789abcdef0", "0123456789abcdef"]
        {
            assert_eq!(
                status(&app, method, path, &[("authorization", sent)]).await,
                401,
                "{path} {sent}"
            );
        }
        assert_eq!(status(&app, method, path, &[]).await, 401, "{path}");
    }
    assert_eq!(status(&app, "GET", "/health", &[]).await, 200);
    // from another container, where the name is not localhost
    let ours = [("authorization", "Bearer 0123456789abcdef"), ("host", "engine:3000")];
    assert_eq!(status(&app, "GET", "/docs", &ours).await, 200);
}

#[tokio::test]
async fn unreadable_logs_are_not_an_all_clear() {
    let dir = tempfile::tempdir().unwrap();
    let (status, body) = call(&app(dir.path()), "POST", "/scan").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body["error"].as_str().unwrap().contains("AEGORIA_SYSLOG_PATH"));
}

#[tokio::test]
async fn a_stream_wakes_waiting_readers() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("auth.log");
    fs::write(&log, "").unwrap();
    let app = app(dir.path());

    assert_eq!(call(&app, "GET", "/report?after=none&wait=0").await.0, StatusCode::NO_CONTENT);
    call(&app, "POST", "/stream/start").await;
    assert_eq!(call(&app, "POST", "/stream/start").await.1["status"], "already streaming");
    assert_eq!(call(&app, "GET", "/stream/status").await.1["running"], true);

    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(failures(6).as_bytes()).unwrap();
    let waiting = call(&app, "GET", "/report?after=none&wait=10");
    let (status, report) = tokio::time::timeout(Duration::from_secs(10), waiting).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["mode"], "stream");
    assert_eq!(report["incidents"].as_array().unwrap().len(), 1);

    call(&app, "POST", "/stream/stop").await;
    assert_eq!(call(&app, "GET", "/stream/status").await.1["running"], false);
}
