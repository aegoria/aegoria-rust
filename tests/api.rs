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
    let config = Config {
        syslog_path: dir.join("syslog").display().to_string(),
        authlog_path: dir.join("auth.log").display().to_string(),
        ..Config::default()
    };
    router(AppState::new(config).unwrap())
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

    let (_, report) = call(&app, "GET", "/report").await;
    assert_eq!(report["detected_threats"]["failed_login_bursts"], 1);
    let (_, incidents) = call(&app, "GET", "/incidents").await;
    assert_eq!(incidents[0]["source_ips"][0], "9.9.9.9");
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
