use tracing::info;

use aegoria_rust::api::guard;
use aegoria_rust::api::server::{AppState, router};
use aegoria_rust::utils::config::Config;

mod cli;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // logs go to stderr so stdout carries only the report in command line mode
    let commands = std::env::args().len() > 1;
    let default = if commands { "aegoria_rust=warn" } else { "aegoria_rust=info" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| default.into()),
        )
        .with_writer(std::io::stderr)
        .init();

    if cli::run()? {
        return Ok(());
    }

    let config = Config::from_env()?;
    let addr = format!("{}:{}", config.api_host, config.api_port);
    let state = AppState::new(config)?;
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| anyhow::anyhow!("cannot listen on {addr}: {e}"))?;
    guard::may_listen(listener.local_addr()?.ip(), state.config.service_token.as_deref())?;
    info!("aegoria telemetry engine {} on http://{addr}", env!("CARGO_PKG_VERSION"));
    axum::serve(listener, router(state)).with_graceful_shutdown(shutdown()).await?;
    Ok(())
}

// docker stops containers with sigterm, terminals with ctrl c
async fn shutdown() {
    let ctrl_c = async { tokio::signal::ctrl_c().await.ok() };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            ctrl_c.await;
            return;
        };
        tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}
