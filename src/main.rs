mod body;
mod config;
mod s3;
mod sigv4;
mod store;
mod xml;

use anyhow::{Context, Result};
use axum::Router;
use std::{sync::Arc, time::Duration};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("S3LITE_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("s3lite {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let config = config::Config::load()?;
    let store = Arc::new(store::Store::open(&config.data).context("Open data directory")?);
    for bucket in config.buckets.iter().chain(&config.public_buckets) {
        store
            .create_bucket(bucket)
            .context("Create configured bucket")?;
    }
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .context("Bind listen address")?;
    tracing::info!(address = %listener.local_addr()?, buckets = store.buckets().len(), "s3lite ready");
    let janitor = Arc::clone(&store);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let store = Arc::clone(&janitor);
            match tokio::task::spawn_blocking(move || {
                store.expire_uploads(Duration::from_secs(7 * 24 * 3600))
            })
            .await
            {
                Ok(Ok(removed)) if removed > 0 => {
                    tracing::info!(removed, "Expired abandoned multipart uploads")
                }
                Ok(Err(error)) => tracing::warn!(%error, "Multipart cleanup failed"),
                _ => {}
            }
        }
    });
    let app = Arc::new(s3::App { config, store });
    let router = Router::new().fallback(s3::handle).with_state(app);
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut terminate = signal(SignalKind::terminate()).expect("Register SIGTERM");
                tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
