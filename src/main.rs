mod body;
mod checksum;
mod cli;
mod config;
mod fsck;
mod metrics;
mod s3;
mod sigv4;
mod store;
mod xml;

use anyhow::{Context, Result};
use axum::Router;
use clap::Parser;
use std::{sync::Arc, time::Duration};

#[tokio::main]
async fn main() -> Result<()> {
    cli::run(cli::Cli::parse().command).await
}

pub async fn run_server() -> Result<()> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("S3LITE_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    let config = config::Config::load()?;
    let store = Arc::new(
        store::Store::open_with_trash(&config.data, config.trash_days)
            .context("Open data directory")?,
    );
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
    let trash_days = config.trash_days;
    let lifecycle = config.lifecycle.clone();
    let maintenance_interval = config.maintenance_interval_secs;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(maintenance_interval));
        loop {
            tick.tick().await;
            let store = Arc::clone(&janitor);
            let lifecycle = lifecycle.clone();
            match tokio::task::spawn_blocking(move || {
                let uploads = store.expire_uploads(Duration::from_secs(7 * 24 * 3600))?;
                let trash = store.expire_trash(trash_days)?;
                let objects = store.expire_objects(&lifecycle)?;
                Ok::<_, anyhow::Error>(uploads + trash + objects)
            })
            .await
            {
                Ok(Ok(removed)) if removed > 0 => {
                    tracing::info!(removed, "Expired uploads, trash and lifecycle objects")
                }
                Ok(Err(error)) => tracing::warn!(%error, "Maintenance failed"),
                Err(error) => tracing::warn!(%error, "Maintenance task failed"),
                _ => {}
            }
        }
    });
    let app = Arc::new(s3::App {
        config,
        store,
        metrics: metrics::Metrics::default(),
    });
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
