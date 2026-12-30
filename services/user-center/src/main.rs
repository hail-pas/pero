use std::future::IntoFuture;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use pero_cache_redis::RedisCacheStore;
use pero_config::{ConfigLoader, RuntimeOption};
use pero_http_client_reqwest::ReqwestHttpClient;
use pero_validate_core::Validatable;
use user_center::config;
use user_center::db::init::init_db;
use user_center::router;
use user_center::state::app::AppState;
use user_center::task::start_cleanup_task;

#[derive(Debug, Parser)]
#[command(name = "user-center", version, about = "User center service")]
struct Cli {
    #[arg(
        long,
        value_name = "DIR",
        default_value = "config",
        help = "Path to the config directory holding *.toml files"
    )]
    config_dir: PathBuf,
}

async fn wait_for_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("received Ctrl+C, shutting down");
        },
        _ = terminate => {
            tracing::info!("received SIGTERM, shutting down");
        },
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let rt = RuntimeOption {
        config_dir: cli.config_dir,
    };
    rt.validate()?;
    let app_config = ConfigLoader::new()
        .config_dir(&rt.config_dir)
        .load::<config::AppConfig>()?;
    let log_guard = app_config.log.init()?;

    let (db, db_guard) = init_db(&app_config).await?;

    let cache = RedisCacheStore::from_config(&app_config.redis)?;
    let http_client = ReqwestHttpClient::from_public_config(&app_config.http_config)?;
    let listener =
        tokio::net::TcpListener::bind((app_config.server.host.as_str(), app_config.server.port))
            .await?;
    let addr = listener.local_addr()?;

    let cleanup_handle = start_cleanup_task(
        db.clone(),
        app_config.server.cleanup_interval_secs,
        app_config.sso.session_idle_ttl_seconds,
        app_config.retention,
    );

    let graceful_timeout = Duration::from_secs(app_config.server.graceful_shutdown_timeout_secs);

    let state = AppState::new(app_config, db, cache, http_client);
    let workers = [
        cleanup_handle,
        user_center::task::access_expiry::start(state.clone()),
        user_center::service::messaging::notify::start_delivery_task(state.clone()),
        user_center::service::messaging::account_sync::start(state.clone()),
        user_center::service::messaging::resync::start(state.db.clone()),
        user_center::service::messaging::backchannel::start(state.clone()),
    ];
    let monitor = state.monitor.clone();
    let publisher = monitor.start();
    let app = router::build(state);

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = shutdown_rx.await;
    })
    .into_future();
    tokio::pin!(server);

    tracing::info!("Server listening on {}", addr);

    let early_exit = tokio::select! {
        _ = wait_for_signal() => None,
        result = &mut server => Some(result),
    };

    tracing::info!(
        timeout_secs = graceful_timeout.as_secs(),
        "graceful shutdown initiated, waiting for in-flight requests"
    );
    let _ = shutdown_tx.send(());

    for task in &workers {
        task.abort();
    }
    let shutdown = async {
        // Let cancelled workers drop their database handles before closing the pool.
        for task in workers {
            let _ = task.await;
        }
        let result = match early_exit {
            Some(result) => result.and(Err(std::io::Error::other(
                "HTTP server stopped unexpectedly",
            ))),
            None => server.await,
        };
        monitor.shutdown(publisher).await;
        db_guard.shutdown().await;
        result
    };
    let result = tokio::time::timeout(graceful_timeout, shutdown).await;
    log_guard.shutdown();
    result??;
    Ok(())
}
