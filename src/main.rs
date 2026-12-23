#![forbid(unsafe_code)]

mod analytics;
mod config;
mod errorlog;
mod geoip;
mod github;
mod httpd;
mod parser;
mod runtime;
mod scanner;
mod server;
mod stats;
mod webroot;

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;

use crate::config::Config;
use crate::server::{AppState, build_router};

fn main() {
    let config = match Config::from_env_and_args() {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            eprintln!("Configuration error: {}", err);
            std::process::exit(2);
        }
    };

    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(32)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize async runtime: {}", err);
            std::process::exit(1);
        }
    };

    let exit_code = runtime.block_on(run_server(config));
    runtime.shutdown_timeout(Duration::from_secs(10));
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

async fn run_server(config: Arc<Config>) -> i32 {
    if !config.bind_addr.ip().is_loopback() {
        eprintln!(
            "Notice: binding directly to non-loopback address {}; for production access control, bind 127.0.0.1:8080 behind the Apache reverse proxy (deploy/httpd-webstats.conf).",
            config.bind_addr
        );
    }

    // Bind socket immediately so port conflicts surface before initial log/webroot scanning
    let listener = match TcpListener::bind(config.bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Failed to bind to {}: {}", config.bind_addr, err);
            return 1;
        }
    };

    let state = AppState::new(Arc::clone(&config));

    // Perform initial log, httpd config, and webroot scan before serving requests
    match state.refresh_logs().await {
        Ok((entries, files, ms)) => {
            let (log_dir, error_log_count, httpd_note, webroot_note, geoip_note) = {
                let snap = state.snapshot.read().await;
                let h_note = match snap.httpd.as_ref() {
                    Some(h) => format!(
                        "httpd: {} conf file(s), {} vhost(s)",
                        h.files_loaded.len(),
                        h.vhosts.len()
                    ),
                    None => "httpd: not found".to_string(),
                };
                let w_note = match snap.webroot.as_ref() {
                    Some(w) => format!("webroot: {} file(s) ({})", w.total_files, w.web_root),
                    None => "webroot: not found".to_string(),
                };
                let g_note = match snap.geoip.as_ref() {
                    Some(g) => format!("geoip: {} db(s)", g.databases.len()),
                    None => "geoip: none".to_string(),
                };
                (
                    snap.log_dir.clone(),
                    snap.error_chunks.len(),
                    h_note,
                    w_note,
                    g_note,
                )
            };
            if !std::path::Path::new(&log_dir).exists() {
                eprintln!(
                    "Warning: log directory '{}' does not exist yet; server will keep polling every {}s.",
                    log_dir, config.refresh_secs
                );
            }
            println!(
                "Initial scan complete in {} ms: {} access entries across {} file(s), {} error log(s) ({}) | {} | {} | {}",
                ms, entries, files, error_log_count, log_dir, httpd_note, webroot_note, geoip_note
            );
        }
        Err(err) => {
            eprintln!("Initial scan failed: {}", err);
        }
    }

    // Spawn periodic background refresh task with Delay missed-tick behavior so slow scans never burst back-to-back
    let bg_state = state.clone();
    let refresh_secs = config.refresh_secs;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(refresh_secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // skip immediate tick (already scanned on startup)
        loop {
            interval.tick().await;
            if let Err(err) = bg_state.refresh_logs().await {
                eprintln!("Background log refresh failed: {}", err);
            }
        }
    });

    // Spawn opt-in hourly GitHub Releases API poller (makes zero outbound connections while disabled)
    state.spawn_github_poller();

    let app = build_router(state);

    println!(
        "webstats listening on http://{} (refresh every {}s)",
        config.bind_addr, config.refresh_secs
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("Server error: {}", err);
        return 1;
    }
    0
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => {
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    println!("Shutdown signal received, stopping webstats.");
}
