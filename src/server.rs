use std::collections::hash_map::DefaultHasher;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, RwLock, Semaphore, broadcast};

use crate::config::{
    Config, DEBIAN_APACHE2_DIR_PATH, DEBIAN_APACHE2_LOG_DIR_PATH, DEFAULT_CONFIG_PATH,
    DEFAULT_HTTPD_DIR_PATH, DEFAULT_LOG_DIR_PATH, DEFAULT_STATE_FILE_PATH, DEFAULT_WEB_ROOT_PATH,
    normalize_allowed_host, persist_github_stats_config,
};
use crate::errorlog::ErrorLogScanner;
use crate::geoip::GeoIpScanner;
use crate::github::{
    GITHUB_MANUAL_SYNC_COOLDOWN_SECS, GitHubReleasesReport, PersistedGitHubCache,
    build_github_releases_report, cache_needs_poll, collect_all_target_repos,
    load_github_cache_file, poll_github_repositories, resolve_github_cache_path,
    save_github_cache_file,
};
use crate::httpd::HttpdConfig;
use crate::parser::normalize_ignore_path;
use crate::runtime::{ProcessTelemetry, RuntimeMonitor};
use crate::scanner::LogScanner;
use crate::stats::{ReportFilter, Snapshot, parse_http_url};
use crate::webroot::{WebRootScanner, sha256_bytes};

const MAX_UI_IGNORED_PATHS: usize = 1000;
const MAX_REPORT_CACHE_ENTRIES: usize = 64;
const MAX_JSON_BODY_BYTES: usize = 8 * 1024;
const MIN_GZIP_BYTES: usize = 1024;
const REPORT_SEMAPHORE_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_REFRESH_COOLDOWN: Duration = Duration::from_secs(2);

static PROCESS_ETAG_NONCE: LazyLock<u64> = LazyLock::new(|| {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h: u64 = 0xcbf29ce484222325 ^ nanos ^ (std::process::id() as u64);
    for &b in env!("CARGO_PKG_VERSION").as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
});

/// Embedded single-file dashboard UI (zero external runtime dependencies).
const DASHBOARD_HTML: &str = include_str!("../assets/index.html");
const FAVICON_SVG: &str = include_str!("../assets/favicon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/favicon.ico");

static RENDERED_DASHBOARD_HTML: LazyLock<String> = LazyLock::new(|| {
    DASHBOARD_HTML
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace("__WEBSTATS_VERSION__", env!("CARGO_PKG_VERSION"))
});

static RENDERED_DASHBOARD_GZIP: LazyLock<Bytes> =
    LazyLock::new(|| Bytes::from(gzip_compress(RENDERED_DASHBOARD_HTML.as_bytes())));

static DASHBOARD_ETAG: LazyLock<String> = LazyLock::new(|| {
    let hex = sha256_bytes(RENDERED_DASHBOARD_HTML.as_bytes());
    format!("W/\"dash-{}\"", &hex[..16])
});

static DASHBOARD_CSP: LazyLock<String> = LazyLock::new(|| {
    let html = RENDERED_DASHBOARD_HTML.as_str();
    let script_src = if let Some(start) = html.find("<script>")
        && let Some(end_rel) = html[start + 8..].find("</script>")
    {
        let script_body = &html[start + 8..start + 8 + end_rel];
        format!("'sha256-{}'", sha256_base64(script_body.as_bytes()))
    } else {
        "'self'".to_string()
    };
    format!(
        "default-src 'none'; script-src {}; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        script_src
    )
});

const API_SECURITY_HEADERS: [(header::HeaderName, &str); 2] = [
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::CACHE_CONTROL, "no-store"),
];

pub type RefreshResult = Result<(usize, usize, u64), String>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReportCacheKey {
    pub snap_gen: u64,
    pub ignore_gen: u64,
    pub github_gen: u64,
    pub top_n: usize,
    pub range: String,
    pub exclude_bots: bool,
    pub exclude_noise: bool,
    pub vhost: Option<String>,
}

#[derive(Clone)]
pub struct CachedReportPayload {
    pub etag: String,
    pub json_raw: Bytes,
    pub json_gzip: Bytes,
}

pub struct ScanEngine {
    pub access: LogScanner,
    pub error: ErrorLogScanner,
    pub webroot: WebRootScanner,
    pub geoip: GeoIpScanner,
}

impl Default for ScanEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanEngine {
    pub fn new() -> Self {
        Self {
            access: LogScanner::new(),
            error: ErrorLogScanner::new(),
            webroot: WebRootScanner::new(),
            geoip: GeoIpScanner::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustedHostSet {
    pub exact: HashSet<String>,
    pub wildcard_suffixes: Vec<String>,
}

impl TrustedHostSet {
    fn from_iter<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut exact = HashSet::new();
        let mut wildcard_suffixes = Vec::new();
        for raw in hosts {
            let Some(norm) = normalize_allowed_host(raw.as_ref()) else {
                continue;
            };
            if let Some(rest) = norm.strip_prefix("*.") {
                let suffix = format!(".{}", rest);
                if !wildcard_suffixes.contains(&suffix) {
                    wildcard_suffixes.push(suffix);
                }
            } else {
                exact.insert(norm);
            }
        }
        Self {
            exact,
            wildcard_suffixes,
        }
    }

    fn matches(&self, norm_host: &str) -> bool {
        if self.exact.contains(norm_host) {
            return true;
        }
        self.wildcard_suffixes.iter().any(|suf| {
            norm_host
                .strip_suffix(suf.as_str())
                .is_some_and(|prefix| !prefix.is_empty())
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScanChangeSignature {
    total_entries: usize,
    latest_ts: Option<i64>,
    files: Vec<(String, u64, u64, u64)>,
    error_files: Vec<(String, usize, Option<i64>)>,
    httpd_fingerprint: Option<u64>,
    primary_webroot_fp: Option<u64>,
    extra_webroot_fps: Vec<(String, u64)>,
    geoip_dbs: Vec<(String, u64, Option<u64>)>,
}

fn fingerprint_httpd(h: &HttpdConfig) -> u64 {
    let mut hasher = DefaultHasher::new();
    h.files_loaded.hash(&mut hasher);
    h.document_root.hash(&mut hasher);
    h.global_log_paths.hash(&mut hasher);
    h.directory_indexes.hash(&mut hasher);
    h.protocols.hash(&mut hasher);
    h.server_tokens.hash(&mut hasher);
    h.server_signature_off.hash(&mut hasher);
    h.trace_off.hash(&mut hasher);
    h.deflate_enabled.hash(&mut hasher);
    h.cache_control_configured.hash(&mut hasher);
    h.dotfiles_blocked.hash(&mut hasher);
    h.htfiles_blocked.hash(&mut hasher);
    h.indexes_disabled.hash(&mut hasher);
    h.allowed_methods.hash(&mut hasher);
    h.remote_ip_header.hash(&mut hasher);
    h.log_formats.hash(&mut hasher);
    h.global_security_headers.hash(&mut hasher);
    h.vhosts.len().hash(&mut hasher);
    for vh in &h.vhosts {
        vh.listen.hash(&mut hasher);
        vh.server_name.hash(&mut hasher);
        vh.server_aliases.hash(&mut hasher);
        vh.port.hash(&mut hasher);
        vh.ssl.hash(&mut hasher);
        vh.document_root.hash(&mut hasher);
        vh.access_log.hash(&mut hasher);
        vh.access_log_format.hash(&mut hasher);
        vh.error_log.hash(&mut hasher);
        vh.is_sinkhole.hash(&mut hasher);
        vh.is_pure_redirect.hash(&mut hasher);
        vh.redirects_to_https.hash(&mut hasher);
        vh.security_headers.hash(&mut hasher);
        vh.dotfiles_blocked.hash(&mut hasher);
        vh.htfiles_blocked.hash(&mut hasher);
        vh.rule_count.hash(&mut hasher);
        vh.source_file.hash(&mut hasher);
        vh.raw_log_paths.hash(&mut hasher);
    }
    h.rules.len().hash(&mut hasher);
    for r in &h.rules {
        r.vhost.hash(&mut hasher);
        r.port.hash(&mut hasher);
        r.kind.hash(&mut hasher);
        r.pattern.hash(&mut hasher);
        r.target.hash(&mut hasher);
        r.status_code.hash(&mut hasher);
        r.case_insensitive.hash(&mut hasher);
        r.host_only_condition.hash(&mut hasher);
        r.excluded_uri_pattern.hash(&mut hasher);
        r.source.hash(&mut hasher);
    }
    h.findings.hash(&mut hasher);
    hasher.finish()
}

fn fingerprint_webroot(w: &crate::webroot::WebRootAudit) -> u64 {
    let mut hasher = DefaultHasher::new();
    w.web_root.hash(&mut hasher);
    w.total_files.hash(&mut hasher);
    w.total_bytes.hash(&mut hasher);
    w.html_pages.hash(&mut hasher);
    w.checked_references.hash(&mut hasher);
    w.broken_source_links.len().hash(&mut hasher);
    for b in &w.broken_source_links {
        b.source_file.hash(&mut hasher);
        b.line.hash(&mut hasher);
        b.kind.hash(&mut hasher);
        b.target_path.hash(&mut hasher);
    }
    w.exposed_artifacts.len().hash(&mut hasher);
    for e in &w.exposed_artifacts {
        e.web_path.hash(&mut hasher);
        e.severity.hash(&mut hasher);
        e.protected_by_httpd.hash(&mut hasher);
    }
    w.sitemap.sitemap_files.hash(&mut hasher);
    w.sitemap.total_urls.hash(&mut hasher);
    w.sitemap.missing_on_disk.hash(&mut hasher);
    w.sitemap.unlisted_html_pages.hash(&mut hasher);
    if let Some(ref st) = w.security_txt {
        true.hash(&mut hasher);
        st.path.hash(&mut hasher);
        st.has_contact.hash(&mut hasher);
        st.expires.hash(&mut hasher);
        st.status.hash(&mut hasher);
    } else {
        false.hash(&mut hasher);
    }
    w.downloads.len().hash(&mut hasher);
    for d in &w.downloads {
        d.web_path.hash(&mut hasher);
        d.size_bytes.hash(&mut hasher);
        d.sha256_status.hash(&mut hasher);
        d.expected_sha256.hash(&mut hasher);
        d.actual_sha256.hash(&mut hasher);
    }
    w.github_repos.hash(&mut hasher);
    hasher.finish()
}

impl ScanChangeSignature {
    fn from_snapshot(snap: &Snapshot) -> Self {
        Self {
            total_entries: snap.total_entries,
            latest_ts: snap.latest_timestamp.map(|t| t.timestamp_micros()),
            files: snap
                .files
                .iter()
                .map(|f| {
                    (
                        f.name.clone(),
                        f.size_bytes,
                        f.parsed_lines,
                        f.skipped_lines,
                    )
                })
                .collect(),
            error_files: snap
                .error_chunks
                .iter()
                .map(|c| {
                    (
                        c.source_name.clone(),
                        c.entries.len(),
                        c.entries.last().map(|e| e.timestamp.timestamp_micros()),
                    )
                })
                .collect(),
            httpd_fingerprint: snap.httpd.as_ref().map(fingerprint_httpd),
            primary_webroot_fp: snap.webroot.as_ref().map(fingerprint_webroot),
            extra_webroot_fps: {
                let mut fps: Vec<(String, u64)> = snap
                    .extra_webroots
                    .iter()
                    .map(|(k, w)| (k.clone(), fingerprint_webroot(w)))
                    .collect();
                fps.sort_by(|a, b| a.0.cmp(&b.0));
                fps
            },
            geoip_dbs: snap
                .geoip
                .as_ref()
                .map(|g| {
                    g.databases
                        .iter()
                        .map(|d| (d.file_name.clone(), d.size_bytes, d.build_epoch))
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

pub type LastHttpRefreshState = Option<(Instant, (usize, usize, u64))>;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub config_trusted_hosts: Arc<TrustedHostSet>,
    pub httpd_trusted_hosts: Arc<RwLock<Arc<TrustedHostSet>>>,
    pub snapshot: Arc<RwLock<Arc<Snapshot>>>,
    last_scan_sig: Arc<Mutex<Option<ScanChangeSignature>>>,
    pub snapshot_gen: Arc<AtomicU64>,
    pub scanner: Arc<Mutex<ScanEngine>>,
    pub in_flight_refresh: Arc<Mutex<Option<broadcast::Sender<RefreshResult>>>>,
    pub last_http_refresh: Arc<Mutex<LastHttpRefreshState>>,
    pub state_file: Arc<RwLock<PathBuf>>,
    pub state_load_failed: Arc<RwLock<Option<String>>>,
    pub config_ignored: Arc<HashSet<String>>,
    pub ui_ignored: Arc<RwLock<Arc<HashSet<String>>>>,
    pub ignore_gen: Arc<AtomicU64>,
    pub ignore_write_lock: Arc<Mutex<()>>,
    pub config_file: Arc<RwLock<PathBuf>>,
    pub github_enabled: Arc<AtomicBool>,
    pub github_syncing: Arc<AtomicBool>,
    pub github_cache_file: Arc<RwLock<PathBuf>>,
    pub github_cache: Arc<RwLock<Arc<PersistedGitHubCache>>>,
    pub github_gen: Arc<AtomicU64>,
    pub github_sync_lock: Arc<Mutex<()>>,
    pub github_config_lock: Arc<Mutex<()>>,
    pub github_last_manual_sync: Arc<Mutex<Option<Instant>>>,
    pub github_wake: Arc<Notify>,
    pub report_cache: Arc<Mutex<VecDeque<(ReportCacheKey, CachedReportPayload)>>>,
    pub report_semaphore: Arc<Semaphore>,
    pub runtime_monitor: Arc<RuntimeMonitor>,
}

struct ClearInFlightOnDrop {
    slot: Arc<Mutex<Option<broadcast::Sender<RefreshResult>>>>,
    armed: bool,
}

impl Drop for ClearInFlightOnDrop {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut guard) = self.slot.try_lock() {
                *guard = None;
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let slot = Arc::clone(&self.slot);
                handle.spawn(async move {
                    let mut guard = slot.lock().await;
                    *guard = None;
                });
            }
        }
    }
}

impl AppState {
    pub fn new(config: Arc<Config>) -> Self {
        let initial_log_dir = config
            .log_dir
            .clone()
            .unwrap_or_else(default_platform_log_dir)
            .to_string_lossy()
            .into_owned();
        let initial = Snapshot::empty(initial_log_dir);
        let state_file = resolve_effective_state_file(&config);
        let (loaded_ui_ignores, load_err) = load_ignored_state_file(&state_file);
        if let Some(ref err) = load_err {
            eprintln!(
                "Warning: Won't Fix state file '{}' could not be read ({}); mutations paused until readable.",
                state_file.display(),
                err
            );
        }
        let config_ignored: HashSet<String> = config.ignore_paths.iter().cloned().collect();
        let config_trusted_hosts = TrustedHostSet::from_iter(config.allowed_hosts.iter());

        let max_concurrent_reports = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        let github_cache_file = resolve_github_cache_path(&state_file);
        let loaded_github_cache = load_github_cache_file(&github_cache_file);
        let initial_config_file = resolve_effective_config_file(&config);
        let initial_gh_enabled = config.github_stats;

        Self {
            config,
            config_trusted_hosts: Arc::new(config_trusted_hosts),
            httpd_trusted_hosts: Arc::new(RwLock::new(Arc::new(TrustedHostSet::default()))),
            snapshot: Arc::new(RwLock::new(Arc::new(initial))),
            last_scan_sig: Arc::new(Mutex::new(None)),
            snapshot_gen: Arc::new(AtomicU64::new(1)),
            scanner: Arc::new(Mutex::new(ScanEngine::new())),
            in_flight_refresh: Arc::new(Mutex::new(None)),
            last_http_refresh: Arc::new(Mutex::new(None)),
            state_file: Arc::new(RwLock::new(state_file)),
            state_load_failed: Arc::new(RwLock::new(load_err)),
            config_ignored: Arc::new(config_ignored),
            ui_ignored: Arc::new(RwLock::new(Arc::new(loaded_ui_ignores))),
            ignore_gen: Arc::new(AtomicU64::new(1)),
            ignore_write_lock: Arc::new(Mutex::new(())),
            config_file: Arc::new(RwLock::new(initial_config_file)),
            github_enabled: Arc::new(AtomicBool::new(initial_gh_enabled)),
            github_syncing: Arc::new(AtomicBool::new(false)),
            github_cache_file: Arc::new(RwLock::new(github_cache_file)),
            github_cache: Arc::new(RwLock::new(Arc::new(loaded_github_cache))),
            github_gen: Arc::new(AtomicU64::new(1)),
            github_sync_lock: Arc::new(Mutex::new(())),
            github_config_lock: Arc::new(Mutex::new(())),
            github_last_manual_sync: Arc::new(Mutex::new(None)),
            github_wake: Arc::new(Notify::new()),
            report_cache: Arc::new(Mutex::new(VecDeque::with_capacity(
                MAX_REPORT_CACHE_ENTRIES,
            ))),
            report_semaphore: Arc::new(Semaphore::new(max_concurrent_reports)),
            runtime_monitor: Arc::new(RuntimeMonitor::new()),
        }
    }

    pub fn spawn_github_poller(&self) {
        let state = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {},
                    _ = state.github_wake.notified() => {},
                }
                if !state.github_enabled.load(Ordering::Acquire) {
                    continue;
                }
                let _ = state.sync_github_if_due(false).await;
            }
        });
    }

    pub async fn sync_github_if_due(&self, force_all: bool) -> Result<bool, String> {
        if !self.github_enabled.load(Ordering::Acquire) {
            return Ok(false);
        }
        let target_repos = {
            let snap = self.snapshot.read().await;
            collect_all_target_repos(
                snap.webroot.as_ref(),
                &snap.extra_webroots,
                &self.config.github_repos,
            )
        };
        if target_repos.is_empty() {
            return Ok(false);
        }

        let _sync_guard = self.github_sync_lock.lock().await;
        if !self.github_enabled.load(Ordering::Acquire) {
            return Ok(false);
        }
        let existing_cache = Arc::clone(&*self.github_cache.read().await);
        if !force_all && !cache_needs_poll(&existing_cache, &target_repos, Utc::now()) {
            return Ok(false);
        }

        self.github_syncing.store(true, Ordering::Release);
        self.github_gen.fetch_add(1, Ordering::AcqRel);
        self.report_cache.lock().await.clear();

        let cache_file = self.github_cache_file.read().await.clone();
        let allow_local_fallback =
            cfg!(debug_assertions) && self.config.state_file == Path::new(DEFAULT_STATE_FILE_PATH);
        let poll_res = tokio::task::spawn_blocking(move || {
            let updated = poll_github_repositories(&existing_cache, &target_repos, force_all);
            let saved_path = save_github_cache_file(&cache_file, &updated, allow_local_fallback)?;
            Ok::<(PersistedGitHubCache, PathBuf), String>((updated, saved_path))
        })
        .await;

        self.github_syncing.store(false, Ordering::Release);

        match poll_res {
            Ok(Ok((updated, saved_path))) => {
                *self.github_cache_file.write().await = saved_path;
                *self.github_cache.write().await = Arc::new(updated);
                self.github_gen.fetch_add(1, Ordering::AcqRel);
                self.report_cache.lock().await.clear();
                Ok(true)
            }
            Ok(Err(err)) => {
                eprintln!("GitHub cache save warning: {}", err);
                self.github_gen.fetch_add(1, Ordering::AcqRel);
                self.report_cache.lock().await.clear();
                Err(err)
            }
            Err(join_err) => {
                let msg = format!("GitHub poll task failed: {}", join_err);
                eprintln!("{}", msg);
                self.github_gen.fetch_add(1, Ordering::AcqRel);
                self.report_cache.lock().await.clear();
                Err(msg)
            }
        }
    }

    pub async fn build_github_report_for(
        &self,
        snap: &Snapshot,
        range: &str,
        vhost_filter: Option<&str>,
    ) -> GitHubReleasesReport {
        let enabled = self.github_enabled.load(Ordering::Acquire);
        let syncing = self.github_syncing.load(Ordering::Acquire);
        let cfg_file = self.config_file.read().await.clone();
        let cache = Arc::clone(&*self.github_cache.read().await);
        let active_wr = snap.webroot_for_vhost(vhost_filter);
        build_github_releases_report(
            enabled,
            &cfg_file,
            self.config.github_stats_override_source,
            syncing,
            &self.config.github_repos,
            active_wr,
            &snap.extra_webroots,
            vhost_filter,
            snap.httpd.as_ref(),
            &cache,
            range,
        )
    }

    /// Runs or joins an in-flight blocking log scan off the async executor and
    /// atomically swaps in the resulting `Arc<Snapshot>`.
    ///
    /// Concurrent callers coalesce onto the active scan rather than queuing
    /// redundant back-to-back rescans.
    pub async fn refresh_logs(&self) -> RefreshResult {
        let mut rx = {
            let mut guard = self.in_flight_refresh.lock().await;
            if let Some(existing_tx) = guard.as_ref() {
                existing_tx.subscribe()
            } else {
                let (tx, rx) = broadcast::channel(1);
                *guard = Some(tx.clone());

                let state = self.clone();
                tokio::spawn(async move {
                    let mut drop_guard = ClearInFlightOnDrop {
                        slot: Arc::clone(&state.in_flight_refresh),
                        armed: true,
                    };

                    let res = state.run_single_scan().await;

                    {
                        let mut slot = state.in_flight_refresh.lock().await;
                        *slot = None;
                        drop_guard.armed = false;
                    }
                    let _ = tx.send(res);
                });

                rx
            }
        };

        rx.recv()
            .await
            .map_err(|e| format!("refresh task cancelled: {}", e))?
    }

    async fn run_single_scan(&self) -> RefreshResult {
        let cfg = Arc::clone(&self.config);
        let scanner = Arc::clone(&self.scanner);

        let (new_snapshot, warnings, entry_count, file_count, duration_ms) =
            tokio::task::spawn_blocking(move || {
                let start = Instant::now();
                let mut engine = scanner.blocking_lock();

                let effective_httpd_dir = resolve_effective_httpd_dir(&cfg);
                let httpd = HttpdConfig::load(&effective_httpd_dir);

                let effective_log_dir = resolve_effective_log_dir(&cfg, httpd.as_ref());
                let effective_web_root = resolve_effective_web_root(&cfg, httpd.as_ref());

                let (webroot, extra_webroots) = engine.webroot.scan_roots(
                    effective_web_root.as_deref(),
                    httpd.as_ref(),
                    cfg.web_root.is_none(),
                );

                let mut scan_output = engine.access.scan_compact(
                    &effective_log_dir,
                    &cfg.include_pattern,
                    httpd.as_ref(),
                );
                let error_chunks = engine.error.scan(&effective_log_dir, httpd.as_ref());
                let geoip = engine.geoip.scan(cfg.geoip_dir.as_deref());

                let duration_ms = start.elapsed().as_millis() as u64;
                scan_output.scan_duration_ms = duration_ms;

                let warnings = scan_output.errors.clone();
                let entry_count = scan_output.total_entries;
                let file_count = scan_output.files.len();

                let snap = Snapshot::from_compact_scan(
                    effective_log_dir.to_string_lossy().into_owned(),
                    scan_output,
                    error_chunks,
                    httpd,
                    webroot,
                    extra_webroots,
                    geoip,
                );
                (
                    Arc::new(snap),
                    warnings,
                    entry_count,
                    file_count,
                    duration_ms,
                )
            })
            .await
            .map_err(|e| format!("scan task failed: {}", e))?;

        for warn in &warnings {
            eprintln!("Scan warning: {}", warn);
        }

        // Update trusted httpd hosts ONLY when httpd config loaded successfully, preserving the
        // last-known-good host allowlist across transient rpm/file-permission blips — and NEVER
        // deriving trusted hosts from access-log vhost, filename, or Referer fields.
        if let Some(ref h) = new_snapshot.httpd {
            let next_trusted = TrustedHostSet::from_iter(h.all_site_hosts());
            let mut guard = self.httpd_trusted_hosts.write().await;
            *guard = Arc::new(next_trusted);
        }

        let new_sig = ScanChangeSignature::from_snapshot(&new_snapshot);
        let changed = {
            let mut sig_guard = self.last_scan_sig.lock().await;
            let diff = sig_guard.as_ref() != Some(&new_sig);
            *sig_guard = Some(new_sig);
            diff
        };

        {
            let mut snap = self.snapshot.write().await;
            *snap = new_snapshot;
            if changed {
                self.snapshot_gen.fetch_add(1, Ordering::AcqRel);
            }
        }
        if changed {
            self.report_cache.lock().await.clear();
            if self.github_enabled.load(Ordering::Acquire) {
                self.github_wake.notify_one();
            }
        }

        Ok((entry_count, file_count, duration_ms))
    }
}

fn default_platform_log_dir() -> PathBuf {
    let rhel = Path::new(DEFAULT_LOG_DIR_PATH);
    if rhel.exists() {
        return rhel.to_path_buf();
    }
    let deb = Path::new(DEBIAN_APACHE2_LOG_DIR_PATH);
    if deb.exists() {
        return deb.to_path_buf();
    }
    rhel.to_path_buf()
}

fn resolve_effective_httpd_dir(cfg: &Config) -> PathBuf {
    if cfg.httpd_dir.exists() {
        return cfg.httpd_dir.clone();
    }
    if cfg.httpd_dir == Path::new(DEFAULT_HTTPD_DIR_PATH) {
        let deb = Path::new(DEBIAN_APACHE2_DIR_PATH);
        if deb.exists() {
            return deb.to_path_buf();
        }
    }
    cfg.httpd_dir.clone()
}

fn resolve_effective_log_dir(cfg: &Config, httpd: Option<&HttpdConfig>) -> PathBuf {
    if let Some(ref explicit) = cfg.log_dir {
        return explicit.clone();
    }
    if let Some(h) = httpd {
        let candidates = h.configured_log_dirs();
        if let Some(existing) = candidates.iter().find(|p| p.is_dir()) {
            return existing.clone();
        }
        if let Some(first) = candidates.into_iter().next() {
            return first;
        }
    }
    default_platform_log_dir()
}

fn resolve_effective_web_root(cfg: &Config, httpd: Option<&HttpdConfig>) -> Option<PathBuf> {
    if let Some(ref explicit) = cfg.web_root {
        return explicit.is_dir().then(|| explicit.clone());
    }
    if let Some(h) = httpd
        && let Some(found) = h
            .configured_document_roots()
            .into_iter()
            .find(|p| p.is_dir())
    {
        return Some(found);
    }
    let fallback = Path::new(DEFAULT_WEB_ROOT_PATH);
    fallback.is_dir().then(|| fallback.to_path_buf())
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/favicon.svg", get(favicon_svg_handler))
        .route("/favicon.ico", get(favicon_ico_handler))
        .route("/api/stats", get(stats_handler))
        .route("/api/ip", get(ip_inspector_handler))
        .route("/api/refresh", post(refresh_handler))
        .route("/api/ignore", post(ignore_handler))
        .route("/api/github/config", post(github_config_handler))
        .route("/api/github/sync", post(github_sync_handler))
        .route("/api/health", get(health_handler))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

fn parse_normalized_ip_host(norm_host: &str) -> Option<IpAddr> {
    let bare = norm_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(norm_host);
    bare.parse::<IpAddr>().ok()
}

fn is_trusted_normalized_host(
    state: &AppState,
    httpd_hosts: &TrustedHostSet,
    norm_host: &str,
) -> bool {
    if norm_host == "localhost" {
        return true;
    }
    // Raw IPv4 and IPv6 literals (including `[::1]`, loopback, RFC1918, CGNAT/Tailscale, and bind IPs)
    // never undergo DNS resolution in a browser and therefore cannot be targeted by DNS rebinding.
    if parse_normalized_ip_host(norm_host).is_some() {
        return true;
    }
    if state.config_trusted_hosts.matches(norm_host) {
        return true;
    }
    httpd_hosts.matches(norm_host)
}

fn extract_normalized_request_host(
    headers: &HeaderMap,
    uri_authority: Option<&str>,
) -> Result<Option<String>, StatusCode> {
    let mut host_iter = headers.get_all(header::HOST).iter();
    if let Some(first_host) = host_iter.next() {
        if host_iter.next().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let raw = first_host.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        let norm = normalize_allowed_host(raw).ok_or(StatusCode::BAD_REQUEST)?;
        return Ok(Some(norm));
    }
    if let Some(auth) = uri_authority {
        let norm = normalize_allowed_host(auth).ok_or(StatusCode::BAD_REQUEST)?;
        return Ok(Some(norm));
    }
    Ok(None)
}

async fn security_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let req_host = match extract_normalized_request_host(
        req.headers(),
        req.uri().authority().map(|a| a.as_str()),
    ) {
        Ok(h) => h,
        Err(code) => {
            return (code, API_SECURITY_HEADERS, "malformed Host header").into_response();
        }
    };

    if let Some(ref norm_host) = req_host {
        let trusted = {
            let httpd_hosts = state.httpd_trusted_hosts.read().await;
            is_trusted_normalized_host(&state, &httpd_hosts, norm_host)
        };
        if !trusted {
            eprintln!(
                "Security guard: rejected untrusted Host header '{}' (add to allowed_hosts in /etc/webstats/config if proxying via this hostname)",
                norm_host
            );
            return (
                StatusCode::FORBIDDEN,
                API_SECURITY_HEADERS,
                "untrusted Host header rejected (configure allowed_hosts or Apache ServerName)",
            )
                .into_response();
        }
    }

    let mut res = next.run(req).await;
    res.headers_mut()
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    res
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',').any(|part| {
                let mut segs = part.trim().split(';');
                let coding = segs.next().unwrap_or("").trim();
                if !coding.eq_ignore_ascii_case("gzip") {
                    return false;
                }
                !segs.any(|param| {
                    let p = param.trim();
                    p.strip_prefix("q=")
                        .or_else(|| p.strip_prefix("Q="))
                        .and_then(|q| q.trim().parse::<f32>().ok())
                        .is_some_and(|q| q <= 0.0)
                })
            })
        })
}

fn if_none_match_matches(headers: &HeaderMap, expected_etag: &str) -> bool {
    let expected_weak_stripped = expected_etag.strip_prefix("W/").unwrap_or(expected_etag);
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| {
            raw.split(',').any(|token| {
                let t = token.trim();
                if t == "*" {
                    return true;
                }
                let t_stripped = t.strip_prefix("W/").unwrap_or(t);
                t_stripped == expected_weak_stripped
            })
        })
}

fn gzip_compress(bytes: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::with_capacity(bytes.len() / 3), Compression::fast());
    if enc.write_all(bytes).is_ok()
        && let Ok(compressed) = enc.finish()
    {
        return compressed;
    }
    Vec::new()
}

fn sha256_base64(bytes: &[u8]) -> String {
    let hex = sha256_bytes(bytes);
    let mut raw = [0u8; 32];
    for (i, slot) in raw.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    base64_encode(&raw)
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

async fn index_handler(headers: HeaderMap) -> Response {
    let etag = DASHBOARD_ETAG.as_str();
    let csp = DASHBOARD_CSP.as_str();
    if if_none_match_matches(&headers, etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, "private, no-cache"),
                (header::VARY, "Accept-Encoding"),
                (header::CONTENT_SECURITY_POLICY, csp),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::X_FRAME_OPTIONS, "DENY"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
        )
            .into_response();
    }

    let raw_bytes = RENDERED_DASHBOARD_HTML.as_bytes();
    if accepts_gzip(&headers) && raw_bytes.len() >= MIN_GZIP_BYTES {
        let gz = RENDERED_DASHBOARD_GZIP.clone();
        if !gz.is_empty() && gz.len() < raw_bytes.len() {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (header::CONTENT_ENCODING, "gzip"),
                    (header::VARY, "Accept-Encoding"),
                    (header::ETAG, etag),
                    (header::CACHE_CONTROL, "private, no-cache"),
                    (header::CONTENT_SECURITY_POLICY, csp),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (header::X_FRAME_OPTIONS, "DENY"),
                    (header::REFERRER_POLICY, "no-referrer"),
                ],
                gz,
            )
                .into_response();
        }
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::VARY, "Accept-Encoding"),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, "private, no-cache"),
            (header::CONTENT_SECURITY_POLICY, csp),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        RENDERED_DASHBOARD_HTML.as_str(),
    )
        .into_response()
}

async fn favicon_svg_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        FAVICON_SVG,
    )
}

async fn favicon_ico_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        FAVICON_ICO,
    )
}

#[derive(Debug, Deserialize)]
struct StatsQuery {
    #[serde(default = "default_range")]
    range: String,
    #[serde(default)]
    exclude_bots: bool,
    #[serde(default)]
    exclude_noise: bool,
    #[serde(default)]
    vhost: Option<String>,
}

fn default_range() -> String {
    "all".to_string()
}

fn normalize_range_param(raw: &str) -> Result<String, (StatusCode, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        return Ok("all".to_string());
    }
    for valid in ["24h", "7d", "30d"] {
        if trimmed.eq_ignore_ascii_case(valid) {
            return Ok(valid.to_string());
        }
    }
    Err((
        StatusCode::BAD_REQUEST,
        "invalid range parameter: expected one of 24h, 7d, 30d, all".to_string(),
    ))
}

fn compute_report_etag(key: &ReportCacheKey) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    };
    feed(&key.top_n.to_le_bytes());
    feed(key.range.as_bytes());
    feed(&[key.exclude_bots as u8, key.exclude_noise as u8]);
    if let Some(ref vh) = key.vhost {
        feed(vh.as_bytes());
    }
    format!(
        "W/\"n{:016x}-s{}-i{}-g{}-{:016x}\"",
        *PROCESS_ETAG_NONCE, key.snap_gen, key.ignore_gen, key.github_gen, h
    )
}

fn build_stats_http_response(headers: &HeaderMap, payload: &CachedReportPayload) -> Response {
    if !payload.etag.is_empty() && if_none_match_matches(headers, &payload.etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, payload.etag.as_str()),
                (header::CACHE_CONTROL, "private, no-cache"),
                (header::VARY, "Accept-Encoding"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
        )
            .into_response();
    }

    let use_gzip = accepts_gzip(headers)
        && payload.json_raw.len() >= MIN_GZIP_BYTES
        && !payload.json_gzip.is_empty()
        && payload.json_gzip.len() < payload.json_raw.len();

    if payload.etag.is_empty() {
        if use_gzip {
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (header::CONTENT_ENCODING, "gzip"),
                    (header::VARY, "Accept-Encoding"),
                    (header::CACHE_CONTROL, "no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                payload.json_gzip.clone(),
            )
                .into_response();
        }
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::VARY, "Accept-Encoding"),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            payload.json_raw.clone(),
        )
            .into_response();
    }

    if use_gzip {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CONTENT_ENCODING, "gzip"),
                (header::VARY, "Accept-Encoding"),
                (header::ETAG, payload.etag.as_str()),
                (header::CACHE_CONTROL, "private, no-cache"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            payload.json_gzip.clone(),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::VARY, "Accept-Encoding"),
            (header::ETAG, payload.etag.as_str()),
            (header::CACHE_CONTROL, "private, no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        payload.json_raw.clone(),
    )
        .into_response()
}

async fn lookup_cached_report(
    cache: &Mutex<VecDeque<(ReportCacheKey, CachedReportPayload)>>,
    key: &ReportCacheKey,
) -> Option<CachedReportPayload> {
    let mut guard = cache.lock().await;
    if let Some(pos) = guard.iter().position(|(k, _)| k == key) {
        let entry = guard.remove(pos)?;
        let payload = entry.1.clone();
        guard.push_back(entry);
        return Some(payload);
    }
    None
}

async fn stats_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<StatsQuery>,
) -> Result<Response, (StatusCode, String)> {
    let range = normalize_range_param(&query.range)?;
    let clean_vhost = query
        .vhost
        .map(|s| crate::stats::normalize_host(&s))
        .filter(|s| !s.is_empty());

    if let Some(ref vh) = clean_vhost
        && (vh.len() > 253 || vh.bytes().any(|b| b.is_ascii_control()))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid vhost parameter".to_string(),
        ));
    }

    let (snap, snap_gen) = {
        let snap_guard = state.snapshot.read().await;
        (
            Arc::clone(&*snap_guard),
            state.snapshot_gen.load(Ordering::Acquire),
        )
    };

    if let Some(ref vh) = clean_vhost
        && !snap.available_vhosts.iter().any(|av| av == vh)
    {
        return Err((StatusCode::BAD_REQUEST, "unknown vhost filter".to_string()));
    }

    let (ui_ignored, ignore_gen) = {
        let ui_guard = state.ui_ignored.read().await;
        (
            Arc::clone(&*ui_guard),
            state.ignore_gen.load(Ordering::Acquire),
        )
    };
    let top_n = state.config.top_n;
    let github_gen = state.github_gen.load(Ordering::Acquire);

    let cache_key = ReportCacheKey {
        snap_gen,
        ignore_gen,
        github_gen,
        top_n,
        range: range.clone(),
        exclude_bots: query.exclude_bots,
        exclude_noise: query.exclude_noise,
        vhost: clean_vhost.clone(),
    };
    let expected_etag = compute_report_etag(&cache_key);

    if if_none_match_matches(&headers, &expected_etag) {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, expected_etag.as_str()),
                (header::CACHE_CONTROL, "private, no-cache"),
                (header::VARY, "Accept-Encoding"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
        )
            .into_response());
    }

    if let Some(cached) = lookup_cached_report(&state.report_cache, &cache_key).await {
        return Ok(build_stats_http_response(&headers, &cached));
    }

    let permit = tokio::time::timeout(
        REPORT_SEMAPHORE_TIMEOUT,
        Arc::clone(&state.report_semaphore).acquire_owned(),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "server busy building reports; please retry".to_string(),
        )
    })?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "server shutting down".to_string(),
        )
    })?;

    if let Some(cached) = lookup_cached_report(&state.report_cache, &cache_key).await {
        return Ok(build_stats_http_response(&headers, &cached));
    }

    let github_report = state
        .build_github_report_for(&snap, &range, clean_vhost.as_deref())
        .await;
    let filter = ReportFilter {
        range,
        exclude_bots: query.exclude_bots,
        exclude_noise: query.exclude_noise,
        vhost: clean_vhost,
    };
    let config_ignored = Arc::clone(&state.config_ignored);
    let etag_for_task = expected_etag;
    let cache_for_task = Arc::clone(&state.report_cache);
    let key_for_task = cache_key;

    // Detach report build + cache warm so an aborted client connection neither drops the
    // OwnedSemaphorePermit early while the blocking CPU work is still running nor discards the built cache entry.
    let build_join = tokio::spawn(async move {
        let (res, stream_complete) = tokio::task::spawn_blocking(move || {
            let _held_permit = permit;
            let (mut report, complete) = snap.build_report_with_ignores_checked(
                &filter,
                top_n,
                &config_ignored,
                &ui_ignored,
            );
            report.github_releases = Some(github_report);
            let raw_vec = serde_json::to_vec(&report)
                .map_err(|e| format!("failed to serialize stats report: {}", e))?;
            let gz_vec = if raw_vec.len() >= MIN_GZIP_BYTES {
                gzip_compress(&raw_vec)
            } else {
                Vec::new()
            };
            Ok::<(CachedReportPayload, bool), String>((
                CachedReportPayload {
                    etag: if complete {
                        etag_for_task
                    } else {
                        String::new()
                    },
                    json_raw: Bytes::from(raw_vec),
                    json_gzip: Bytes::from(gz_vec),
                },
                complete,
            ))
        })
        .await
        .map_err(|e| format!("report task join error: {}", e))??;

        if stream_complete && res.json_raw.len() > 2 {
            let mut cache = cache_for_task.lock().await;
            if let Some(pos) = cache.iter().position(|(k, _)| k == &key_for_task) {
                cache.remove(pos);
            } else if cache.len() >= MAX_REPORT_CACHE_ENTRIES {
                cache.pop_front();
            }
            cache.push_back((key_for_task, res.clone()));
        }
        Ok::<CachedReportPayload, String>(res)
    });

    let payload = build_join
        .await
        .map_err(|e| {
            eprintln!("Report task join failure: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal report generation error".to_string(),
            )
        })?
        .map_err(|e| {
            eprintln!("Report serialization failure: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal report generation error".to_string(),
            )
        })?;

    Ok(build_stats_http_response(&headers, &payload))
}

#[derive(Debug, Deserialize)]
struct IpInspectorQuery {
    ip: String,
    #[serde(default = "default_range")]
    range: String,
    #[serde(default)]
    vhost: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn ip_inspector_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<IpInspectorQuery>,
) -> Result<Response, (StatusCode, String)> {
    let target_ip = query.ip.trim().to_string();
    if target_ip.is_empty()
        || target_ip.len() > 128
        || target_ip
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err((StatusCode::BAD_REQUEST, "invalid ip parameter".to_string()));
    }
    let range = normalize_range_param(&query.range)?;
    let clean_vhost = query
        .vhost
        .map(|s| crate::stats::normalize_host(&s))
        .filter(|s| !s.is_empty());
    if let Some(ref vh) = clean_vhost
        && (vh.len() > 253 || vh.bytes().any(|b| b.is_ascii_control()))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid vhost parameter".to_string(),
        ));
    }
    let limit = query.limit.unwrap_or(250).clamp(1, 1000);

    let snap = Arc::clone(&*state.snapshot.read().await);
    if let Some(ref vh) = clean_vhost
        && !snap.available_vhosts.iter().any(|av| av == vh)
    {
        return Err((StatusCode::BAD_REQUEST, "unknown vhost filter".to_string()));
    }

    let permit = tokio::time::timeout(
        REPORT_SEMAPHORE_TIMEOUT,
        Arc::clone(&state.report_semaphore).acquire_owned(),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "server busy building reports; please retry".to_string(),
        )
    })?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "server shutting down".to_string(),
        )
    })?;

    let filter = ReportFilter {
        range,
        exclude_bots: false,
        exclude_noise: false,
        vhost: clean_vhost,
    };

    let raw_vec = tokio::task::spawn_blocking(move || {
        let _held_permit = permit;
        let report = snap.inspect_ip(&target_ip, &filter, limit);
        serde_json::to_vec(&report)
            .map_err(|e| format!("failed to serialize ip inspector report: {}", e))
    })
    .await
    .map_err(|e| {
        eprintln!("IP inspector task join failure: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal ip inspector error".to_string(),
        )
    })?
    .map_err(|e| {
        eprintln!("IP inspector serialization failure: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal ip inspector error".to_string(),
        )
    })?;

    if accepts_gzip(&headers) && raw_vec.len() >= MIN_GZIP_BYTES {
        let gz = gzip_compress(&raw_vec);
        if !gz.is_empty() && gz.len() < raw_vec.len() {
            return Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (header::CONTENT_ENCODING, "gzip"),
                    (header::VARY, "Accept-Encoding"),
                    (header::CACHE_CONTROL, "no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                Bytes::from(gz),
            )
                .into_response());
        }
    }

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::VARY, "Accept-Encoding"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Bytes::from(raw_vec),
    )
        .into_response())
}

#[derive(Debug, Serialize)]
struct RefreshResponse {
    status: &'static str,
    entries_parsed: usize,
    files_scanned: usize,
    scan_duration_ms: u64,
}

/// Rejects cross-origin browser CSRF / drive-by LAN POSTs to `/api/refresh` and `/api/ignore`
/// while allowing same-origin dashboard fetches (`X-Requested-With: webstats`) and local
/// CLI tools (`curl -X POST` with no browser `Origin` / `Sec-Fetch-Site` headers).
fn check_mutation_request(
    state: &AppState,
    httpd_hosts: &TrustedHostSet,
    headers: &HeaderMap,
) -> Result<(), &'static str> {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let val = sfs.to_str().unwrap_or("");
        if !matches!(val, "same-origin" | "none") {
            return Err("cross-site Sec-Fetch-Site rejected");
        }
    }

    let req_host = extract_normalized_request_host(headers, None)
        .ok()
        .flatten();

    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin_str = origin.to_str().unwrap_or("");
        if origin_str.is_empty() || origin_str.eq_ignore_ascii_case("null") {
            return Err("empty or null Origin header rejected");
        }
        let Some((raw_origin_host, _)) = parse_http_url(origin_str) else {
            return Err("malformed Origin header rejected");
        };
        let Some(norm_origin_host) = normalize_allowed_host(raw_origin_host) else {
            return Err("invalid Origin host rejected");
        };
        if !is_trusted_normalized_host(state, httpd_hosts, &norm_origin_host) {
            return Err("untrusted Origin host rejected");
        }
        if let Some(ref rh) = req_host
            && rh != &norm_origin_host
        {
            return Err(
                "Origin host does not match Host header (ensure 'ProxyPreserveHost On' is set in Apache)",
            );
        }
    } else if let Some(referer) = headers.get(header::REFERER) {
        let ref_str = referer.to_str().unwrap_or("");
        let Some((raw_ref_host, _)) = parse_http_url(ref_str) else {
            return Err("malformed Referer header rejected");
        };
        let Some(norm_ref_host) = normalize_allowed_host(raw_ref_host) else {
            return Err("invalid Referer host rejected");
        };
        if !is_trusted_normalized_host(state, httpd_hosts, &norm_ref_host) {
            return Err("untrusted Referer host rejected");
        }
        if let Some(ref rh) = req_host
            && rh != &norm_ref_host
        {
            return Err(
                "Referer host does not match Host header (ensure 'ProxyPreserveHost On' is set in Apache)",
            );
        }
    }

    // Browsers attach `Origin`, `Referer`, or `Sec-Fetch-*` headers on web fetches and block
    // custom `X-Requested-With` headers across origins unless permitted via CORS preflight.
    let has_browser_context = headers.contains_key(header::ORIGIN)
        || headers.contains_key(header::REFERER)
        || headers.keys().any(|k| k.as_str().starts_with("sec-fetch-"));
    if has_browser_context {
        let has_xhr_marker = headers
            .get("x-requested-with")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("webstats"));
        if !has_xhr_marker {
            return Err("missing X-Requested-With header on browser POST");
        }
    }

    Ok(())
}

async fn refresh_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let check_res = {
        let httpd_hosts = state.httpd_trusted_hosts.read().await;
        check_mutation_request(&state, &httpd_hosts, &headers)
    };
    if let Err(reason) = check_res {
        eprintln!("Security guard: rejected POST /api/refresh ({})", reason);
        return Err((StatusCode::FORBIDDEN, reason.to_string()));
    }

    {
        let guard = state.last_http_refresh.lock().await;
        if let Some((when, (entries_parsed, files_scanned, scan_duration_ms))) = *guard
            && when.elapsed() < HTTP_REFRESH_COOLDOWN
        {
            return Ok((
                API_SECURITY_HEADERS,
                Json(RefreshResponse {
                    status: "ok",
                    entries_parsed,
                    files_scanned,
                    scan_duration_ms,
                }),
            ));
        }
    }

    match state.refresh_logs().await {
        Ok((entries_parsed, files_scanned, scan_duration_ms)) => {
            {
                let mut guard = state.last_http_refresh.lock().await;
                *guard = Some((
                    Instant::now(),
                    (entries_parsed, files_scanned, scan_duration_ms),
                ));
            }
            Ok((
                API_SECURITY_HEADERS,
                Json(RefreshResponse {
                    status: "ok",
                    entries_parsed,
                    files_scanned,
                    scan_duration_ms,
                }),
            ))
        }
        Err(err) => {
            eprintln!("Manual refresh failed: {}", err);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "log rescan failed".to_string(),
            ))
        }
    }
}

#[derive(Debug, Deserialize)]
struct IgnoreRequest {
    path: String,
    ignored: bool,
}

#[derive(Debug, Serialize)]
struct IgnoreResponse {
    status: &'static str,
    path: String,
    ignored: bool,
    ui_ignored_count: usize,
    config_ignored_count: usize,
}

async fn ignore_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IgnoreRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let check_res = {
        let httpd_hosts = state.httpd_trusted_hosts.read().await;
        check_mutation_request(&state, &httpd_hosts, &headers)
    };
    if let Err(reason) = check_res {
        eprintln!("Security guard: rejected POST /api/ignore ({})", reason);
        return Err((StatusCode::FORBIDDEN, reason.to_string()));
    }

    let norm_path = normalize_ignore_path(&req.path).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "invalid URL path for Won't Fix ignore".to_string(),
        )
    })?;

    if !req.ignored && state.config_ignored.contains(&norm_path) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "'{}' is configured in ignore_paths (update /etc/webstats/config or CLI flags to restore)",
                norm_path
            ),
        ));
    }

    let _write_guard = state.ignore_write_lock.lock().await;

    // If startup load of an existing state file failed (e.g. transient EACCES), retry reading it
    // before mutating so we never overwrite an unreadable existing list with an empty set.
    if state.state_load_failed.read().await.is_some() {
        let cur_path = state.state_file.read().await.clone();
        let (reloaded, maybe_err) = load_ignored_state_file(&cur_path);
        if let Some(err) = maybe_err {
            eprintln!(
                "Refusing to overwrite unreadable Won't Fix state file '{}': {}",
                cur_path.display(),
                err
            );
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "Won't Fix state file is unreadable; refusing to overwrite existing state"
                    .to_string(),
            ));
        }
        *state.ui_ignored.write().await = Arc::new(reloaded);
        *state.state_load_failed.write().await = None;
    }

    let current = Arc::clone(&*state.ui_ignored.read().await);
    let mut updated = (*current).clone();

    if req.ignored {
        if !updated.contains(&norm_path) && updated.len() >= MAX_UI_IGNORED_PATHS {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("maximum of {} ignored paths reached", MAX_UI_IGNORED_PATHS),
            ));
        }
        updated.insert(norm_path.clone());
    } else {
        updated.remove(&norm_path);
    }

    let state_file = state.state_file.read().await.clone();
    let is_default_path =
        cfg!(debug_assertions) && state.config.state_file == Path::new(DEFAULT_STATE_FILE_PATH);
    let to_save = updated.clone();
    let saved_path = tokio::task::spawn_blocking(move || {
        save_ignored_state_file(&state_file, &to_save, is_default_path)
    })
    .await
    .map_err(|e| {
        eprintln!("State save task join error: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to persist Won't Fix state".to_string(),
        )
    })?
    .map_err(|e| {
        eprintln!("{}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to persist Won't Fix state".to_string(),
        )
    })?;

    *state.state_file.write().await = saved_path;
    let ui_ignored_count = updated.len();
    {
        let mut ui_guard = state.ui_ignored.write().await;
        *ui_guard = Arc::new(updated);
        state.ignore_gen.fetch_add(1, Ordering::AcqRel);
    }
    state.report_cache.lock().await.clear();

    Ok((
        API_SECURITY_HEADERS,
        Json(IgnoreResponse {
            status: "ok",
            path: norm_path,
            ignored: req.ignored,
            ui_ignored_count,
            config_ignored_count: state.config_ignored.len(),
        }),
    ))
}

#[derive(Debug, Deserialize)]
struct GitHubConfigRequest {
    enabled: bool,
}

#[derive(Debug, Serialize)]
struct GitHubConfigResponse {
    status: &'static str,
    enabled: bool,
    config_file: String,
    synced_now: bool,
}

async fn github_config_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GitHubConfigRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let check_res = {
        let httpd_hosts = state.httpd_trusted_hosts.read().await;
        check_mutation_request(&state, &httpd_hosts, &headers)
    };
    if let Err(reason) = check_res {
        eprintln!(
            "Security guard: rejected POST /api/github/config ({})",
            reason
        );
        return Err((StatusCode::FORBIDDEN, reason.to_string()));
    }

    if let Some(src) = state.config.github_stats_override_source {
        let detail = if src == "cli" {
            "github_stats is locked by a command-line flag (--github-stats / --no-github-stats); remove the CLI flag to toggle from the UI"
        } else {
            "github_stats is locked by the WEBSTATS_GITHUB_STATS environment variable; unset it to toggle from the UI"
        };
        return Err((StatusCode::CONFLICT, detail.to_string()));
    }

    let _cfg_guard = state.github_config_lock.lock().await;
    let target_cfg_path = state.config_file.read().await.clone();
    let allow_local_fallback =
        cfg!(debug_assertions) && state.config.config_file == Path::new(DEFAULT_CONFIG_PATH);
    let want_enabled = req.enabled;

    let saved_cfg_path = tokio::task::spawn_blocking(move || {
        persist_github_stats_config(&target_cfg_path, want_enabled, allow_local_fallback)
    })
    .await
    .map_err(|e| {
        eprintln!("Config save task join error: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update configuration file".to_string(),
        )
    })?
    .map_err(|e| {
        eprintln!("Failed updating github_stats in config file: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, e)
    })?;

    *state.config_file.write().await = saved_cfg_path.clone();
    state.github_enabled.store(want_enabled, Ordering::Release);
    state.github_gen.fetch_add(1, Ordering::AcqRel);
    state.report_cache.lock().await.clear();

    let mut synced_now = false;
    if want_enabled {
        // Attempt an immediate initial sync (bounded to 8s so the UI receives fresh data right away)
        let bg_state = state.clone();
        match tokio::time::timeout(Duration::from_secs(8), bg_state.sync_github_if_due(false)).await
        {
            Ok(Ok(did_poll)) => {
                synced_now = did_poll;
            }
            Ok(Err(err)) => {
                eprintln!("Initial GitHub sync warning: {}", err);
            }
            Err(_) => {
                state.github_wake.notify_one();
            }
        }
    }

    Ok((
        API_SECURITY_HEADERS,
        Json(GitHubConfigResponse {
            status: "ok",
            enabled: want_enabled,
            config_file: saved_cfg_path.to_string_lossy().into_owned(),
            synced_now,
        }),
    ))
}

#[derive(Debug, Serialize)]
struct GitHubSyncResponse {
    status: &'static str,
    polled: bool,
}

async fn github_sync_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let check_res = {
        let httpd_hosts = state.httpd_trusted_hosts.read().await;
        check_mutation_request(&state, &httpd_hosts, &headers)
    };
    if let Err(reason) = check_res {
        eprintln!(
            "Security guard: rejected POST /api/github/sync ({})",
            reason
        );
        return Err((StatusCode::FORBIDDEN, reason.to_string()));
    }

    if !state.github_enabled.load(Ordering::Acquire) {
        return Err((
            StatusCode::BAD_REQUEST,
            "GitHub release tracking is currently disabled".to_string(),
        ));
    }

    {
        let guard = state.github_last_manual_sync.lock().await;
        if let Some(when) = *guard
            && when.elapsed() < Duration::from_secs(GITHUB_MANUAL_SYNC_COOLDOWN_SECS)
        {
            return Ok((
                API_SECURITY_HEADERS,
                Json(GitHubSyncResponse {
                    status: "cooldown",
                    polled: false,
                }),
            ));
        }
    }

    {
        let mut guard = state.github_last_manual_sync.lock().await;
        *guard = Some(Instant::now());
    }

    let polled = state.sync_github_if_due(true).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("GitHub sync failed: {}", e),
        )
    })?;

    Ok((
        API_SECURITY_HEADERS,
        Json(GitHubSyncResponse {
            status: "ok",
            polled,
        }),
    ))
}

fn resolve_effective_config_file(config: &Config) -> PathBuf {
    if config.config_file == Path::new(DEFAULT_CONFIG_PATH) {
        if fs::File::open(&config.config_file).is_ok() {
            return config.config_file.clone();
        }
        let local_fallback = Path::new(".webstats-config");
        if cfg!(debug_assertions) && local_fallback.is_file() {
            return local_fallback.to_path_buf();
        }
    }
    config.config_file.clone()
}

fn resolve_effective_state_file(config: &Config) -> PathBuf {
    resolve_state_file_with_fallback(&config.state_file, Path::new(".webstats-ignored"))
}

fn resolve_state_file_with_fallback(configured: &Path, local_fallback: &Path) -> PathBuf {
    if configured == Path::new(DEFAULT_STATE_FILE_PATH) {
        // Prefer `/var/lib/webstats/ignored_paths` when readable by the current user;
        // otherwise use `.webstats-ignored` if present (even when `/var/lib/webstats`
        // exists on disk as a 0750 directory owned by the `webstats` service user).
        if fs::File::open(configured).is_ok() {
            return configured.to_path_buf();
        }
        if local_fallback.is_file() {
            return local_fallback.to_path_buf();
        }
    }
    configured.to_path_buf()
}

fn load_ignored_state_file(path: &Path) -> (HashSet<String>, Option<String>) {
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return (HashSet::new(), None),
        Err(err) => return (HashSet::new(), Some(err.to_string())),
    };
    let mut out = HashSet::new();
    let mut truncated = 0usize;
    for raw_line in contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(norm) = normalize_ignore_path(trimmed) {
            if out.len() >= MAX_UI_IGNORED_PATHS {
                if !out.contains(&norm) {
                    truncated += 1;
                }
                continue;
            }
            out.insert(norm);
        }
    }
    if truncated > 0 {
        eprintln!(
            "Warning: '{}' exceeded {} entries; {} extra entries skipped.",
            path.display(),
            MAX_UI_IGNORED_PATHS,
            truncated
        );
    }
    (out, None)
}

fn save_ignored_state_file(
    path: &Path,
    paths: &HashSet<String>,
    allow_local_fallback: bool,
) -> Result<PathBuf, String> {
    match write_ignored_file_atomic(path, paths) {
        Ok(()) => Ok(path.to_path_buf()),
        Err(err)
            if allow_local_fallback
                && matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied
                        | io::ErrorKind::ReadOnlyFilesystem
                        | io::ErrorKind::NotFound
                ) =>
        {
            let fallback = PathBuf::from(".webstats-ignored");
            write_ignored_file_atomic(&fallback, paths).map_err(|e| {
                format!(
                    "failed to persist Won't Fix state to '{}' ({}) or fallback '{}': {}",
                    path.display(),
                    err,
                    fallback.display(),
                    e
                )
            })?;
            Ok(fallback)
        }
        Err(err) => Err(format!(
            "failed to persist Won't Fix state to '{}': {}",
            path.display(),
            err
        )),
    }
}

fn write_ignored_file_atomic(path: &Path, paths: &HashSet<String>) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut sorted: Vec<&str> = paths.iter().map(String::as_str).collect();
    sorted.sort_unstable();

    let mut body = String::from("# Managed by webstats — UI \"Won't Fix\" ignored URL paths\n");
    for p in sorted {
        body.push_str(p);
        body.push('\n');
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ignored_paths");
    let tmp_path = path.with_file_name(format!(".{}.{}.tmp", base_name, std::process::id()));
    {
        let mut file = fs::File::create(&tmp_path)?;
        if let Err(err) = file
            .write_all(body.as_bytes())
            .and_then(|()| file.sync_all())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }
    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(rename_err);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_file) = fs::File::open(parent)
    {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    log_dir: String,
    scanned_at: String,
    scan_duration_ms: u64,
    entries_loaded: usize,
    entries_scanned: usize,
    error_entries_loaded: usize,
    files_discovered: usize,
    error_files_discovered: usize,
    httpd_loaded: bool,
    web_root_loaded: bool,
    geoip_loaded: bool,
    geoip_databases: usize,
    github_stats_enabled: bool,
    github_repos_cached: usize,
    ignored_paths_count: usize,
    report_cache_entries: usize,
    process: ProcessTelemetry,
}

async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    let snap = Arc::clone(&*state.snapshot.read().await);
    let ui_ig = state.ui_ignored.read().await;
    let ignored_paths_count = state.config_ignored.union(&**ui_ig).count();
    let report_cache_entries = state.report_cache.lock().await.len();
    let error_entries_loaded: usize = snap.error_chunks.iter().map(|c| c.entries.len()).sum();
    let github_stats_enabled = state.github_enabled.load(Ordering::Acquire);
    let github_repos_cached = state.github_cache.read().await.repos.len();
    let process = state.runtime_monitor.sample();
    (
        API_SECURITY_HEADERS,
        Json(HealthResponse {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            log_dir: snap.log_dir.clone(),
            scanned_at: snap.scanned_at.to_rfc3339(),
            scan_duration_ms: snap.scan_duration_ms,
            entries_loaded: snap.retained_entry_count(),
            entries_scanned: snap.entry_count(),
            error_entries_loaded,
            files_discovered: snap.files.len(),
            error_files_discovered: snap.error_chunks.len(),
            httpd_loaded: snap.httpd.is_some(),
            web_root_loaded: snap.webroot.is_some(),
            geoip_loaded: snap.geoip.is_some(),
            geoip_databases: snap.geoip.as_ref().map_or(0, |g| g.databases.len()),
            github_stats_enabled,
            github_repos_cached,
            ignored_paths_count,
            report_cache_entries,
            process,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use std::fs;
    use tower::ServiceExt;

    fn test_state(log_dir: &std::path::Path) -> AppState {
        let cfg = Config {
            log_dir: Some(log_dir.to_path_buf()),
            httpd_dir: log_dir.join("no_httpd"),
            web_root: Some(log_dir.join("no_webroot")),
            state_file: log_dir.join("ignored_paths"),
            ..Config::default()
        };
        AppState::new(Arc::new(cfg))
    }

    #[tokio::test]
    async fn router_serves_dashboard_stats_health_refresh_and_security_guards() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("access_log");
        fs::write(
            &log_path,
            concat!(
                r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 2048 "-" "Mozilla/5.0 Firefox/132.0""#,
                "\n",
                r#"198.51.100.99 - - [13/Dec/2026:10:05:00 +0000] "GET /robots.txt HTTP/1.1" 200 128 "-" "Googlebot/2.1""#,
                "\n",
            ),
        )
        .unwrap();

        let state = test_state(dir.path());
        state.refresh_logs().await.expect("initial refresh");
        let app = build_router(state.clone());

        // 1. GET / -> embedded HTML dashboard + CSP & nosniff headers
        let res = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().contains_key(header::CONTENT_SECURITY_POLICY));
        assert_eq!(
            res.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let html = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let html_str = std::str::from_utf8(&html).unwrap();
        assert!(html_str.contains("<title>webstats"));
        assert!(html_str.contains("AbortController"));
        assert!(html_str.contains(r#"href="favicon.svg""#));
        assert!(html_str.contains(r#"role="tablist""#));
        assert!(html_str.contains(r#"id="tabPanel-overview""#));
        assert!(html_str.contains(r#"id="tabPanel-server""#));
        assert!(!html_str.contains("__WEBSTATS_VERSION__"));
        assert!(html_str.contains(&format!(">v{}<", env!("CARGO_PKG_VERSION"))));

        // 1b. GET /favicon.svg and GET /favicon.ico
        let svg_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/favicon.svg")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(svg_res.status(), StatusCode::OK);
        assert!(
            svg_res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.starts_with("image/svg+xml"))
        );
        let svg_bytes = to_bytes(svg_res.into_body(), usize::MAX).await.unwrap();
        assert!(std::str::from_utf8(&svg_bytes).unwrap().contains("<svg"));

        let ico_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/favicon.ico")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ico_res.status(), StatusCode::OK);
        assert_eq!(
            ico_res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("image/x-icon")
        );
        let ico_bytes = to_bytes(ico_res.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&ico_bytes[..4], &[0, 0, 1, 0]);

        // 2. GET /api/health
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["entries_loaded"], 2);
        assert_eq!(health["files_discovered"], 1);

        // 3. GET /api/stats?exclude_bots=true&exclude_noise=true + invalid range check
        let bad_range = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=999d")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_range.status(), StatusCode::BAD_REQUEST);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=24h&exclude_bots=true&exclude_noise=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(stats["summary"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(stats["summary"]["total_requests"], 1);
        assert_eq!(stats["summary"]["human_requests"], 1);
        assert_eq!(stats["summary"]["bot_requests"], 0);
        assert!(stats["actionable_issues"].is_array());
        assert!(stats["top_scanner_noise"].is_array());

        // 4. Cross-origin drive-by POST /api/refresh is rejected with 403 Forbidden
        let csrf_attempt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .header(header::ORIGIN, "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csrf_attempt.status(), StatusCode::FORBIDDEN);

        let cross_site_fetch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .header("sec-fetch-site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_site_fetch.status(), StatusCode::FORBIDDEN);

        // 5. Append a new log entry and POST /api/refresh (both CLI and same-origin browser)
        fs::write(
            &log_path,
            concat!(
                r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 2048 "-" "Mozilla/5.0 Firefox/132.0""#,
                "\n",
                r#"198.51.100.99 - - [13/Dec/2026:10:05:00 +0000] "GET /robots.txt HTTP/1.1" 200 128 "-" "Googlebot/2.1""#,
                "\n",
                r#"203.0.113.42 - - [13/Dec/2026:10:10:00 +0000] "GET /missing HTTP/1.1" 404 512 "-" "Mozilla/5.0 Chrome/131.0""#,
                "\n",
            ),
        )
        .unwrap();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .header(header::ORIGIN, "http://127.0.0.1:8080")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-requested-with", "webstats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let refresh: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(refresh["entries_parsed"], 3);

        // CLI POST without browser Origin header also continues to work
        let cli_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cli_res.status(), StatusCode::OK);

        // Verify concurrent refresh calls coalesce cleanly
        let (r1, r2, r3) = tokio::join!(
            state.refresh_logs(),
            state.refresh_logs(),
            state.refresh_logs()
        );
        assert_eq!(r1.unwrap().0, 3);
        assert_eq!(r2.unwrap().0, 3);
        assert_eq!(r3.unwrap().0, 3);
    }

    #[tokio::test]
    async fn router_exposes_httpd_webroot_and_error_logs_in_health_and_stats() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let httpd_dir = dir.path().join("httpd");
        let web_root = dir.path().join("www");
        fs::create_dir_all(&log_dir).unwrap();
        fs::create_dir_all(&httpd_dir).unwrap();
        fs::create_dir_all(&web_root).unwrap();

        fs::write(
            httpd_dir.join("httpd.conf"),
            "ServerTokens Prod\nServerSignature Off\nDocumentRoot \"/var/www/html\"\n",
        )
        .unwrap();
        fs::write(
            web_root.join("index.html"),
            "<!doctype html><html><body>Hello</body></html>",
        )
        .unwrap();
        fs::write(
            log_dir.join("access_log"),
            "203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 46 \"-\" \"Mozilla/5.0\"\n",
        )
        .unwrap();
        fs::write(
            log_dir.join("error_log"),
            "[Sun Dec 13 09:00:00.000000 2026] [mpm_event:notice] [pid 1:tid 1] AH00489: Apache/2.4.62 configured -- resuming normal operations\n",
        )
        .unwrap();

        let geo_dir = dir.path().join("geoip");
        fs::create_dir_all(&geo_dir).unwrap();

        let cfg = Config {
            log_dir: Some(log_dir),
            httpd_dir,
            web_root: Some(web_root),
            geoip_dir: Some(geo_dir.clone()),
            state_file: dir.path().join("ignored_paths"),
            ..Config::default()
        };
        let state = AppState::new(Arc::new(cfg));
        state.refresh_logs().await.unwrap();
        let app = build_router(state.clone());

        let health_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_res.status(), StatusCode::OK);
        let h_body = to_bytes(health_res.into_body(), usize::MAX).await.unwrap();
        let health: serde_json::Value = serde_json::from_slice(&h_body).unwrap();
        assert_eq!(health["httpd_loaded"], true);
        assert_eq!(health["web_root_loaded"], true);
        assert_eq!(health["error_files_discovered"], 1);
        assert_eq!(health["geoip_loaded"], false);
        assert_eq!(health["geoip_databases"], 0);

        let stats_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stats_res.status(), StatusCode::OK);
        let s_body = to_bytes(stats_res.into_body(), usize::MAX).await.unwrap();
        let stats: serde_json::Value = serde_json::from_slice(&s_body).unwrap();
        assert!(stats["httpd_audit"].is_object());
        assert!(stats["content_audit"].is_object());
        assert!(stats["error_logs"].is_object());
        assert_eq!(stats["geoip"]["loaded"], false);

        // Hot-drop Country + ASN .mmdb files while running and verify rescan invalidates report_cache
        fs::write(
            geo_dir.join("dbip-country-lite.mmdb"),
            crate::geoip::tests::build_synthetic_country_mmdb(),
        )
        .unwrap();
        fs::write(
            geo_dir.join("dbip-asn-lite.mmdb"),
            crate::geoip::tests::build_synthetic_asn_mmdb(),
        )
        .unwrap();
        state.refresh_logs().await.unwrap();

        let health_res2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let h_body2 = to_bytes(health_res2.into_body(), usize::MAX).await.unwrap();
        let health2: serde_json::Value = serde_json::from_slice(&h_body2).unwrap();
        assert_eq!(health2["geoip_loaded"], true);
        assert_eq!(health2["geoip_databases"], 2);

        let stats_res2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let s_body2 = to_bytes(stats_res2.into_body(), usize::MAX).await.unwrap();
        let stats2: serde_json::Value = serde_json::from_slice(&s_body2).unwrap();
        assert_eq!(stats2["geoip"]["loaded"], true);
        assert_eq!(stats2["geoip"]["top_countries"][0]["country_code"], "US");
        assert_eq!(stats2["geoip"]["top_asns"][0]["asn"], 7922);
        assert!(health2["process"].is_object());
        assert!(health2["process"]["uptime_secs"].is_u64());

        // Inspect individual client IP via GET /api/ip
        let ip_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/ip?ip=203.0.113.10&range=all")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ip_res.status(), StatusCode::OK);
        let ip_body = to_bytes(ip_res.into_body(), usize::MAX).await.unwrap();
        let ip_rep: serde_json::Value = serde_json::from_slice(&ip_body).unwrap();
        assert_eq!(ip_rep["ip"], "203.0.113.10");
        assert_eq!(ip_rep["classification"], "human");
        assert_eq!(ip_rep["total_requests"], 1);
        assert_eq!(ip_rep["geo"]["country_code"], "US");
        assert_eq!(ip_rep["geo"]["asn"], 7922);
        assert_eq!(ip_rep["events"].as_array().unwrap().len(), 1);

        // Reject empty / invalid IP parameter with 400 Bad Request
        let bad_ip_res = app
            .oneshot(
                Request::builder()
                    .uri("/api/ip?ip=%20")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_ip_res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn wont_fix_ignore_endpoint_persists_across_restarts_and_respects_config_and_csrf() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let state_file = dir.path().join("state").join("ignored_paths");
        fs::create_dir_all(&log_dir).unwrap();

        fs::write(
            log_dir.join("access_log"),
            concat!(
                r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 1024 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [13/Dec/2026:10:01:00 +0000] "GET /site.webmanifest HTTP/2.0" 404 196 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [13/Dec/2026:10:02:00 +0000] "GET /manifest.json HTTP/2.0" 404 196 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
            ),
        )
        .unwrap();

        let cfg = Arc::new(Config {
            log_dir: Some(log_dir.clone()),
            httpd_dir: dir.path().join("no_httpd"),
            web_root: Some(dir.path().join("no_webroot")),
            state_file: state_file.clone(),
            ignore_paths: vec!["/manifest.json".to_string()],
            ..Config::default()
        });
        let state = AppState::new(Arc::clone(&cfg));
        state.refresh_logs().await.unwrap();
        let app = build_router(state);

        // 1. Before UI ignore: /manifest.json is ignored via config; /site.webmanifest is actionable
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(stats["summary"]["actionable_errors"], 1);
        assert_eq!(stats["summary"]["ignored_actionable_errors"], 1);
        assert_eq!(stats["actionable_issues"][0]["path"], "/site.webmanifest");
        assert_eq!(stats["ignored_issues"][0]["path"], "/manifest.json");
        assert_eq!(stats["ignored_issues"][0]["ignore_source"], "config");

        // 2. Cross-origin POST /api/ignore is rejected with 403 Forbidden
        let csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ignore")
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"path":"/site.webmanifest","ignored":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csrf.status(), StatusCode::FORBIDDEN);

        // 3. Attempting to restore a config-locked ignore_paths entry returns 409 Conflict
        let conflict = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ignore")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"path":"/manifest.json","ignored":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        // 4. Mark /site.webmanifest as Won't Fix via UI header -> actionable_errors drops to 0 and persists
        let ok_ignore = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ignore")
                    .header(header::ORIGIN, "http://127.0.0.1:8080")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-requested-with", "webstats")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"path":"/site.webmanifest","ignored":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_ignore.status(), StatusCode::OK);
        assert!(state_file.is_file());

        // 5. Simulate server restart by constructing a brand-new AppState from the same Config
        let restarted_state = AppState::new(Arc::clone(&cfg));
        restarted_state.refresh_logs().await.unwrap();
        let restarted_app = build_router(restarted_state);

        let res2 = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body2 = to_bytes(res2.into_body(), usize::MAX).await.unwrap();
        let stats2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
        assert_eq!(stats2["summary"]["actionable_errors"], 0);
        assert_eq!(stats2["summary"]["ignored_actionable_errors"], 2);
        assert_eq!(stats2["actionable_issues"].as_array().unwrap().len(), 0);
        assert_eq!(stats2["ignored_issues"].as_array().unwrap().len(), 2);
        assert_eq!(stats2["timeline"][0]["actionable_errors"], 0);

        // 6. Restore /site.webmanifest -> returns to actionable_issues
        let restore_res = restarted_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ignore")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"path":"/site.webmanifest","ignored":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(restore_res.status(), StatusCode::OK);

        let res3 = restarted_app
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body3 = to_bytes(res3.into_body(), usize::MAX).await.unwrap();
        let stats3: serde_json::Value = serde_json::from_slice(&body3).unwrap();
        assert_eq!(stats3["summary"]["actionable_errors"], 1);
        assert_eq!(stats3["actionable_issues"][0]["path"], "/site.webmanifest");
    }

    #[test]
    fn state_file_resolver_uses_local_fallback_when_default_path_is_unreadable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fallback = dir.path().join(".webstats-ignored");
        fs::write(&fallback, "/site.webmanifest\n").unwrap();

        // Simulate `/var/lib/webstats/ignored_paths` missing or unreadable while `.webstats-ignored` exists
        let resolved =
            resolve_state_file_with_fallback(Path::new(DEFAULT_STATE_FILE_PATH), &fallback);
        if fs::File::open(DEFAULT_STATE_FILE_PATH).is_err() {
            assert_eq!(resolved, fallback);
        }
    }

    #[tokio::test]
    async fn httpd_config_drives_primary_document_root_and_log_dir_without_webstats_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let httpd_dir = dir.path().join("httpd");
        let custom_logs = dir.path().join("custom_logs");
        let custom_docroot = dir.path().join("custom_www");
        fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        fs::create_dir_all(&custom_logs).unwrap();
        fs::create_dir_all(&custom_docroot).unwrap();

        // Simulate RHEL/Rocky `/etc/httpd/logs -> ../../var/log/httpd` symlink alongside
        // an explicit VHost DocumentRoot & CustomLog so both relative and absolute paths work.
        std::os::unix::fs::symlink(&custom_logs, httpd_dir.join("logs")).unwrap();

        fs::write(
            httpd_dir.join("conf/httpd.conf"),
            format!(
                r#"
ServerRoot "{httpd_root}"
ErrorLog "logs/error_log"
<VirtualHost *:443>
    ServerName primary.example
    SSLEngine on
    DocumentRoot "{docroot}"
    CustomLog "{logs}/primary.example-ssl_access.log" combined
    ErrorLog "{logs}/primary.example-ssl_error.log"
</VirtualHost>
"#,
                httpd_root = httpd_dir.display(),
                docroot = custom_docroot.display(),
                logs = custom_logs.display(),
            ),
        )
        .unwrap();

        fs::write(
            custom_docroot.join("index.html"),
            "<!doctype html><html><body>Primary DocumentRoot</body></html>",
        )
        .unwrap();
        fs::write(custom_docroot.join("favicon.ico"), b"ico").unwrap();
        fs::write(
            custom_logs.join("primary.example-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [15/Dec/2026:12:00:00 +0000] "GET / HTTP/2.0" 200 62 "-" "Mozilla/5.0 Firefox/132.0""#,
                "\n",
                r#"203.0.113.10 - - [15/Dec/2026:12:00:01 +0000] "GET /favicon.ico HTTP/2.0" 404 196 "https://primary.example/" "Mozilla/5.0 Firefox/132.0""#,
                "\n",
            ),
        )
        .unwrap();
        fs::write(
            custom_logs.join("primary.example-ssl_error.log"),
            "[Tue Dec 15 12:00:00.000000 2026] [mpm_event:notice] [pid 1:tid 1] AH00489: Apache/2.4.62 configured -- resuming normal operations\n",
        )
        .unwrap();

        // Leave `log_dir: None` and `web_root: None` (matching default /etc/webstats/config)
        let cfg = Config {
            httpd_dir,
            state_file: dir.path().join("ignored_paths"),
            ..Config::default()
        };
        assert!(cfg.log_dir.is_none());
        assert!(cfg.web_root.is_none());

        let state = AppState::new(Arc::new(cfg));
        state.refresh_logs().await.unwrap();
        let app = build_router(state);

        let stats_res = app
            .oneshot(
                Request::builder()
                    .uri("/api/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stats_res.status(), StatusCode::OK);
        let body = to_bytes(stats_res.into_body(), usize::MAX).await.unwrap();
        let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let expected_logs = fs::canonicalize(&custom_logs).unwrap_or(custom_logs);
        assert_eq!(
            stats["summary"]["log_dir"],
            expected_logs.to_string_lossy().as_ref()
        );
        assert_eq!(stats["summary"]["total_requests"], 2);
        assert_eq!(
            stats["content_audit"]["web_root"],
            custom_docroot.to_string_lossy().as_ref()
        );
        assert_eq!(stats["content_audit"]["total_files"], 2);
        // Historical 404 on /favicon.ico is recognized as resolved_on_disk via the httpd-discovered DocumentRoot!
        assert_eq!(stats["summary"]["actionable_errors"], 0);
        assert_eq!(stats["resolved_issues"][0]["path"], "/favicon.ico");
    }

    #[tokio::test]
    async fn host_guard_csp_hash_etag_304_gzip_and_vhost_validation_work_end_to_end() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        // RFC 4648 / SHA-256("") Base64 vector sanity check
        assert_eq!(
            sha256_base64(b""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let httpd_dir = dir.path().join("httpd");
        fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        fs::write(
            httpd_dir.join("conf/httpd.conf"),
            r#"
<VirtualHost *:443>
    ServerName example.org
    ServerAlias *.example.org
    SSLEngine on
</VirtualHost>
"#,
        )
        .unwrap();

        let log_dir = dir.path().join("logs");
        fs::create_dir_all(&log_dir).unwrap();
        // Include hostile Referer on a core subresource (/favicon.ico), hostile %v vhost column,
        // and a hostile log filename to prove NONE of them can poison the Host allowlist!
        fs::write(
            log_dir.join("logname-poison.attacker.example-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 4096 "-" "Mozilla/5.0 Firefox/132.0""#,
                "\n",
                r#"203.0.113.11 - - [15/Dec/2026:10:01:00 +0000] "GET /favicon.ico HTTP/2.0" 200 512 "http://referer-poison.attacker.example/" "Mozilla/5.0 Chrome/131.0""#,
                "\n",
                r#"vhost-poison.attacker.example:443 203.0.113.12 - - [15/Dec/2026:10:01:30 +0000] "GET /brochure.html HTTP/2.0" 200 8192 "https://example.org/" "Mozilla/5.0 Chrome/131.0""#,
                "\n",
            ),
        )
        .unwrap();

        let cfg = Config {
            log_dir: Some(log_dir),
            httpd_dir: httpd_dir.clone(),
            web_root: Some(dir.path().join("no_webroot")),
            state_file: dir.path().join("ignored_paths"),
            allowed_hosts: vec!["stats.proxy.internal".to_string()],
            ..Config::default()
        };
        let state = AppState::new(Arc::new(cfg));
        state.refresh_logs().await.unwrap();
        let app = build_router(state.clone());

        // 1. Untrusted DNS-rebinding Host headers — INCLUDING hosts present in log Referers,
        //    log %v columns, and log filenames — are strictly rejected with 403 + nosniff!
        for hostile in [
            "evil.example:8080",
            "referer-poison.attacker.example",
            "www.referer-poison.attacker.example",
            "vhost-poison.attacker.example",
            "logname-poison.attacker.example",
        ] {
            let rebind_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/stats")
                        .header(header::HOST, hostile)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                rebind_res.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for untrusted/log-derived host {hostile}"
            );
            assert_eq!(
                rebind_res
                    .headers()
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
        }

        // 2. Duplicate Host header is rejected with 400 Bad Request
        let dup_host_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .header(header::HOST, "localhost:8080")
                    .header(header::HOST, "evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_host_res.status(), StatusCode::BAD_REQUEST);

        // 3. Configured proxy Host (`stats.proxy.internal`), httpd ServerName (`example.org`),
        //    wildcard ServerAlias (`docs.example.org`), IPv6 loopback (`[::1]:8080`),
        //    and IPv4 literals (`10.0.0.1:8080`, `100.64.1.2:8080`) are allowed
        for allowed in [
            "stats.proxy.internal",
            "example.org:443",
            "docs.example.org:443",
            "[::1]:8080",
            "10.0.0.1:8080",
            "100.64.1.2:8080",
        ] {
            let ok_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/health")
                        .header(header::HOST, allowed)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                ok_res.status(),
                StatusCode::OK,
                "expected allowed host {allowed}"
            );
        }

        // 3b. Transient httpd config removal preserves the last-known-good httpd host allowlist
        fs::remove_dir_all(&httpd_dir).unwrap();
        state.refresh_logs().await.unwrap();
        let preserved_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .header(header::HOST, "docs.example.org:443")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preserved_res.status(), StatusCode::OK);

        // 4. Origin mismatch against Host on POST /api/refresh is rejected
        let mismatched_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .header(header::HOST, "stats.proxy.internal")
                    .header(header::ORIGIN, "http://127.0.0.1:8080")
                    .header("x-requested-with", "webstats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatched_origin.status(), StatusCode::FORBIDDEN);

        // 4b. Referer or Sec-Fetch-Site without `X-Requested-With: webstats` is rejected,
        // while Referer + X-Requested-With (or headerless CLI POST) is allowed.
        let referer_no_xhr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::REFERER, "http://127.0.0.1:8080/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(referer_no_xhr.status(), StatusCode::FORBIDDEN);

        let sec_fetch_no_xhr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sec_fetch_no_xhr.status(), StatusCode::FORBIDDEN);

        let referer_with_xhr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::REFERER, "http://127.0.0.1:8080/")
                    .header("x-requested-with", "webstats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(referer_with_xhr.status(), StatusCode::OK);

        // 5. GET / uses SHA-256 script CSP hash (no `script-src 'unsafe-inline'`) and supports gzip + ETag
        let dash_gz = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "localhost:8080")
                    .header(header::ACCEPT_ENCODING, "gzip, deflate")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dash_gz.status(), StatusCode::OK);
        let csp = dash_gz
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("script-src 'sha256-"), "unexpected CSP: {csp}");
        assert!(!csp.contains("script-src 'unsafe-inline'"));
        assert_eq!(
            dash_gz
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let dash_etag = dash_gz
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let gz_bytes = to_bytes(dash_gz.into_body(), usize::MAX).await.unwrap();
        let mut decoded_html = String::new();
        GzDecoder::new(&gz_bytes[..])
            .read_to_string(&mut decoded_html)
            .unwrap();
        assert!(decoded_html.contains("<title>webstats"));

        let dash_304 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::IF_NONE_MATCH, &dash_etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dash_304.status(), StatusCode::NOT_MODIFIED);

        // 6. Unknown `?vhost=` is rejected with 400 Bad Request instead of polluting cache
        let bad_vhost = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?vhost=nonexistent.invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_vhost.status(), StatusCode::BAD_REQUEST);

        // 7. GET /api/stats returns gzip + ETag, and If-None-Match returns 304 Not Modified
        let stats_gz = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=24h&exclude_noise=true")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stats_gz.status(), StatusCode::OK);
        assert_eq!(
            stats_gz
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let stats_etag = stats_gz
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let stats_gz_bytes = to_bytes(stats_gz.into_body(), usize::MAX).await.unwrap();
        let mut decoded_json = Vec::new();
        GzDecoder::new(&stats_gz_bytes[..])
            .read_to_end(&mut decoded_json)
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&decoded_json).unwrap();
        assert_eq!(parsed["summary"]["total_requests"], 3);

        let stats_304 = app
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=24h&exclude_noise=true")
                    .header(header::IF_NONE_MATCH, &stats_etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stats_304.status(), StatusCode::NOT_MODIFIED);

        // 8. ScanChangeSignature invalidates on content-only SHA256SUMS status or extra_webroot changes
        let make_sig = |sha_status: &'static str, actual_hash: &str| {
            let extra = std::collections::HashMap::from([(
                "/srv/www/extra".to_string(),
                crate::webroot::WebRootAudit {
                    web_root: "/srv/www/extra".to_string(),
                    downloads: vec![crate::webroot::DownloadDiskArtifact {
                        web_path: "/dl/app.tar.gz".to_string(),
                        file_name: "app.tar.gz".to_string(),
                        size_bytes: 1024,
                        sha256_status: sha_status,
                        expected_sha256: Some("aaa".to_string()),
                        actual_sha256: Some(actual_hash.to_string()),
                    }],
                    ..crate::webroot::WebRootAudit::default()
                },
            )]);
            let empty_scan = crate::scanner::ScanOutput {
                chunks: Vec::new(),
                files: Vec::new(),
                total_entries: 0,
                errors: Vec::new(),
                scanned_at: chrono::Utc::now(),
                scan_duration_ms: 0,
            };
            let snap = Snapshot::from_system_scan_with_geoip(
                String::new(),
                empty_scan,
                Vec::new(),
                None,
                None,
                extra,
                None,
            );
            ScanChangeSignature::from_snapshot(&snap)
        };
        assert_ne!(make_sig("mismatch", "bbb"), make_sig("verified", "aaa"));

        // In-place Redirect target edit, Redirect->Alias kind change, and security header edits
        // (with identical vhost & rule counts) must all change httpd fingerprint.
        // Use a dedicated subdirectory because `httpd_dir` was removed in step 3b.
        let fp_httpd_dir = dir.path().join("httpd_fp");
        fs::create_dir_all(fp_httpd_dir.join("conf")).unwrap();
        let httpd_conf_path = fp_httpd_dir.join("conf/httpd.conf");
        let base_conf = r#"
<VirtualHost *:443>
    ServerName example.org
    SSLEngine on
</VirtualHost>
"#;
        fs::write(
            &httpd_conf_path,
            format!("{base_conf}\nRedirect 301 /old https://example.org/dest-a\n"),
        )
        .unwrap();
        let h_a = crate::httpd::HttpdConfig::load(&fp_httpd_dir).unwrap();
        fs::write(
            &httpd_conf_path,
            format!("{base_conf}\nRedirect 301 /old https://example.org/dest-b\n"),
        )
        .unwrap();
        let h_b = crate::httpd::HttpdConfig::load(&fp_httpd_dir).unwrap();
        assert_eq!(h_a.rules.len(), h_b.rules.len());
        assert_ne!(fingerprint_httpd(&h_a), fingerprint_httpd(&h_b));

        fs::write(
            &httpd_conf_path,
            format!("{base_conf}\nRedirect /old /dest\n"),
        )
        .unwrap();
        let h_redirect = crate::httpd::HttpdConfig::load(&fp_httpd_dir).unwrap();
        fs::write(&httpd_conf_path, format!("{base_conf}\nAlias /old /dest\n")).unwrap();
        let h_alias = crate::httpd::HttpdConfig::load(&fp_httpd_dir).unwrap();
        assert_eq!(h_redirect.rules.len(), h_alias.rules.len());
        assert_ne!(fingerprint_httpd(&h_redirect), fingerprint_httpd(&h_alias));

        fs::write(&httpd_conf_path, base_conf).unwrap();
        let h_plain = crate::httpd::HttpdConfig::load(&fp_httpd_dir).unwrap();
        fs::write(
            &httpd_conf_path,
            r#"
<VirtualHost *:443>
    ServerName example.org
    SSLEngine on
    Header always set X-Frame-Options "DENY"
</VirtualHost>
"#,
        )
        .unwrap();
        let h_sec = crate::httpd::HttpdConfig::load(&fp_httpd_dir).unwrap();
        assert_eq!(h_plain.vhosts.len(), h_sec.vhosts.len());
        assert_ne!(fingerprint_httpd(&h_plain), fingerprint_httpd(&h_sec));
    }

    #[tokio::test]
    async fn health_tracks_retained_vs_scanned_and_stats_streams_raw_noise_on_demand() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path();

        let mut raw_log = String::new();
        raw_log.push_str(
            r#"example.org:443 203.0.113.10 - - [15/Dec/2026:12:00:00 +0000] "GET / HTTP/2.0" 200 1024 "-" "Mozilla/5.0 Firefox/132.0""#,
        );
        raw_log.push('\n');
        for i in 0..25 {
            raw_log.push_str(&format!(
                r#"example.org:443 198.51.100.88 - - [15/Dec/2026:12:01:{:02} +0000] "GET /.env.{} HTTP/1.1" 404 196 "-" "curl/8.4.0""#,
                i, i
            ));
            raw_log.push('\n');
        }
        fs::write(log_dir.join("access_log"), raw_log).unwrap();

        let mut sinkhole_log = String::new();
        for i in 0..15 {
            sinkhole_log.push_str(&format!(
                r#"198.51.100.88 - - [15/Dec/2026:12:02:{:02} +0000] "GET / HTTP/1.1" 403 196 "-" "curl/8.4.0""#,
                i
            ));
            sinkhole_log.push('\n');
        }
        fs::write(log_dir.join("blocked_ip_access_log"), sinkhole_log).unwrap();

        let state = test_state(log_dir);
        state.refresh_logs().await.expect("initial scan");
        let app = build_router(state);

        // /api/health reports resident entries_loaded (1) << entries_scanned (41)
        let health_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_res.status(), StatusCode::OK);
        let health_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(health_res.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(health_json["entries_loaded"], 1);
        assert_eq!(health_json["entries_scanned"], 41);

        // Default filtered view (exclude_noise=true): 1 clean request + 40 hidden noise
        let clean_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=all&exclude_noise=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clean_res.status(), StatusCode::OK);
        let clean_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(clean_res.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(clean_json["summary"]["total_requests"], 1);
        assert_eq!(clean_json["summary"]["scanner_noise_requests"], 40);

        // Unfiltered view (exclude_noise=false): streams all 41 events on demand + caches ETag
        let raw_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=all&exclude_noise=false")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(raw_res.status(), StatusCode::OK);
        let raw_etag = raw_res
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let raw_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(raw_res.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(raw_json["summary"]["total_requests"], 41);
        assert_eq!(raw_json["summary"]["scanner_noise_requests"], 40);

        let raw_304 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=all&exclude_noise=false")
                    .header(header::IF_NONE_MATCH, &raw_etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(raw_304.status(), StatusCode::NOT_MODIFIED);

        // /api/ip recovers all 40 discarded noise + sinkhole hits from disk on demand
        let ip_res = app
            .oneshot(
                Request::builder()
                    .uri("/api/ip?ip=198.51.100.88&range=all")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ip_res.status(), StatusCode::OK);
        let ip_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(ip_res.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(ip_json["total_requests"], 40);
        assert_eq!(ip_json["sinkhole_hits"], 15);
        assert_eq!(ip_json["noise_hits"], 40);

        // Mid-logrotate fallback: if an active log is rotated before the next rescan,
        // `exclude_noise=false` synthesizes totals from RAM, omits ETag, sets `no-store`,
        // and refuses to poison `report_cache`.
        let state2 = test_state(log_dir);
        state2.refresh_logs().await.expect("second scan");
        fs::remove_file(log_dir.join("access_log")).unwrap();
        let app2 = build_router(state2.clone());
        let rotated_res = app2
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=all&exclude_noise=false")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rotated_res.status(), StatusCode::OK);
        assert!(rotated_res.headers().get(header::ETAG).is_none());
        assert_eq!(
            rotated_res
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let rotated_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(rotated_res.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(rotated_json["summary"]["total_requests"], 41);
        assert!(state2.report_cache.lock().await.is_empty());
    }

    #[tokio::test]
    async fn github_config_endpoint_enforces_csrf_persists_config_and_respects_cli_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let web_root = dir.path().join("www");
        let cfg_path = dir.path().join("config");
        fs::create_dir_all(&log_dir).unwrap();
        fs::create_dir_all(&web_root).unwrap();
        fs::write(
            log_dir.join("access_log"),
            r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1024 "-" "Mozilla/5.0""#,
        )
        .unwrap();
        fs::write(
            web_root.join("index.html"),
            r#"<html><body><a href="https://github.com/ExampleOrg/DemoApp/releases/download/v1.0.0/demo.tar.gz">Download</a></body></html>"#,
        )
        .unwrap();
        fs::write(&cfg_path, "# custom config\nbind = 127.0.0.1:8080\n").unwrap();

        let cfg = Config {
            log_dir: Some(log_dir),
            httpd_dir: dir.path().join("no_httpd"),
            web_root: Some(web_root),
            state_file: dir.path().join("ignored_paths"),
            config_file: cfg_path.clone(),
            ..Config::default()
        };
        let state = AppState::new(Arc::new(cfg));
        state.refresh_logs().await.expect("initial scan");
        let app = build_router(state.clone());

        // Default: disabled, with `exampleorg/demoapp` discovered from DocumentRoot
        let initial_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/stats?range=all")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let initial_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(initial_res.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(initial_json["github_releases"]["enabled"], false);
        assert_eq!(
            initial_json["github_releases"]["discovered_repos"][0],
            "exampleorg/demoapp"
        );

        // Browser POST without X-Requested-With must be rejected (403)
        let csrf_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/github/config")
                    .header(header::HOST, "localhost:8080")
                    .header(header::ORIGIN, "http://localhost:8080")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"enabled":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csrf_res.status(), StatusCode::FORBIDDEN);

        // Opt-out write persists `github_stats = false` to config file cleanly (zero network calls)
        let opt_out_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/github/config")
                    .header(header::HOST, "localhost:8080")
                    .header(header::ORIGIN, "http://localhost:8080")
                    .header("x-requested-with", "webstats")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"enabled":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(opt_out_res.status(), StatusCode::OK);
        let saved_cfg = fs::read_to_string(&cfg_path).unwrap();
        assert!(saved_cfg.contains("# custom config"));
        assert!(saved_cfg.contains("github_stats = false"));

        // CLI-locked override returns 409 Conflict
        let locked_cfg = Config {
            config_file: cfg_path,
            github_stats_override_source: Some("cli"),
            ..(*state.config).clone()
        };
        let locked_app = build_router(AppState::new(Arc::new(locked_cfg)));
        let locked_res = locked_app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/github/config")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"enabled":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked_res.status(), StatusCode::CONFLICT);
    }
}
