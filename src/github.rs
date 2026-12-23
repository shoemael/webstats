use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::config::{DEFAULT_STATE_FILE_PATH, is_valid_github_owner, is_valid_github_repo_name};
use crate::httpd::{HttpdConfig, RuleResolution};
use crate::webroot::{DiscoveredGitHubAssetLink, DiscoveredGitHubRepo, WebRootAudit};

/// Background GitHub Releases API polling interval (1 hour).
pub const GITHUB_POLL_INTERVAL_SECS: u64 = 3600;

/// Cooldown on manual UI sync triggers (`60s`).
pub const GITHUB_MANUAL_SYNC_COOLDOWN_SECS: u64 = 60;

/// Upper bound on monitored GitHub repositories per instance.
const MAX_MONITORED_REPOS: usize = 32;

/// Maximum GitHub API JSON response body size (`4 MiB`).
const MAX_GITHUB_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum rolling hourly download samples retained per repository (`35 days * 24h`).
const MAX_HOURLY_SAMPLES: usize = 35 * 24;

/// Minimum spacing (`30m`) between appended history samples unless total downloads changed.
const MIN_SAMPLE_SPACING_SECS: i64 = 1800;

/// Maximum age (`36 days`) of retained history samples.
const MAX_HISTORY_AGE_SECS: i64 = 36 * 86_400;

static GITHUB_HTTP_AGENT: LazyLock<Agent> = LazyLock::new(|| {
    let crypto = Arc::new(rustls_rustcrypto::provider());
    Agent::config_builder()
        .https_only(true)
        .http_status_as_error(false)
        .max_redirects(2)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(20)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .root_certs(RootCerts::WebPki)
                .unversioned_rustls_crypto_provider(crypto)
                .build(),
        )
        .build()
        .new_agent()
});

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedGitHubCache {
    #[serde(default = "default_cache_version")]
    pub version: u32,
    pub last_polled_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub repos: BTreeMap<String, CachedRepoReleases>,
}

fn default_cache_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CachedRepoReleases {
    pub repo: String,
    pub etag: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub last_checked_at: Option<DateTime<Utc>>,
    /// `"ok"`, `"not_found"`, `"rate_limited"`, or `"error"`
    pub status: String,
    pub error_message: Option<String>,
    #[serde(default)]
    pub releases: Vec<CachedGitHubRelease>,
    #[serde(default)]
    pub history: Vec<RepoDownloadSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedGitHubRelease {
    pub tag_name: String,
    pub name: Option<String>,
    pub published_at: Option<String>,
    pub prerelease: bool,
    pub draft: bool,
    pub assets: Vec<CachedGitHubAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedGitHubAsset {
    pub name: String,
    pub size_bytes: u64,
    pub download_count: u64,
    pub updated_at: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoDownloadSample {
    pub ts_epoch: i64,
    pub total_binary_downloads: u64,
    #[serde(default)]
    pub asset_downloads: BTreeMap<String, u64>,
}

/// JSON deserialization shapes for `GET https://api.github.com/repos/{owner}/{repo}/releases`.
#[derive(Debug, Deserialize)]
struct RawGitHubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<RawGitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct RawGitHubAsset {
    name: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    download_count: u64,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

/// Dashboard report section for GitHub Releases download tracking.
#[derive(Debug, Clone, Serialize)]
pub struct GitHubReleasesReport {
    pub enabled: bool,
    pub config_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_by_override: Option<&'static str>,
    pub poll_interval_secs: u64,
    pub syncing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_polled_at: Option<String>,
    pub discovered_repos: Vec<String>,
    pub configured_repos: Vec<String>,
    pub total_binary_downloads: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period_delta_downloads: Option<u64>,
    pub partial_period_history: bool,
    pub broken_release_links: usize,
    pub repos: Vec<GitHubRepoReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitHubRepoReport {
    pub repo: String,
    pub html_url: String,
    /// `"ok"`, `"pending"`, `"not_found"`, `"rate_limited"`, or `"error"`
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_published_at: Option<String>,
    pub linked_tags: Vec<String>,
    pub newer_release_available: bool,
    pub release_count: usize,
    pub total_binary_downloads: u64,
    pub shown_release_downloads: u64,
    pub prior_releases_downloads: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period_delta_downloads: Option<u64>,
    pub partial_period_history: bool,
    pub assets: Vec<GitHubAssetReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitHubAssetReport {
    pub tag: String,
    pub name: String,
    pub size_bytes: u64,
    pub download_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period_delta: Option<u64>,
    pub is_checksum: bool,
    pub linked_on_site: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_page: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `"verified_link"`, `"live_unlinked"`, `"missing_on_github"`, or `"pending_repo"`
    pub status: &'static str,
}

pub fn resolve_github_cache_path(state_file: &Path) -> PathBuf {
    let local_fallback = Path::new(".webstats-github.json");
    if state_file == Path::new(DEFAULT_STATE_FILE_PATH) {
        let primary = PathBuf::from("/var/lib/webstats/github_releases.json");
        if fs::File::open(&primary).is_ok() {
            return primary;
        }
        if local_fallback.is_file() {
            return local_fallback.to_path_buf();
        }
        return primary;
    }
    if state_file == Path::new(".webstats-ignored") {
        return local_fallback.to_path_buf();
    }
    state_file.with_file_name("github_releases.json")
}

pub fn load_github_cache_file(path: &Path) -> PersistedGitHubCache {
    let Ok(bytes) = fs::read(path) else {
        return PersistedGitHubCache::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_github_cache_file(
    path: &Path,
    cache: &PersistedGitHubCache,
    allow_local_fallback: bool,
) -> Result<PathBuf, String> {
    match write_cache_atomic(path, cache) {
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
            let fallback = PathBuf::from(".webstats-github.json");
            write_cache_atomic(&fallback, cache).map_err(|e| {
                format!(
                    "failed to persist GitHub cache to '{}' ({}) or fallback '{}': {}",
                    path.display(),
                    err,
                    fallback.display(),
                    e
                )
            })?;
            Ok(fallback)
        }
        Err(err) => Err(format!(
            "failed to persist GitHub cache to '{}': {}",
            path.display(),
            err
        )),
    }
}

fn write_cache_atomic(path: &Path, cache: &PersistedGitHubCache) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_vec_pretty(cache)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("github_releases.json");
    let tmp_path = path.with_file_name(format!(".{}.{}.tmp", base_name, std::process::id()));
    {
        let mut file = fs::File::create(&tmp_path)?;
        if let Err(err) = file.write_all(&body).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }
    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(rename_err);
    }
    Ok(())
}

pub fn is_checksum_or_signature_asset(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("sha256sum")
        || lower.contains("sha512sum")
        || lower.contains("checksum")
        || lower.ends_with(".sha256")
        || lower.ends_with(".sha512")
        || lower.ends_with(".asc")
        || lower.ends_with(".sig")
        || lower.ends_with(".minisig")
        || lower.ends_with(".sbom.json")
        || lower.ends_with(".spdx.json")
}

fn parse_sha256_digest(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    let hex = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

pub fn collect_all_target_repos(
    primary_webroot: Option<&WebRootAudit>,
    extra_webroots: &HashMap<String, WebRootAudit>,
    configured_repos: &[String],
) -> Vec<String> {
    let mut set = BTreeSet::new();
    for r in configured_repos {
        set.insert(r.clone());
    }
    if let Some(wr) = primary_webroot {
        for gr in &wr.github_repos {
            set.insert(gr.repo.clone());
        }
    }
    for wr in extra_webroots.values() {
        for gr in &wr.github_repos {
            set.insert(gr.repo.clone());
        }
    }
    set.into_iter().take(MAX_MONITORED_REPOS).collect()
}

/// Returns whether cached data for `target_repos` needs an hourly poll right now.
pub fn cache_needs_poll(
    cache: &PersistedGitHubCache,
    target_repos: &[String],
    now: DateTime<Utc>,
) -> bool {
    if target_repos.is_empty() {
        return false;
    }
    for repo in target_repos {
        let Some(entry) = cache.repos.get(repo) else {
            return true;
        };
        let Some(last_checked) = entry.last_checked_at else {
            return true;
        };
        let age = (now - last_checked).num_seconds();
        if age >= GITHUB_POLL_INTERVAL_SECS as i64 {
            return true;
        }
    }
    false
}

/// Polls `https://api.github.com/repos/{owner}/{repo}/releases?per_page=30` synchronously
/// (designed to run inside `tokio::task::spawn_blocking`) for each target repository, using
/// `If-None-Match` (`ETag`) conditional requests and updating rolling hourly download snapshots.
pub fn poll_github_repositories(
    existing: &PersistedGitHubCache,
    target_repos: &[String],
    force_all: bool,
) -> PersistedGitHubCache {
    let now = Utc::now();
    let mut next_cache = existing.clone();
    let mut any_polled = false;

    let optional_token = std::env::var("WEBSTATS_GITHUB_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    for repo_slug in target_repos.iter().take(MAX_MONITORED_REPOS) {
        let Some((owner, repo_name)) = repo_slug.split_once('/') else {
            continue;
        };
        if !is_valid_github_owner(owner) || !is_valid_github_repo_name(repo_name) {
            continue;
        }

        let prev = next_cache.repos.get(repo_slug).cloned();
        if !force_all
            && let Some(ref p) = prev
            && let Some(last_checked) = p.last_checked_at
            && (now - last_checked).num_seconds() < GITHUB_POLL_INTERVAL_SECS as i64
        {
            continue;
        }

        any_polled = true;
        let updated_entry = fetch_single_repo(
            &GITHUB_HTTP_AGENT,
            owner,
            repo_name,
            repo_slug,
            prev,
            optional_token.as_deref(),
            now,
        );
        next_cache.repos.insert(repo_slug.clone(), updated_entry);
    }

    if any_polled {
        next_cache.last_polled_at = Some(now);
    }
    next_cache
}

fn fetch_single_repo(
    agent: &Agent,
    owner: &str,
    repo_name: &str,
    repo_slug: &str,
    prev: Option<CachedRepoReleases>,
    bearer_token: Option<&str>,
    now: DateTime<Utc>,
) -> CachedRepoReleases {
    let url = format!(
        "https://api.github.com/repos/{}/{}/releases?per_page=30",
        owner, repo_name
    );
    let ua = format!("webstats/{}", env!("CARGO_PKG_VERSION"));

    let mut req = agent
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", &ua);

    if let Some(tok) = bearer_token {
        req = req.header("Authorization", &format!("Bearer {}", tok));
    }
    if let Some(ref p) = prev
        && p.status == "ok"
        && let Some(ref etag) = p.etag
        && !etag.is_empty()
    {
        req = req.header("If-None-Match", etag);
    }

    let resp = match req.call() {
        Ok(r) => r,
        Err(err) => {
            let mut fallback = prev.unwrap_or_else(|| CachedRepoReleases {
                repo: repo_slug.to_string(),
                ..CachedRepoReleases::default()
            });
            fallback.last_checked_at = Some(now);
            if fallback.releases.is_empty() {
                fallback.status = "error".to_string();
            }
            fallback.error_message = Some(format!("HTTPS request failed: {}", err));
            return fallback;
        }
    };

    let code = resp.status().as_u16();
    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // 304 Not Modified: reuse cached releases (zero GitHub rate-limit cost) and record hourly sample
    if code == 304
        && let Some(mut cached) = prev
    {
        cached.last_checked_at = Some(now);
        cached.status = "ok".to_string();
        cached.error_message = None;
        if let Some(et) = new_etag {
            cached.etag = Some(et);
        }
        record_history_sample(&mut cached, now);
        return cached;
    }

    if code == 404 {
        let mut entry = prev.unwrap_or_else(|| CachedRepoReleases {
            repo: repo_slug.to_string(),
            ..CachedRepoReleases::default()
        });
        entry.last_checked_at = Some(now);
        entry.status = "not_found".to_string();
        entry.error_message = Some(
            "Repository or releases not publicly published on GitHub yet (HTTP 404)".to_string(),
        );
        entry.etag = None;
        return entry;
    }

    if code == 403 || code == 429 {
        let remaining = resp
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let mut entry = prev.unwrap_or_else(|| CachedRepoReleases {
            repo: repo_slug.to_string(),
            ..CachedRepoReleases::default()
        });
        entry.last_checked_at = Some(now);
        if entry.releases.is_empty() {
            entry.status = "rate_limited".to_string();
        }
        entry.error_message = Some(if remaining == "0" || code == 429 {
            "GitHub API hourly rate limit reached; retaining cached counts until reset".to_string()
        } else {
            format!("GitHub API returned HTTP {}", code)
        });
        return entry;
    }

    if code != 200 {
        let mut entry = prev.unwrap_or_else(|| CachedRepoReleases {
            repo: repo_slug.to_string(),
            ..CachedRepoReleases::default()
        });
        entry.last_checked_at = Some(now);
        if entry.releases.is_empty() {
            entry.status = "error".to_string();
        }
        entry.error_message = Some(format!("GitHub API returned HTTP {}", code));
        return entry;
    }

    let mut body_bytes = Vec::new();
    let mut reader = resp
        .into_body()
        .into_reader()
        .take(MAX_GITHUB_RESPONSE_BYTES + 1);
    if let Err(err) = reader.read_to_end(&mut body_bytes) {
        let mut entry = prev.unwrap_or_else(|| CachedRepoReleases {
            repo: repo_slug.to_string(),
            ..CachedRepoReleases::default()
        });
        entry.last_checked_at = Some(now);
        if entry.releases.is_empty() {
            entry.status = "error".to_string();
        }
        entry.error_message = Some(format!("Failed reading GitHub response: {}", err));
        return entry;
    }
    if body_bytes.len() as u64 > MAX_GITHUB_RESPONSE_BYTES {
        let mut entry = prev.unwrap_or_else(|| CachedRepoReleases {
            repo: repo_slug.to_string(),
            ..CachedRepoReleases::default()
        });
        entry.last_checked_at = Some(now);
        if entry.releases.is_empty() {
            entry.status = "error".to_string();
        }
        entry.error_message = Some("GitHub API response exceeded 4 MiB safety limit".to_string());
        return entry;
    }

    let parsed_raw: Vec<RawGitHubRelease> = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(err) => {
            let mut entry = prev.unwrap_or_else(|| CachedRepoReleases {
                repo: repo_slug.to_string(),
                ..CachedRepoReleases::default()
            });
            entry.last_checked_at = Some(now);
            if entry.releases.is_empty() {
                entry.status = "error".to_string();
            }
            entry.error_message = Some(format!("Invalid GitHub JSON payload: {}", err));
            return entry;
        }
    };

    let releases: Vec<CachedGitHubRelease> = parsed_raw
        .into_iter()
        .filter(|r| !r.draft)
        .map(|r| CachedGitHubRelease {
            tag_name: r.tag_name,
            name: r.name,
            published_at: r.published_at,
            prerelease: r.prerelease,
            draft: r.draft,
            assets: r
                .assets
                .into_iter()
                .map(|a| CachedGitHubAsset {
                    name: a.name,
                    size_bytes: a.size,
                    download_count: a.download_count,
                    updated_at: a.updated_at,
                    sha256: parse_sha256_digest(a.digest.as_deref()),
                })
                .collect(),
        })
        .collect();

    let mut history = prev.map(|p| p.history).unwrap_or_default();
    let mut entry = CachedRepoReleases {
        repo: repo_slug.to_string(),
        etag: new_etag,
        fetched_at: Some(now),
        last_checked_at: Some(now),
        status: "ok".to_string(),
        error_message: None,
        releases,
        history: std::mem::take(&mut history),
    };
    record_history_sample(&mut entry, now);
    entry
}

fn compute_repo_binary_totals(releases: &[CachedGitHubRelease]) -> (u64, BTreeMap<String, u64>) {
    let mut total_bin = 0u64;
    let mut asset_map = BTreeMap::new();
    for rel in releases {
        if rel.draft {
            continue;
        }
        for asset in &rel.assets {
            let key = format!("{}/{}", rel.tag_name, asset.name);
            asset_map.insert(key, asset.download_count);
            if !is_checksum_or_signature_asset(&asset.name) {
                total_bin = total_bin.saturating_add(asset.download_count);
            }
        }
    }
    (total_bin, asset_map)
}

pub fn record_history_sample(entry: &mut CachedRepoReleases, now: DateTime<Utc>) {
    let now_epoch = now.timestamp();
    let (total_bin, asset_map) = compute_repo_binary_totals(&entry.releases);

    let min_keep = now_epoch - MAX_HISTORY_AGE_SECS;
    entry.history.retain(|s| s.ts_epoch >= min_keep);

    if let Some(last) = entry.history.last_mut() {
        let elapsed = now_epoch - last.ts_epoch;
        if elapsed < MIN_SAMPLE_SPACING_SECS && last.total_binary_downloads == total_bin {
            return;
        }
        if elapsed < 60 {
            last.ts_epoch = now_epoch;
            last.total_binary_downloads = total_bin;
            last.asset_downloads = asset_map;
            return;
        }
    }

    entry.history.push(RepoDownloadSample {
        ts_epoch: now_epoch,
        total_binary_downloads: total_bin,
        asset_downloads: asset_map,
    });
    if entry.history.len() > MAX_HOURLY_SAMPLES {
        let excess = entry.history.len() - MAX_HOURLY_SAMPLES;
        entry.history.drain(0..excess);
    }
}

fn range_window_secs(range: &str) -> Option<i64> {
    match range {
        "24h" => Some(86_400),
        "7d" => Some(7 * 86_400),
        "30d" => Some(30 * 86_400),
        _ => None,
    }
}

/// Computes `(repo_delta, partial_history, baseline_sample)` for `24h` / `7d` / `30d`.
fn lookup_history_baseline(
    history: &[RepoDownloadSample],
    current_total: u64,
    window_secs: i64,
    now_epoch: i64,
) -> Option<(u64, bool, &RepoDownloadSample)> {
    if history.is_empty() {
        return None;
    }
    let cutoff = now_epoch - window_secs;
    // Prefer the most recent sample at or before `cutoff`; if polling history started more
    // recently than `cutoff`, use the oldest recorded sample and mark `partial_history = true`.
    if let Some(at_or_before) = history.iter().rev().find(|s| s.ts_epoch <= cutoff) {
        let delta = current_total.saturating_sub(at_or_before.total_binary_downloads);
        return Some((delta, false, at_or_before));
    }
    let oldest = &history[0];
    let delta = current_total.saturating_sub(oldest.total_binary_downloads);
    Some((delta, true, oldest))
}

/// Checks whether a `DocumentRoot` HTML page (`web_path`, e.g. `"/gameshim.html"` or `"/index.html"`)
/// is actually served by `vhost` (rather than redirected to a different host or shadowed by a
/// `^/$ -> /other.html [PT]` VirtualHost landing-page rewrite).
fn is_page_served_by_vhost(web_path: &str, vhost: &str, httpd: Option<&HttpdConfig>) -> bool {
    let Some(h) = httpd else {
        return true;
    };
    if let Some(RuleResolution::Redirect { target, .. }) = h.resolve_url_rule(Some(vhost), web_path)
    {
        // On a shared DocumentRoot, `/index.html` commonly canonicalizes `301 -> https://<vhost>/`.
        // Follow `/` on the same vhost to check whether `/` resolves to `/index.html` or a
        // different `[PT]` landing page (e.g. `spyvault.app` rewrites `/` -> `/spyvault.html`).
        if web_path == "/index.html" {
            let trimmed = target.trim();
            let lower = trimmed.to_ascii_lowercase();
            let same_vhost_root = trimmed == "/"
                || lower == format!("https://{}/", vhost)
                || lower == format!("http://{}/", vhost);
            if same_vhost_root {
                if let Some(RuleResolution::Passthrough { internal_path, .. }) =
                    h.resolve_url_rule(Some(vhost), "/")
                {
                    return internal_path == "/index.html";
                }
                return true;
            }
        }
        return false;
    }
    if web_path == "/index.html"
        && let Some(RuleResolution::Passthrough { internal_path, .. }) =
            h.resolve_url_rule(Some(vhost), "/")
    {
        return internal_path == "/index.html";
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub fn build_github_releases_report(
    enabled: bool,
    config_file: &Path,
    locked_by_override: Option<&'static str>,
    syncing: bool,
    configured_repos: &[String],
    active_webroot: Option<&WebRootAudit>,
    extra_webroots: &HashMap<String, WebRootAudit>,
    vhost_filter: Option<&str>,
    httpd: Option<&HttpdConfig>,
    cache: &PersistedGitHubCache,
    range: &str,
) -> GitHubReleasesReport {
    // Collect discovered repositories in scope for the selected VirtualHost (or all roots when unfiltered)
    let mut discovered_by_slug: BTreeMap<String, DiscoveredGitHubRepo> = BTreeMap::new();

    let merge_discovered = |map: &mut BTreeMap<String, DiscoveredGitHubRepo>,
                            wr: &WebRootAudit,
                            vh_opt: Option<&str>| {
        for gr in &wr.github_repos {
            if let Some(vh) = vh_opt
                && !gr.source_pages.is_empty()
                && !gr
                    .source_pages
                    .iter()
                    .any(|p| is_page_served_by_vhost(p, vh, httpd))
            {
                continue;
            }
            let entry = map
                .entry(gr.repo.clone())
                .or_insert_with(|| DiscoveredGitHubRepo {
                    repo: gr.repo.clone(),
                    linked_tags: Vec::new(),
                    linked_assets: Vec::new(),
                    source_pages: Vec::new(),
                });
            for t in &gr.linked_tags {
                if !entry.linked_tags.contains(t) {
                    entry.linked_tags.push(t.clone());
                }
            }
            for a in &gr.linked_assets {
                if let Some(vh) = vh_opt
                    && !is_page_served_by_vhost(&a.source_page, vh, httpd)
                {
                    continue;
                }
                if !entry.linked_assets.contains(a) {
                    entry.linked_assets.push(a.clone());
                }
            }
            for p in &gr.source_pages {
                if let Some(vh) = vh_opt
                    && !is_page_served_by_vhost(p, vh, httpd)
                {
                    continue;
                }
                if !entry.source_pages.contains(p) {
                    entry.source_pages.push(p.clone());
                }
            }
        }
    };

    if let Some(wr) = active_webroot {
        merge_discovered(&mut discovered_by_slug, wr, vhost_filter);
    }
    if vhost_filter.is_none() {
        for wr in extra_webroots.values() {
            merge_discovered(&mut discovered_by_slug, wr, None);
        }
    }

    let discovered_repos: Vec<String> = discovered_by_slug.keys().cloned().collect();
    let mut all_slugs: BTreeSet<String> = discovered_repos.iter().cloned().collect();
    if vhost_filter.is_none() || discovered_repos.is_empty() {
        for r in configured_repos {
            all_slugs.insert(r.clone());
        }
    }

    let mut repos_out = Vec::new();
    let mut grand_total_downloads = 0u64;
    let mut grand_delta: Option<u64> = None;
    let mut any_partial_history = false;
    let mut broken_release_links = 0usize;
    let window_opt = range_window_secs(range);
    let now_epoch = Utc::now().timestamp();

    if enabled {
        for slug in all_slugs.into_iter().take(MAX_MONITORED_REPOS) {
            let disc = discovered_by_slug.get(&slug);
            let linked_tags = disc.map(|d| d.linked_tags.clone()).unwrap_or_default();
            let linked_assets: Vec<DiscoveredGitHubAssetLink> =
                disc.map(|d| d.linked_assets.clone()).unwrap_or_default();
            let html_url = format!("https://github.com/{}/releases", slug);

            let Some(cached) = cache.repos.get(&slug) else {
                let pending_assets = linked_assets
                    .iter()
                    .map(|la| GitHubAssetReport {
                        tag: la.tag.clone(),
                        name: la.asset_name.clone(),
                        size_bytes: 0,
                        download_count: 0,
                        period_delta: None,
                        is_checksum: is_checksum_or_signature_asset(&la.asset_name),
                        linked_on_site: true,
                        source_page: Some(la.source_page.clone()),
                        sha256: None,
                        status: "pending_repo",
                    })
                    .collect();
                repos_out.push(GitHubRepoReport {
                    repo: slug,
                    html_url,
                    status: "pending",
                    error_message: None,
                    last_checked_at: None,
                    latest_tag: None,
                    latest_published_at: None,
                    linked_tags,
                    newer_release_available: false,
                    release_count: 0,
                    total_binary_downloads: 0,
                    shown_release_downloads: 0,
                    prior_releases_downloads: 0,
                    period_delta_downloads: None,
                    partial_period_history: false,
                    assets: pending_assets,
                });
                continue;
            };

            let status_static: &'static str = match cached.status.as_str() {
                "ok" => "ok",
                "not_found" => "not_found",
                "rate_limited" => "rate_limited",
                "error" => "error",
                _ => "pending",
            };

            let latest_stable = cached
                .releases
                .iter()
                .find(|r| !r.draft && !r.prerelease)
                .or_else(|| cached.releases.iter().find(|r| !r.draft));
            let latest_tag = latest_stable.map(|r| r.tag_name.clone());
            let latest_published_at = latest_stable.and_then(|r| r.published_at.clone());

            let newer_release_available = if let Some(ref lt) = latest_tag {
                !linked_tags.is_empty() && !linked_tags.iter().any(|t| t == lt)
            } else {
                false
            };

            let (repo_total_bin, _) = compute_repo_binary_totals(&cached.releases);
            grand_total_downloads = grand_total_downloads.saturating_add(repo_total_bin);

            let baseline_info = window_opt.and_then(|win| {
                lookup_history_baseline(&cached.history, repo_total_bin, win, now_epoch)
            });
            let repo_delta = baseline_info.as_ref().map(|(d, _, _)| *d);
            let repo_partial = baseline_info.as_ref().is_some_and(|(_, p, _)| *p);
            if let Some(d) = repo_delta {
                grand_delta = Some(grand_delta.unwrap_or(0).saturating_add(d));
                if repo_partial {
                    any_partial_history = true;
                }
            }

            // Determine which release tags to show asset rows for:
            // all site-linked tags plus the latest GitHub tag (so newly cut releases appear too).
            let mut tags_to_show: Vec<String> = linked_tags.clone();
            if let Some(ref lt) = latest_tag
                && !tags_to_show.contains(lt)
            {
                tags_to_show.insert(0, lt.clone());
            }

            let linked_lookup: HashMap<(&str, &str), &str> = linked_assets
                .iter()
                .map(|la| {
                    (
                        (la.tag.as_str(), la.asset_name.as_str()),
                        la.source_page.as_str(),
                    )
                })
                .collect();

            let mut matched_site_links: HashSet<(&str, &str)> = HashSet::new();
            let mut asset_rows: Vec<GitHubAssetReport> = Vec::new();
            let mut shown_bin_downloads = 0u64;

            for rel in &cached.releases {
                if !tags_to_show.is_empty() && !tags_to_show.iter().any(|t| t == &rel.tag_name) {
                    continue;
                }
                for a in &rel.assets {
                    let is_chk = is_checksum_or_signature_asset(&a.name);
                    if !is_chk {
                        shown_bin_downloads = shown_bin_downloads.saturating_add(a.download_count);
                    }
                    let src_page = linked_lookup
                        .get(&(rel.tag_name.as_str(), a.name.as_str()))
                        .copied();
                    if src_page.is_some() {
                        matched_site_links.insert((rel.tag_name.as_str(), a.name.as_str()));
                    }
                    let asset_key = format!("{}/{}", rel.tag_name, a.name);
                    let asset_delta = baseline_info.as_ref().map(|(_, _, base_sample)| {
                        let prev_cnt = base_sample
                            .asset_downloads
                            .get(&asset_key)
                            .copied()
                            .unwrap_or(0);
                        a.download_count.saturating_sub(prev_cnt)
                    });
                    asset_rows.push(GitHubAssetReport {
                        tag: rel.tag_name.clone(),
                        name: a.name.clone(),
                        size_bytes: a.size_bytes,
                        download_count: a.download_count,
                        period_delta: asset_delta,
                        is_checksum: is_chk,
                        linked_on_site: src_page.is_some(),
                        source_page: src_page.map(str::to_string),
                        sha256: a.sha256.clone(),
                        status: if src_page.is_some() {
                            "verified_link"
                        } else {
                            "live_unlinked"
                        },
                    });
                }
            }

            // Surface any `/releases/download/<tag>/<asset>` linked in HTML that is missing on a
            // live published GitHub repository (`status == "ok"`), or mark as pending when `404`.
            for la in &linked_assets {
                if !matched_site_links.contains(&(la.tag.as_str(), la.asset_name.as_str())) {
                    let row_status = if status_static == "ok" {
                        broken_release_links += 1;
                        "missing_on_github"
                    } else {
                        "pending_repo"
                    };
                    asset_rows.push(GitHubAssetReport {
                        tag: la.tag.clone(),
                        name: la.asset_name.clone(),
                        size_bytes: 0,
                        download_count: 0,
                        period_delta: None,
                        is_checksum: is_checksum_or_signature_asset(&la.asset_name),
                        linked_on_site: true,
                        source_page: Some(la.source_page.clone()),
                        sha256: None,
                        status: row_status,
                    });
                }
            }

            let prior_releases_downloads = repo_total_bin.saturating_sub(shown_bin_downloads);

            repos_out.push(GitHubRepoReport {
                repo: slug,
                html_url,
                status: status_static,
                error_message: cached.error_message.clone(),
                last_checked_at: cached.last_checked_at.map(|t| t.to_rfc3339()),
                latest_tag,
                latest_published_at,
                linked_tags,
                newer_release_available,
                release_count: cached.releases.len(),
                total_binary_downloads: repo_total_bin,
                shown_release_downloads: shown_bin_downloads,
                prior_releases_downloads,
                period_delta_downloads: repo_delta,
                partial_period_history: repo_partial,
                assets: asset_rows,
            });
        }
    }

    GitHubReleasesReport {
        enabled,
        config_file: config_file.to_string_lossy().into_owned(),
        locked_by_override,
        poll_interval_secs: GITHUB_POLL_INTERVAL_SECS,
        syncing: enabled && syncing,
        last_polled_at: if enabled {
            cache.last_polled_at.map(|t| t.to_rfc3339())
        } else {
            None
        },
        discovered_repos,
        configured_repos: configured_repos.to_vec(),
        total_binary_downloads: grand_total_downloads,
        period_delta_downloads: grand_delta,
        partial_period_history: any_partial_history,
        broken_release_links,
        repos: repos_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn checksum_filter_and_period_deltas_and_missing_link_detection_work() {
        assert!(is_checksum_or_signature_asset("SHA256SUMS.txt"));
        assert!(is_checksum_or_signature_asset("app.tar.gz.asc"));
        assert!(!is_checksum_or_signature_asset(
            "webstats-0.7.2-1.x86_64.rpm"
        ));
        assert!(!is_checksum_or_signature_asset(
            "GameShim-Setup-0.6.0-x64.exe"
        ));

        let now = Utc::now();
        let mut entry = CachedRepoReleases {
            repo: "shoemael/gameshim".to_string(),
            etag: Some("\"etag1\"".to_string()),
            fetched_at: Some(now),
            last_checked_at: Some(now),
            status: "ok".to_string(),
            error_message: None,
            releases: vec![
                CachedGitHubRelease {
                    tag_name: "v0.6.0".to_string(),
                    name: Some("v0.6.0".to_string()),
                    published_at: Some("2026-12-15T12:00:00Z".to_string()),
                    prerelease: false,
                    draft: false,
                    assets: vec![
                        CachedGitHubAsset {
                            name: "GameShim-Setup-0.6.0-x64.exe".to_string(),
                            size_bytes: 4_600_000,
                            download_count: 100,
                            updated_at: None,
                            sha256: Some("a".repeat(64)),
                        },
                        CachedGitHubAsset {
                            name: "SHA256SUMS.txt".to_string(),
                            size_bytes: 256,
                            download_count: 40,
                            updated_at: None,
                            sha256: None,
                        },
                    ],
                },
                CachedGitHubRelease {
                    tag_name: "v0.5.0".to_string(),
                    name: Some("v0.5.0".to_string()),
                    published_at: Some("2026-11-20T12:00:00Z".to_string()),
                    prerelease: false,
                    draft: false,
                    assets: vec![CachedGitHubAsset {
                        name: "GameShim-Setup-0.5.0-x64.exe".to_string(),
                        size_bytes: 4_500_000,
                        download_count: 50,
                        updated_at: None,
                        sha256: None,
                    }],
                },
            ],
            history: Vec::new(),
        };

        // Seed a baseline sample 25 hours ago with 120 binary downloads (80 on v0.6.0 + 40 on v0.5.0)
        entry.history.push(RepoDownloadSample {
            ts_epoch: (now - ChronoDuration::hours(25)).timestamp(),
            total_binary_downloads: 120,
            asset_downloads: BTreeMap::from([
                ("v0.6.0/GameShim-Setup-0.6.0-x64.exe".to_string(), 80),
                ("v0.5.0/GameShim-Setup-0.5.0-x64.exe".to_string(), 40),
            ]),
        });
        record_history_sample(&mut entry, now);

        let mut cache = PersistedGitHubCache {
            version: 1,
            last_polled_at: Some(now),
            repos: BTreeMap::new(),
        };
        cache.repos.insert("shoemael/gameshim".to_string(), entry);

        let mut wr = WebRootAudit {
            web_root: "/var/www/html".to_string(),
            ..WebRootAudit::default()
        };
        wr.github_repos.push(DiscoveredGitHubRepo {
            repo: "shoemael/gameshim".to_string(),
            linked_tags: vec!["v0.6.0".to_string()],
            linked_assets: vec![
                DiscoveredGitHubAssetLink {
                    tag: "v0.6.0".to_string(),
                    asset_name: "GameShim-Setup-0.6.0-x64.exe".to_string(),
                    source_page: "/gameshim.html".to_string(),
                },
                DiscoveredGitHubAssetLink {
                    tag: "v0.6.0".to_string(),
                    asset_name: "Missing-Portable.zip".to_string(),
                    source_page: "/gameshim.html".to_string(),
                },
            ],
            source_pages: vec!["/gameshim.html".to_string()],
        });

        let rep = build_github_releases_report(
            true,
            Path::new("/etc/webstats/config"),
            None,
            false,
            &[],
            Some(&wr),
            &HashMap::new(),
            None,
            None,
            &cache,
            "24h",
        );

        assert!(rep.enabled);
        // Binary downloads = 100 (v0.6.0 Setup) + 50 (v0.5.0 Setup) = 150 (SHA256SUMS.txt excluded!)
        assert_eq!(rep.total_binary_downloads, 150);
        assert_eq!(rep.period_delta_downloads, Some(30)); // 150 - 120
        assert!(!rep.partial_period_history);
        assert_eq!(rep.broken_release_links, 1); // Missing-Portable.zip
        let r0 = &rep.repos[0];
        assert_eq!(r0.shown_release_downloads, 100);
        assert_eq!(r0.prior_releases_downloads, 50);
        let setup_row = r0
            .assets
            .iter()
            .find(|a| a.name == "GameShim-Setup-0.6.0-x64.exe")
            .unwrap();
        assert_eq!(setup_row.period_delta, Some(20)); // 100 - 80
        assert_eq!(setup_row.status, "verified_link");
        let missing_row = r0
            .assets
            .iter()
            .find(|a| a.name == "Missing-Portable.zip")
            .unwrap();
        assert_eq!(missing_row.status, "missing_on_github");
    }
}
