use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Local, NaiveDateTime, TimeZone, Utc};
use flate2::read::MultiGzDecoder;
use serde::Serialize;

use crate::httpd::HttpdConfig;
use crate::scanner::{
    DirId, FileId, compute_offset_fingerprints, dir_identity, file_identity, is_sinkhole_filename,
    read_bounded_line, read_window_fingerprint,
};

const MAX_ERROR_SCAN_DEPTH: usize = 16;
const MAX_ERROR_LINE_BYTES: usize = 64 * 1024;
const ERROR_STREAM_BUF_BYTES: usize = 64 * 1024;
const ACTIVE_ERROR_DEFER_WINDOW: Duration = Duration::from_secs(30);
const MAX_ERROR_GZ_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ERROR_ENTRIES_PER_FILE: usize = 500_000;
const MAX_ERROR_GROUPS: usize = 2_048;
const MAX_IPS_PER_ERROR_GROUP: usize = 1_024;
const MAX_ERROR_MSG_BYTES: usize = 1024;

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorDisposition {
    LifecycleNotice,
    ScannerBlock,
    ActionableServerError,
}

#[derive(Debug, Clone)]
pub struct ErrorLogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub module: String,
    pub code: Option<String>,
    pub client_ip: Option<String>,
    pub group_key: String,
    pub sample_message: String,
    pub disposition: ErrorDisposition,
    pub server_banner: Option<String>,
    pub selinux_context: Option<String>,
    pub is_graceful_reload: bool,
    pub is_restart: bool,
}

#[derive(Debug, Clone)]
pub struct ErrorChunk {
    pub source_name: String,
    pub is_sinkhole: bool,
    pub inferred_vhost: Option<String>,
    pub entries: Arc<Vec<ErrorLogEntry>>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ErrorIpSample {
    pub ip: String,
    pub hits: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_type: Option<&'static str>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ErrorGroupStat {
    pub group_key: String,
    pub code: Option<String>,
    pub observed_codes: Vec<String>,
    pub module_level: String,
    pub message: String,
    pub count: u64,
    pub unique_ips: u64,
    pub sample_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sample_ip_details: Vec<ErrorIpSample>,
    pub vhosts: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub title: String,
    pub verdict: String,
    pub verdict_kind: String,
    pub explanation: String,
    pub diagnosis: String,
    pub recommendation: String,
    #[serde(skip)]
    pub all_ips: Vec<String>,
    #[serde(skip)]
    pub ip_counts: HashMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ErrorLogSummary {
    pub files_scanned: usize,
    pub error_files: Vec<String>,
    pub server_banner: Option<String>,
    pub selinux_context: Option<String>,
    pub graceful_reloads: u64,
    pub restarts: u64,
    pub actionable_count: u64,
    pub error_event_count: u64,
    pub warn_event_count: u64,
    pub info_event_count: u64,
    pub scanner_blocked_count: u64,
    pub actionable_groups: Vec<ErrorGroupStat>,
    pub blocked_groups: Vec<ErrorGroupStat>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ErrorCacheKey {
    file_id: FileId,
    size_bytes: u64,
    modified: Option<SystemTime>,
}

impl ErrorCacheKey {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            file_id: file_identity(meta),
            size_bytes: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedPlainErrorFile {
    last_offset: u64,
    head_len: usize,
    head_fingerprint: u64,
    tail_len: usize,
    tail_fingerprint: u64,
    entries: Arc<Vec<ErrorLogEntry>>,
}

/// Stateful scanner for `*error*` log files in `--log-dir`, sharing parsed entries via `Arc`
/// across refreshes for rotated `.gz` files and incrementally tailing growing plain error logs.
#[derive(Default)]
pub struct ErrorLogScanner {
    gz_cache: HashMap<ErrorCacheKey, Arc<Vec<ErrorLogEntry>>>,
    plain_cache: HashMap<FileId, CachedPlainErrorFile>,
    last_doc_roots: Vec<String>,
}

impl ErrorLogScanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scan(&mut self, log_dir: &Path, httpd: Option<&HttpdConfig>) -> Vec<ErrorChunk> {
        if !log_dir.is_dir() {
            return Vec::new();
        }

        let mut doc_roots: Vec<String> = httpd
            .map(|h| {
                h.configured_document_roots()
                    .into_iter()
                    .map(|p| {
                        let s = p.to_string_lossy();
                        let trimmed = s.trim_end_matches('/');
                        if trimmed.is_empty() {
                            "/".to_string()
                        } else {
                            trimmed.to_string()
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        doc_roots.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        doc_roots.dedup();
        if self.last_doc_roots != doc_roots {
            self.gz_cache.clear();
            self.plain_cache.clear();
            self.last_doc_roots = doc_roots;
        }

        let mut files = Vec::new();
        let mut visited_dirs = HashSet::new();
        collect_error_files(log_dir, 0, &mut visited_dirs, &mut files);
        files.sort();
        let discovered_set: HashSet<PathBuf> = files.iter().cloned().collect();

        let mut chunks = Vec::with_capacity(files.len());
        let mut live_gz_keys = HashSet::new();
        let mut live_plain_ids = HashSet::new();
        let mut seen_ids = HashSet::new();
        let now_sys = SystemTime::now();

        for path in files {
            let rel_name = path
                .strip_prefix(log_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();

            let Ok(mut file) = File::open(&path) else {
                continue;
            };
            let Ok(meta) = file.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let key = ErrorCacheKey::from_metadata(&meta);
            if !seen_ids.insert(key.file_id) {
                continue;
            }

            let (inferred_vhost, is_sinkhole) = if let Some(h) = httpd
                && let Some((vh, sink)) = h.match_log_source(&rel_name)
            {
                (vh.map(normalize_error_vhost), sink)
            } else {
                let sink = is_sinkhole_filename(&rel_name);
                let vh = infer_vhost_from_error_filename(&rel_name, sink);
                (vh, sink)
            };

            let gzip = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("gz"));

            if gzip {
                let has_plain_sibling = path
                    .file_stem()
                    .map(|stem| path.with_file_name(stem))
                    .is_some_and(|plain| discovered_set.contains(&plain) || plain.is_file());

                if let Some(cached) = self.gz_cache.get(&key) {
                    live_gz_keys.insert(key);
                    if !has_plain_sibling {
                        chunks.push(ErrorChunk {
                            source_name: rel_name,
                            is_sinkhole,
                            inferred_vhost,
                            entries: Arc::clone(cached),
                        });
                    }
                    continue;
                }

                match read_gz_error_file(file, is_sinkhole, &self.last_doc_roots) {
                    Ok((mut parsed, complete)) => {
                        if !complete && has_plain_sibling {
                            continue;
                        }
                        parsed.shrink_to_fit();
                        let shared = Arc::new(parsed);
                        if complete {
                            live_gz_keys.insert(key.clone());
                            self.gz_cache.insert(key, Arc::clone(&shared));
                        }
                        if !has_plain_sibling {
                            chunks.push(ErrorChunk {
                                source_name: rel_name,
                                is_sinkhole,
                                inferred_vhost,
                                entries: shared,
                            });
                        }
                    }
                    Err(err) => {
                        eprintln!("ErrorLog scan warning ({}): {}", rel_name, err);
                    }
                }
            } else {
                let is_active = key
                    .modified
                    .and_then(|m| now_sys.duration_since(m).ok())
                    .is_none_or(|age| age <= ACTIVE_ERROR_DEFER_WINDOW);
                let prev = self.plain_cache.get(&key.file_id);

                match scan_plain_error_file(
                    &mut file,
                    key.size_bytes,
                    is_active,
                    is_sinkhole,
                    prev,
                    &self.last_doc_roots,
                ) {
                    Ok(updated) => {
                        let shared = Arc::clone(&updated.entries);
                        live_plain_ids.insert(key.file_id);
                        self.plain_cache.insert(key.file_id, updated);
                        chunks.push(ErrorChunk {
                            source_name: rel_name,
                            is_sinkhole,
                            inferred_vhost,
                            entries: shared,
                        });
                    }
                    Err(err) => {
                        eprintln!("ErrorLog scan warning ({}): {}", rel_name, err);
                        if let Some(prev_cached) = prev.cloned() {
                            let shared = Arc::clone(&prev_cached.entries);
                            live_plain_ids.insert(key.file_id);
                            self.plain_cache.insert(key.file_id, prev_cached);
                            chunks.push(ErrorChunk {
                                source_name: rel_name,
                                is_sinkhole,
                                inferred_vhost,
                                entries: shared,
                            });
                        }
                    }
                }
            }
        }

        self.gz_cache.retain(|k, _| live_gz_keys.contains(k));
        self.plain_cache.retain(|id, _| live_plain_ids.contains(id));
        chunks
    }
}

pub fn summarize_error_chunks_unbounded(
    chunks: &[ErrorChunk],
    cutoff: Option<DateTime<Utc>>,
    vhost_filter: Option<&str>,
) -> ErrorLogSummary {
    let mut summary = ErrorLogSummary {
        files_scanned: chunks.len(),
        error_files: chunks.iter().map(|c| c.source_name.clone()).collect(),
        ..ErrorLogSummary::default()
    };

    let mut latest_banner_ts: Option<DateTime<Utc>> = None;
    let mut latest_selinux_ts: Option<DateTime<Utc>> = None;

    struct GroupAccum {
        code_counts: HashMap<String, u64>,
        module_level: String,
        message: String,
        count: u64,
        ip_counts: HashMap<String, u64>,
        vhosts: BTreeSet<String>,
        first_ts: DateTime<Utc>,
        last_ts: DateTime<Utc>,
    }

    let norm_vhost_filter = vhost_filter
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(normalize_error_vhost);

    let mut actionable_map: HashMap<String, GroupAccum> = HashMap::new();
    let mut blocked_map: HashMap<String, GroupAccum> = HashMap::new();
    let mut lifecycle_events: Vec<(DateTime<Utc>, bool, bool, Option<&str>)> = Vec::new();
    let has_dedicated_vhost_errorlog = norm_vhost_filter.as_deref().is_some_and(|tv| {
        chunks
            .iter()
            .any(|c| c.inferred_vhost.as_deref() == Some(tv))
    });

    for chunk in chunks {
        let source_vhost_label = if chunk.is_sinkhole {
            "(sinkhole)"
        } else {
            chunk.inferred_vhost.as_deref().unwrap_or("(global)")
        };

        for entry in chunk.entries.iter() {
            // Always capture latest global server banner and SELinux context across error_log
            if let Some(ref banner) = entry.server_banner
                && latest_banner_ts.is_none_or(|t| entry.timestamp >= t)
            {
                latest_banner_ts = Some(entry.timestamp);
                summary.server_banner = Some(banner.clone());
            }
            if let Some(ref ctx) = entry.selinux_context
                && latest_selinux_ts.is_none_or(|t| entry.timestamp >= t)
            {
                latest_selinux_ts = Some(entry.timestamp);
                summary.selinux_context = Some(ctx.clone());
            }

            if let Some(c) = cutoff
                && entry.timestamp < c
            {
                continue;
            }

            if let Some(ref target_vh) = norm_vhost_filter {
                let matches_chunk_vh = chunk.inferred_vhost.as_deref() == Some(target_vh.as_str());
                let is_global_non_sinkhole = !chunk.is_sinkhole && chunk.inferred_vhost.is_none();
                let include_global = is_global_non_sinkhole
                    && (entry.disposition == ErrorDisposition::LifecycleNotice
                        || !has_dedicated_vhost_errorlog
                        || contains_ascii_case_insensitive(&entry.sample_message, target_vh));
                if !matches_chunk_vh && !include_global {
                    continue;
                }
            }

            let target_map = match entry.disposition {
                ErrorDisposition::LifecycleNotice => {
                    if entry.is_graceful_reload || entry.is_restart {
                        lifecycle_events.push((
                            entry.timestamp,
                            entry.is_graceful_reload,
                            entry.is_restart,
                            entry.code.as_deref(),
                        ));
                    }
                    continue;
                }
                ErrorDisposition::ScannerBlock => {
                    summary.scanner_blocked_count += 1;
                    &mut blocked_map
                }
                ErrorDisposition::ActionableServerError => &mut actionable_map,
            };

            let effective_key = if target_map.contains_key(&entry.group_key)
                || target_map.len() < MAX_ERROR_GROUPS
            {
                entry.group_key.clone()
            } else {
                "(other_apache_events)".to_string()
            };

            let g = target_map
                .entry(effective_key)
                .or_insert_with(|| GroupAccum {
                    code_counts: HashMap::new(),
                    module_level: format!("{}:{}", entry.module, entry.level),
                    message: entry.sample_message.clone(),
                    count: 0,
                    ip_counts: HashMap::new(),
                    vhosts: BTreeSet::new(),
                    first_ts: entry.timestamp,
                    last_ts: entry.timestamp,
                });
            g.count += 1;
            if let Some(ref code) = entry.code {
                *g.code_counts.entry(code.clone()).or_insert(0) += 1;
            }
            if let Some(ref ip) = entry.client_ip {
                if let Some(cnt) = g.ip_counts.get_mut(ip) {
                    *cnt += 1;
                } else if g.ip_counts.len() < MAX_IPS_PER_ERROR_GROUP {
                    g.ip_counts.insert(ip.clone(), 1);
                }
            }
            g.vhosts.insert(source_vhost_label.to_string());
            if entry.timestamp < g.first_ts {
                g.first_ts = entry.timestamp;
            }
            if entry.timestamp > g.last_ts {
                g.last_ts = entry.timestamp;
            }
        }
    }

    // Reconcile Apache daemon lifecycle events chronologically:
    // Apache emits AH00489 ("configured -- resuming normal operations") both on cold boots AND
    // immediately after every AH00493 graceful reload or AH00494 SIGHUP restart. Suppress counting
    // AH00489 as an additional cold restart when it occurs within 10s after AH00493 or AH00494.
    lifecycle_events.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut last_signal_ts: Option<DateTime<Utc>> = None;
    for (ts, is_graceful, is_restart, code) in lifecycle_events {
        if is_graceful {
            summary.graceful_reloads += 1;
            last_signal_ts = Some(ts);
        } else if is_restart {
            if code == Some("AH00494") {
                summary.restarts += 1;
                last_signal_ts = Some(ts);
            } else {
                let follows_signal = last_signal_ts.is_some_and(|prev_sig| {
                    let delta = (ts - prev_sig).num_seconds();
                    (0..=10).contains(&delta)
                });
                if !follows_signal {
                    summary.restarts += 1;
                }
            }
        }
    }

    let finalize = |map: HashMap<String, GroupAccum>, is_blocked: bool| -> Vec<ErrorGroupStat> {
        let mut vec: Vec<ErrorGroupStat> = map
            .into_iter()
            .map(|(group_key, g)| {
                let mut codes_sorted: Vec<(String, u64)> = g.code_counts.into_iter().collect();
                codes_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let primary_code = codes_sorted.first().map(|(c, _)| c.clone());
                let observed_codes: Vec<String> =
                    codes_sorted.into_iter().map(|(c, _)| c).collect();

                let raw_ip_counts = g.ip_counts;
                let mut ips_sorted: Vec<(String, u64)> =
                    raw_ip_counts.iter().map(|(k, &v)| (k.clone(), v)).collect();
                ips_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let unique_ips = ips_sorted.len() as u64;
                let sample_ips: Vec<String> = ips_sorted
                    .iter()
                    .take(6)
                    .map(|(ip, hits)| format!("{} ({})", ip, hits))
                    .collect();
                let all_ips: Vec<String> = ips_sorted.into_iter().map(|(ip, _)| ip).collect();

                let mut stat = ErrorGroupStat {
                    group_key,
                    code: primary_code,
                    observed_codes,
                    module_level: g.module_level,
                    message: g.message,
                    count: g.count,
                    unique_ips,
                    sample_ips,
                    sample_ip_details: Vec::new(),
                    vhosts: g.vhosts.into_iter().collect(),
                    first_seen: g.first_ts.to_rfc3339(),
                    last_seen: g.last_ts.to_rfc3339(),
                    title: String::new(),
                    verdict: String::new(),
                    verdict_kind: String::new(),
                    explanation: String::new(),
                    diagnosis: String::new(),
                    recommendation: String::new(),
                    all_ips,
                    ip_counts: raw_ip_counts,
                };
                populate_baseline_explanation(&mut stat, is_blocked);
                stat
            })
            .collect();
        vec.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.message.cmp(&b.message))
        });
        vec
    };

    summary.actionable_groups = finalize(actionable_map, false);
    summary.blocked_groups = finalize(blocked_map, true);
    summary.error_event_count = summary
        .actionable_groups
        .iter()
        .filter(|g| g.verdict_kind == "err")
        .map(|g| g.count)
        .sum();
    summary.warn_event_count = summary
        .actionable_groups
        .iter()
        .filter(|g| g.verdict_kind == "warn")
        .map(|g| g.count)
        .sum();
    summary.info_event_count = summary
        .actionable_groups
        .iter()
        .filter(|g| g.verdict_kind == "info")
        .map(|g| g.count)
        .sum();
    summary.actionable_count = summary.error_event_count + summary.warn_event_count;
    summary
}

fn populate_baseline_explanation(stat: &mut ErrorGroupStat, is_blocked: bool) {
    let code = stat.code.as_deref().unwrap_or("");

    if stat.group_key == "sinkhole_error" {
        let codes_note = if stat.observed_codes.is_empty() {
            String::new()
        } else {
            format!(
                " Observed Apache code(s): {}.",
                stat.observed_codes.join(", ")
            )
        };
        let has_ah01909 = stat.observed_codes.iter().any(|c| c == "AH01909");
        let has_ah10244 = stat.observed_codes.iter().any(|c| c == "AH10244");
        let mut diag = format!(
            "Recorded {} event(s) in your default catch-all sinkhole error log(s).{}",
            stat.count, codes_note
        );
        if has_ah10244 {
            diag.push_str(
                " AH10244 entries are raw-IP path-traversal / '/.env' probes rejected by Apache core.",
            );
        }
        if has_ah01909 {
            diag.push_str(
                " AH01909 entries are expected reload notices because the 'null.localdomain:443' sinkhole intentionally uses a placeholder certificate.",
            );
        }
        stat.title = "Catch-All Sinkhole VirtualHost — Blocked Raw-IP Traffic".to_string();
        stat.verdict = "Sinkhole Working as Intended".to_string();
        stat.verdict_kind = "ok".to_string();
        stat.explanation = "Requests targeting the server's raw IP address or unrecognized Host/SNI names landed in your default catch-all sinkhole VirtualHost instead of production sites.".to_string();
        stat.diagnosis = diag;
        stat.recommendation = "No action needed. Your catch-all VirtualHost is isolating raw-IP scanner probes from real domains.".to_string();
        return;
    }

    if stat.group_key == "(other_apache_events)" {
        stat.title = "Other Grouped Apache Events (Over Group Cap)".to_string();
        stat.verdict = "Grouped Long-Tail Events".to_string();
        stat.verdict_kind = if is_blocked { "ok" } else { "info" }.to_string();
        stat.explanation = "To bound report size, events beyond the distinct group limit are aggregated into this summary bucket.".to_string();
        stat.diagnosis = format!(
            "Aggregated {} event(s) across {} unique IP(s) after reaching the distinct group limit.",
            stat.count, stat.unique_ips
        );
        stat.recommendation =
            "Inspect raw Apache error logs if you need details on individual long-tail messages."
                .to_string();
        return;
    }

    if stat.group_key == "AH01630:denied_probe" {
        stat.title = "AH01630 — Blocked Dotfile & Script Exploit Probes (403)".to_string();
        stat.verdict = "Hardening Rules Active".to_string();
        stat.verdict_kind = "ok".to_string();
        stat.explanation = "Apache's mod_authz_core denied access due to a 'Require' authorization directive (such as 'Require all denied' on dotfiles or 'Require method'), returning HTTP 403 Forbidden.".to_string();
        stat.diagnosis = format!(
            "Blocked {} automated probe(s) across {} client IP(s) targeting hidden dotfiles (.env, .git, .htaccess) or PHP/WordPress exploit paths (xmlrpc.php, wp-*).",
            stat.count, stat.unique_ips
        );
        stat.recommendation = "No action needed. Apache hardening rules denied these scanner probes before any sensitive content could be served.".to_string();
        return;
    }

    if stat.group_key == "AH10244:invalid_uri" || code == "AH10244" {
        stat.title = "AH10244 — Invalid / Double-Encoded URI Path Blocked (400)".to_string();
        stat.verdict = "Path-Traversal Probe Blocked".to_string();
        stat.verdict_kind = "ok".to_string();
        stat.explanation = "Apache's core URI normalizer rejected a request containing illegal path-traversal or double-encoded dot sequences (e.g. '/..', '/%2e%2e/', or '/%%32%65%%32%65/' targeting CVE-2021-41773 / CVE-2021-42013) with HTTP 400 Bad Request.".to_string();
        stat.diagnosis = format!(
            "Rejected {} traversal/encoding exploit attempt(s) from {} scanner IP(s) at the HTTP protocol layer before rewrite rules or filesystem access ran.",
            stat.count, stat.unique_ips
        );
        stat.recommendation =
            "No action needed. Apache 2.4 blocks these malformed URI payloads automatically."
                .to_string();
        return;
    }

    if stat.group_key == "cgid:cgi_bin_probe" || matches!(code, "AH01264" | "AH01265" | "AH02811") {
        stat.title = format!(
            "{} — Missing CGI Script / Exploit Probe Under /cgi-bin/",
            if code.is_empty() { "mod_cgid" } else { code }
        );
        stat.verdict = if is_blocked {
            "CGI Exploit Probe Rejected".to_string()
        } else {
            "CGI Script Not Found".to_string()
        };
        stat.verdict_kind = if is_blocked { "ok" } else { "warn" }.to_string();
        stat.explanation = "Apache's mod_cgid mapped a request under ScriptAlias '/cgi-bin/' and logged stderr because the target executable did not exist on disk (returning HTTP 404).".to_string();
        stat.diagnosis = format!(
            "Observed {} request(s) from {} IP(s) probing /cgi-bin/ for legacy router, Shellshock, or PHP-CGI binaries.",
            stat.count, stat.unique_ips
        );
        stat.recommendation = "No action needed if your site does not use CGI. Optional cleanup: comment out 'ScriptAlias /cgi-bin/' in httpd.conf so /cgi-bin/ probes stop invoking mod_cgid.".to_string();
        return;
    }

    if stat.group_key == "core:malformed_request"
        || matches!(code, "AH00126" | "AH00135" | "AH00566")
    {
        stat.title = "Malformed HTTP Request Line or Invalid Verb Rejected (400)".to_string();
        stat.verdict = "Protocol Fuzzing Blocked".to_string();
        stat.verdict_kind = "ok".to_string();
        stat.explanation = "Apache's core HTTP request parser rejected a syntactically invalid request line, non-HTTP binary handshake, or fuzzed HTTP method with HTTP 400 Bad Request.".to_string();
        stat.diagnosis = format!(
            "Dropped {} malformed request(s) from {} client IP(s).",
            stat.count, stat.unique_ips
        );
        stat.recommendation = "No action needed.".to_string();
        return;
    }

    if stat.group_key == "ssl:sni_mismatch" || matches!(code, "AH02032" | "AH02039" | "AH02042") {
        stat.title = "TLS SNI vs HTTP Host Header Mismatch Rejected".to_string();
        stat.verdict = "SNI Spoofing Blocked".to_string();
        stat.verdict_kind = "ok".to_string();
        stat.explanation = "A client presented one hostname during the TLS SNI handshake and a different HTTP Host header inside the encrypted tunnel. mod_ssl rejected the request to prevent VirtualHost bypass / domain fronting.".to_string();
        stat.diagnosis = format!(
            "Blocked {} mismatched TLS/Host probe(s) from {} client IP(s).",
            stat.count, stat.unique_ips
        );
        stat.recommendation = "No action needed.".to_string();
        return;
    }

    match code {
        "AH01630" => {
            stat.title = "AH01630 — Client Denied by Server Configuration (403)".to_string();
            stat.verdict = "Authorization Rule Triggered".to_string();
            stat.verdict_kind = "warn".to_string();
            stat.explanation = "Apache's mod_authz_core rejected a request because it failed a 'Require' directive (such as 'Require method GET HEAD OPTIONS', 'Require all denied', or IP/path restrictions), returning HTTP 403 Forbidden. Apache logs the resolved filesystem path here without printing the HTTP method.".to_string();
            stat.diagnosis = format!(
                "Apache denied {} request(s) from {} client IP(s) matching '{}'.",
                stat.count, stat.unique_ips, stat.message
            );
            stat.recommendation = "Verify whether these were disallowed POST/PUT method probes against a static page (benign) or legitimate GET requests blocked by a restrictive Require rule.".to_string();
        }
        "AH01276" => {
            stat.title = "AH01276 — Directory Listing Forbidden (Options -Indexes)".to_string();
            stat.verdict = "Directory Indexing Blocked".to_string();
            stat.verdict_kind = "ok".to_string();
            stat.explanation = "A client requested a bare directory URL (ending in '/') that has no DirectoryIndex file (such as index.html), and mod_autoindex refused to generate a file listing because 'Options -Indexes' is active (returning HTTP 403 Forbidden).".to_string();
            stat.diagnosis = format!(
                "Blocked {} bare-directory request(s) from {} client IP(s).",
                stat.count, stat.unique_ips
            );
            stat.recommendation = "No action needed unless an internal link on your site points directly to an asset folder without an index.html.".to_string();
        }
        "AH01916" => {
            stat.title = "AH01916 — Plain HTTP Configured on Standard HTTPS Port 443".to_string();
            stat.verdict = "Check Port 443 SSL Configuration".to_string();
            stat.verdict_kind = "warn".to_string();
            stat.explanation = "During daemon startup or reload, mod_ssl detected a <VirtualHost *:443> block without 'SSLEngine on' (or certificate directives), causing Apache to speak unencrypted HTTP on port 443.".to_string();
            stat.diagnosis = format!(
                "Logged {} time(s) during Apache startup/reload.",
                stat.count
            );
            stat.recommendation = "Ensure every <VirtualHost *:443> block includes SSLEngine on (or Let's Encrypt options-ssl-apache.conf) and valid SSLCertificateFile directives.".to_string();
        }
        "AH01909" => {
            let is_dummy = stat.message.contains("null.localdomain")
                || stat.message.contains("localhost")
                || stat.message.contains("_default_");
            stat.title =
                "AH01909 — Server Certificate Does Not Match VirtualHost ServerName".to_string();
            if is_dummy {
                stat.verdict = "Expected on Default Catch-All VHost".to_string();
                stat.verdict_kind = "ok".to_string();
                stat.diagnosis = "This warning refers to a placeholder/sinkhole ServerName (e.g. null.localdomain) using the host's default self-signed certificate.".to_string();
                stat.recommendation =
                    "No action needed for a default catch-all sinkhole VirtualHost.".to_string();
            } else {
                stat.verdict = "Certificate SAN Mismatch".to_string();
                stat.verdict_kind = "warn".to_string();
                stat.diagnosis = format!("Logged {} time(s): {}", stat.count, stat.message);
                stat.recommendation = "Check SSLCertificateFile on this VirtualHost and ensure the certificate's Subject Alternative Names (SANs) include ServerName.".to_string();
            }
            stat.explanation = "During startup or reload, mod_ssl verified each TLS VirtualHost's X.509 certificate and found that the configured ServerName was not listed in the certificate's SAN or CN fields.".to_string();
        }
        "AH10508" => {
            stat.title =
                "AH10508 — Blocked '%3F' Encoded Query-Smuggling Rewrite (403)".to_string();
            stat.verdict = "Exploit Probe Blocked by Apache 2.4.60+ Guard".to_string();
            stat.verdict_kind = "ok".to_string();
            stat.explanation = "Introduced in Apache 2.4.60 (CVE-2024-38474 hardening), mod_rewrite blocks URL rewrites when the incoming path contains a percent-encoded '?' ('%3f') that would inject an unintended query string into the target without the [UnsafeAllow3F] flag.".to_string();
            stat.diagnosis = format!(
                "Apache blocked {} '%3f' rewrite-smuggling probe(s) from {} client IP(s) with HTTP 403 Forbidden.",
                stat.count, stat.unique_ips
            );
            stat.recommendation = "No action needed. Keep UnsafeAllow3F disabled so encoded '%3f' payloads remain blocked.".to_string();
        }
        "AH00035" => {
            stat.title =
                "AH00035 — Filesystem / SELinux Search Permissions Denied (403)".to_string();
            stat.verdict = "Server Permission / SELinux Error".to_string();
            stat.verdict_kind = "err".to_string();
            stat.explanation = "The OS kernel denied the httpd worker user (apache) read or directory-traverse ('x') access to a file under DocumentRoot — typically caused by restrictive chmod permissions or an incorrect SELinux file context (e.g. user_home_t instead of httpd_sys_content_t after mv/scp).".to_string();
            stat.diagnosis = format!(
                "{} request(s) failed OS permission checks: {}",
                stat.count, stat.message
            );
            stat.recommendation = "Check directory/file modes (chmod 755 dirs, 644 files) and restore SELinux labels with 'restorecon -Rv /var/www/html'.".to_string();
        }
        "AH00124" => {
            stat.title =
                "AH00124 — Internal Rewrite / Redirect Loop Limit Exceeded (500)".to_string();
            stat.verdict = "Rewrite Loop Error (HTTP 500)".to_string();
            stat.verdict_kind = "err".to_string();
            stat.explanation = "A request triggered more than 10 chained internal mod_rewrite [PT]/subrequest redirects without terminating, causing Apache to abort with HTTP 500 Internal Server Error.".to_string();
            stat.diagnosis = format!("{} request(s) hit an internal redirect loop.", stat.count);
            stat.recommendation = "Add a terminating RewriteCond or [END] flag to prevent RewriteRule from re-matching its own rewritten target.".to_string();
        }
        "AH01114" | "AH01102" => {
            stat.title = format!(
                "{} — Reverse-Proxy Upstream Connection Failed (502/503)",
                code
            );
            stat.verdict = "Upstream Service Unreachable".to_string();
            stat.verdict_kind = "err".to_string();
            stat.explanation = "mod_proxy failed to connect to or read a response header from a configured ProxyPass backend service.".to_string();
            stat.diagnosis = format!(
                "{} proxied request(s) failed to reach the upstream service.",
                stat.count
            );
            stat.recommendation = "Verify that the backend daemon is running, listening on the expected port, and allowed by SELinux ('httpd_can_network_connect').".to_string();
        }
        _ => {
            let label = if code.is_empty() {
                &stat.module_level
            } else {
                code
            };
            stat.title = format!("Apache Event — {}", label);
            stat.verdict = if is_blocked {
                "Blocked Scanner Probe".to_string()
            } else {
                "Review Apache Log Event".to_string()
            };
            stat.verdict_kind = if is_blocked { "ok" } else { "warn" }.to_string();
            stat.explanation = format!(
                "Logged by Apache module '{}' ({}).",
                stat.module_level,
                if is_blocked {
                    "classified as blocked scanner activity"
                } else {
                    "server warning or error"
                }
            );
            stat.diagnosis = format!(
                "Occurred {} time(s) across {} client IP(s): {}",
                stat.count, stat.unique_ips, stat.message
            );
            stat.recommendation = if is_blocked {
                "No action needed.".to_string()
            } else {
                "Inspect the full message and matching VirtualHost configuration if unexpected."
                    .to_string()
            };
        }
    }
}

fn collect_error_files(
    dir: &Path,
    depth: usize,
    visited_dirs: &mut HashSet<DirId>,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_ERROR_SCAN_DEPTH {
        return;
    }
    let Ok(dir_meta) = fs::metadata(dir) else {
        return;
    };
    if !visited_dirs.insert(dir_identity(&dir_meta)) {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            collect_error_files(&path, depth + 1, visited_dirs, out);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let fname = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !fname.contains("error") {
            continue;
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(
                ext.to_ascii_lowercase().as_str(),
                "zst" | "zstd" | "xz" | "bz2" | "lz4" | "lzma" | "zip"
            )
        {
            continue;
        }
        out.push(path);
    }
}

fn infer_vhost_from_error_filename(rel_name: &str, is_sinkhole: bool) -> Option<String> {
    if is_sinkhole {
        return None;
    }
    let file_name = Path::new(rel_name)
        .file_name()
        .map(|f| f.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    for marker in [
        ".ssl_error",
        "-ssl_error",
        "_ssl_error",
        ".error",
        "-error",
        "_error",
    ] {
        if let Some(idx) = file_name.find(marker) {
            let stem = file_name[..idx].trim_end_matches(['.', '-', '_']);
            if stem.contains('.')
                && stem.rsplit('.').next().is_some_and(|tld| {
                    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                })
            {
                return Some(stem.to_string());
            }
            break;
        }
    }
    None
}

fn normalize_error_vhost(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h).unwrap_or(trimmed)
    } else if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        h
    } else {
        trimmed
    };
    host_part.to_ascii_lowercase()
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    let hb = haystack.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

fn should_retain_error_entry(entry: &ErrorLogEntry) -> bool {
    entry.disposition != ErrorDisposition::LifecycleNotice
        || entry.server_banner.is_some()
        || entry.selinux_context.is_some()
        || entry.is_graceful_reload
        || entry.is_restart
}

fn scan_plain_error_file(
    file: &mut File,
    size_bytes: u64,
    defer_unterminated_last_line: bool,
    is_sinkhole: bool,
    prev: Option<&CachedPlainErrorFile>,
    doc_roots: &[String],
) -> Result<CachedPlainErrorFile, String> {
    if let Some(cached) = prev
        && size_bytes >= cached.last_offset
        && cached.head_len as u64 <= size_bytes
    {
        let tail_start = cached.last_offset.saturating_sub(cached.tail_len as u64);
        let head_matches = read_window_fingerprint(file, 0, cached.head_len)
            .is_ok_and(|fp| fp == cached.head_fingerprint);
        let tail_matches = head_matches
            && read_window_fingerprint(file, tail_start, cached.tail_len)
                .is_ok_and(|fp| fp == cached.tail_fingerprint);

        if head_matches && tail_matches {
            if size_bytes == cached.last_offset {
                return Ok(cached.clone());
            }
            file.seek(SeekFrom::Start(cached.last_offset))
                .map_err(|e| e.to_string())?;
            let prev_ts = cached.entries.last().map(|e| e.timestamp);
            let remaining_cap = MAX_ERROR_ENTRIES_PER_FILE.saturating_sub(cached.entries.len());
            let (delta_entries, delta_bytes) = parse_plain_error_stream(
                file,
                defer_unterminated_last_line,
                is_sinkhole,
                prev_ts,
                remaining_cap,
                doc_roots,
            )?;
            let new_offset = cached.last_offset + delta_bytes;
            let (new_head_len, new_head_fp, new_tail_len, new_tail_fp) =
                compute_offset_fingerprints(file, new_offset);
            let verify_head = read_window_fingerprint(file, 0, cached.head_len)
                .is_ok_and(|fp| fp == cached.head_fingerprint);
            let verify_tail = verify_head
                && read_window_fingerprint(file, tail_start, cached.tail_len)
                    .is_ok_and(|fp| fp == cached.tail_fingerprint);

            if verify_head && verify_tail {
                let new_entries = if delta_entries.is_empty() {
                    Arc::clone(&cached.entries)
                } else {
                    let mut combined =
                        Vec::with_capacity(cached.entries.len() + delta_entries.len());
                    combined.extend_from_slice(&cached.entries);
                    combined.extend(delta_entries);
                    combined.shrink_to_fit();
                    Arc::new(combined)
                };
                return Ok(CachedPlainErrorFile {
                    last_offset: new_offset,
                    head_len: new_head_len,
                    head_fingerprint: new_head_fp,
                    tail_len: new_tail_len,
                    tail_fingerprint: new_tail_fp,
                    entries: new_entries,
                });
            }
        }
    }

    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let (mut entries, consumed_offset) = parse_plain_error_stream(
        file,
        defer_unterminated_last_line,
        is_sinkhole,
        None,
        MAX_ERROR_ENTRIES_PER_FILE,
        doc_roots,
    )?;
    entries.shrink_to_fit();
    let (head_len, head_fingerprint, tail_len, tail_fingerprint) =
        compute_offset_fingerprints(file, consumed_offset);
    Ok(CachedPlainErrorFile {
        last_offset: consumed_offset,
        head_len,
        head_fingerprint,
        tail_len,
        tail_fingerprint,
        entries: Arc::new(entries),
    })
}

fn parse_plain_error_stream(
    file: &mut File,
    defer_unterminated_last_line: bool,
    is_sinkhole: bool,
    mut prev_ts: Option<DateTime<Utc>>,
    max_entries: usize,
    doc_roots: &[String],
) -> Result<(Vec<ErrorLogEntry>, u64), String> {
    let mut reader = BufReader::with_capacity(ERROR_STREAM_BUF_BYTES, file);
    let mut out = Vec::new();
    let mut consumed_bytes = 0u64;
    let mut raw = Vec::with_capacity(512);

    loop {
        if out.len() >= max_entries {
            break;
        }
        let (bytes_read, overflowed) =
            read_bounded_line(&mut reader, &mut raw, MAX_ERROR_LINE_BYTES)
                .map_err(|e| e.to_string())?;
        if bytes_read == 0 {
            break;
        }
        let ended_with_nl = raw.last() == Some(&b'\n');
        if !ended_with_nl && defer_unterminated_last_line {
            break;
        }
        consumed_bytes += bytes_read as u64;
        if overflowed {
            continue;
        }
        let line = String::from_utf8_lossy(&raw);
        if let Some(entry) = parse_error_line_with_prev(&line, is_sinkhole, prev_ts, doc_roots) {
            prev_ts = Some(entry.timestamp);
            if should_retain_error_entry(&entry) {
                out.push(entry);
            }
        }
    }

    Ok((out, consumed_bytes))
}

fn read_gz_error_file(
    file: File,
    is_sinkhole: bool,
    doc_roots: &[String],
) -> Result<(Vec<ErrorLogEntry>, bool), String> {
    let capped = MultiGzDecoder::new(file).take(MAX_ERROR_GZ_BYTES + 1);
    let mut reader = BufReader::with_capacity(ERROR_STREAM_BUF_BYTES, capped);
    let mut out = Vec::new();
    let mut raw = Vec::with_capacity(512);
    let mut decompressed_bytes = 0u64;
    let mut prev_ts: Option<DateTime<Utc>> = None;

    loop {
        if out.len() >= MAX_ERROR_ENTRIES_PER_FILE {
            return Ok((out, true));
        }
        match read_bounded_line(&mut reader, &mut raw, MAX_ERROR_LINE_BYTES) {
            Ok((0, _)) => break,
            Ok((n, true)) => {
                decompressed_bytes += n as u64;
                if decompressed_bytes > MAX_ERROR_GZ_BYTES {
                    return Ok((out, true));
                }
            }
            Ok((n, false)) => {
                decompressed_bytes += n as u64;
                if decompressed_bytes > MAX_ERROR_GZ_BYTES {
                    return Ok((out, true));
                }
                let line = String::from_utf8_lossy(&raw);
                if let Some(entry) =
                    parse_error_line_with_prev(&line, is_sinkhole, prev_ts, doc_roots)
                {
                    prev_ts = Some(entry.timestamp);
                    if should_retain_error_entry(&entry) {
                        out.push(entry);
                    }
                }
            }
            Err(err) => {
                if !out.is_empty() {
                    return Ok((out, false));
                }
                return Err(err.to_string());
            }
        }
    }
    Ok((out, true))
}

/// Strips a leading OS/APR `(errno)Description:` prefix such as `(13)Permission denied:` or
/// `(70007)The timeout specified has expired:` so subsequent `[client ip:port]` brackets and
/// `AHxxxxx:` error codes are still extracted cleanly.
fn strip_leading_errno_prefix(s: &str) -> Option<(&str, &str)> {
    let after_open = s.strip_prefix('(')?;
    let close_paren = after_open.find(')')?;
    if close_paren == 0
        || !after_open.as_bytes()[..close_paren]
            .iter()
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let after_paren = &after_open[close_paren + 1..];
    let colon_rel = after_paren.find(':')?;
    // Guard against matching across a bracket or quote if not an errno description
    if after_paren[..colon_rel].contains(['[', ']', '"']) {
        return None;
    }
    let prefix_total = 1 + close_paren + 1 + colon_rel;
    let errno_label = s[..prefix_total].trim();
    let remainder = s[prefix_total + 1..].trim_start();
    Some((errno_label, remainder))
}

fn find_matching_close_bracket(after_open: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, b) in after_open.bytes().enumerate() {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_known_apache_level(level: &str) -> bool {
    matches!(
        level,
        "emerg"
            | "alert"
            | "crit"
            | "error"
            | "warn"
            | "notice"
            | "info"
            | "debug"
            | "trace1"
            | "trace2"
            | "trace3"
            | "trace4"
            | "trace5"
            | "trace6"
            | "trace7"
            | "trace8"
    )
}

/// Parses an Apache 2.4 (or 2.2) error log line, including `(errno)Reason:` prefixes before or after `[client]`:
/// `[Mon Dec 14 11:20:00.000000 2026] [core:error] [pid 4985:tid 4990] (13)Permission denied: [client 203.0.113.10:51234] AH00035: access to /brochure.html denied`
#[cfg(test)]
pub fn parse_error_line(line: &str, is_sinkhole: bool) -> Option<ErrorLogEntry> {
    parse_error_line_with_prev(line, is_sinkhole, None, &[])
}

fn parse_error_line_with_prev(
    line: &str,
    is_sinkhole: bool,
    prev_ts: Option<DateTime<Utc>>,
    doc_roots: &[String],
) -> Option<ErrorLogEntry> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }

    let close_ts = trimmed.find(']')?;
    let ts_raw = &trimmed[1..close_ts];
    let timestamp = parse_error_timestamp(ts_raw, prev_ts)?;

    let mut rest = trimmed[close_ts + 1..].trim_start();
    let mut module = "core".to_string();
    let mut level = "error".to_string();
    let mut client_ip: Option<String> = None;
    let mut leading_errno: Option<&str> = None;

    loop {
        if let Some(after_open) = rest.strip_prefix('[') {
            let Some(close_idx) = find_matching_close_bracket(after_open) else {
                break;
            };
            let token = after_open[..close_idx].trim();
            if let Some(ip_port) = token
                .strip_prefix("client ")
                .or_else(|| token.strip_prefix("remote "))
            {
                client_ip = Some(strip_port_from_client(ip_port.trim()));
                rest = after_open[close_idx + 1..].trim_start();
            } else if token.starts_with("pid ") || token.starts_with("tid ") {
                rest = after_open[close_idx + 1..].trim_start();
            } else if let Some((m, l)) = token.rsplit_once(':') {
                let l_norm = l.trim().to_ascii_lowercase();
                if is_known_apache_level(&l_norm) && !m.trim().contains(' ') {
                    module = m.trim().to_string();
                    level = l_norm;
                    rest = after_open[close_idx + 1..].trim_start();
                } else {
                    break;
                }
            } else {
                let l_norm = token.to_ascii_lowercase();
                if is_known_apache_level(&l_norm) {
                    level = l_norm;
                    rest = after_open[close_idx + 1..].trim_start();
                } else {
                    break;
                }
            }
        } else if leading_errno.is_none()
            && let Some((errno_str, after_errno)) = strip_leading_errno_prefix(rest)
        {
            leading_errno = Some(errno_str);
            rest = after_errno;
        } else {
            break;
        }
    }

    // Strip `, referer: ...` suffix from message body
    let body_no_ref = match rest.find(", referer: ") {
        Some(idx) => rest[..idx].trim(),
        None => rest.trim(),
    };
    if body_no_ref.is_empty() && leading_errno.is_none() {
        return None;
    }

    let (code, body_after_code) = extract_ah_code(body_no_ref);

    let full_clean_msg = match leading_errno {
        Some(err_pfx) if !body_no_ref.is_empty() => format!("{}: {}", err_pfx, body_no_ref),
        Some(err_pfx) => err_pfx.to_string(),
        None => body_no_ref.to_string(),
    };

    // Extract server banner / SELinux / reload signals
    let server_banner = if code.as_deref() == Some("AH00489") {
        body_after_code
            .split(" configured")
            .next()
            .map(|s| s.trim().to_string())
    } else {
        None
    };

    let selinux_context = if full_clean_msg.starts_with("SELinux policy enabled;") {
        full_clean_msg
            .rsplit("context ")
            .next()
            .map(|s| s.trim().to_string())
    } else {
        None
    };

    // AH00493 is SIGUSR1 graceful restart ("Graceful restart requested, doing restart").
    // (AH00491 is SIGTERM shutdown and must NOT be counted as a reload.)
    // AH00494 is SIGHUP non-graceful restart; AH00489 is "configured -- resuming normal operations".
    let is_graceful_reload = code.as_deref() == Some("AH00493");
    let is_restart = matches!(code.as_deref(), Some("AH00489" | "AH00494"));

    let bounded_full_msg = truncate_utf8_bytes(&full_clean_msg, MAX_ERROR_MSG_BYTES);

    let (disposition, group_key, sample_message) = classify_error_message(
        is_sinkhole,
        &module,
        &level,
        code.as_deref(),
        body_after_code,
        bounded_full_msg,
        doc_roots,
    );

    Some(ErrorLogEntry {
        timestamp,
        level,
        module,
        code,
        client_ip,
        group_key,
        sample_message,
        disposition,
        server_banner,
        selinux_context,
        is_graceful_reload,
        is_restart,
    })
}

fn local_naive_to_utc(naive: &NaiveDateTime, prev_ts: Option<DateTime<Utc>>) -> DateTime<Utc> {
    let resolved = Local.from_local_datetime(naive);
    match (resolved.earliest(), resolved.latest()) {
        (Some(early), Some(late)) => {
            let early_utc = early.with_timezone(&Utc);
            let late_utc = late.with_timezone(&Utc);
            if early_utc != late_utc
                && let Some(prev) = prev_ts
                && early_utc < prev
                && late_utc >= prev
            {
                return late_utc;
            }
            early_utc
        }
        (Some(dt), None) | (None, Some(dt)) => dt.with_timezone(&Utc),
        (None, None) => DateTime::<Utc>::from_naive_utc_and_offset(*naive, Utc),
    }
}

fn parse_error_timestamp(raw: &str, prev_ts: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    // Support RFC3339 / ISO `%{cu}t` timestamps if configured via ErrorLogFormat
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 2 && parts[0].contains('-') {
        let time_hms = parts[1].split('.').next().unwrap_or(parts[1]);
        let iso_norm = format!("{} {}", parts[0], time_hms);
        if let Ok(naive) = NaiveDateTime::parse_from_str(&iso_norm, "%Y-%m-%d %H:%M:%S") {
            return Some(local_naive_to_utc(&naive, prev_ts));
        }
    }
    if parts.len() != 5 {
        return None;
    }
    let month = parts[1];
    let day = parts[2];
    let time_hms = parts[3].split('.').next().unwrap_or(parts[3]);
    let year = parts[4];

    let normalized = format!("{} {:0>2} {} {}", month, day, time_hms, year);
    let naive = NaiveDateTime::parse_from_str(&normalized, "%b %d %H:%M:%S %Y").ok()?;

    Some(local_naive_to_utc(&naive, prev_ts))
}

fn strip_port_from_client(ip_port: &str) -> String {
    if let Some(bracketed) = ip_port.strip_prefix('[')
        && let Some((ipv6, _)) = bracketed.split_once(']')
    {
        return ipv6.to_string();
    }
    // Check unbracketed IPv6 without port (e.g. `::1` or `2001:db8::1`) BEFORE `rsplit_once(':')`
    if ip_port.parse::<IpAddr>().is_ok() {
        return ip_port.to_string();
    }
    if let Some((ip, port)) = ip_port.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && ip.parse::<IpAddr>().is_ok()
    {
        return ip.to_string();
    }
    ip_port.to_string()
}

fn extract_ah_code(msg: &str) -> (Option<String>, &str) {
    let bytes = msg.as_bytes();
    let max_scan = bytes.len().min(48);
    let mut i = 0;
    while i + 8 <= max_scan {
        if matches!(bytes[i], b'/' | b'?' | b'"' | b'\'') {
            break;
        }
        let boundary_before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary_before
            && bytes[i] == b'A'
            && bytes[i + 1] == b'H'
            && bytes[i + 2..i + 7].iter().all(|b| b.is_ascii_digit())
            && bytes[i + 7] == b':'
        {
            let code = msg[i..i + 7].to_string();
            let rest = msg[i + 8..].trim_start();
            return (Some(code), rest);
        }
        i += 1;
    }
    (None, msg)
}

fn strip_root_prefix<'a>(target: &'a str, root: &str) -> Option<&'a str> {
    let dr = root.trim_end_matches('/');
    if dr.is_empty() {
        return Some(target);
    }
    let stripped = target.strip_prefix(dr)?;
    if stripped.is_empty() {
        Some("/")
    } else if stripped.starts_with('/') {
        Some(stripped)
    } else {
        None
    }
}

fn is_ah01630_scanner_target(body_after_code: &str, doc_roots: &[String]) -> bool {
    const DEFAULT_SYSTEM_ROOTS: &[&str] = &[
        "/var/www/html",
        "/var/www",
        "/srv/www/htdocs",
        "/srv/www",
        "/usr/share/nginx/html",
    ];
    let raw_after_colon = body_after_code
        .find("server configuration:")
        .map(|idx| body_after_code[idx + "server configuration:".len()..].trim())
        .unwrap_or_else(|| body_after_code.trim());
    let raw_target = raw_after_colon
        .strip_prefix("uri ")
        .or_else(|| raw_after_colon.strip_prefix("URI "))
        .unwrap_or(raw_after_colon)
        .trim();

    let rel = doc_roots
        .iter()
        .find_map(|dr| strip_root_prefix(raw_target, dr))
        .or_else(|| {
            DEFAULT_SYSTEM_ROOTS
                .iter()
                .find_map(|dr| strip_root_prefix(raw_target, dr))
        })
        .or_else(|| {
            ["/tmp/.", "/var/tmp/."].iter().find_map(|pfx| {
                raw_target
                    .strip_prefix(pfx)
                    .map(|rest| rest.find('/').map_or("/", |i| &rest[i..]))
            })
        })
        .unwrap_or(raw_target);

    let rel_lower = rel.to_ascii_lowercase();
    let has_dot_probe_segment = rel_lower
        .split('/')
        .any(|seg| seg.starts_with('.') && seg != "." && seg != ".." && seg != ".well-known");
    has_dot_probe_segment
        || rel_lower.contains("xmlrpc")
        || rel_lower.contains("wp-")
        || rel_lower.contains(".php")
        || rel_lower.contains(".env")
}

fn classify_error_message(
    is_sinkhole: bool,
    module: &str,
    level: &str,
    code: Option<&str>,
    body_after_code: &str,
    full_msg: &str,
    doc_roots: &[String],
) -> (ErrorDisposition, String, String) {
    if matches!(level, "notice" | "info" | "debug") || level.starts_with("trace") {
        return (
            ErrorDisposition::LifecycleNotice,
            code.unwrap_or(module).to_string(),
            full_msg.to_string(),
        );
    }

    if is_sinkhole {
        return (
            ErrorDisposition::ScannerBlock,
            "sinkhole_error".to_string(),
            "Blocked raw-IP / catch-all VirtualHost error".to_string(),
        );
    }

    let lower = body_after_code.to_ascii_lowercase();

    // Group high-cardinality scanner error-log bursts cleanly instead of creating 500 distinct URI rows
    if code == Some("AH10508") {
        return (
            ErrorDisposition::ScannerBlock,
            "AH10508:encoded_query_probe".to_string(),
            "Blocked '%3F' encoded query-smuggling rewrite probe".to_string(),
        );
    }

    if code == Some("AH10244") || lower.starts_with("invalid uri path") {
        return (
            ErrorDisposition::ScannerBlock,
            "AH10244:invalid_uri".to_string(),
            "Blocked malformed/double-encoded URI path probe".to_string(),
        );
    }

    if matches!(code, Some("AH00135" | "AH00126" | "AH00566")) {
        return (
            ErrorDisposition::ScannerBlock,
            "core:malformed_request".to_string(),
            "Rejected fuzzed HTTP method or malformed request line".to_string(),
        );
    }

    if code == Some("AH01630") && is_ah01630_scanner_target(body_after_code, doc_roots) {
        return (
            ErrorDisposition::ScannerBlock,
            "AH01630:denied_probe".to_string(),
            "Denied access to protected dotfile or blocked script path".to_string(),
        );
    }

    if matches!(code, Some("AH01264" | "AH01265" | "AH02811")) && lower.contains("cgi-bin") {
        return (
            ErrorDisposition::ScannerBlock,
            "cgid:cgi_bin_probe".to_string(),
            "Rejected exploit probe targeting /cgi-bin/".to_string(),
        );
    }

    if matches!(code, Some("AH02032" | "AH02042" | "AH02039")) {
        return (
            ErrorDisposition::ScannerBlock,
            "ssl:sni_mismatch".to_string(),
            "Rejected TLS/SNI hostname mismatch from scanner".to_string(),
        );
    }

    let key = format!("{}:{}:{}", module, level, full_msg);
    (
        ErrorDisposition::ActionableServerError,
        key,
        full_msg.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apache_error_log_notices_scanner_blocks_and_real_errors() {
        let banner = parse_error_line(
            "[Sun Dec 13 12:46:03.158093 2026] [mpm_event:notice] [pid 4985:tid 4985] AH00489: Apache/2.4.62 (Rocky Linux) OpenSSL/3.5.10 configured -- resuming normal operations",
            false,
        )
        .unwrap();
        assert_eq!(banner.disposition, ErrorDisposition::LifecycleNotice);
        assert_eq!(
            banner.server_banner.as_deref(),
            Some("Apache/2.4.62 (Rocky Linux) OpenSSL/3.5.10")
        );
        assert!(banner.is_restart);

        let dotfile = parse_error_line(
            "[Mon Dec 14 10:33:20.354751 2026] [authz_core:error] [pid 46229:tid 46364] [client 10.0.0.22:55480] AH01630: client denied by server configuration: /var/www/html/.git",
            false,
        )
        .unwrap();
        assert_eq!(dotfile.disposition, ErrorDisposition::ScannerBlock);
        assert_eq!(dotfile.client_ip.as_deref(), Some("10.0.0.22"));

        let well_known_ok = parse_error_line(
            "[Mon Dec 14 10:33:21.000000 2026] [authz_core:error] [pid 46229:tid 46364] [client 198.51.100.12:55481] AH01630: client denied by server configuration: /var/www/html/.well-known/acme-challenge/token",
            false,
        )
        .unwrap();
        assert_eq!(
            well_known_ok.disposition,
            ErrorDisposition::ActionableServerError
        );

        let well_known_dotprobe = parse_error_line(
            "[Mon Dec 14 10:33:22.000000 2026] [authz_core:error] [pid 46229:tid 46364] [client 198.51.100.13:55482] AH01630: client denied by server configuration: /var/www/html/.well-known/.htaccess",
            false,
        )
        .unwrap();
        assert_eq!(
            well_known_dotprobe.disposition,
            ErrorDisposition::ScannerBlock
        );
        assert_eq!(well_known_dotprobe.group_key, "AH01630:denied_probe");

        let tmp_locked = parse_error_line(
            "[Mon Dec 14 10:33:23.000000 2026] [authz_core:error] [pid 46229:tid 46364] [client 203.0.113.10:50001] AH01630: client denied by server configuration: /tmp/.tmpAbCdEf/www/locked.html",
            false,
        )
        .unwrap();
        assert_eq!(
            tmp_locked.disposition,
            ErrorDisposition::ActionableServerError
        );

        let tmp_env = parse_error_line(
            "[Mon Dec 14 10:33:24.000000 2026] [authz_core:error] [pid 46229:tid 46364] [client 198.51.100.14:55483] AH01630: client denied by server configuration: /tmp/.tmpAbCdEf/www/.env",
            false,
        )
        .unwrap();
        assert_eq!(tmp_env.disposition, ErrorDisposition::ScannerBlock);
        assert_eq!(tmp_env.group_key, "AH01630:denied_probe");

        let double_enc = parse_error_line(
            "[Fri Dec 04 18:15:32.841422 2026] [core:error] [pid 37488:tid 37621] [client 198.51.100.205:12790] AH10244: invalid URI path (/backend/%%32%65env)",
            false,
        )
        .unwrap();
        assert_eq!(double_enc.disposition, ErrorDisposition::ScannerBlock);

        let real_perm_err = parse_error_line(
            "[Mon Dec 14 11:20:00.000000 2026] [core:error] [pid 4985:tid 4990] (13)Permission denied: [client 203.0.113.10:51234] AH00035: access to /brochure.html denied (filesystem path '/var/www/html/brochure.html') because search permissions are missing",
            false,
        )
        .unwrap();
        assert_eq!(
            real_perm_err.disposition,
            ErrorDisposition::ActionableServerError
        );
        assert_eq!(real_perm_err.code.as_deref(), Some("AH00035"));
        assert_eq!(real_perm_err.client_ip.as_deref(), Some("203.0.113.10"));

        let real_perm_err_2 = parse_error_line(
            "[Mon Dec 14 11:20:02.000000 2026] [core:error] [pid 4985:tid 4991] (13)Permission denied: [client 203.0.113.99:60001] AH00035: access to /brochure.html denied (filesystem path '/var/www/html/brochure.html') because search permissions are missing",
            false,
        )
        .unwrap();
        assert_eq!(real_perm_err.group_key, real_perm_err_2.group_key);

        let trace_line = parse_error_line(
            "[Mon Dec 14 11:21:00.000000 2026] [rewrite:trace3] [pid 4985:tid 4992] applying pattern '^/$' to uri '/'",
            false,
        )
        .unwrap();
        assert_eq!(trace_line.disposition, ErrorDisposition::LifecycleNotice);
        assert!(!should_retain_error_entry(&trace_line));

        // Unbracketed IPv6 without port and bracketed IPv6 with port inside `[client ...]`
        let ipv6_unbracketed = parse_error_line(
            "[Mon Dec 14 11:22:00.000000 2026] [core:error] [pid 10] [client ::1] File does not exist: /var/www/html/AH00035:fake",
            false,
        )
        .unwrap();
        assert_eq!(ipv6_unbracketed.client_ip.as_deref(), Some("::1"));
        assert_eq!(ipv6_unbracketed.code, None);

        let ipv6_bracketed = parse_error_line(
            "[Mon Dec 14 11:22:01.000000 2026] [core:error] [pid 10] [client [2001:db8::1]:54321] AH00035: access denied",
            false,
        )
        .unwrap();
        assert_eq!(ipv6_bracketed.client_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(ipv6_bracketed.code.as_deref(), Some("AH00035"));
    }

    #[test]
    fn lifecycle_ah_codes_distinguish_sigterm_graceful_reload_and_resuming_banner() {
        let sigterm = parse_error_line(
            "[Sun Dec 13 12:45:00.000000 2026] [mpm_event:notice] [pid 100] AH00491: caught SIGTERM, shutting down",
            false,
        )
        .unwrap();
        assert!(!sigterm.is_graceful_reload);
        assert!(!sigterm.is_restart);

        let graceful = parse_error_line(
            "[Sun Dec 13 12:46:00.000000 2026] [mpm_event:notice] [pid 100] AH00493: SIGUSR1 received.  Doing graceful restart",
            false,
        )
        .unwrap();
        assert!(graceful.is_graceful_reload);

        let resume_after_graceful = parse_error_line(
            "[Sun Dec 13 12:46:01.000000 2026] [mpm_event:notice] [pid 100] AH00489: Apache/2.4.62 (Rocky Linux) configured -- resuming normal operations",
            false,
        )
        .unwrap();
        let cold_boot_resume = parse_error_line(
            "[Sun Dec 13 13:30:00.000000 2026] [mpm_event:notice] [pid 200] AH00489: Apache/2.4.62 (Rocky Linux) configured -- resuming normal operations",
            false,
        )
        .unwrap();

        let chunk = ErrorChunk {
            source_name: "error_log".to_string(),
            is_sinkhole: false,
            inferred_vhost: None,
            entries: Arc::new(vec![
                sigterm,
                graceful,
                resume_after_graceful,
                cold_boot_resume,
            ]),
        };
        let summary = summarize_error_chunks_unbounded(&[chunk], None, None);
        assert_eq!(summary.graceful_reloads, 1);
        assert_eq!(summary.restarts, 1);
    }

    #[test]
    fn skips_oversized_error_lines_and_symlink_directory_cycles() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let huge = "X".repeat(MAX_ERROR_LINE_BYTES + 4096);
        let valid = "[Mon Dec 14 11:20:00.000000 2026] [core:error] [pid 1:tid 1] [client 203.0.113.10:1234] AH00035: access denied";
        fs::write(
            dir.path().join("error_log"),
            format!("{}\n{}\n", huge, valid),
        )
        .unwrap();

        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        symlink(dir.path(), sub.join("cycle")).unwrap();

        let mut scanner = ErrorLogScanner::new();
        let chunks = scanner.scan(dir.path(), None);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].entries.len(), 1);
    }

    #[test]
    fn classifies_ah10508_as_scanner_block_and_truncates_utf8_messages() {
        let ah10508 = parse_error_line(
            "[Mon Dec 14 11:21:00.000000 2026] [rewrite:error] [pid 10:tid 10] [client 203.0.113.55:40000] AH10508: Unsafe URL with %3f URL rewritten without UnsafeAllow3F",
            false,
        )
        .unwrap();
        assert_eq!(ah10508.disposition, ErrorDisposition::ScannerBlock);
        assert_eq!(ah10508.group_key, "AH10508:encoded_query_probe");

        // Multi-byte UTF-8 boundary right across MAX_ERROR_MSG_BYTES must not panic or exceed cap
        let prefix = "Z".repeat(MAX_ERROR_MSG_BYTES - 1);
        let long_msg = format!(
            "[Mon Dec 14 11:22:00.000000 2026] [core:error] [pid 10:tid 10] AH00999: {}€tail",
            prefix
        );
        let parsed = parse_error_line(&long_msg, false).unwrap();
        assert!(parsed.sample_message.len() <= MAX_ERROR_MSG_BYTES);
        assert!(!parsed.sample_message.contains("tail"));
        assert!(parsed.group_key.ends_with(&parsed.sample_message));
    }

    #[test]
    fn enforces_incremental_error_entry_cap_and_handles_other_bucket() {
        use crate::scanner::compute_offset_fingerprints;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("error_log");
        let line = "[Mon Dec 14 11:20:00.000000 2026] [core:error] [pid 1:tid 1] AH00035: denied\n";
        fs::write(&path, format!("{}{}", line, line)).unwrap();

        let mut file = File::open(&path).unwrap();
        let initial_len = line.len() as u64;
        let (head_len, head_fingerprint, tail_len, tail_fingerprint) =
            compute_offset_fingerprints(&mut file, initial_len);
        let seed_entry = parse_error_line(line.trim(), false).unwrap();
        let cached = CachedPlainErrorFile {
            last_offset: initial_len,
            head_len,
            head_fingerprint,
            tail_len,
            tail_fingerprint,
            entries: Arc::new(vec![seed_entry; MAX_ERROR_ENTRIES_PER_FILE]),
        };

        let updated = scan_plain_error_file(
            &mut file,
            (line.len() * 2) as u64,
            false,
            false,
            Some(&cached),
            &[],
        )
        .expect("incremental scan");
        assert_eq!(updated.entries.len(), MAX_ERROR_ENTRIES_PER_FILE);

        let mut other_stat = ErrorGroupStat {
            group_key: "(other_apache_events)".to_string(),
            code: Some("AH00035".to_string()),
            observed_codes: vec!["AH00035".to_string()],
            module_level: "core:error".to_string(),
            count: 5,
            unique_ips: 2,
            ..ErrorGroupStat::default()
        };
        populate_baseline_explanation(&mut other_stat, false);
        assert!(other_stat.title.contains("Other Grouped Apache Events"));
    }
}
