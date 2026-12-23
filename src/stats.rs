use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, NaiveDate, Timelike, Utc};
use serde::Serialize;

use crate::analytics::{AnalyticsReport, build_analytics_report};
use crate::errorlog::{
    ErrorChunk, ErrorDisposition, ErrorGroupStat, ErrorIpSample, ErrorLogSummary,
    summarize_error_chunks_unbounded,
};
use crate::geoip::{GeoIpDb, IpGeoInfo, LoadedGeoDbInfo};
use crate::github::GitHubReleasesReport;
use crate::httpd::{
    ConfigFinding, HttpdConfig, LogFormatInfo, RoutingRuleKind, RuleResolution, VHostInfo,
};
use crate::parser::{LogEntry, StringInterner};
#[cfg(test)]
use crate::scanner::ScanOutput;
use crate::scanner::{
    CompactScanOutput, EntryChunk, FOLDED_FLAG_HTTP10_MOZ, FOLDED_FLAG_IS_BOT, FileStreamSlice,
    FoldedFileNoise, SPECIAL_NOISE_KEYS_LEN, SourceFileInfo, append_post_classified_noise,
    stream_slice_entries, stream_slice_entries_for_ip,
};
use crate::webroot::{
    BrokenSourceLink, ExposedArtifact, SecurityTxtInfo, SitemapAudit, WebRootAudit,
};

/// Maximum daily span to zero-fill empty days so corrupted epoch timestamps cannot
/// allocate tens of thousands of empty timeline buckets.
const MAX_DAILY_ZERO_FILL_DAYS: i64 = 400;
const MAX_SOURCES_PER_ISSUE: usize = 256;

fn is_mutation_method(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

fn is_always_probe_artifact_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".env"
            | ".sql"
            | ".bak"
            | ".old"
            | ".orig"
            | ".swp"
            | ".swo"
            | ".save"
            | ".log"
            | ".ini"
            | ".cfg"
            | ".conf"
            | ".pem"
            | ".key"
    )
}

pub(crate) fn is_verified_crawler_ua(ua: &str) -> bool {
    let lower = ua.to_ascii_lowercase();
    [
        "googlebot",
        "googleother",
        "adsbot-google",
        "bingbot",
        "applebot",
        "duckduckbot",
        "gptbot",
        "oai-searchbot",
        "chatgpt-user",
        "claudebot",
        "perplexitybot",
        "facebookexternalhit",
        "twitterbot",
        "slackbot",
        "linkedinbot",
        "discordbot",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Query parameters for computing an aggregated report.
#[derive(Debug, Clone, Default)]
pub struct ReportFilter {
    /// "24h", "7d", "30d", or "all"
    pub range: String,
    pub exclude_bots: bool,
    pub exclude_noise: bool,
    pub vhost: Option<String>,
}

/// Site-wide learned context (valid 200-OK routes, served file extensions, own hostnames,
/// and automated scanner/scraper IPs) precomputed once when a scan completes.
#[derive(Debug, Default)]
pub struct SiteContext {
    pub ok_paths: HashSet<String>,
    pub ok_extensions: HashSet<String>,
    pub site_hosts: HashSet<String>,
    pub scanner_ips: HashSet<String>,
    pub automated_ips: HashSet<String>,
    pub site_has_modern_http: bool,
}

#[derive(Default)]
struct IpProfile<'a> {
    ok: u32,
    unreferred_err: u32,
    probe: u32,
    bot_hits: u32,
    non_bot_hits: u32,
    verified_crawler_hits: u32,
    distinct_human_uas: HashSet<&'a str>,
    unreferred_err_paths: HashSet<&'a str>,
}

impl SiteContext {
    #[cfg(test)]
    pub fn from_chunks(chunks: &[EntryChunk]) -> Self {
        Self::from_chunks_with_system(chunks, None, None)
    }

    #[cfg(test)]
    pub fn from_chunks_with_system(
        chunks: &[EntryChunk],
        httpd: Option<&HttpdConfig>,
        webroot: Option<&WebRootAudit>,
    ) -> Self {
        Self::from_chunks_with_system_all(chunks, httpd, webroot, None)
    }

    #[cfg(test)]
    pub fn from_chunks_with_system_all(
        chunks: &[EntryChunk],
        httpd: Option<&HttpdConfig>,
        webroot: Option<&WebRootAudit>,
        extra_webroots: Option<&HashMap<String, WebRootAudit>>,
    ) -> Self {
        Self::from_compact_chunks(chunks, &[], httpd, webroot, extra_webroots)
    }

    pub(crate) fn from_compact_chunks(
        chunks: &[EntryChunk],
        folded_noise: &[Arc<FoldedFileNoise>],
        httpd: Option<&HttpdConfig>,
        webroot: Option<&WebRootAudit>,
        extra_webroots: Option<&HashMap<String, WebRootAudit>>,
    ) -> Self {
        let mut ok_paths = HashSet::new();
        let mut ok_extensions = HashSet::new();
        let mut site_hosts = HashSet::new();
        let mut subresource_ref_hosts = HashSet::new();
        let mut fallback_200_ref_hosts = HashSet::new();
        let mut site_has_modern_http = false;

        if let Some(h) = httpd {
            for host in h.all_site_hosts() {
                let norm = normalize_host(&host);
                if !norm.is_empty()
                    && !norm.contains('*')
                    && !norm.contains('?')
                    && !is_ip_literal(&norm)
                {
                    add_host_with_www_pair(&mut site_hosts, &norm);
                }
            }
        }

        let seed_from_webroot =
            |wr: &WebRootAudit, ok_p: &mut HashSet<String>, ok_e: &mut HashSet<String>| {
                for path in wr.assets.keys() {
                    let lower_p = path.to_ascii_lowercase();
                    if lower_p.contains("/.") && !lower_p.starts_with("/.well-known/") {
                        continue;
                    }
                    if let Some(ext) = path_extension_lower(path) {
                        if is_always_probe_artifact_ext(&ext) {
                            continue;
                        }
                        ok_e.insert(ext);
                    }
                    ok_p.insert(path.clone());
                }
                for dir_route in wr.dir_index_map.keys() {
                    ok_p.insert(dir_route.clone());
                }
            };

        if let Some(wr) = webroot {
            seed_from_webroot(wr, &mut ok_paths, &mut ok_extensions);
        }
        if let Some(extras) = extra_webroots {
            for wr in extras.values() {
                seed_from_webroot(wr, &mut ok_paths, &mut ok_extensions);
            }
        }

        // Pass 1: discover valid 200/204/206/304 paths, extensions, and own site hostnames.
        for chunk in chunks {
            if chunk.is_sinkhole {
                continue;
            }
            for host in extract_hosts_from_filename(&chunk.source_name) {
                site_hosts.insert(host);
            }

            for entry in chunk.entries.iter() {
                if !entry.is_http10
                    && !matches!(entry.method, "(empty)" | "(malformed)" | "(other)")
                {
                    site_has_modern_http = true;
                }
                if let Some(ref vh) = entry.vhost {
                    let h = normalize_host(vh);
                    if !h.is_empty()
                        && !is_ip_literal(&h)
                        && !matches!(h.as_str(), "null.localdomain" | "_default_" | "localhost")
                    {
                        add_host_with_www_pair(&mut site_hosts, &h);
                    }
                }

                if matches!(entry.status, 200 | 204 | 206 | 304) && !entry.has_probe_query {
                    let lower_p = entry.path.to_ascii_lowercase();
                    let is_dotfile =
                        lower_p.contains("/.") && !lower_p.starts_with("/.well-known/");
                    let ext_opt = path_extension_lower(&lower_p);
                    let is_artifact_ext =
                        ext_opt.as_deref().is_some_and(is_always_probe_artifact_ext);

                    if !is_dotfile && !is_artifact_ext {
                        ok_paths.insert(entry.path.to_string());
                        if matches!(entry.status, 200 | 206)
                            && let Some(ext) = ext_opt
                        {
                            ok_extensions.insert(ext);
                        }
                    }

                    if let Some(ref referer) = entry.referer
                        && let Some((raw_host, _)) = parse_http_url(referer)
                    {
                        let h = normalize_host(raw_host);
                        if !h.is_empty()
                            && !is_ip_literal(&h)
                            && !is_search_engine_host(&h)
                            && !is_social_or_community_host(&h)
                        {
                            if is_core_subresource(&entry.path) {
                                subresource_ref_hosts.insert(h);
                            } else {
                                fallback_200_ref_hosts.insert(h);
                            }
                        }
                    }
                }
            }
        }

        for folded in folded_noise {
            if folded.is_sinkhole {
                continue;
            }
            if folded.has_modern_http {
                site_has_modern_http = true;
            }
            for h in &folded.vhosts {
                if !h.is_empty()
                    && !is_ip_literal(h)
                    && !matches!(h.as_ref(), "null.localdomain" | "_default_" | "localhost")
                {
                    add_host_with_www_pair(&mut site_hosts, h);
                }
            }
        }

        let has_httpd_hosts = httpd.is_some() && !site_hosts.is_empty();
        if !has_httpd_hosts {
            for h in subresource_ref_hosts {
                add_host_with_www_pair(&mut site_hosts, &h);
            }
        }
        if site_hosts.is_empty() {
            for h in fallback_200_ref_hosts {
                add_host_with_www_pair(&mut site_hosts, &h);
            }
        }

        // Pass 2: profile per-IP unreferred-error & exploit-probe ratios across all logs.
        let mut ip_profiles: HashMap<&str, IpProfile<'_>> = HashMap::new();
        for chunk in chunks {
            let chunk_vh = resolve_chunk_vhost(&chunk.source_name, chunk.is_sinkhole, httpd);
            for entry in chunk.entries.iter() {
                let effective_vh = entry
                    .vhost
                    .as_deref()
                    .map(normalize_host)
                    .filter(|s| !s.is_empty() && s != "-")
                    .or_else(|| chunk_vh.clone());
                let prof = ip_profiles.entry(entry.ip.as_ref()).or_default();
                let ua_opt = entry.user_agent.as_deref();
                let is_spoofed_http10_browser = site_has_modern_http
                    && entry.is_http10
                    && ua_opt.is_some_and(|ua| ua.starts_with("Mozilla/5.0"));
                if entry.is_bot || is_spoofed_http10_browser {
                    prof.bot_hits = prof.bot_hits.saturating_add(1);
                    if ua_opt.is_some_and(is_verified_crawler_ua) {
                        prof.verified_crawler_hits = prof.verified_crawler_hits.saturating_add(1);
                    }
                } else {
                    prof.non_bot_hits = prof.non_bot_hits.saturating_add(1);
                    if let Some(ua) = ua_opt
                        && !ua.is_empty()
                        && prof.distinct_human_uas.len() < 4
                    {
                        prof.distinct_human_uas.insert(ua);
                    }
                }

                let is_probe = chunk.is_sinkhole
                    || matches!(entry.method, "(malformed)" | "(other)")
                    || entry.has_probe_query
                    || is_obvious_probe_path(&entry.path, &ok_paths, &ok_extensions);

                if is_probe {
                    prof.probe = prof.probe.saturating_add(1);
                    prof.unreferred_err = prof.unreferred_err.saturating_add(1);
                    if prof.unreferred_err_paths.len() < 16 {
                        prof.unreferred_err_paths.insert(entry.path.as_ref());
                    }
                } else if (200..400).contains(&entry.status) {
                    prof.ok = prof.ok.saturating_add(1);
                } else if (400..500).contains(&entry.status) {
                    let path_lower = entry.path.to_ascii_lowercase();
                    let is_browser_discovery =
                        path_lower == "/favicon.ico" || is_metadata_path(&path_lower);
                    let parsed_ref = entry.referer.as_deref().and_then(parse_http_url);
                    let has_valid_internal_referer = parsed_ref.is_some_and(|(h, rp)| {
                        let rh = normalize_host(h);
                        site_hosts.contains(&rh)
                            && ok_paths.contains(rp)
                            && rp != entry.path.as_ref()
                            && !is_unreferenced_local_referer_4xx(
                                &entry.path,
                                entry.status,
                                effective_vh.as_deref(),
                                &rh,
                                rp,
                                httpd,
                                webroot,
                                extra_webroots,
                            )
                    });
                    let has_legit_external_inbound_referer = !entry.is_bot
                        && !is_spoofed_http10_browser
                        && matches!(entry.status, 404 | 410)
                        && parsed_ref.is_some_and(|(h, _)| {
                            let rh = normalize_host(h);
                            !rh.is_empty()
                                && rh.contains('.')
                                && !site_hosts.contains(&rh)
                                && !is_ip_literal(&rh)
                                && !is_search_engine_host(&rh)
                        });

                    if !is_browser_discovery
                        && !has_valid_internal_referer
                        && !has_legit_external_inbound_referer
                    {
                        prof.unreferred_err = prof.unreferred_err.saturating_add(1);
                        if prof.unreferred_err_paths.len() < 16 {
                            prof.unreferred_err_paths.insert(entry.path.as_ref());
                        }
                    }
                }
            }
        }

        for folded in folded_noise {
            for (ip, fp) in folded.ips.iter().zip(folded.ip_profiles.iter()) {
                let prof = ip_profiles.entry(ip.as_ref()).or_default();
                prof.bot_hits = prof.bot_hits.saturating_add(fp.bot_hits);
                prof.verified_crawler_hits = prof
                    .verified_crawler_hits
                    .saturating_add(fp.verified_crawler_hits);
                prof.non_bot_hits = prof.non_bot_hits.saturating_add(fp.non_bot_hits);
                for ua in &fp.human_uas {
                    if prof.distinct_human_uas.len() >= 4 {
                        break;
                    }
                    prof.distinct_human_uas.insert(ua.as_ref());
                }
                if site_has_modern_http {
                    prof.bot_hits = prof.bot_hits.saturating_add(fp.http10_mozilla_hits);
                    prof.verified_crawler_hits = prof
                        .verified_crawler_hits
                        .saturating_add(fp.http10_mozilla_verified_hits);
                } else {
                    prof.non_bot_hits = prof.non_bot_hits.saturating_add(fp.http10_mozilla_hits);
                    for ua in &fp.http10_mozilla_uas {
                        if prof.distinct_human_uas.len() >= 4 {
                            break;
                        }
                        prof.distinct_human_uas.insert(ua.as_ref());
                    }
                }
                prof.probe = prof.probe.saturating_add(fp.unconditional_probes);
                prof.unreferred_err = prof.unreferred_err.saturating_add(fp.unreferred_errs);
                for path in &fp.unreferred_err_paths {
                    if prof.unreferred_err_paths.len() >= 16 {
                        break;
                    }
                    prof.unreferred_err_paths.insert(path.as_ref());
                }
                let mut matched_conditional = false;
                for (path, cnt) in &fp.conditional_probes {
                    if is_obvious_probe_path(path.as_ref(), &ok_paths, &ok_extensions) {
                        matched_conditional = true;
                        prof.probe = prof.probe.saturating_add(*cnt);
                    }
                }
                if fp.overflow_conditional_probes > 0 && (matched_conditional || prof.probe > 0) {
                    prof.probe = prof.probe.saturating_add(fp.overflow_conditional_probes);
                }
            }
        }

        let mut scanner_ips = HashSet::new();
        let mut automated_ips = HashSet::new();
        for (ip, prof) in ip_profiles {
            let total = (prof.ok as u64) + (prof.unreferred_err as u64);
            let is_shared_human_nat = prof.distinct_human_uas.len() >= 2
                && prof.non_bot_hits >= 8
                && (prof.non_bot_hits as u64) > (prof.probe as u64).saturating_mul(5);
            let is_pure_known_crawler = prof.probe == 0
                && prof.verified_crawler_hits > 0
                && prof.verified_crawler_hits == prof.bot_hits
                && prof.non_bot_hits == 0;

            let revealed_bot_ip = !is_shared_human_nat
                && prof.bot_hits >= 1
                && prof.non_bot_hits <= prof.bot_hits.saturating_mul(2);

            let is_scanner = !is_shared_human_nat
                && !is_pure_known_crawler
                && ((prof.probe >= 1 && (prof.unreferred_err >= prof.ok || revealed_bot_ip))
                    || (prof.probe >= 2 && (prof.probe as u64) * 2 >= (prof.ok as u64))
                    || (prof.ok == 0 && prof.unreferred_err >= 4)
                    || (prof.unreferred_err >= prof.ok && prof.unreferred_err_paths.len() >= 5)
                    || (total >= 5 && (prof.unreferred_err as u64) * 5 > total * 3));
            if is_scanner {
                scanner_ips.insert(ip.to_string());
            }
            let is_dir_scraper = !is_shared_human_nat
                && !is_pure_known_crawler
                && prof.unreferred_err_paths.len() >= 5
                && prof.unreferred_err >= 6
                && (prof.unreferred_err as u64) * 4 >= (prof.ok as u64);
            if is_scanner
                || is_dir_scraper
                || revealed_bot_ip
                || (!is_shared_human_nat && (prof.probe >= 2 || (prof.probe == 1 && prof.ok <= 2)))
            {
                automated_ips.insert(ip.to_string());
            }
        }

        Self {
            ok_paths,
            ok_extensions,
            site_hosts,
            scanner_ips,
            automated_ips,
            site_has_modern_http,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum IssueCategory {
    Server5xx = 0,
    BrokenLink = 1,
    InboundLink = 2,
    Metadata = 3,
}

impl IssueCategory {
    fn as_str(self) -> &'static str {
        match self {
            Self::Server5xx => "server_5xx",
            Self::BrokenLink => "broken_link",
            Self::InboundLink => "inbound_link",
            Self::Metadata => "metadata",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum CachedDisposition {
    CleanTraffic,
    ActionableError {
        category: IssueCategory,
        source: Option<Arc<str>>,
    },
    ScannerNoise {
        special_key: Option<&'static str>,
    },
}

#[allow(clippy::too_many_arguments)]
fn is_unreferenced_local_referer_4xx(
    target_path: &str,
    status: u16,
    effective_vh: Option<&str>,
    referer_host: &str,
    referer_path: &str,
    httpd: Option<&HttpdConfig>,
    webroot: Option<&WebRootAudit>,
    extra_webroots: Option<&HashMap<String, WebRootAudit>>,
) -> bool {
    // Only filter missing-resource statuses (404/410); 403 on an existing file is a permissions denial.
    if !matches!(status, 404 | 410) {
        return false;
    }
    let empty_extras = HashMap::new();
    let extras = extra_webroots.unwrap_or(&empty_extras);

    let ref_wr = resolve_webroot_for_vhost(Some(referer_host), httpd, webroot, extras)
        .or_else(|| resolve_webroot_for_vhost(effective_vh, httpd, webroot, extras));
    let Some(ref_wr) = ref_wr else {
        return false;
    };

    // Only reject via DocumentRoot ground truth when the referring local route actually maps to
    // an audited static file in DocumentRoot (preserving Referer-based 404s for dynamic sub-apps).
    if resolve_request_disk_asset(referer_path, Some(referer_host), ref_wr, httpd).is_none()
        && resolve_request_disk_asset(referer_path, effective_vh, ref_wr, httpd).is_none()
    {
        return false;
    }

    let target_wr =
        resolve_webroot_for_vhost(effective_vh, httpd, webroot, extras).unwrap_or(ref_wr);

    // Keep historical 404s that have since been fixed on disk or handled by an Apache routing rule
    // so `partition_actionable_and_resolved` places them into `resolved_issues` (or flags a broken rule).
    if target_wr.exists_on_disk(target_path)
        || httpd.is_some_and(|h| h.resolve_url_rule(effective_vh, target_path).is_some())
    {
        return false;
    }

    if target_wr.source_references_missing_path(target_path) {
        return false;
    }
    if !std::ptr::eq(ref_wr, target_wr) && ref_wr.source_references_missing_path(target_path) {
        return false;
    }

    true
}

fn classify_entry_cached(
    entry: &LogEntry,
    is_sinkhole: bool,
    effective_vh: Option<&str>,
    ctx: &SiteContext,
    httpd: Option<&HttpdConfig>,
    webroot: Option<&WebRootAudit>,
    extra_webroots: &HashMap<String, WebRootAudit>,
) -> CachedDisposition {
    if is_sinkhole {
        return CachedDisposition::ScannerNoise {
            special_key: Some("(raw-IP sinkhole)"),
        };
    }
    if entry.method == "(malformed)" {
        return CachedDisposition::ScannerNoise {
            special_key: Some("(malformed request)"),
        };
    }
    if entry.method == "(other)" {
        return CachedDisposition::ScannerNoise {
            special_key: Some("(fuzzed HTTP verb)"),
        };
    }
    if entry.method == "(empty)" {
        return CachedDisposition::ScannerNoise {
            special_key: Some("(empty / timeout)"),
        };
    }

    // Protocol/method/timeout errors on raw sockets or disallowed verbs against static files
    if matches!(entry.status, 400 | 405 | 408 | 501) {
        return CachedDisposition::ScannerNoise { special_key: None };
    }

    let parsed_ref = entry
        .referer
        .as_deref()
        .and_then(parse_http_url)
        .map(|(h, p)| (normalize_host(h), p));

    // Real 5xx server failures (500, 502, 503, 504, etc.) — evaluated before probe-path
    // filtering so completely down endpoints (e.g. /api/graphql, .php/.py scripts) and
    // backend crashes triggered by probes always surface as Server5xx.
    if (500..=599).contains(&entry.status) {
        let source = parsed_ref.and_then(|(rh, rp)| {
            if ctx.site_hosts.contains(&rh) {
                Some(Arc::from(rp))
            } else if !rh.is_empty() {
                Some(Arc::from(rh.as_str()))
            } else {
                None
            }
        });
        return CachedDisposition::ActionableError {
            category: IssueCategory::Server5xx,
            source,
        };
    }

    if entry.has_probe_query
        || is_obvious_probe_path(&entry.path, &ctx.ok_paths, &ctx.ok_extensions)
    {
        return CachedDisposition::ScannerNoise { special_key: None };
    }

    let is_scanner_ip = ctx.scanner_ips.contains(entry.ip.as_ref());
    let is_spoofed_http10_browser = ctx.site_has_modern_http
        && entry.is_http10
        && entry
            .user_agent
            .as_deref()
            .is_some_and(|ua| ua.starts_with("Mozilla/5.0"));
    let is_automated_client =
        entry.is_bot || is_spoofed_http10_browser || ctx.automated_ips.contains(entry.ip.as_ref());

    if entry.status < 400 {
        if is_scanner_ip {
            return CachedDisposition::ScannerNoise { special_key: None };
        }
        return CachedDisposition::CleanTraffic;
    }

    let path_lower = entry.path.to_ascii_lowercase();
    let is_actionable_4xx_code = matches!(entry.status, 403 | 404 | 410 | 451);

    // Standard discovery, SEO, PWA, and security metadata files
    if !is_scanner_ip && is_actionable_4xx_code && is_metadata_path(&path_lower) {
        let source = parsed_ref.and_then(|(rh, rp)| {
            if ctx.site_hosts.contains(&rh) && rp != entry.path.as_ref() {
                Some(Arc::from(rp))
            } else {
                None
            }
        });
        return CachedDisposition::ActionableError {
            category: IssueCategory::Metadata,
            source,
        };
    }

    // Missing root /favicon.ico requested by browsers or non-scanner clients
    if !is_scanner_ip && is_actionable_4xx_code && path_lower == "/favicon.ico" {
        let source = parsed_ref.and_then(|(rh, rp)| {
            if ctx.site_hosts.contains(&rh) && rp != entry.path.as_ref() {
                Some(Arc::from(rp))
            } else {
                None
            }
        });
        return CachedDisposition::ActionableError {
            category: IssueCategory::BrokenLink,
            source,
        };
    }

    // Broken internal link/asset or external inbound link encountered by a real (non-bot,
    // non-scraper) client.
    if !is_scanner_ip
        && !is_automated_client
        && is_actionable_4xx_code
        && let Some((ref rh, rp)) = parsed_ref
    {
        if ctx.site_hosts.contains(rh) && ctx.ok_paths.contains(rp) && rp != entry.path.as_ref() {
            if is_unreferenced_local_referer_4xx(
                &entry.path,
                entry.status,
                effective_vh,
                rh,
                rp,
                httpd,
                webroot,
                Some(extra_webroots),
            ) {
                return CachedDisposition::ScannerNoise { special_key: None };
            }
            return CachedDisposition::ActionableError {
                category: IssueCategory::BrokenLink,
                source: Some(Arc::from(rp)),
            };
        }

        // Broken inbound link (404/410) from an external site (GitHub, HN, Reddit, blogs, etc.),
        // excluding search-engine hosts which distributed scanners routinely spoof in `Referer`.
        if matches!(entry.status, 404 | 410)
            && !rh.is_empty()
            && rh.contains('.')
            && !ctx.site_hosts.contains(rh)
            && !is_ip_literal(rh)
            && !is_search_engine_host(rh)
        {
            return CachedDisposition::ActionableError {
                category: IssueCategory::InboundLink,
                source: Some(Arc::from(rh.as_str())),
            };
        }
    }

    CachedDisposition::ScannerNoise { special_key: None }
}

fn resolve_chunk_vhost(
    source_name: &str,
    is_sinkhole: bool,
    httpd: Option<&HttpdConfig>,
) -> Option<String> {
    if is_sinkhole {
        return None;
    }
    if let Some(h) = httpd
        && let Some((vh, sink)) = h.match_log_source(source_name)
    {
        if sink {
            return None;
        }
        if let Some(name) = vh {
            let norm = normalize_host(name);
            if !norm.is_empty() {
                return Some(norm);
            }
        }
    }
    infer_vhost_from_source_name(source_name, is_sinkhole).map(|s| normalize_host(&s))
}

/// Zero-allocation `%v:%p` stripper when `raw` is already lowercase; falls back to `norm_pool`
/// when `raw` contained uppercase characters.
pub(crate) fn canonical_entry_vhost<'a>(
    entry: &'a LogEntry,
    inferred_vh: Option<&'a str>,
    norm_pool: &'a HashMap<String, String>,
) -> Option<&'a str> {
    if let Some(ref raw_arc) = entry.vhost {
        let raw = raw_arc.as_ref();
        if let Some(pooled) = norm_pool.get(raw) {
            return if pooled.is_empty() {
                inferred_vh
            } else {
                Some(pooled.as_str())
            };
        }
        let trimmed = raw.trim();
        let without_port = if let Some(bracketed) = trimmed.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or(bracketed)
        } else if trimmed.matches(':').count() == 1 {
            trimmed.split(':').next().unwrap_or(trimmed)
        } else {
            trimmed
        };
        let clean = without_port.trim_end_matches('.');
        if clean.is_empty() || clean == "-" {
            return inferred_vh;
        }
        return Some(clean);
    }
    inferred_vh
}

type PrecomputedVhostMeta = (
    Vec<Option<String>>,
    Vec<String>,
    HashMap<String, String>,
    Option<DateTime<Utc>>,
);

fn precompute_vhosts_and_latest_compact(
    chunks: &[EntryChunk],
    folded_noise: &[Arc<FoldedFileNoise>],
    httpd: Option<&HttpdConfig>,
) -> PrecomputedVhostMeta {
    let mut chunk_inferred_vhosts = Vec::with_capacity(chunks.len());
    let mut vhosts_set: HashSet<String> = HashSet::new();
    let mut vhost_norm_pool: HashMap<String, String> = HashMap::new();
    let max_reasonable = Utc::now() + Duration::hours(24);
    let mut latest_reasonable: Option<DateTime<Utc>> = None;
    let mut latest_any: Option<DateTime<Utc>> = None;

    for (idx, chunk) in chunks.iter().enumerate() {
        let inferred = resolve_chunk_vhost(&chunk.source_name, chunk.is_sinkhole, httpd);
        for e in chunk.entries.iter() {
            if let Some(ref vh_arc) = e.vhost {
                let raw = vh_arc.as_ref();
                if raw.bytes().any(|b| b.is_ascii_uppercase()) && !vhost_norm_pool.contains_key(raw)
                {
                    let n = normalize_host(raw);
                    vhost_norm_pool
                        .insert(raw.to_string(), if n == "-" { String::new() } else { n });
                }
            }
            if !chunk.is_sinkhole
                && let Some(vh) = canonical_entry_vhost(e, inferred.as_deref(), &vhost_norm_pool)
                && !vh.is_empty()
                && !is_ip_literal(vh)
                && !matches!(vh, "null.localdomain" | "_default_")
            {
                vhosts_set.insert(vh.to_string());
            }
            if latest_any.is_none_or(|cur| e.timestamp > cur) {
                latest_any = Some(e.timestamp);
            }
            if e.timestamp <= max_reasonable
                && latest_reasonable.is_none_or(|cur| e.timestamp > cur)
            {
                latest_reasonable = Some(e.timestamp);
            }
        }
        if let Some(folded) = folded_noise.get(idx) {
            for raw in &folded.raw_uppercase_vhosts {
                if !vhost_norm_pool.contains_key(raw.as_ref()) {
                    let n = normalize_host(raw);
                    vhost_norm_pool
                        .insert(raw.to_string(), if n == "-" { String::new() } else { n });
                }
            }
            if !folded.is_sinkhole && !folded.hits.is_empty() {
                if folded.vhosts.is_empty() {
                    if let Some(ref inf) = inferred
                        && !inf.is_empty()
                        && !is_ip_literal(inf)
                        && !matches!(inf.as_str(), "null.localdomain" | "_default_")
                    {
                        vhosts_set.insert(inf.clone());
                    }
                } else {
                    for vh in &folded.vhosts {
                        if !vh.is_empty()
                            && !is_ip_literal(vh)
                            && !matches!(vh.as_ref(), "null.localdomain" | "_default_")
                        {
                            vhosts_set.insert(vh.to_string());
                        }
                    }
                    if let Some(ref inf) = inferred
                        && !inf.is_empty()
                        && !is_ip_literal(inf)
                        && !matches!(inf.as_str(), "null.localdomain" | "_default_")
                        && folded.hits.iter().any(|h| h.vhost_idx == 0)
                    {
                        vhosts_set.insert(inf.clone());
                    }
                }
            }
            if let Some(ts) = folded.latest_any_ts
                && latest_any.is_none_or(|cur| ts > cur)
            {
                latest_any = Some(ts);
            }
            if let Some(ts) = folded.latest_reasonable_ts
                && latest_reasonable.is_none_or(|cur| ts > cur)
            {
                latest_reasonable = Some(ts);
            }
        }
        chunk_inferred_vhosts.push(inferred);
    }

    let mut available_vhosts: Vec<String> = vhosts_set.into_iter().collect();
    available_vhosts.sort();
    (
        chunk_inferred_vhosts,
        available_vhosts,
        vhost_norm_pool,
        latest_reasonable.or(latest_any),
    )
}

fn resolve_webroot_for_vhost<'a>(
    vhost: Option<&str>,
    httpd: Option<&HttpdConfig>,
    primary: Option<&'a WebRootAudit>,
    extra: &'a HashMap<String, WebRootAudit>,
) -> Option<&'a WebRootAudit> {
    if !extra.is_empty()
        && let Some(h) = httpd
        && let Some(dr) = h.document_root_for_vhost(vhost)
    {
        let key = crate::webroot::normalize_docroot_key(dr);
        if let Some(wr) = extra.get(&key) {
            return Some(wr);
        }
        if let Some(p) = primary
            && crate::webroot::normalize_docroot_key(&p.web_root) == key
        {
            return Some(p);
        }
    }
    primary
}

type IssueKey = (Arc<str>, bool);
type VhostOpenSetMap = HashMap<Arc<str>, Option<HashSet<Option<Arc<str>>>>>;
type CandidateErrorEvent = (DateTime<Utc>, Arc<str>, bool, Option<Arc<str>>);

#[derive(Default)]
struct OpenIssueVhostMaps {
    err_4xx: VhostOpenSetMap,
    err_5xx: VhostOpenSetMap,
}

impl OpenIssueVhostMaps {
    fn is_open_at(&self, path: &str, is_5xx: bool, effective_vh: Option<&str>) -> bool {
        let map = if is_5xx { &self.err_5xx } else { &self.err_4xx };
        let Some(vh_filter_opt) = map.get(path) else {
            return false;
        };
        match vh_filter_opt {
            None => true,
            Some(open_vhs) => open_vhs.iter().any(|cand| cand.as_deref() == effective_vh),
        }
    }
}

/// Thread-safe immutable snapshot of the most recent log, httpd config, and webroot scan.
#[derive(Debug)]
pub struct Snapshot {
    pub log_dir: String,
    pub chunks: Vec<EntryChunk>,
    pub error_chunks: Vec<ErrorChunk>,
    pub httpd: Option<HttpdConfig>,
    pub webroot: Option<WebRootAudit>,
    pub extra_webroots: HashMap<String, WebRootAudit>,
    pub geoip: Option<Arc<GeoIpDb>>,
    pub total_entries: usize,
    pub retained_entries: usize,
    pub files: Vec<SourceFileInfo>,
    pub site_context: SiteContext,
    pub available_vhosts: Vec<String>,
    pub latest_timestamp: Option<DateTime<Utc>>,
    pub scanned_at: DateTime<Utc>,
    pub scan_duration_ms: u64,
    pub(crate) ip_geo: HashMap<String, IpGeoInfo>,
    pub(crate) chunk_inferred_vhosts: Vec<Option<String>>,
    pub(crate) vhost_norm_pool: HashMap<String, String>,
    pub(crate) chunk_dispositions: Vec<Vec<CachedDisposition>>,
    pub(crate) folded_noise: Vec<Arc<FoldedFileNoise>>,
    pub(crate) stream_files: Vec<FileStreamSlice>,
    pub(crate) earliest_non_sinkhole_ts: Option<DateTime<Utc>>,
    pub(crate) earliest_non_sinkhole_ts_by_vhost: HashMap<String, DateTime<Utc>>,
    pub(crate) full_asset_hits_by_root: HashMap<String, HashSet<String>>,
    pub(crate) latest_ok_by_vhost_method_path: HashMap<(String, bool, String), DateTime<Utc>>,
    pub(crate) latest_ok_by_method_path: HashMap<(bool, String), DateTime<Utc>>,
}

impl Snapshot {
    pub fn empty(log_dir: String) -> Self {
        Self {
            log_dir,
            chunks: Vec::new(),
            error_chunks: Vec::new(),
            httpd: None,
            webroot: None,
            extra_webroots: HashMap::new(),
            geoip: None,
            total_entries: 0,
            retained_entries: 0,
            files: Vec::new(),
            site_context: SiteContext::default(),
            available_vhosts: Vec::new(),
            latest_timestamp: None,
            scanned_at: Utc::now(),
            scan_duration_ms: 0,
            ip_geo: HashMap::new(),
            chunk_inferred_vhosts: Vec::new(),
            vhost_norm_pool: HashMap::new(),
            chunk_dispositions: Vec::new(),
            folded_noise: Vec::new(),
            stream_files: Vec::new(),
            earliest_non_sinkhole_ts: None,
            earliest_non_sinkhole_ts_by_vhost: HashMap::new(),
            full_asset_hits_by_root: HashMap::new(),
            latest_ok_by_vhost_method_path: HashMap::new(),
            latest_ok_by_method_path: HashMap::new(),
        }
    }

    pub fn webroot_for_vhost(&self, vhost: Option<&str>) -> Option<&WebRootAudit> {
        resolve_webroot_for_vhost(
            vhost,
            self.httpd.as_ref(),
            self.webroot.as_ref(),
            &self.extra_webroots,
        )
    }

    pub(crate) fn entry_vhost<'a>(
        &'a self,
        entry: &'a LogEntry,
        inferred_vh: Option<&'a str>,
    ) -> Option<&'a str> {
        canonical_entry_vhost(entry, inferred_vh, &self.vhost_norm_pool)
    }

    pub(crate) fn earliest_non_sinkhole_timestamp(
        &self,
        explicit_vh: Option<&str>,
    ) -> Option<DateTime<Utc>> {
        match explicit_vh {
            Some(vh) => self.earliest_non_sinkhole_ts_by_vhost.get(vh).copied(),
            None => self.earliest_non_sinkhole_ts,
        }
    }

    pub(crate) fn lookup_ip_geo(&self, ip: &str) -> Option<&IpGeoInfo> {
        self.ip_geo.get(ip)
    }

    pub(crate) fn latest_ok_timestamp(
        &self,
        vhost: Option<&str>,
        is_mutation: bool,
        path: &str,
    ) -> Option<DateTime<Utc>> {
        if let Some(vh) = vhost.filter(|v| !v.is_empty()) {
            let norm_vh = normalize_host(vh);
            if let Some(&ts) =
                self.latest_ok_by_vhost_method_path
                    .get(&(norm_vh, is_mutation, path.to_string()))
            {
                return Some(ts);
            }
            if self.available_vhosts.is_empty() {
                return self
                    .latest_ok_by_method_path
                    .get(&(is_mutation, path.to_string()))
                    .copied();
            }
            return None;
        }
        self.latest_ok_by_method_path
            .get(&(is_mutation, path.to_string()))
            .copied()
    }

    #[cfg(test)]
    pub fn from_scan(log_dir: String, scan: ScanOutput) -> Self {
        Self::from_system_scan(log_dir, scan, Vec::new(), None, None)
    }

    #[cfg(test)]
    pub fn from_system_scan(
        log_dir: String,
        scan: ScanOutput,
        error_chunks: Vec<ErrorChunk>,
        httpd: Option<HttpdConfig>,
        webroot: Option<WebRootAudit>,
    ) -> Self {
        Self::from_system_scan_full(log_dir, scan, error_chunks, httpd, webroot, HashMap::new())
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn from_system_scan_full(
        log_dir: String,
        scan: ScanOutput,
        error_chunks: Vec<ErrorChunk>,
        httpd: Option<HttpdConfig>,
        webroot: Option<WebRootAudit>,
        extra_webroots: HashMap<String, WebRootAudit>,
    ) -> Self {
        Self::from_system_scan_with_geoip(
            log_dir,
            scan,
            error_chunks,
            httpd,
            webroot,
            extra_webroots,
            None,
        )
    }

    #[cfg(test)]
    pub fn from_system_scan_with_geoip(
        log_dir: String,
        mut scan: ScanOutput,
        error_chunks: Vec<ErrorChunk>,
        httpd: Option<HttpdConfig>,
        webroot: Option<WebRootAudit>,
        extra_webroots: HashMap<String, WebRootAudit>,
        geoip: Option<Arc<GeoIpDb>>,
    ) -> Self {
        if let Some(ref h) = httpd {
            for chunk in &mut scan.chunks {
                if let Some((_, true)) = h.match_log_source(&chunk.source_name) {
                    chunk.is_sinkhole = true;
                }
            }
            for file in &mut scan.files {
                if let Some((_, true)) = h.match_log_source(&file.name) {
                    file.sinkhole = true;
                }
            }
        }

        let site_context = SiteContext::from_chunks_with_system_all(
            &scan.chunks,
            httpd.as_ref(),
            webroot.as_ref(),
            Some(&extra_webroots),
        );
        let (chunk_inferred_vhosts, available_vhosts, vhost_norm_pool, latest_timestamp) =
            precompute_vhosts_and_latest_compact(&scan.chunks, &[], httpd.as_ref());

        let mut chunk_dispositions = Vec::with_capacity(scan.chunks.len());
        let mut full_asset_hits_by_root: HashMap<String, HashSet<String>> = HashMap::new();
        let mut latest_ok_by_vhost_method_path: HashMap<(String, bool, String), DateTime<Utc>> =
            HashMap::new();
        let mut latest_ok_by_method_path: HashMap<(bool, String), DateTime<Utc>> = HashMap::new();

        for (chunk, inferred_vh) in scan.chunks.iter().zip(chunk_inferred_vhosts.iter()) {
            let mut disp_vec = Vec::with_capacity(chunk.entries.len());
            for entry in chunk.entries.iter() {
                let effective_vh = if chunk.is_sinkhole {
                    None
                } else {
                    canonical_entry_vhost(entry, inferred_vh.as_deref(), &vhost_norm_pool)
                };
                disp_vec.push(classify_entry_cached(
                    entry,
                    chunk.is_sinkhole,
                    effective_vh,
                    &site_context,
                    httpd.as_ref(),
                    webroot.as_ref(),
                    &extra_webroots,
                ));

                if chunk.is_sinkhole {
                    continue;
                }
                let is_scanner = site_context.scanner_ips.contains(entry.ip.as_ref());

                if !is_scanner && matches!(entry.status, 200..=299 | 304) {
                    let is_mut = is_mutation_method(entry.method);
                    latest_ok_by_method_path
                        .entry((is_mut, entry.path.to_string()))
                        .and_modify(|cur| {
                            if entry.timestamp > *cur {
                                *cur = entry.timestamp;
                            }
                        })
                        .or_insert(entry.timestamp);
                    if let Some(vh) = effective_vh {
                        latest_ok_by_vhost_method_path
                            .entry((vh.to_string(), is_mut, entry.path.to_string()))
                            .and_modify(|cur| {
                                if entry.timestamp > *cur {
                                    *cur = entry.timestamp;
                                }
                            })
                            .or_insert(entry.timestamp);
                    }
                }

                if (200..400).contains(&entry.status)
                    && !is_scanner
                    && let Some(wr) = resolve_webroot_for_vhost(
                        effective_vh,
                        httpd.as_ref(),
                        webroot.as_ref(),
                        &extra_webroots,
                    )
                    && let Some(asset_path) =
                        resolve_request_disk_asset(&entry.path, effective_vh, wr, httpd.as_ref())
                {
                    full_asset_hits_by_root
                        .entry(wr.web_root.clone())
                        .or_default()
                        .insert(asset_path.to_string());
                }
            }
            chunk_dispositions.push(disp_vec);
        }

        // Precompute GeoIP / ASN lookups once per unique IP across access and error logs
        let fallback_geo = GeoIpDb::default();
        let active_geo = geoip.as_deref().unwrap_or(&fallback_geo);
        let mut ip_geo: HashMap<String, IpGeoInfo> = HashMap::new();
        let mut seen_ips: HashSet<&str> = HashSet::new();
        for chunk in &scan.chunks {
            for entry in chunk.entries.iter() {
                let ip_str = entry.ip.as_ref();
                if seen_ips.insert(ip_str) {
                    let info = active_geo.lookup_str(ip_str);
                    if info.network_type != "unknown"
                        || info.country_code.is_some()
                        || info.asn.is_some()
                    {
                        ip_geo.insert(ip_str.to_string(), info);
                    }
                }
            }
        }
        for echunk in &error_chunks {
            for eentry in echunk.entries.iter() {
                if let Some(ref cip) = eentry.client_ip
                    && seen_ips.insert(cip.as_str())
                {
                    let info = active_geo.lookup_str(cip.as_str());
                    if info.network_type != "unknown"
                        || info.country_code.is_some()
                        || info.asn.is_some()
                    {
                        ip_geo.insert(cip.clone(), info);
                    }
                }
            }
        }

        let retained_entries = scan.chunks.iter().map(|c| c.entries.len()).sum();

        Self {
            log_dir,
            chunks: scan.chunks,
            error_chunks,
            httpd,
            webroot,
            extra_webroots,
            geoip,
            total_entries: scan.total_entries,
            retained_entries,
            files: scan.files,
            site_context,
            available_vhosts,
            latest_timestamp,
            scanned_at: scan.scanned_at,
            scan_duration_ms: scan.scan_duration_ms,
            ip_geo,
            chunk_inferred_vhosts,
            vhost_norm_pool,
            chunk_dispositions,
            folded_noise: Vec::new(),
            stream_files: Vec::new(),
            earliest_non_sinkhole_ts: None,
            earliest_non_sinkhole_ts_by_vhost: HashMap::new(),
            full_asset_hits_by_root,
            latest_ok_by_vhost_method_path,
            latest_ok_by_method_path,
        }
    }

    pub(crate) fn from_compact_scan(
        log_dir: String,
        mut scan: CompactScanOutput,
        error_chunks: Vec<ErrorChunk>,
        httpd: Option<HttpdConfig>,
        webroot: Option<WebRootAudit>,
        extra_webroots: HashMap<String, WebRootAudit>,
        geoip: Option<Arc<GeoIpDb>>,
    ) -> Self {
        if let Some(ref h) = httpd {
            for file in &mut scan.files {
                if let Some((_, true)) = h.match_log_source(&file.name) {
                    file.sinkhole = true;
                }
            }
        }

        let site_context = SiteContext::from_compact_chunks(
            &scan.chunks,
            &scan.folded_noise,
            httpd.as_ref(),
            webroot.as_ref(),
            Some(&extra_webroots),
        );
        let (chunk_inferred_vhosts, available_vhosts, vhost_norm_pool, latest_timestamp) =
            precompute_vhosts_and_latest_compact(&scan.chunks, &scan.folded_noise, httpd.as_ref());

        let anchor = latest_timestamp.unwrap_or_else(Utc::now);
        let max_reasonable_ts = anchor + Duration::hours(24);
        let mut earliest_non_sinkhole_ts: Option<DateTime<Utc>> = None;
        let mut earliest_non_sinkhole_ts_by_vhost: HashMap<String, DateTime<Utc>> = HashMap::new();

        let mut record_earliest = |ts: DateTime<Utc>, vh_opt: Option<&str>| {
            if ts > max_reasonable_ts {
                return;
            }
            if earliest_non_sinkhole_ts.is_none_or(|cur| ts < cur) {
                earliest_non_sinkhole_ts = Some(ts);
            }
            if let Some(vh) = vh_opt
                && let Some(cur) = earliest_non_sinkhole_ts_by_vhost.get_mut(vh)
            {
                if ts < *cur {
                    *cur = ts;
                }
            } else if let Some(vh) = vh_opt {
                earliest_non_sinkhole_ts_by_vhost.insert(vh.to_string(), ts);
            }
        };

        let mut final_chunks = Vec::with_capacity(scan.chunks.len());
        let mut final_folded = Vec::with_capacity(scan.folded_noise.len());
        let mut chunk_dispositions = Vec::with_capacity(scan.chunks.len());
        let mut retained_entries = 0usize;
        let mut full_asset_hits_by_root: HashMap<String, HashSet<String>> = HashMap::new();
        let mut latest_ok_by_vhost_method_path: HashMap<(String, bool, String), DateTime<Utc>> =
            HashMap::new();
        let mut latest_ok_by_method_path: HashMap<(bool, String), DateTime<Utc>> = HashMap::new();

        for ((chunk, folded), inferred_vh) in scan
            .chunks
            .into_iter()
            .zip(scan.folded_noise)
            .zip(chunk_inferred_vhosts.iter())
        {
            if !folded.is_sinkhole && !folded.hits.is_empty() {
                let fast_path = folded.vhosts.is_empty()
                    && folded
                        .max_ts_secs
                        .and_then(|s| DateTime::from_timestamp(s, 0))
                        .is_some_and(|t| t <= max_reasonable_ts);
                if fast_path {
                    if let Some(min_ts) = folded
                        .min_ts_secs
                        .and_then(|s| DateTime::from_timestamp(s, 0))
                    {
                        record_earliest(min_ts, inferred_vh.as_deref());
                    }
                } else {
                    for hit in &folded.hits {
                        if let Some(ts) = DateTime::from_timestamp(hit.ts_secs, 0) {
                            let effective_vh = if hit.vhost_idx == 0 {
                                inferred_vh.as_deref()
                            } else {
                                folded
                                    .vhosts
                                    .get((hit.vhost_idx - 1) as usize)
                                    .map(|v| v.as_ref())
                            };
                            record_earliest(ts, effective_vh);
                        }
                    }
                }
            }

            let mut kept_entries: Option<Vec<LogEntry>> = None;
            let mut kept_disps: Vec<CachedDisposition> = Vec::with_capacity(chunk.entries.len());
            let mut post_fold: Vec<(&LogEntry, &str)> = Vec::new();

            for (entry_idx, entry) in chunk.entries.iter().enumerate() {
                let effective_vh = if chunk.is_sinkhole {
                    None
                } else {
                    canonical_entry_vhost(entry, inferred_vh.as_deref(), &vhost_norm_pool)
                };
                if !chunk.is_sinkhole {
                    record_earliest(entry.timestamp, effective_vh);
                }

                let disp = classify_entry_cached(
                    entry,
                    chunk.is_sinkhole,
                    effective_vh,
                    &site_context,
                    httpd.as_ref(),
                    webroot.as_ref(),
                    &extra_webroots,
                );

                if !chunk.is_sinkhole {
                    let is_scanner = site_context.scanner_ips.contains(entry.ip.as_ref());
                    if !is_scanner && matches!(entry.status, 200..=299 | 304) {
                        let is_mut = is_mutation_method(entry.method);
                        latest_ok_by_method_path
                            .entry((is_mut, entry.path.to_string()))
                            .and_modify(|cur| {
                                if entry.timestamp > *cur {
                                    *cur = entry.timestamp;
                                }
                            })
                            .or_insert(entry.timestamp);
                        if let Some(vh) = effective_vh {
                            latest_ok_by_vhost_method_path
                                .entry((vh.to_string(), is_mut, entry.path.to_string()))
                                .and_modify(|cur| {
                                    if entry.timestamp > *cur {
                                        *cur = entry.timestamp;
                                    }
                                })
                                .or_insert(entry.timestamp);
                        }
                    }
                    if (200..400).contains(&entry.status)
                        && !is_scanner
                        && let Some(wr) = resolve_webroot_for_vhost(
                            effective_vh,
                            httpd.as_ref(),
                            webroot.as_ref(),
                            &extra_webroots,
                        )
                        && let Some(asset_path) = resolve_request_disk_asset(
                            &entry.path,
                            effective_vh,
                            wr,
                            httpd.as_ref(),
                        )
                    {
                        full_asset_hits_by_root
                            .entry(wr.web_root.clone())
                            .or_default()
                            .insert(asset_path.to_string());
                    }
                }

                let is_needed_for_crawler = !chunk.is_sinkhole
                    && !site_context.scanner_ips.contains(entry.ip.as_ref())
                    && (entry.is_bot || site_context.automated_ips.contains(entry.ip.as_ref()))
                    && !matches!(entry.method, "(empty)" | "(malformed)" | "(other)")
                    && !entry.has_probe_query;

                if let CachedDisposition::ScannerNoise { special_key } = disp
                    && !is_needed_for_crawler
                {
                    if kept_entries.is_none() {
                        kept_entries = Some(chunk.entries[..entry_idx].to_vec());
                    }
                    post_fold.push((entry, special_key.unwrap_or(entry.path.as_ref())));
                    continue;
                }

                if let Some(ref mut kept) = kept_entries {
                    kept.push(entry.clone());
                }
                kept_disps.push(disp);
            }

            let next_folded = if post_fold.is_empty() {
                drop(post_fold);
                folded
            } else {
                append_post_classified_noise(&folded, post_fold)
            };
            let final_chunk = if let Some(mut kept) = kept_entries {
                kept.shrink_to_fit();
                retained_entries += kept.len();
                EntryChunk {
                    source_name: chunk.source_name,
                    is_sinkhole: chunk.is_sinkhole,
                    entries: Arc::new(kept),
                }
            } else {
                retained_entries += chunk.entries.len();
                chunk
            };

            final_chunks.push(final_chunk);
            final_folded.push(next_folded);
            kept_disps.shrink_to_fit();
            chunk_dispositions.push(kept_disps);
        }

        // Precompute GeoIP / ASN lookups once per unique IP across retained entries, folded noise, and error logs
        let fallback_geo = GeoIpDb::default();
        let active_geo = geoip.as_deref().unwrap_or(&fallback_geo);
        let mut ip_geo: HashMap<String, IpGeoInfo> = HashMap::new();
        let mut seen_ips: HashSet<Arc<str>> = HashSet::new();
        let mut record_geo = |ip_arc: &Arc<str>| {
            if !seen_ips.contains(ip_arc.as_ref()) {
                seen_ips.insert(Arc::clone(ip_arc));
                let info = active_geo.lookup_str(ip_arc.as_ref());
                if info.network_type != "unknown"
                    || info.country_code.is_some()
                    || info.asn.is_some()
                {
                    ip_geo.insert(ip_arc.to_string(), info);
                }
            }
        };
        for chunk in &final_chunks {
            for entry in chunk.entries.iter() {
                record_geo(&entry.ip);
            }
        }
        for folded in &final_folded {
            for ip in &folded.ips {
                record_geo(ip);
            }
        }
        for echunk in &error_chunks {
            for eentry in echunk.entries.iter() {
                if let Some(ref cip) = eentry.client_ip
                    && !seen_ips.contains(cip.as_str())
                {
                    let arc_ip: Arc<str> = Arc::from(cip.as_str());
                    seen_ips.insert(arc_ip);
                    let info = active_geo.lookup_str(cip.as_str());
                    if info.network_type != "unknown"
                        || info.country_code.is_some()
                        || info.asn.is_some()
                    {
                        ip_geo.insert(cip.clone(), info);
                    }
                }
            }
        }

        Self {
            log_dir,
            chunks: final_chunks,
            error_chunks,
            httpd,
            webroot,
            extra_webroots,
            geoip,
            total_entries: scan.total_entries,
            retained_entries,
            files: scan.files,
            site_context,
            available_vhosts,
            latest_timestamp,
            scanned_at: scan.scanned_at,
            scan_duration_ms: scan.scan_duration_ms,
            ip_geo,
            chunk_inferred_vhosts,
            vhost_norm_pool,
            chunk_dispositions,
            folded_noise: final_folded,
            stream_files: scan.stream_files,
            earliest_non_sinkhole_ts,
            earliest_non_sinkhole_ts_by_vhost,
            full_asset_hits_by_root,
            latest_ok_by_vhost_method_path,
            latest_ok_by_method_path,
        }
    }

    pub fn entry_count(&self) -> usize {
        self.total_entries
    }

    pub fn retained_entry_count(&self) -> usize {
        self.retained_entries
    }

    #[cfg(test)]
    pub fn build_report(&self, filter: &ReportFilter, top_n: usize) -> StatsReport {
        let empty = HashSet::new();
        self.build_report_with_ignores(filter, top_n, &empty, &empty)
    }

    #[cfg(test)]
    pub fn build_report_with_ignores(
        &self,
        filter: &ReportFilter,
        top_n: usize,
        config_ignored: &HashSet<String>,
        ui_ignored: &HashSet<String>,
    ) -> StatsReport {
        self.build_report_with_ignores_checked(filter, top_n, config_ignored, ui_ignored)
            .0
    }

    /// Builds a compiled report alongside a `stream_complete` flag (`false` only when an
    /// on-demand `exclude_noise=false` disk stream hit a mid-`logrotate` file replacement and
    /// synthesized noise totals from in-memory folded summaries).
    pub(crate) fn build_report_with_ignores_checked(
        &self,
        filter: &ReportFilter,
        top_n: usize,
        config_ignored: &HashSet<String>,
        ui_ignored: &HashSet<String>,
    ) -> (StatsReport, bool) {
        // Anchor relative time windows to the newest log timestamp (or now if empty)
        // so both live logs and historical archive inspections behave intuitively.
        let anchor = self.latest_timestamp.unwrap_or_else(Utc::now);
        let max_reasonable_ts = anchor + Duration::hours(24);
        let norm_filter_vhost = filter
            .vhost
            .as_deref()
            .map(normalize_host)
            .filter(|v| !v.is_empty());
        let normalized_range = match filter.range.as_str() {
            "24h" => "24h",
            "7d" => "7d",
            "30d" => "30d",
            _ => "all",
        };
        let cutoff: Option<DateTime<Utc>> = match normalized_range {
            "24h" => Some(anchor - Duration::hours(24)),
            "7d" => Some(anchor - Duration::days(7)),
            "30d" => Some(anchor - Duration::days(30)),
            _ => None,
        };

        let active_webroot = self.webroot_for_vhost(norm_filter_vhost.as_deref());
        let mut acc = ReportAccum::new(
            self,
            filter,
            cutoff,
            max_reasonable_ts,
            norm_filter_vhost.as_deref(),
            config_ignored,
            ui_ignored,
            active_webroot,
        );
        let mut stream_complete = true;

        if filter.exclude_noise || self.stream_files.is_empty() {
            for ((chunk, inferred_vh), disp_slice) in self
                .chunks
                .iter()
                .zip(self.chunk_inferred_vhosts.iter())
                .zip(self.chunk_dispositions.iter())
            {
                for (entry, disp) in chunk.entries.iter().zip(disp_slice.iter()) {
                    let effective_vh = if chunk.is_sinkhole {
                        None
                    } else {
                        self.entry_vhost(entry, inferred_vh.as_deref())
                    };
                    acc.process_entry(entry, disp, effective_vh);
                }
            }
            for (folded, inferred_vh) in self
                .folded_noise
                .iter()
                .zip(self.chunk_inferred_vhosts.iter())
            {
                acc.record_folded_noise_chunk(folded, inferred_vh.as_deref(), false);
            }
        } else {
            let mut stream_interner = StringInterner::default();
            for (idx, slice) in self.stream_files.iter().enumerate() {
                let inferred_vh = self
                    .chunk_inferred_vhosts
                    .get(idx)
                    .and_then(|v| v.as_deref());
                let res = stream_slice_entries(slice, &mut stream_interner, |entry| {
                    let effective_vh = if slice.is_sinkhole {
                        None
                    } else {
                        canonical_entry_vhost(&entry, inferred_vh, &self.vhost_norm_pool)
                    };
                    let disp = classify_entry_cached(
                        &entry,
                        slice.is_sinkhole,
                        effective_vh,
                        &self.site_context,
                        self.httpd.as_ref(),
                        self.webroot.as_ref(),
                        &self.extra_webroots,
                    );
                    acc.process_entry(&entry, &disp, effective_vh);
                });
                if res.is_err() {
                    stream_complete = false;
                    if let (Some(chunk), Some(disp_slice)) =
                        (self.chunks.get(idx), self.chunk_dispositions.get(idx))
                    {
                        for (entry, disp) in chunk.entries.iter().zip(disp_slice.iter()) {
                            let effective_vh = if chunk.is_sinkhole {
                                None
                            } else {
                                canonical_entry_vhost(entry, inferred_vh, &self.vhost_norm_pool)
                            };
                            acc.process_entry(entry, disp, effective_vh);
                        }
                    }
                    if let Some(folded) = self.folded_noise.get(idx) {
                        acc.record_folded_noise_chunk(folded, inferred_vh, true);
                    }
                }
            }
        }

        let ReportAccum {
            ignored_actionable_errors,
            scanner_noise_requests,
            actionable_map,
            ignored_map,
            scanner_noise_map,
            scanner_geo_acc,
            total_requests,
            total_bytes,
            bot_requests,
            status_2xx,
            status_3xx,
            status_4xx,
            status_5xx,
            first_ts,
            last_ts,
            unique_ips,
            status_counts,
            method_counts,
            mut hourly_buckets,
            candidate_actionable_events,
            paths,
            not_found,
            ips,
            referers,
            user_agents,
            vhosts,
            traffic_geo_acc,
            content_traffic,
            ..
        } = acc;

        let PartitionedIssues {
            actionable_issues,
            resolved_issues,
            open_path_vhosts,
            open_actionable_errors,
            resolved_actionable_errors,
            open_issue_count,
        } = partition_actionable_and_resolved(
            actionable_map,
            top_n,
            norm_filter_vhost.as_deref(),
            self,
        );
        let actionable_errors = open_actionable_errors;

        for (hour, path, is_5xx, effective_vh) in candidate_actionable_events {
            if open_path_vhosts.is_open_at(path.as_ref(), is_5xx, effective_vh.as_deref())
                && let Some(hb) = hourly_buckets.get_mut(&hour)
            {
                hb.actionable_errors += 1;
            }
        }

        // Choose hourly buckets for <= 72h spans, daily buckets otherwise
        let hourly = match (first_ts, last_ts) {
            (Some(a), Some(b)) => (b - a) <= Duration::hours(72),
            _ => true,
        };

        let timeline: Vec<TimelineBucket> = if let (Some(first), Some(last)) = (first_ts, last_ts) {
            if hourly {
                let start_hour = truncate_to_hour(first);
                let end_hour = truncate_to_hour(last);
                let num_buckets = ((end_hour - start_hour).num_hours().max(0) as usize) + 1;
                (0..num_buckets)
                    .map(|i| {
                        let ts = start_hour + Duration::hours(i as i64);
                        let label = ts.format("%Y-%m-%d %H:00").to_string();
                        if let Some(b) = hourly_buckets.get(&ts) {
                            TimelineBucket {
                                label,
                                requests: b.requests,
                                unique_visitors: b.visitors.len() as u64,
                                bytes: b.bytes,
                                errors_4xx: b.errors_4xx,
                                errors_5xx: b.errors_5xx,
                                actionable_errors: b.actionable_errors,
                            }
                        } else {
                            TimelineBucket {
                                label,
                                requests: 0,
                                unique_visitors: 0,
                                bytes: 0,
                                errors_4xx: 0,
                                errors_5xx: 0,
                                actionable_errors: 0,
                            }
                        }
                    })
                    .collect()
            } else {
                let mut daily_map: BTreeMap<NaiveDate, BucketAccum> = BTreeMap::new();
                for (hour, hb) in hourly_buckets {
                    let db = daily_map.entry(hour.date_naive()).or_default();
                    db.requests += hb.requests;
                    db.bytes += hb.bytes;
                    db.errors_4xx += hb.errors_4xx;
                    db.errors_5xx += hb.errors_5xx;
                    db.actionable_errors += hb.actionable_errors;
                    for ip in hb.visitors {
                        insert_arc_str(&mut db.visitors, &ip);
                    }
                }
                let start_day = first.date_naive();
                let end_day = last.date_naive();
                let span_days = (end_day - start_day).num_days();
                if span_days <= MAX_DAILY_ZERO_FILL_DAYS {
                    let num_buckets = (span_days.max(0) as usize) + 1;
                    (0..num_buckets)
                        .map(|i| {
                            let day = start_day + Duration::days(i as i64);
                            let label = day.format("%Y-%m-%d").to_string();
                            if let Some(b) = daily_map.get(&day) {
                                TimelineBucket {
                                    label,
                                    requests: b.requests,
                                    unique_visitors: b.visitors.len() as u64,
                                    bytes: b.bytes,
                                    errors_4xx: b.errors_4xx,
                                    errors_5xx: b.errors_5xx,
                                    actionable_errors: b.actionable_errors,
                                }
                            } else {
                                TimelineBucket {
                                    label,
                                    requests: 0,
                                    unique_visitors: 0,
                                    bytes: 0,
                                    errors_4xx: 0,
                                    errors_5xx: 0,
                                    actionable_errors: 0,
                                }
                            }
                        })
                        .collect()
                } else {
                    daily_map
                        .into_iter()
                        .map(|(day, b)| TimelineBucket {
                            label: day.format("%Y-%m-%d").to_string(),
                            requests: b.requests,
                            unique_visitors: b.visitors.len() as u64,
                            bytes: b.bytes,
                            errors_4xx: b.errors_4xx,
                            errors_5xx: b.errors_5xx,
                            actionable_errors: b.actionable_errors,
                        })
                        .collect()
                }
            }
        } else {
            Vec::new()
        };

        let status_codes: Vec<StatusCount> = status_counts
            .into_iter()
            .map(|(code, count)| StatusCount { code, count })
            .collect();

        let mut methods: Vec<MethodCount> = method_counts
            .into_iter()
            .map(|(method, count)| MethodCount {
                method: method.to_string(),
                count,
            })
            .collect();
        methods.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.method.cmp(&b.method)));

        let error_rate_pct = if total_requests > 0 {
            ((status_4xx + status_5xx) as f64 / total_requests as f64) * 100.0
        } else {
            0.0
        };

        let actionable_error_rate_pct = if total_requests > 0 {
            (actionable_errors as f64 / total_requests as f64) * 100.0
        } else {
            0.0
        };

        let ignored_issues = build_ignored_vec(
            ignored_map,
            config_ignored,
            ui_ignored,
            norm_filter_vhost.as_deref(),
            self,
        );

        let httpd_audit = self
            .httpd
            .as_ref()
            .map(|h| build_httpd_audit_report(h, self));

        let content_audit = content_traffic.map(|ct| {
            let full_hits = self.full_asset_hits_by_root.get(&ct.webroot.web_root);
            ct.finalize(full_hits, top_n)
        });

        let error_logs = if self.error_chunks.is_empty() {
            None
        } else {
            let mut summary = summarize_error_chunks_unbounded(
                &self.error_chunks,
                cutoff,
                norm_filter_vhost.as_deref(),
            );
            enrich_error_log_summary(
                &mut summary,
                self,
                cutoff,
                norm_filter_vhost.as_deref(),
                top_n,
            );
            Some(summary)
        };

        let analytics = build_analytics_report(
            self,
            anchor,
            normalized_range,
            cutoff,
            norm_filter_vhost.as_deref(),
            top_n,
        );

        let geoip = build_geo_report(
            self,
            traffic_geo_acc,
            total_requests,
            scanner_geo_acc,
            scanner_noise_requests,
            top_n,
        );

        let clamped_last_ts = last_ts.filter(|&t| t <= max_reasonable_ts);
        let age_ref_ts = if norm_filter_vhost.is_some() {
            clamped_last_ts.or(self.latest_timestamp)
        } else {
            self.latest_timestamp.or(clamped_last_ts)
        };
        let data_age_secs = age_ref_ts.map(|t| (Utc::now() - t).num_seconds().max(0) as u64);

        (
            StatsReport {
                summary: Summary {
                    version: env!("CARGO_PKG_VERSION"),
                    log_dir: self.log_dir.clone(),
                    range: normalized_range.to_string(),
                    granularity: if hourly { "hourly" } else { "daily" }.to_string(),
                    total_requests,
                    unique_visitors: unique_ips.len() as u64,
                    total_bytes,
                    bot_requests,
                    human_requests: total_requests.saturating_sub(bot_requests),
                    status_2xx,
                    status_3xx,
                    status_4xx,
                    status_5xx,
                    error_rate_pct: (error_rate_pct * 100.0).round() / 100.0,
                    actionable_errors,
                    open_actionable_errors,
                    open_issue_count,
                    resolved_actionable_errors,
                    ignored_actionable_errors,
                    actionable_error_rate_pct: (actionable_error_rate_pct * 100.0).round() / 100.0,
                    scanner_noise_requests,
                    first_timestamp: first_ts.map(|t| t.to_rfc3339()),
                    last_timestamp: last_ts.map(|t| t.to_rfc3339()),
                    data_age_secs,
                    scanned_at: self.scanned_at.to_rfc3339(),
                    scan_duration_ms: self.scan_duration_ms,
                },
                available_vhosts: self.available_vhosts.clone(),
                timeline,
                status_codes,
                methods,
                actionable_issues,
                resolved_issues,
                ignored_issues,
                top_scanner_noise: top_paths_vec(scanner_noise_map, top_n),
                top_paths: top_paths_vec(paths, top_n),
                top_not_found: top_paths_vec(not_found, top_n),
                top_ips: top_ip_vec(ips, top_n, self),
                top_referers: top_key_vec(referers, top_n),
                top_user_agents: top_key_vec(user_agents, top_n),
                top_vhosts: top_key_vec(vhosts, top_n),
                source_files: self.files.clone(),
                httpd_audit,
                content_audit,
                error_logs,
                analytics,
                geoip,
                github_releases: None,
            },
            stream_complete,
        )
    }

    /// Builds a chronological forensic activity report across all access and error log chunks
    /// for a single client IP address.
    pub fn inspect_ip(
        &self,
        raw_ip: &str,
        filter: &ReportFilter,
        max_events: usize,
    ) -> IpInspectorReport {
        let target_ip = raw_ip.trim();
        let limit = max_events.clamp(1, 1000);
        let anchor = self.latest_timestamp.unwrap_or_else(Utc::now);
        let max_reasonable_ts = anchor + Duration::hours(24);
        let norm_filter_vhost = filter
            .vhost
            .as_deref()
            .map(normalize_host)
            .filter(|v| !v.is_empty());
        let normalized_range = match filter.range.as_str() {
            "24h" => "24h",
            "7d" => "7d",
            "30d" => "30d",
            _ => "all",
        };
        let cutoff: Option<DateTime<Utc>> = match normalized_range {
            "24h" => Some(anchor - Duration::hours(24)),
            "7d" => Some(anchor - Duration::days(7)),
            "30d" => Some(anchor - Duration::days(30)),
            _ => None,
        };

        let mut all_time_requests = 0u64;
        let mut all_time_error_events = 0u64;
        let mut all_clean = 0u64;
        let mut all_noise = 0u64;
        let mut all_sinkhole = 0u64;
        let mut all_bot_hits = 0u64;
        let mut all_verified_crawler_hits = 0u64;
        let mut all_http10_spoof_hits = 0u64;

        let mut total_requests = 0u64;
        let mut error_log_events = 0u64;
        let mut total_bytes = 0u64;
        let mut status_2xx = 0u64;
        let mut status_3xx = 0u64;
        let mut status_4xx = 0u64;
        let mut status_5xx = 0u64;
        let mut clean_hits = 0u64;
        let mut actionable_hits = 0u64;
        let mut noise_hits = 0u64;
        let mut sinkhole_hits = 0u64;
        let mut first_ts: Option<DateTime<Utc>> = None;
        let mut last_ts: Option<DateTime<Utc>> = None;

        let mut vhost_map: HashMap<String, (u64, u64)> = HashMap::new();
        let mut status_counts: BTreeMap<u16, u64> = BTreeMap::new();
        let mut method_counts: HashMap<&'static str, u64> = HashMap::new();
        let mut ua_map: HashMap<String, (u64, bool)> = HashMap::new();
        let mut raw_events: Vec<(DateTime<Utc>, u8, IpTimelineEvent)> = Vec::new();

        let mut process_ip_entry = |entry: &LogEntry,
                                    disp: &CachedDisposition,
                                    source_name: &str,
                                    is_sinkhole: bool,
                                    inferred_vh: Option<&str>| {
            if entry.ip.as_ref() != target_ip {
                return;
            }
            all_time_requests += 1;
            if is_sinkhole {
                all_sinkhole += 1;
            }
            match disp {
                CachedDisposition::CleanTraffic => all_clean += 1,
                CachedDisposition::ScannerNoise { .. } => all_noise += 1,
                CachedDisposition::ActionableError { .. } => {}
            }
            let ua_opt = entry.user_agent.as_deref();
            let spoofed_http10 = self.site_context.site_has_modern_http
                && entry.is_http10
                && ua_opt.is_some_and(|ua| ua.starts_with("Mozilla/5.0"));
            if spoofed_http10 {
                all_http10_spoof_hits += 1;
            }
            if entry.is_bot || spoofed_http10 {
                all_bot_hits += 1;
                if ua_opt.is_some_and(is_verified_crawler_ua) {
                    all_verified_crawler_hits += 1;
                }
            }

            if let Some(c) = cutoff
                && (entry.timestamp < c || entry.timestamp > max_reasonable_ts)
            {
                return;
            }
            let effective_vh = if is_sinkhole {
                None
            } else {
                canonical_entry_vhost(entry, inferred_vh, &self.vhost_norm_pool)
            };
            if let Some(ref target_vh) = norm_filter_vhost
                && effective_vh != Some(target_vh.as_str())
            {
                return;
            }

            total_requests += 1;
            total_bytes += entry.bytes;
            match entry.status {
                200..=299 => status_2xx += 1,
                300..=399 => status_3xx += 1,
                400..=499 => status_4xx += 1,
                500..=599 => status_5xx += 1,
                _ => {}
            }
            if first_ts.is_none_or(|cur| entry.timestamp < cur) {
                first_ts = Some(entry.timestamp);
            }
            if last_ts.is_none_or(|cur| entry.timestamp > cur) {
                last_ts = Some(entry.timestamp);
            }

            let disp_label = if is_sinkhole {
                sinkhole_hits += 1;
                noise_hits += 1;
                "sinkhole"
            } else {
                match disp {
                    CachedDisposition::CleanTraffic => {
                        clean_hits += 1;
                        "clean"
                    }
                    CachedDisposition::ActionableError { .. } => {
                        actionable_hits += 1;
                        "actionable"
                    }
                    CachedDisposition::ScannerNoise { .. } => {
                        noise_hits += 1;
                        "noise"
                    }
                }
            };

            let vh_label = if is_sinkhole {
                "(raw-IP sinkhole)".to_string()
            } else {
                effective_vh.unwrap_or("(default)").to_string()
            };
            let vf = vhost_map.entry(vh_label.clone()).or_insert((0, 0));
            vf.0 += 1;
            vf.1 += entry.bytes;

            *status_counts.entry(entry.status).or_insert(0) += 1;
            *method_counts.entry(entry.method).or_insert(0) += 1;
            if let Some(ua) = ua_opt
                && !ua.is_empty()
            {
                if let Some(ua_acc) = ua_map.get_mut(ua) {
                    ua_acc.0 += 1;
                } else {
                    ua_map.insert(ua.to_string(), (1, entry.is_bot || spoofed_http10));
                }
            }

            raw_events.push((
                entry.timestamp,
                0,
                IpTimelineEvent {
                    kind: "access",
                    timestamp: entry.timestamp.to_rfc3339(),
                    source_file: source_name.to_string(),
                    vhost: Some(vh_label),
                    disposition: disp_label,
                    method: Some(entry.method.to_string()),
                    path: Some(entry.path.to_string()),
                    campaign: entry.campaign.as_ref().map(|c| c.to_string()),
                    status: Some(entry.status),
                    bytes: Some(entry.bytes),
                    referer: entry.referer.as_ref().map(|r| r.to_string()),
                    user_agent: entry.user_agent.as_ref().map(|u| u.to_string()),
                    is_http10: entry.is_http10,
                    code: None,
                    level: None,
                    message: None,
                },
            ));
        };

        if self.stream_files.is_empty() {
            for ((chunk, inferred_vh), disp_slice) in self
                .chunks
                .iter()
                .zip(self.chunk_inferred_vhosts.iter())
                .zip(self.chunk_dispositions.iter())
            {
                for (entry, disp) in chunk.entries.iter().zip(disp_slice.iter()) {
                    process_ip_entry(
                        entry,
                        disp,
                        &chunk.source_name,
                        chunk.is_sinkhole,
                        inferred_vh.as_deref(),
                    );
                }
            }
        } else {
            let mut fallback_folded_slices: Vec<(usize, &str, Option<&str>)> = Vec::new();
            for (idx, slice) in self.stream_files.iter().enumerate() {
                let inferred_vh = self
                    .chunk_inferred_vhosts
                    .get(idx)
                    .and_then(|v| v.as_deref());
                match stream_slice_entries_for_ip(slice, target_ip) {
                    Ok(entries) => {
                        for entry in &entries {
                            let effective_vh = if slice.is_sinkhole {
                                None
                            } else {
                                canonical_entry_vhost(entry, inferred_vh, &self.vhost_norm_pool)
                            };
                            let disp = classify_entry_cached(
                                entry,
                                slice.is_sinkhole,
                                effective_vh,
                                &self.site_context,
                                self.httpd.as_ref(),
                                self.webroot.as_ref(),
                                &self.extra_webroots,
                            );
                            process_ip_entry(
                                entry,
                                &disp,
                                &slice.source_name,
                                slice.is_sinkhole,
                                inferred_vh,
                            );
                        }
                    }
                    Err(_) => {
                        if let (Some(chunk), Some(disp_slice)) =
                            (self.chunks.get(idx), self.chunk_dispositions.get(idx))
                        {
                            for (entry, disp) in chunk.entries.iter().zip(disp_slice.iter()) {
                                process_ip_entry(
                                    entry,
                                    disp,
                                    &chunk.source_name,
                                    chunk.is_sinkhole,
                                    inferred_vh,
                                );
                            }
                        }
                        fallback_folded_slices.push((idx, &slice.source_name, inferred_vh));
                    }
                }
            }

            for (idx, source_name, inferred_vh) in fallback_folded_slices {
                if let Some(folded) = self.folded_noise.get(idx)
                    && let Some(target_ip_idx) =
                        folded.ips.iter().position(|ip| ip.as_ref() == target_ip)
                {
                    if let Some(fp) = folded.ip_profiles.get(target_ip_idx) {
                        all_verified_crawler_hits += u64::from(fp.verified_crawler_hits);
                        if self.site_context.site_has_modern_http {
                            all_verified_crawler_hits += u64::from(fp.http10_mozilla_verified_hits);
                        }
                    }
                    let mut matched_window_hits = 0u64;
                    for (hit_idx, hit) in folded.hits.iter().enumerate() {
                        if hit.ip_idx as usize != target_ip_idx {
                            continue;
                        }
                        let Some(ts) = DateTime::from_timestamp(hit.ts_secs, 0) else {
                            continue;
                        };
                        all_time_requests += 1;
                        all_noise += 1;
                        if folded.is_sinkhole {
                            all_sinkhole += 1;
                        }
                        let spoofed_http10 = self.site_context.site_has_modern_http
                            && (hit.flags & FOLDED_FLAG_HTTP10_MOZ) != 0;
                        if spoofed_http10 {
                            all_http10_spoof_hits += 1;
                        }
                        if (hit.flags & FOLDED_FLAG_IS_BOT) != 0 || spoofed_http10 {
                            all_bot_hits += 1;
                        }

                        if let Some(c) = cutoff
                            && (ts < c || ts > max_reasonable_ts)
                        {
                            continue;
                        }
                        let effective_vh = if folded.is_sinkhole {
                            None
                        } else if hit.vhost_idx == 0 {
                            inferred_vh
                        } else {
                            folded
                                .vhosts
                                .get((hit.vhost_idx - 1) as usize)
                                .map(|v| v.as_ref())
                        };
                        if let Some(ref target_vh) = norm_filter_vhost
                            && effective_vh != Some(target_vh.as_str())
                        {
                            continue;
                        }

                        let bytes = folded.hit_bytes(hit_idx, hit);
                        let is_err = hit.is_err();
                        let synth_status = if folded.is_sinkhole {
                            403
                        } else if is_err {
                            404
                        } else {
                            200
                        };
                        total_requests += 1;
                        matched_window_hits += 1;
                        total_bytes += bytes;
                        if is_err {
                            status_4xx += 1;
                        } else {
                            status_2xx += 1;
                        }
                        if first_ts.is_none_or(|cur| ts < cur) {
                            first_ts = Some(ts);
                        }
                        if last_ts.is_none_or(|cur| ts > cur) {
                            last_ts = Some(ts);
                        }
                        let disp_label = if folded.is_sinkhole {
                            sinkhole_hits += 1;
                            noise_hits += 1;
                            "sinkhole"
                        } else {
                            noise_hits += 1;
                            "noise"
                        };
                        let vh_label = if folded.is_sinkhole {
                            "(raw-IP sinkhole)".to_string()
                        } else {
                            effective_vh.unwrap_or("(default)").to_string()
                        };
                        let vf = vhost_map.entry(vh_label.clone()).or_insert((0, 0));
                        vf.0 += 1;
                        vf.1 += bytes;
                        *status_counts.entry(synth_status).or_insert(0) += 1;

                        raw_events.push((
                            ts,
                            0,
                            IpTimelineEvent {
                                kind: "access",
                                timestamp: ts.to_rfc3339(),
                                source_file: source_name.to_string(),
                                vhost: Some(vh_label),
                                disposition: disp_label,
                                method: None,
                                path: Some(folded.hit_key(hit).to_string()),
                                campaign: None,
                                status: None,
                                bytes: Some(bytes),
                                referer: None,
                                user_agent: None,
                                is_http10: (hit.flags & FOLDED_FLAG_HTTP10_MOZ) != 0,
                                code: None,
                                level: None,
                                message: None,
                            },
                        ));
                    }
                    if matched_window_hits > 0
                        && let Some(fp) = folded.ip_profiles.get(target_ip_idx)
                    {
                        for ua in &fp.human_uas {
                            ua_map.entry(ua.to_string()).or_insert((1, false));
                        }
                        for ua in &fp.http10_mozilla_uas {
                            ua_map
                                .entry(ua.to_string())
                                .or_insert((1, self.site_context.site_has_modern_http));
                        }
                        for ua in &fp.bot_uas {
                            ua_map.entry(ua.to_string()).or_insert((1, true));
                        }
                    }
                }
            }
        }

        for echunk in &self.error_chunks {
            for eentry in echunk.entries.iter() {
                if eentry.client_ip.as_deref() != Some(target_ip) {
                    continue;
                }
                if eentry.disposition == ErrorDisposition::LifecycleNotice {
                    continue;
                }
                all_time_error_events += 1;

                if let Some(c) = cutoff
                    && (eentry.timestamp < c || eentry.timestamp > max_reasonable_ts)
                {
                    continue;
                }
                if let Some(ref target_vh) = norm_filter_vhost {
                    let matches_chunk =
                        echunk.inferred_vhost.as_deref() == Some(target_vh.as_str());
                    let is_global = !echunk.is_sinkhole && echunk.inferred_vhost.is_none();
                    if !matches_chunk && !is_global {
                        continue;
                    }
                }

                error_log_events += 1;
                if first_ts.is_none_or(|cur| eentry.timestamp < cur) {
                    first_ts = Some(eentry.timestamp);
                }
                if last_ts.is_none_or(|cur| eentry.timestamp > cur) {
                    last_ts = Some(eentry.timestamp);
                }

                let vh_label = if echunk.is_sinkhole {
                    "(raw-IP sinkhole)".to_string()
                } else {
                    echunk
                        .inferred_vhost
                        .clone()
                        .unwrap_or_else(|| "(global error_log)".to_string())
                };
                let edisp = match eentry.disposition {
                    ErrorDisposition::ScannerBlock => "blocked",
                    _ => "server_error",
                };

                raw_events.push((
                    eentry.timestamp,
                    1,
                    IpTimelineEvent {
                        kind: "error_log",
                        timestamp: eentry.timestamp.to_rfc3339(),
                        source_file: echunk.source_name.clone(),
                        vhost: Some(vh_label),
                        disposition: edisp,
                        method: None,
                        path: None,
                        campaign: None,
                        status: None,
                        bytes: None,
                        referer: None,
                        user_agent: None,
                        is_http10: false,
                        code: eentry.code.clone(),
                        level: Some(format!("{}:{}", eentry.module, eentry.level)),
                        message: Some(eentry.sample_message.clone()),
                    },
                ));
            }
        }

        // Sort newest-first so operators immediately see the latest activity
        raw_events.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let total_events = raw_events.len();
        let events_truncated = total_events > limit;
        let events: Vec<IpTimelineEvent> = raw_events
            .into_iter()
            .take(limit)
            .map(|(_, _, ev)| ev)
            .collect();

        let mut vhosts: Vec<IpFacetStat> = vhost_map
            .into_iter()
            .map(|(name, (hits, bytes))| IpFacetStat { name, hits, bytes })
            .collect();
        vhosts.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.name.cmp(&b.name)));

        let status_codes: Vec<StatusCount> = status_counts
            .into_iter()
            .map(|(code, count)| StatusCount { code, count })
            .collect();

        let mut methods: Vec<MethodCount> = method_counts
            .into_iter()
            .map(|(m, count)| MethodCount {
                method: m.to_string(),
                count,
            })
            .collect();
        methods.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.method.cmp(&b.method)));

        let mut user_agents: Vec<IpUserAgentStat> = ua_map
            .into_iter()
            .map(|(user_agent, (hits, is_bot))| IpUserAgentStat {
                user_agent,
                hits,
                is_bot,
            })
            .collect();
        user_agents.sort_by(|a, b| {
            b.hits
                .cmp(&a.hits)
                .then_with(|| a.user_agent.cmp(&b.user_agent))
        });
        user_agents.truncate(10);

        let is_scanner = self.site_context.scanner_ips.contains(target_ip);
        let is_automated = self.site_context.automated_ips.contains(target_ip);
        let (classification, classification_label, classification_reason) = if all_time_requests
            == 0
            && all_time_error_events == 0
        {
            (
                "none",
                "No Recorded Traffic",
                "No access log requests or Apache ErrorLog events were found for this IP in the loaded log files.".to_string(),
            )
        } else if is_scanner || (all_time_requests == 0 && all_time_error_events > 0) {
            (
                "scanner",
                "Vulnerability Scanner",
                format!(
                    "Profiled as an automated scanner across full log history ({} filtered noise/probe hit(s), {} raw-IP sinkhole hit(s), {} Apache ErrorLog event(s), {} clean 2xx/3xx hit(s)).",
                    all_noise, all_sinkhole, all_time_error_events, all_clean
                ),
            )
        } else if all_verified_crawler_hits > 0
            && all_verified_crawler_hits * 2 >= all_time_requests
        {
            (
                "crawler",
                "Search / AI Crawler",
                format!(
                    "Identified via verified search/AI crawler User-Agent ({} of {} total request(s), {} clean 2xx/3xx responses).",
                    all_verified_crawler_hits, all_time_requests, all_clean
                ),
            )
        } else if is_automated || all_bot_hits.max(all_noise) * 2 > all_time_requests {
            let spoof_note = if all_http10_spoof_hits > 0 {
                format!(
                    " ({} spoofed HTTP/1.0 browser request(s))",
                    all_http10_spoof_hits
                )
            } else {
                String::new()
            };
            (
                "bot",
                "Automated Bot / Scraper",
                format!(
                    "Classified as automated bot/scraper traffic: {} bot/automated request(s) out of {} total{}{}.",
                    all_bot_hits.max(all_noise),
                    all_time_requests,
                    spoof_note,
                    if all_noise > 0 {
                        format!(", including {} probe/noise hit(s)", all_noise)
                    } else {
                        String::new()
                    }
                ),
            )
        } else {
            (
                "human",
                "Human Visitor",
                format!(
                    "Standard browser visitor profile ({} clean 2xx/3xx request(s) out of {} total across loaded logs).",
                    all_clean, all_time_requests
                ),
            )
        };

        let geo = self.lookup_ip_geo(target_ip).cloned().or_else(|| {
            let fallback = GeoIpDb::default();
            let active = self.geoip.as_deref().unwrap_or(&fallback);
            let info = active.lookup_str(target_ip);
            (info.network_type != "unknown" || info.country_code.is_some() || info.asn.is_some())
                .then_some(info)
        });

        let span_secs = match (first_ts, last_ts) {
            (Some(a), Some(b)) => (b - a).num_seconds().max(0) as u64,
            _ => 0,
        };

        IpInspectorReport {
            ip: target_ip.to_string(),
            range: normalized_range.to_string(),
            vhost_filter: norm_filter_vhost,
            geo,
            classification,
            classification_label,
            classification_reason,
            total_requests,
            error_log_events,
            all_time_requests,
            all_time_error_events,
            total_bytes,
            status_2xx,
            status_3xx,
            status_4xx,
            status_5xx,
            clean_hits,
            actionable_hits,
            noise_hits,
            sinkhole_hits,
            first_seen: first_ts.map(|t| t.to_rfc3339()),
            last_seen: last_ts.map(|t| t.to_rfc3339()),
            span_secs,
            vhosts,
            status_codes,
            methods,
            user_agents,
            total_events,
            events_truncated,
            events,
        }
    }
}

fn insert_arc_str(set: &mut HashSet<Arc<str>>, val: &Arc<str>) {
    if !set.contains(val.as_ref()) {
        set.insert(Arc::clone(val));
    }
}

fn entry_arc_mut<'m, V: Default>(map: &'m mut HashMap<Arc<str>, V>, key: &Arc<str>) -> &'m mut V {
    if !map.contains_key(key.as_ref()) {
        map.insert(Arc::clone(key), V::default());
    }
    map.get_mut(key.as_ref()).expect("just inserted")
}

struct ReportAccum<'a> {
    snap: &'a Snapshot,
    filter: &'a ReportFilter,
    cutoff: Option<DateTime<Utc>>,
    max_reasonable_ts: DateTime<Utc>,
    norm_filter_vhost: Option<&'a str>,
    config_ignored: &'a HashSet<String>,
    ui_ignored: &'a HashSet<String>,
    ignored_actionable_errors: u64,
    scanner_noise_requests: u64,
    actionable_map: HashMap<IssueKey, IssueAccum>,
    ignored_map: HashMap<IssueKey, (IssueAccum, &'static str)>,
    scanner_noise_map: HashMap<Arc<str>, PathAccum>,
    scanner_geo_acc: GeoSetAccum,
    total_requests: u64,
    total_bytes: u64,
    bot_requests: u64,
    status_2xx: u64,
    status_3xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    first_ts: Option<DateTime<Utc>>,
    last_ts: Option<DateTime<Utc>>,
    unique_ips: HashSet<Arc<str>>,
    status_counts: BTreeMap<u16, u64>,
    method_counts: HashMap<&'static str, u64>,
    hourly_buckets: BTreeMap<DateTime<Utc>, BucketAccum>,
    candidate_actionable_events: Vec<CandidateErrorEvent>,
    paths: HashMap<Arc<str>, PathAccum>,
    not_found: HashMap<Arc<str>, PathAccum>,
    ips: HashMap<Arc<str>, KeyAccum>,
    referers: HashMap<Arc<str>, KeyAccum>,
    user_agents: HashMap<Arc<str>, KeyAccum>,
    vhosts: HashMap<Arc<str>, KeyAccum>,
    traffic_geo_acc: GeoSetAccum,
    content_traffic: Option<ContentTrafficSummary<'a>>,
}

impl<'a> ReportAccum<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        snap: &'a Snapshot,
        filter: &'a ReportFilter,
        cutoff: Option<DateTime<Utc>>,
        max_reasonable_ts: DateTime<Utc>,
        norm_filter_vhost: Option<&'a str>,
        config_ignored: &'a HashSet<String>,
        ui_ignored: &'a HashSet<String>,
        active_webroot: Option<&'a WebRootAudit>,
    ) -> Self {
        Self {
            snap,
            filter,
            cutoff,
            max_reasonable_ts,
            norm_filter_vhost,
            config_ignored,
            ui_ignored,
            ignored_actionable_errors: 0,
            scanner_noise_requests: 0,
            actionable_map: HashMap::new(),
            ignored_map: HashMap::new(),
            scanner_noise_map: HashMap::new(),
            scanner_geo_acc: GeoSetAccum::default(),
            total_requests: 0,
            total_bytes: 0,
            bot_requests: 0,
            status_2xx: 0,
            status_3xx: 0,
            status_4xx: 0,
            status_5xx: 0,
            first_ts: None,
            last_ts: None,
            unique_ips: HashSet::new(),
            status_counts: BTreeMap::new(),
            method_counts: HashMap::new(),
            hourly_buckets: BTreeMap::new(),
            candidate_actionable_events: Vec::new(),
            paths: HashMap::new(),
            not_found: HashMap::new(),
            ips: HashMap::new(),
            referers: HashMap::new(),
            user_agents: HashMap::new(),
            vhosts: HashMap::new(),
            traffic_geo_acc: GeoSetAccum::default(),
            content_traffic: active_webroot.map(|wr| ContentTrafficSummary::new(wr, snap)),
        }
    }

    fn record_included(
        &mut self,
        entry: &LogEntry,
        is_candidate_actionable: bool,
        effective_vh: Option<&str>,
        is_bot_entry: bool,
    ) {
        self.total_requests += 1;
        self.total_bytes += entry.bytes;
        if is_bot_entry {
            self.bot_requests += 1;
        }
        insert_arc_str(&mut self.unique_ips, &entry.ip);

        match entry.status {
            200..=299 => self.status_2xx += 1,
            300..=399 => self.status_3xx += 1,
            400..=499 => self.status_4xx += 1,
            500..=599 => self.status_5xx += 1,
            _ => {}
        }

        if self.first_ts.is_none_or(|cur| entry.timestamp < cur) {
            self.first_ts = Some(entry.timestamp);
        }
        if self.last_ts.is_none_or(|cur| entry.timestamp > cur) {
            self.last_ts = Some(entry.timestamp);
        }

        *self.status_counts.entry(entry.status).or_insert(0) += 1;
        *self.method_counts.entry(entry.method).or_insert(0) += 1;

        let is_err = entry.status >= 400;

        {
            let p = entry_arc_mut(&mut self.paths, &entry.path);
            p.hits += 1;
            p.bytes += entry.bytes;
            if is_err {
                p.errors += 1;
            }
            insert_arc_str(&mut p.visitors, &entry.ip);
        }

        if entry.status == 404 {
            let nf = entry_arc_mut(&mut self.not_found, &entry.path);
            nf.hits += 1;
            nf.bytes += entry.bytes;
            nf.errors += 1;
            insert_arc_str(&mut nf.visitors, &entry.ip);
        }

        {
            let ip_acc = entry_arc_mut(&mut self.ips, &entry.ip);
            ip_acc.hits += 1;
            ip_acc.bytes += entry.bytes;
            if is_err {
                ip_acc.errors += 1;
            }
            if is_bot_entry {
                ip_acc.bot_hits += 1;
            }
        }
        self.traffic_geo_acc.record(
            &entry.ip,
            entry.bytes,
            is_err,
            self.snap.lookup_ip_geo(entry.ip.as_ref()),
        );

        if let Some(ref referer) = entry.referer {
            let r_acc = entry_arc_mut(&mut self.referers, referer);
            r_acc.hits += 1;
            r_acc.bytes += entry.bytes;
        }

        if let Some(ref ua) = entry.user_agent {
            let ua_acc = entry_arc_mut(&mut self.user_agents, ua);
            ua_acc.hits += 1;
            ua_acc.bytes += entry.bytes;
            if entry.is_bot {
                ua_acc.bot_hits += 1;
            }
        }

        if let Some(vh) = effective_vh {
            let vh_acc = if let Some(v) = self.vhosts.get_mut(vh) {
                v
            } else {
                self.vhosts.entry(Arc::from(vh)).or_default()
            };
            vh_acc.hits += 1;
            vh_acc.bytes += entry.bytes;
            if is_err {
                vh_acc.errors += 1;
            }
        }

        let hour = truncate_to_hour(entry.timestamp);
        let hb = self.hourly_buckets.entry(hour).or_default();
        hb.requests += 1;
        hb.bytes += entry.bytes;
        insert_arc_str(&mut hb.visitors, &entry.ip);
        let is_5xx = (500..=599).contains(&entry.status);
        if (400..=499).contains(&entry.status) {
            hb.errors_4xx += 1;
        } else if is_5xx {
            hb.errors_5xx += 1;
        }
        if is_candidate_actionable {
            self.candidate_actionable_events.push((
                hour,
                Arc::clone(&entry.path),
                is_5xx,
                effective_vh.map(Arc::from),
            ));
        }

        if let Some(ref mut ct) = self.content_traffic {
            ct.record(entry, effective_vh);
        }
    }

    fn process_entry(
        &mut self,
        entry: &LogEntry,
        disp: &CachedDisposition,
        effective_vh: Option<&str>,
    ) {
        if let Some(c) = self.cutoff
            && (entry.timestamp < c || entry.timestamp > self.max_reasonable_ts)
        {
            return;
        }
        if let Some(target_vh) = self.norm_filter_vhost
            && effective_vh != Some(target_vh)
        {
            return;
        }

        let is_spoofed_http10 = self.snap.site_context.site_has_modern_http
            && entry.is_http10
            && entry
                .user_agent
                .as_deref()
                .is_some_and(|ua| ua.starts_with("Mozilla/5.0"));
        let is_bot_entry = entry.is_bot
            || is_spoofed_http10
            || self
                .snap
                .site_context
                .scanner_ips
                .contains(entry.ip.as_ref())
            || self
                .snap
                .site_context
                .automated_ips
                .contains(entry.ip.as_ref());

        match disp {
            CachedDisposition::ScannerNoise { special_key } => {
                self.scanner_noise_requests += 1;
                let np = match special_key {
                    Some(sk) => {
                        if let Some(existing) = self.scanner_noise_map.get_mut(*sk) {
                            existing
                        } else {
                            self.scanner_noise_map.entry(Arc::from(*sk)).or_default()
                        }
                    }
                    None => entry_arc_mut(&mut self.scanner_noise_map, &entry.path),
                };
                np.hits += 1;
                np.bytes += entry.bytes;
                if entry.status >= 400 {
                    np.errors += 1;
                }
                insert_arc_str(&mut np.visitors, &entry.ip);
                self.scanner_geo_acc.record(
                    &entry.ip,
                    entry.bytes,
                    entry.status >= 400,
                    self.snap.lookup_ip_geo(entry.ip.as_ref()),
                );

                if !(self.filter.exclude_noise || (self.filter.exclude_bots && is_bot_entry)) {
                    self.record_included(entry, false, effective_vh, is_bot_entry);
                }
            }
            CachedDisposition::CleanTraffic => {
                if self.filter.exclude_bots && is_bot_entry {
                    return;
                }
                self.record_included(entry, false, effective_vh, is_bot_entry);
            }
            CachedDisposition::ActionableError { category, source } => {
                if self.filter.exclude_bots && is_bot_entry {
                    return;
                }
                let is_5xx_issue = *category == IssueCategory::Server5xx;
                let issue_key = (Arc::clone(&entry.path), is_5xx_issue);
                let ignore_src = if self.config_ignored.contains(entry.path.as_ref()) {
                    Some("config")
                } else if self.ui_ignored.contains(entry.path.as_ref()) {
                    Some("ui")
                } else {
                    None
                };

                if let Some(ig_src) = ignore_src {
                    self.ignored_actionable_errors += 1;
                    let (iss, _) = self
                        .ignored_map
                        .entry(issue_key)
                        .or_insert_with(|| (IssueAccum::new(*category), ig_src));
                    iss.record(*category, entry, source.as_deref(), effective_vh);
                    self.record_included(entry, false, effective_vh, is_bot_entry);
                } else {
                    let iss = self
                        .actionable_map
                        .entry(issue_key)
                        .or_insert_with(|| IssueAccum::new(*category));
                    iss.record(*category, entry, source.as_deref(), effective_vh);
                    self.record_included(entry, true, effective_vh, is_bot_entry);
                }
            }
        }
    }

    fn record_folded_noise_chunk(
        &mut self,
        folded: &FoldedFileNoise,
        inferred_vh: Option<&str>,
        include_in_totals_on_stream_fallback: bool,
    ) {
        if folded.hits.is_empty() {
            return;
        }
        if let Some(c) = self.cutoff
            && folded
                .max_ts_secs
                .is_some_and(|max_s| max_s < c.timestamp())
        {
            return;
        }
        let cutoff_secs = self.cutoff.map(|c| c.timestamp());
        let max_secs = self.max_reasonable_ts.timestamp();
        for (hit_idx, hit) in folded.hits.iter().enumerate() {
            if cutoff_secs.is_some_and(|cs| hit.ts_secs < cs || hit.ts_secs > max_secs) {
                continue;
            }
            let effective_vh = if folded.is_sinkhole {
                None
            } else if hit.vhost_idx == 0 {
                inferred_vh
            } else {
                folded
                    .vhosts
                    .get((hit.vhost_idx - 1) as usize)
                    .map(|v| v.as_ref())
            };
            if let Some(target_vh) = self.norm_filter_vhost
                && effective_vh != Some(target_vh)
            {
                continue;
            }
            let bytes = folded.hit_bytes(hit_idx, hit);
            let is_err = hit.is_err();
            let noise_key = folded.hit_key(hit);
            let ip_arc = &folded.ips[hit.ip_idx as usize];

            self.scanner_noise_requests += 1;
            let key_arc = if let Some(existing) = self.scanner_noise_map.get_mut(noise_key) {
                existing.hits += 1;
                existing.bytes += bytes;
                if is_err {
                    existing.errors += 1;
                }
                insert_arc_str(&mut existing.visitors, ip_arc);
                None
            } else {
                let k: Arc<str> = Arc::from(noise_key);
                let np = self.scanner_noise_map.entry(Arc::clone(&k)).or_default();
                np.hits += 1;
                np.bytes += bytes;
                if is_err {
                    np.errors += 1;
                }
                insert_arc_str(&mut np.visitors, ip_arc);
                Some(k)
            };
            self.scanner_geo_acc.record(
                ip_arc,
                bytes,
                is_err,
                self.snap.lookup_ip_geo(ip_arc.as_ref()),
            );

            if include_in_totals_on_stream_fallback
                && !self.filter.exclude_noise
                && let Some(ts) = DateTime::from_timestamp(hit.ts_secs, 0)
            {
                let spoofed_http10 = self.snap.site_context.site_has_modern_http
                    && (hit.flags & FOLDED_FLAG_HTTP10_MOZ) != 0;
                let is_bot_entry = (hit.flags & FOLDED_FLAG_IS_BOT) != 0
                    || spoofed_http10
                    || self.snap.site_context.scanner_ips.contains(ip_arc.as_ref())
                    || self
                        .snap
                        .site_context
                        .automated_ips
                        .contains(ip_arc.as_ref());
                if self.filter.exclude_bots && is_bot_entry {
                    continue;
                }
                self.total_requests += 1;
                self.total_bytes += bytes;
                if is_bot_entry {
                    self.bot_requests += 1;
                }
                insert_arc_str(&mut self.unique_ips, ip_arc);
                let synth_status = if folded.is_sinkhole {
                    self.status_4xx += 1;
                    403
                } else if is_err {
                    self.status_4xx += 1;
                    404
                } else {
                    self.status_2xx += 1;
                    200
                };
                if self.first_ts.is_none_or(|cur| ts < cur) {
                    self.first_ts = Some(ts);
                }
                if self.last_ts.is_none_or(|cur| ts > cur) {
                    self.last_ts = Some(ts);
                }
                *self.status_counts.entry(synth_status).or_insert(0) += 1;

                let path_arc = key_arc.unwrap_or_else(|| Arc::from(noise_key));
                let p = entry_arc_mut(&mut self.paths, &path_arc);
                p.hits += 1;
                p.bytes += bytes;
                if is_err {
                    p.errors += 1;
                }
                insert_arc_str(&mut p.visitors, ip_arc);

                let ip_acc = entry_arc_mut(&mut self.ips, ip_arc);
                ip_acc.hits += 1;
                ip_acc.bytes += bytes;
                if is_err {
                    ip_acc.errors += 1;
                }
                if is_bot_entry {
                    ip_acc.bot_hits += 1;
                }
                self.traffic_geo_acc.record(
                    ip_arc,
                    bytes,
                    is_err,
                    self.snap.lookup_ip_geo(ip_arc.as_ref()),
                );
                if let Some(vh) = effective_vh {
                    let vh_acc = if let Some(v) = self.vhosts.get_mut(vh) {
                        v
                    } else {
                        self.vhosts.entry(Arc::from(vh)).or_default()
                    };
                    vh_acc.hits += 1;
                    vh_acc.bytes += bytes;
                    if is_err {
                        vh_acc.errors += 1;
                    }
                }
                let hour = truncate_to_hour(ts);
                let hb = self.hourly_buckets.entry(hour).or_default();
                hb.requests += 1;
                hb.bytes += bytes;
                insert_arc_str(&mut hb.visitors, ip_arc);
                if is_err {
                    hb.errors_4xx += 1;
                }
            }
        }
    }
}

fn truncate_to_hour(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_minute(0)
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

/// Extracts `(authority_host_with_optional_port, normalized_path)` from an `http://` or `https://` URL.
pub(crate) fn parse_http_url(url: &str) -> Option<(&str, &str)> {
    let trimmed = url.trim();
    let bytes = trimmed.as_bytes();
    let rest = if bytes
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
    {
        &trimmed[8..]
    } else if bytes
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
    {
        &trimmed[7..]
    } else {
        return None;
    };

    let (authority, raw_path) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            if rest.as_bytes()[idx] == b'/' {
                (&rest[..idx], &rest[idx..])
            } else {
                (&rest[..idx], "/")
            }
        }
        None => (rest, "/"),
    };

    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }

    let path_no_query = raw_path.split(['?', '#']).next().unwrap_or("/");
    let clean_path = if path_no_query.is_empty() {
        "/"
    } else {
        path_no_query
    };

    Some((host_port, clean_path))
}

pub(crate) fn normalize_host(host_port: &str) -> String {
    let trimmed = host_port.trim();
    let without_port = if let Some(bracketed) = trimmed.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(bracketed)
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

fn add_host_with_www_pair(set: &mut HashSet<String>, host: &str) {
    set.insert(host.to_string());
    if let Some(bare) = host.strip_prefix("www.") {
        if bare.contains('.') {
            set.insert(bare.to_string());
        }
    } else if host.contains('.') {
        set.insert(format!("www.{}", host));
    }
}

fn is_valid_hostname_label(s: &str) -> bool {
    let Some(tld) = s.rsplit('.').next() else {
        return false;
    };
    s.contains('.')
        && tld.len() >= 2
        && tld != "log"
        && tld != "gz"
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && !s.starts_with(['.', '-'])
        && !s.ends_with(['.', '-'])
        && !is_ip_literal(s)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// Infers a canonical virtual host name when Apache writes per-vhost `CustomLog` files
/// (such as `example.org-ssl_access.log-20261122` or `docs.example.org/access_log`)
/// using `combined` format without an inline `%v` column.
fn infer_vhost_from_source_name(source_name: &str, is_sinkhole: bool) -> Option<String> {
    if is_sinkhole {
        return None;
    }
    let path = Path::new(source_name);
    let file_name = path
        .file_name()
        .map(|f| f.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    for marker in [
        ".ssl_access",
        "-ssl_access",
        "_ssl_access",
        ".access",
        "-access",
        "_access",
    ] {
        if let Some(idx) = file_name.find(marker) {
            let stem = file_name[..idx].trim_end_matches(['.', '-', '_']);
            if is_valid_hostname_label(stem) {
                return Some(stem.to_string());
            }
            break;
        }
    }

    if let Some(parent) = path.parent() {
        for comp in parent.components().rev() {
            let seg = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
            if is_valid_hostname_label(&seg) {
                return Some(seg);
            }
        }
    }

    None
}

fn extract_hosts_from_filename(source_name: &str) -> Vec<String> {
    let path = Path::new(source_name);
    let mut out = HashSet::new();

    if let Some(parent) = path.parent() {
        for comp in parent.components() {
            let seg = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
            if is_valid_hostname_label(&seg) {
                add_host_with_www_pair(&mut out, &seg);
            }
        }
    }

    let file_name = path
        .file_name()
        .map(|f| f.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    for marker in [
        ".ssl_access",
        "-ssl_access",
        "_ssl_access",
        ".access",
        "-access",
        "_access",
    ] {
        if let Some(idx) = file_name.find(marker) {
            let stem = file_name[..idx].trim_end_matches(['.', '-', '_']);
            if is_valid_hostname_label(stem) {
                add_host_with_www_pair(&mut out, stem);
            }
            break;
        }
    }

    out.into_iter().collect()
}

fn is_ip_literal(host: &str) -> bool {
    if host.contains(':') {
        return true;
    }
    let mut parts = 0;
    for seg in host.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    parts == 4
}

fn is_search_engine_host(host: &str) -> bool {
    const SEARCH_SUFFIXES: &[&str] = &[
        "google.com",
        "google.co.uk",
        "google.ca",
        "google.de",
        "google.fr",
        "google.com.hk",
        "bing.com",
        "duckduckgo.com",
        "yahoo.com",
        "baidu.com",
        "yandex.ru",
        "yandex.com",
    ];
    SEARCH_SUFFIXES.iter().any(|suf| {
        host == *suf
            || host
                .strip_suffix(suf)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn is_social_or_community_host(host: &str) -> bool {
    const SOCIAL_SUFFIXES: &[&str] = &[
        "t.co",
        "twitter.com",
        "x.com",
        "facebook.com",
        "instagram.com",
        "reddit.com",
        "news.ycombinator.com",
        "github.com",
        "linkedin.com",
    ];
    SOCIAL_SUFFIXES.iter().any(|suf| {
        host == *suf
            || host
                .strip_suffix(suf)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn path_extension_lower(path: &str) -> Option<String> {
    let last_seg = path.rsplit('/').next()?;
    let dot_idx = last_seg.rfind('.')?;
    if dot_idx == 0 || dot_idx + 1 >= last_seg.len() {
        return None;
    }
    let ext = &last_seg[dot_idx..];
    if ext.len() <= 10 && ext[1..].bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(ext.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_core_subresource(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    // Exclude `.ico` and image formats here so external bookmark/favicon aggregators hotlinking
    // `/favicon.ico` cannot impersonate a hosted domain in log-only mode.
    [".css", ".js", ".mjs", ".woff", ".woff2", ".ttf"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_metadata_path(path_lower: &str) -> bool {
    matches!(
        path_lower,
        "/robots.txt"
            | "/sitemap.xml"
            | "/sitemap_index.xml"
            | "/apple-touch-icon.png"
            | "/apple-touch-icon-precomposed.png"
            | "/site.webmanifest"
            | "/manifest.json"
            | "/browserconfig.xml"
            | "/ads.txt"
            | "/app-ads.txt"
            | "/llms.txt"
            | "/security.txt"
            | "/.well-known/security.txt"
            | "/.well-known/apple-app-site-association"
            | "/.well-known/assetlinks.json"
    )
}

pub(crate) fn normalize_entry_vhost_for_fold(raw_vh: &str) -> Option<String> {
    let norm = normalize_host(raw_vh);
    if norm.is_empty() || norm == "-" {
        None
    } else {
        Some(norm)
    }
}

pub(crate) fn is_non_foldable_4xx_discovery_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "/favicon.ico" || lower.starts_with("/llms-") || is_metadata_path(&lower)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeSyntaxKind {
    UnconditionalProbe,
    ConditionalOnSiteContext,
    NotObviousProbe,
}

const PROBE_EXTS: &[&str] = &[
    ".php", ".phtml", ".php5", ".php7", ".asp", ".aspx", ".ashx", ".jsp", ".jspx", ".do",
    ".action", ".cgi", ".pl", ".py", ".sh", ".env", ".sql", ".bak", ".old", ".orig", ".swp",
    ".save", ".ini", ".conf", ".cfg", ".yml", ".yaml", ".toml", ".log",
];

const PROBE_PREFIXES: &[&str] = &[
    "/wp-admin",
    "/wp-content",
    "/wp-includes",
    "/wp-json",
    "/wp-login",
    "/wp-sitemap",
    "/xmlrpc",
    "/phpmyadmin",
    "/pma",
    "/myadmin",
    "/mysql",
    "/cgi-bin",
    "/hnap1",
    "/actuator",
    "/boaform",
    "/vendor/phpunit",
    "/phpunit",
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/autodiscover",
    "/owa",
    "/ecp",
    "/dana-na",
    "/solr",
    "/jenkins",
    "/hudson",
    "/manager/html",
    "/console",
    "/telescope",
    "/debug",
    "/_ignition",
    "/rdweb",
    "/collections/all.atom",
];

pub(crate) fn classify_unreferred_4xx_probe_syntax(path: &str) -> ProbeSyntaxKind {
    let lower = path.to_ascii_lowercase();
    // Hidden dotfiles/directories (`.env`, `.git`, `.aws`, `.htaccess`) except RFC 8615 `/.well-known/`
    // are never added to `SiteContext.ok_paths`.
    if lower.contains("/.") && !lower.starts_with("/.well-known/") {
        return ProbeSyntaxKind::UnconditionalProbe;
    }
    if lower.contains(".sql.")
        || lower.ends_with("/secrets.json")
        || lower.ends_with("/credentials.json")
    {
        return ProbeSyntaxKind::ConditionalOnSiteContext;
    }
    if let Some(ext) = path_extension_lower(&lower)
        && PROBE_EXTS.contains(&ext.as_str())
    {
        return ProbeSyntaxKind::ConditionalOnSiteContext;
    }
    if PROBE_PREFIXES.iter().any(|p| {
        lower.starts_with(p)
            && matches!(
                lower.as_bytes().get(p.len()),
                None | Some(b'/' | b'.' | b'?')
            )
    }) {
        return ProbeSyntaxKind::ConditionalOnSiteContext;
    }
    ProbeSyntaxKind::NotObviousProbe
}

/// Identifies automated vulnerability, secret-file, and CMS exploit probes.
pub(crate) fn is_obvious_probe_path(
    path: &str,
    ok_paths: &HashSet<String>,
    ok_extensions: &HashSet<String>,
) -> bool {
    if ok_paths.contains(path) {
        return false;
    }

    let lower = path.to_ascii_lowercase();

    // Hidden dotfiles/directories (`.env`, `.git`, `.aws`, `.htaccess`) except RFC 8615 `/.well-known/`
    if lower.contains("/.") && !lower.starts_with("/.well-known/") {
        return true;
    }

    // Multi-extension SQL dump / credential file probes (e.g. `/backup.sql.gz`, `/secrets.json`)
    if lower.contains(".sql.")
        || lower.ends_with("/secrets.json")
        || lower.ends_with("/credentials.json")
    {
        return true;
    }

    // Server-side script / backup / config extensions that are never served with 200 OK on this site
    if let Some(ext) = path_extension_lower(&lower)
        && PROBE_EXTS.contains(&ext.as_str())
        && !ok_extensions.contains(&ext)
    {
        return true;
    }

    PROBE_PREFIXES.iter().any(|p| {
        lower.starts_with(p)
            && matches!(
                lower.as_bytes().get(p.len()),
                None | Some(b'/' | b'.' | b'?')
            )
    })
}

#[derive(Default)]
struct PathAccum {
    hits: u64,
    bytes: u64,
    errors: u64,
    visitors: HashSet<Arc<str>>,
}

#[derive(Default)]
struct KeyAccum {
    hits: u64,
    bytes: u64,
    errors: u64,
    bot_hits: u64,
}

#[derive(Default)]
struct BucketAccum {
    requests: u64,
    bytes: u64,
    errors_4xx: u64,
    errors_5xx: u64,
    actionable_errors: u64,
    visitors: HashSet<Arc<str>>,
}

#[derive(Default)]
struct VHostIssueSlice {
    hits: u64,
    visitors: HashSet<Arc<str>>,
    statuses: HashMap<u16, u64>,
    has_mutation: bool,
    first_ts: Option<DateTime<Utc>>,
    last_ts: Option<DateTime<Utc>>,
}

struct IssueAccum {
    category: IssueCategory,
    hits: u64,
    visitors: HashSet<Arc<str>>,
    statuses: HashMap<u16, u64>,
    sources: HashMap<String, u64>,
    vhost_slices: HashMap<Option<Arc<str>>, VHostIssueSlice>,
    has_mutation: bool,
    first_ts: Option<DateTime<Utc>>,
    last_ts: Option<DateTime<Utc>>,
}

impl IssueAccum {
    fn new(category: IssueCategory) -> Self {
        Self {
            category,
            hits: 0,
            visitors: HashSet::new(),
            statuses: HashMap::new(),
            sources: HashMap::new(),
            vhost_slices: HashMap::new(),
            has_mutation: false,
            first_ts: None,
            last_ts: None,
        }
    }

    fn record(
        &mut self,
        category: IssueCategory,
        entry: &LogEntry,
        source: Option<&str>,
        effective_vh: Option<&str>,
    ) {
        if category < self.category {
            self.category = category;
        }
        let entry_is_mut = is_mutation_method(entry.method);
        if entry_is_mut {
            self.has_mutation = true;
        }
        self.hits += 1;
        insert_arc_str(&mut self.visitors, &entry.ip);
        *self.statuses.entry(entry.status).or_insert(0) += 1;
        if let Some(src) = source {
            if let Some(cnt) = self.sources.get_mut(src) {
                *cnt += 1;
            } else if self.sources.len() < MAX_SOURCES_PER_ISSUE {
                self.sources.insert(src.to_string(), 1);
            }
        }
        if self.first_ts.is_none_or(|cur| entry.timestamp < cur) {
            self.first_ts = Some(entry.timestamp);
        }
        if self.last_ts.is_none_or(|cur| entry.timestamp > cur) {
            self.last_ts = Some(entry.timestamp);
        }
        let vh_key = effective_vh.map(Arc::from);
        let slice = self.vhost_slices.entry(vh_key).or_default();
        slice.hits += 1;
        insert_arc_str(&mut slice.visitors, &entry.ip);
        *slice.statuses.entry(entry.status).or_insert(0) += 1;
        if entry_is_mut {
            slice.has_mutation = true;
        }
        if slice.first_ts.is_none_or(|cur| entry.timestamp < cur) {
            slice.first_ts = Some(entry.timestamp);
        }
        if slice.last_ts.is_none_or(|cur| entry.timestamp > cur) {
            slice.last_ts = Some(entry.timestamp);
        }
    }
}

fn evaluate_issue_ground_truth(
    path: &str,
    category: IssueCategory,
    primary_status: u16,
    has_mutation: bool,
    issue_vhost: Option<&str>,
    issue_last_ts: Option<DateTime<Utc>>,
    snap: &Snapshot,
) -> (&'static str, Option<String>, Option<String>) {
    if category == IssueCategory::Server5xx {
        if let Some(last_err) = issue_last_ts
            && let Some(ok_ts) = snap.latest_ok_timestamp(issue_vhost, has_mutation, path)
            && ok_ts > last_err
        {
            return (
                "recovered",
                Some(format!(
                    "Recovered (2xx observed at {})",
                    ok_ts.format("%Y-%m-%d %H:%M UTC")
                )),
                None,
            );
        }
        return ("open", None, None);
    }

    let httpd = snap.httpd.as_ref();
    let webroot = snap.webroot_for_vhost(issue_vhost);
    let mut broken_rule_hint: Option<String> = None;

    if let Some(h) = httpd
        && let Some(res) = h.resolve_url_rule(issue_vhost, path)
    {
        match res {
            RuleResolution::Passthrough {
                internal_path,
                source,
            } => {
                if let Some(wr) = webroot {
                    if wr.exists_on_disk(&internal_path) {
                        if matches!(primary_status, 404 | 410) {
                            return (
                                "handled_by_rule",
                                Some(format!("Passthrough -> {} ({})", internal_path, source)),
                                None,
                            );
                        }
                    } else {
                        broken_rule_hint = Some(format!(
                            "Passthrough target {} missing on disk ({})",
                            internal_path, source
                        ));
                    }
                } else if matches!(primary_status, 404 | 410) {
                    return (
                        "handled_by_rule",
                        Some(format!("Passthrough -> {} ({})", internal_path, source)),
                        None,
                    );
                }
            }
            RuleResolution::Redirect {
                status,
                target,
                source,
            } => {
                if target.starts_with('/')
                    && let Some(wr) = webroot
                {
                    if wr.exists_on_disk(&target) {
                        return (
                            "handled_by_rule",
                            Some(format!("{} redirect -> {} ({})", status, target, source)),
                            None,
                        );
                    } else {
                        broken_rule_hint = Some(format!(
                            "Redirect target {} missing on disk ({})",
                            target, source
                        ));
                    }
                } else if let Some((raw_host, target_path)) = parse_http_url(&target) {
                    let rh = normalize_host(raw_host);
                    if snap.site_context.site_hosts.contains(&rh)
                        && let Some(twr) = snap.webroot_for_vhost(Some(&rh))
                    {
                        let target_resolved = twr.exists_on_disk(target_path)
                            || match h.resolve_url_rule(Some(&rh), target_path) {
                                Some(RuleResolution::Passthrough { internal_path, .. }) => {
                                    twr.exists_on_disk(&internal_path)
                                }
                                Some(RuleResolution::Alias { fs_path, .. }) => {
                                    Path::new(&fs_path).exists()
                                }
                                Some(RuleResolution::Redirect { .. })
                                | Some(RuleResolution::Deny { .. }) => true,
                                None => false,
                            };
                        if target_resolved {
                            return (
                                "handled_by_rule",
                                Some(format!("{} redirect -> {} ({})", status, target, source)),
                                None,
                            );
                        } else {
                            broken_rule_hint = Some(format!(
                                "Redirect target {} missing on {} ({})",
                                target_path, rh, source
                            ));
                        }
                    } else {
                        return (
                            "handled_by_rule",
                            Some(format!("{} redirect -> {} ({})", status, target, source)),
                            None,
                        );
                    }
                } else {
                    return (
                        "handled_by_rule",
                        Some(format!("{} redirect -> {} ({})", status, target, source)),
                        None,
                    );
                }
            }
            RuleResolution::Alias { fs_path, source } => {
                if Path::new(&fs_path).exists() {
                    if matches!(primary_status, 404 | 410) {
                        return (
                            "handled_by_rule",
                            Some(format!("Alias -> {} ({})", fs_path, source)),
                            None,
                        );
                    }
                } else {
                    broken_rule_hint = Some(format!(
                        "Alias target {} missing on disk ({})",
                        fs_path, source
                    ));
                }
            }
            RuleResolution::Deny { status, source } => {
                return (
                    "handled_by_rule",
                    Some(format!("Explicit {} deny ({})", status, source)),
                    None,
                );
            }
        }
    }

    if let Some(wr) = webroot {
        // Only treat missing-resource errors (404 / 410, or a directory missing-index 403 when an
        // index file now exists) as resolved on disk; a 403 on an existing file is a permissions/SELinux denial.
        if (matches!(primary_status, 404 | 410) || (primary_status == 403 && path.ends_with('/')))
            && wr.exists_on_disk(path)
        {
            return (
                "resolved_on_disk",
                Some("Present in DocumentRoot".to_string()),
                None,
            );
        }

        let mut hints = Vec::new();
        if let Some(rule_hint) = broken_rule_hint {
            hints.push(rule_hint);
        }
        if let Some(src_link) = wr
            .broken_source_links
            .iter()
            .find(|b| b.target_path == path)
        {
            hints.push(format!(
                "Referenced in {}:{}",
                src_link.source_file, src_link.line
            ));
        }
        if let Some(disk_hint) = wr.suggest_for_missing(path) {
            hints.push(disk_hint);
        }
        let suggestion = if hints.is_empty() {
            None
        } else {
            Some(hints.join(" · "))
        };
        return ("open", None, suggestion);
    }

    ("open", None, broken_rule_hint)
}

struct PartitionedIssues {
    actionable_issues: Vec<ActionableIssue>,
    resolved_issues: Vec<ActionableIssue>,
    /// Maps each open `(path, is_5xx)` to `None` (open across all vhosts) or `Some(set_of_open_vhosts)`
    /// when a multi-vhost issue was fixed on some vhost(s) and remains open on others.
    open_path_vhosts: OpenIssueVhostMaps,
    open_actionable_errors: u64,
    resolved_actionable_errors: u64,
    open_issue_count: usize,
}

fn primary_status_from_map(statuses: &HashMap<u16, u64>) -> u16 {
    statuses
        .iter()
        .max_by_key(|&(&code, &count)| (count, code))
        .map(|(&code, _)| code)
        .unwrap_or(404)
}

fn sample_ips_from_set(visitors: &HashSet<Arc<str>>) -> Vec<String> {
    if visitors.is_empty() {
        return Vec::new();
    }
    let mut ips: Vec<&str> = visitors.iter().map(|s| s.as_ref()).collect();
    ips.sort_unstable();
    ips.into_iter().take(3).map(str::to_string).collect()
}

fn partition_actionable_and_resolved(
    map: HashMap<IssueKey, IssueAccum>,
    limit: usize,
    vhost_filter: Option<&str>,
    snap: &Snapshot,
) -> PartitionedIssues {
    let mut open_total = 0u64;
    let mut resolved_total = 0u64;
    let mut open_path_vhosts = OpenIssueVhostMaps::default();
    let mut open_rows: Vec<(IssueCategory, ActionableIssue)> = Vec::new();
    let mut resolved_rows: Vec<ActionableIssue> = Vec::new();
    let explicit_vh = vhost_filter.filter(|v| !v.is_empty());

    let mut insert_open = |path: Arc<str>, is_5xx: bool, vhs: Option<HashSet<Option<Arc<str>>>>| {
        if is_5xx {
            open_path_vhosts.err_5xx.insert(path, vhs);
        } else {
            open_path_vhosts.err_4xx.insert(path, vhs);
        }
    };

    for ((path, is_5xx), acc) in map {
        let primary_status = primary_status_from_map(&acc.statuses);
        let top_source = acc
            .sources
            .into_iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            .map(|(src, _)| src);

        if explicit_vh.is_some() || acc.vhost_slices.len() <= 1 {
            let single_vh =
                explicit_vh.or_else(|| acc.vhost_slices.keys().next().and_then(|k| k.as_deref()));
            let (resolution_status, resolution_detail, suggestion) = evaluate_issue_ground_truth(
                path.as_ref(),
                acc.category,
                primary_status,
                acc.has_mutation,
                single_vh,
                acc.last_ts,
                snap,
            );
            let issue = ActionableIssue {
                path: path.to_string(),
                category: acc.category.as_str(),
                primary_status,
                hits: acc.hits,
                unique_visitors: acc.visitors.len() as u64,
                sample_ips: sample_ips_from_set(&acc.visitors),
                top_source,
                resolution_status,
                resolution_detail,
                suggestion,
                first_seen: acc.first_ts.map(|t| t.to_rfc3339()),
                last_seen: acc.last_ts.map(|t| t.to_rfc3339()),
                ignore_source: None,
            };
            if resolution_status == "open" {
                open_total += acc.hits;
                insert_open(path, is_5xx, None);
                open_rows.push((acc.category, issue));
            } else {
                resolved_total += acc.hits;
                resolved_rows.push(issue);
            }
            continue;
        }

        // Multi-vhost path in `All vhosts` view: evaluate ground truth per observed vhost so a
        // vhost-scoped RewriteRule or DocumentRoot file on one domain never hides still-open 404s on another domain.
        let mut ordered_slices: Vec<(Option<Arc<str>>, VHostIssueSlice)> =
            acc.vhost_slices.into_iter().collect();
        ordered_slices.sort_by(|a, b| {
            b.1.hits.cmp(&a.1.hits).then_with(|| {
                a.0.as_deref()
                    .unwrap_or("")
                    .cmp(b.0.as_deref().unwrap_or(""))
            })
        });

        let mut open_vhs: HashSet<Option<Arc<str>>> = HashSet::new();
        let mut open_vh_names: Vec<String> = Vec::new();
        let mut open_hits = 0u64;
        let mut open_visitors: HashSet<Arc<str>> = HashSet::new();
        let mut open_statuses: HashMap<u16, u64> = HashMap::new();
        let mut first_open_hint: Option<String> = None;
        let mut open_first_ts: Option<DateTime<Utc>> = None;
        let mut open_last_ts: Option<DateTime<Utc>> = None;

        let mut resolved_hits = 0u64;
        let mut resolved_visitors: HashSet<Arc<str>> = HashSet::new();
        let mut resolved_statuses: HashMap<u16, u64> = HashMap::new();
        let mut top_resolved_meta: Option<(&'static str, Option<String>)> = None;
        let mut resolved_first_ts: Option<DateTime<Utc>> = None;
        let mut resolved_last_ts: Option<DateTime<Utc>> = None;

        for (vh_opt, slice) in ordered_slices {
            let slice_status = primary_status_from_map(&slice.statuses);
            let (res_status, res_detail, hint) = evaluate_issue_ground_truth(
                path.as_ref(),
                acc.category,
                slice_status,
                slice.has_mutation,
                vh_opt.as_deref(),
                slice.last_ts,
                snap,
            );
            if res_status == "open" {
                if let Some(ref name) = vh_opt {
                    open_vh_names.push(name.to_string());
                }
                open_vhs.insert(vh_opt);
                open_hits += slice.hits;
                for ip in slice.visitors {
                    insert_arc_str(&mut open_visitors, &ip);
                }
                for (code, cnt) in slice.statuses {
                    *open_statuses.entry(code).or_insert(0) += cnt;
                }
                if first_open_hint.is_none() {
                    first_open_hint = hint;
                }
                if let Some(ft) = slice.first_ts
                    && open_first_ts.is_none_or(|cur| ft < cur)
                {
                    open_first_ts = Some(ft);
                }
                if let Some(lt) = slice.last_ts
                    && open_last_ts.is_none_or(|cur| lt > cur)
                {
                    open_last_ts = Some(lt);
                }
            } else {
                resolved_hits += slice.hits;
                for ip in slice.visitors {
                    insert_arc_str(&mut resolved_visitors, &ip);
                }
                for (code, cnt) in slice.statuses {
                    *resolved_statuses.entry(code).or_insert(0) += cnt;
                }
                if top_resolved_meta.is_none() {
                    top_resolved_meta = Some((res_status, res_detail));
                }
                if let Some(ft) = slice.first_ts
                    && resolved_first_ts.is_none_or(|cur| ft < cur)
                {
                    resolved_first_ts = Some(ft);
                }
                if let Some(lt) = slice.last_ts
                    && resolved_last_ts.is_none_or(|cur| lt > cur)
                {
                    resolved_last_ts = Some(lt);
                }
            }
        }

        if open_hits > 0 && resolved_hits == 0 {
            open_total += acc.hits;
            insert_open(path.clone(), is_5xx, None);
            open_rows.push((
                acc.category,
                ActionableIssue {
                    path: path.to_string(),
                    category: acc.category.as_str(),
                    primary_status,
                    hits: acc.hits,
                    unique_visitors: acc.visitors.len() as u64,
                    sample_ips: sample_ips_from_set(&acc.visitors),
                    top_source,
                    resolution_status: "open",
                    resolution_detail: None,
                    suggestion: first_open_hint,
                    first_seen: acc.first_ts.map(|t| t.to_rfc3339()),
                    last_seen: acc.last_ts.map(|t| t.to_rfc3339()),
                    ignore_source: None,
                },
            ));
        } else if open_hits == 0 {
            let (resolution_status, resolution_detail) =
                top_resolved_meta.unwrap_or(("resolved_on_disk", None));
            resolved_total += acc.hits;
            resolved_rows.push(ActionableIssue {
                path: path.to_string(),
                category: acc.category.as_str(),
                primary_status,
                hits: acc.hits,
                unique_visitors: acc.visitors.len() as u64,
                sample_ips: sample_ips_from_set(&acc.visitors),
                top_source,
                resolution_status,
                resolution_detail,
                suggestion: None,
                first_seen: acc.first_ts.map(|t| t.to_rfc3339()),
                last_seen: acc.last_ts.map(|t| t.to_rfc3339()),
                ignore_source: None,
            });
        } else {
            // Partially resolved: emit the still-open vhost slice into `actionable_issues`
            // and the already-handled vhost slice into `resolved_issues`.
            open_total += open_hits;
            resolved_total += resolved_hits;
            insert_open(path.clone(), is_5xx, Some(open_vhs));

            let mut suggestion_parts = Vec::new();
            if !open_vh_names.is_empty() {
                suggestion_parts.push(format!("Still open on {}", open_vh_names.join(", ")));
            }
            if let Some(h) = first_open_hint {
                suggestion_parts.push(h);
            }
            let open_suggestion = if suggestion_parts.is_empty() {
                None
            } else {
                Some(suggestion_parts.join(" · "))
            };

            open_rows.push((
                acc.category,
                ActionableIssue {
                    path: path.to_string(),
                    category: acc.category.as_str(),
                    primary_status: primary_status_from_map(&open_statuses),
                    hits: open_hits,
                    unique_visitors: open_visitors.len() as u64,
                    sample_ips: sample_ips_from_set(&open_visitors),
                    top_source: top_source.clone(),
                    resolution_status: "open",
                    resolution_detail: None,
                    suggestion: open_suggestion,
                    first_seen: open_first_ts.map(|t| t.to_rfc3339()),
                    last_seen: open_last_ts.map(|t| t.to_rfc3339()),
                    ignore_source: None,
                },
            ));

            let (resolution_status, resolution_detail) =
                top_resolved_meta.unwrap_or(("handled_by_rule", None));
            resolved_rows.push(ActionableIssue {
                path: path.to_string(),
                category: acc.category.as_str(),
                primary_status: primary_status_from_map(&resolved_statuses),
                hits: resolved_hits,
                unique_visitors: resolved_visitors.len() as u64,
                sample_ips: sample_ips_from_set(&resolved_visitors),
                top_source,
                resolution_status,
                resolution_detail,
                suggestion: None,
                first_seen: resolved_first_ts.map(|t| t.to_rfc3339()),
                last_seen: resolved_last_ts.map(|t| t.to_rfc3339()),
                ignore_source: None,
            });
        }
    }

    let open_issue_count = open_rows.len();

    open_rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.hits.cmp(&a.1.hits))
            .then_with(|| a.1.path.cmp(&b.1.path))
    });
    open_rows.truncate(limit);

    resolved_rows.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.path.cmp(&b.path)));
    resolved_rows.truncate(limit);

    PartitionedIssues {
        actionable_issues: open_rows.into_iter().map(|(_, issue)| issue).collect(),
        resolved_issues: resolved_rows,
        open_path_vhosts,
        open_actionable_errors: open_total,
        resolved_actionable_errors: resolved_total,
        open_issue_count,
    }
}

fn build_ignored_vec(
    map: HashMap<IssueKey, (IssueAccum, &'static str)>,
    config_ignored: &HashSet<String>,
    ui_ignored: &HashSet<String>,
    vhost_filter: Option<&str>,
    snap: &Snapshot,
) -> Vec<ActionableIssue> {
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut rows: Vec<ActionableIssue> = map
        .into_iter()
        .map(|((path, _), (acc, ig_src))| {
            seen_paths.insert(path.to_string());
            let primary_status = primary_status_from_map(&acc.statuses);
            let top_source = acc
                .sources
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                .map(|(src, _)| src);
            let top_vhost_arc = acc
                .vhost_slices
                .into_iter()
                .filter_map(|(vh_opt, slice)| vh_opt.map(|vh| (vh, slice.hits)))
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.as_ref().cmp(a.0.as_ref())))
                .map(|(vh, _)| vh);
            let top_vhost = vhost_filter
                .filter(|v| !v.is_empty())
                .or(top_vhost_arc.as_deref());

            let (_res_status, resolution_detail, suggestion) = evaluate_issue_ground_truth(
                path.as_ref(),
                acc.category,
                primary_status,
                acc.has_mutation,
                top_vhost,
                acc.last_ts,
                snap,
            );

            ActionableIssue {
                path: path.to_string(),
                category: acc.category.as_str(),
                primary_status,
                hits: acc.hits,
                unique_visitors: acc.visitors.len() as u64,
                sample_ips: sample_ips_from_set(&acc.visitors),
                top_source,
                resolution_status: "wont_fix",
                resolution_detail,
                suggestion,
                first_seen: acc.first_ts.map(|t| t.to_rfc3339()),
                last_seen: acc.last_ts.map(|t| t.to_rfc3339()),
                ignore_source: Some(ig_src),
            }
        })
        .collect();

    // Include any configured/UI-saved Won't Fix paths that had 0 hits in the current window
    // so operators can always review or restore them regardless of the active timeframe filter.
    for (set, ig_src) in [(config_ignored, "config"), (ui_ignored, "ui")] {
        for path in set {
            if seen_paths.insert(path.clone()) {
                let category = if is_metadata_path(&path.to_ascii_lowercase()) {
                    "metadata"
                } else {
                    "wont_fix"
                };
                rows.push(ActionableIssue {
                    path: path.clone(),
                    category,
                    primary_status: 404,
                    hits: 0,
                    unique_visitors: 0,
                    sample_ips: Vec::new(),
                    top_source: None,
                    resolution_status: "wont_fix",
                    resolution_detail: None,
                    suggestion: None,
                    first_seen: None,
                    last_seen: None,
                    ignore_source: Some(ig_src),
                });
            }
        }
    }

    rows.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.path.cmp(&b.path)));
    rows
}

fn build_httpd_audit_report(httpd: &HttpdConfig, snap: &Snapshot) -> HttpdAuditReport {
    let mut findings = httpd.findings.clone();
    let mut rules = Vec::with_capacity(httpd.rules.len());

    for r in &httpd.rules {
        let is_concrete_local_target =
            r.target.starts_with('/') && !r.target.contains('%') && !r.target.contains('$');
        let rule_wr = snap.webroot_for_vhost(r.vhost.as_deref());
        let target_exists_on_disk = if is_concrete_local_target {
            if r.kind == RoutingRuleKind::Alias {
                Some(Path::new(&r.target).exists())
            } else {
                rule_wr.map(|wr| wr.exists_on_disk(&r.target))
            }
        } else {
            None
        };

        if target_exists_on_disk == Some(false) {
            findings.push(ConfigFinding {
                severity: "warn",
                scope: r.vhost.clone().unwrap_or_else(|| "global".to_string()),
                message: format!(
                    "Rule '{}' -> '{}' targets a path missing from DocumentRoot ({})",
                    r.pattern, r.target, r.source
                ),
            });
        }

        rules.push(RuleAuditStat {
            source: r.source.clone(),
            vhost: r.vhost.clone(),
            port: r.port,
            kind: r.kind,
            status_code: r.status_code,
            pattern: r.pattern.clone(),
            target: r.target.clone(),
            host_only_condition: r.host_only_condition,
            target_exists_on_disk,
        });
    }

    HttpdAuditReport {
        httpd_dir: httpd.httpd_dir.clone(),
        files_loaded: httpd.files_loaded.clone(),
        document_root: httpd.document_root.clone(),
        directory_indexes: httpd.directory_indexes.clone(),
        protocols: httpd.protocols.clone(),
        server_tokens: httpd.server_tokens.clone(),
        server_signature_off: httpd.server_signature_off,
        trace_off: httpd.trace_off,
        deflate_enabled: httpd.deflate_enabled,
        cache_control_configured: httpd.cache_control_configured,
        dotfiles_blocked: httpd.dotfiles_blocked,
        remote_ip_header: httpd.remote_ip_header.clone(),
        log_formats: httpd.log_formats.clone(),
        vhosts: httpd.vhosts.clone(),
        rules,
        findings,
    }
}

pub(crate) fn resolve_request_disk_asset<'a>(
    url_path: &str,
    effective_vh: Option<&str>,
    webroot: &'a WebRootAudit,
    httpd: Option<&HttpdConfig>,
) -> Option<&'a str> {
    if let Some(h) = httpd
        && let Some(RuleResolution::Passthrough { internal_path, .. }) =
            h.resolve_url_rule(effective_vh, url_path)
        && let Some((k, _)) = webroot.assets.get_key_value(internal_path.as_str())
    {
        return Some(k.as_str());
    }

    if let Some((k, _)) = webroot.assets.get_key_value(url_path) {
        return Some(k.as_str());
    }

    if let Some(target) = webroot.dir_index_map.get(url_path)
        && let Some((k, _)) = webroot.assets.get_key_value(target.as_str())
    {
        return Some(k.as_str());
    }

    if url_path.len() > 1 {
        let with_slash = format!("{}/", url_path.trim_end_matches('/'));
        if let Some(target) = webroot.dir_index_map.get(&with_slash)
            && let Some((k, _)) = webroot.assets.get_key_value(target.as_str())
        {
            return Some(k.as_str());
        }
    }

    None
}

#[derive(Default)]
struct AssetTrafficAccum {
    hits_200: u64,
    hits_304: u64,
    other_ok_hits: u64,
    bytes_served: u64,
    completed_downloads: u64,
    human_downloads: u64,
    partial_or_head_hits: u64,
    download_ips: HashSet<Arc<str>>,
}

#[derive(Default)]
struct RangeDownloadAccum {
    bytes_sum: u64,
    range_hits: u64,
    all_bot: bool,
}

struct ContentTrafficSummary<'a> {
    webroot: &'a WebRootAudit,
    snap: &'a Snapshot,
    has_multiple_webroots: bool,
    download_sizes: HashMap<&'a str, u64>,
    traffic_by_asset: HashMap<&'a str, AssetTrafficAccum>,
    range_206_by_ip_asset: HashMap<(Arc<str>, &'a str), RangeDownloadAccum>,
}

impl<'a> ContentTrafficSummary<'a> {
    fn new(webroot: &'a WebRootAudit, snap: &'a Snapshot) -> Self {
        let download_sizes = webroot
            .downloads
            .iter()
            .map(|d| (d.web_path.as_str(), d.size_bytes))
            .collect();
        Self {
            webroot,
            snap,
            has_multiple_webroots: !snap.extra_webroots.is_empty(),
            download_sizes,
            traffic_by_asset: HashMap::new(),
            range_206_by_ip_asset: HashMap::new(),
        }
    }

    fn record(&mut self, entry: &LogEntry, effective_vh: Option<&str>) {
        let ctx = &self.snap.site_context;
        if !(200..400).contains(&entry.status) || ctx.scanner_ips.contains(entry.ip.as_ref()) {
            return;
        }
        if self.has_multiple_webroots
            && self
                .snap
                .webroot_for_vhost(effective_vh)
                .is_some_and(|ewr| ewr.web_root != self.webroot.web_root)
        {
            return;
        }
        let Some(asset_path) = resolve_request_disk_asset(
            &entry.path,
            effective_vh,
            self.webroot,
            self.snap.httpd.as_ref(),
        ) else {
            return;
        };

        let acc = self.traffic_by_asset.entry(asset_path).or_default();
        acc.bytes_served += entry.bytes;
        match entry.status {
            200 => acc.hits_200 += 1,
            304 => acc.hits_304 += 1,
            _ => acc.other_ok_hits += 1,
        }

        if let Some(&disk_size) = self.download_sizes.get(asset_path) {
            let is_auto = entry.is_bot
                || ctx.scanner_ips.contains(entry.ip.as_ref())
                || ctx.automated_ips.contains(entry.ip.as_ref());
            let min_full = if disk_size > 0 {
                disk_size.saturating_mul(95) / 100
            } else {
                0
            };
            if entry.method.eq_ignore_ascii_case("GET") && entry.status == 206 && disk_size > 0 {
                let r = if let Some(existing) = self
                    .range_206_by_ip_asset
                    .iter_mut()
                    .find(|((k_ip, k_path), _)| {
                        k_ip.as_ref() == entry.ip.as_ref() && *k_path == asset_path
                    })
                    .map(|(_, v)| v)
                {
                    existing
                } else {
                    self.range_206_by_ip_asset
                        .entry((Arc::clone(&entry.ip), asset_path))
                        .or_insert_with(|| RangeDownloadAccum {
                            bytes_sum: 0,
                            range_hits: 0,
                            all_bot: true,
                        })
                };
                r.bytes_sum = r.bytes_sum.saturating_add(entry.bytes);
                r.range_hits += 1;
                if !is_auto {
                    r.all_bot = false;
                }
                return;
            }
            let is_completed_get = entry.method.eq_ignore_ascii_case("GET")
                && entry.status == 200
                && (disk_size == 0 || entry.bytes >= min_full);
            if is_completed_get {
                acc.completed_downloads += 1;
                insert_arc_str(&mut acc.download_ips, &entry.ip);
                if !is_auto {
                    acc.human_downloads += 1;
                }
            } else {
                acc.partial_or_head_hits += 1;
            }
        }
    }

    fn finalize(
        mut self,
        full_asset_hits: Option<&HashSet<String>>,
        top_n: usize,
    ) -> ContentAuditReport {
        for ((ip, asset_path), r) in self.range_206_by_ip_asset {
            let Some(&disk_size) = self.download_sizes.get(asset_path) else {
                continue;
            };
            let min_full = disk_size.saturating_mul(95) / 100;
            let acc = self.traffic_by_asset.entry(asset_path).or_default();
            if disk_size > 0 && r.bytes_sum >= min_full {
                let completed_units = (r.bytes_sum / disk_size.max(1)).max(1);
                acc.completed_downloads += completed_units;
                insert_arc_str(&mut acc.download_ips, &ip);
                if !r.all_bot {
                    acc.human_downloads += completed_units;
                }
            } else {
                acc.partial_or_head_hits += r.range_hits;
            }
        }

        let downloads: Vec<DownloadArtifactStat> = self
            .webroot
            .downloads
            .iter()
            .map(|d| {
                let acc = self.traffic_by_asset.get(d.web_path.as_str());
                DownloadArtifactStat {
                    web_path: d.web_path.clone(),
                    file_name: d.file_name.clone(),
                    size_bytes: d.size_bytes,
                    sha256_status: d.sha256_status,
                    expected_sha256: d.expected_sha256.clone(),
                    actual_sha256: d.actual_sha256.clone(),
                    completed_downloads: acc.map_or(0, |a| a.completed_downloads),
                    human_downloads: acc.map_or(0, |a| a.human_downloads),
                    partial_or_head_hits: acc.map_or(0, |a| a.partial_or_head_hits),
                    unique_downloaders: acc.map_or(0, |a| a.download_ips.len() as u64),
                    bytes_served: acc.map_or(0, |a| a.bytes_served),
                }
            })
            .collect();

        let mut heavy_assets: Vec<AssetTrafficStat> = self
            .webroot
            .assets
            .values()
            .filter(|asset| !asset.is_download)
            .filter_map(|asset| {
                let acc = self.traffic_by_asset.get(asset.web_path.as_str());
                let hits_200 = acc.map_or(0, |a| a.hits_200);
                let hits_304 = acc.map_or(0, |a| a.hits_304);
                let bytes_served = acc.map_or(0, |a| a.bytes_served);
                if bytes_served == 0 && asset.size_bytes < 32 * 1024 {
                    return None;
                }
                let total_cacheable = hits_200 + hits_304;
                let cache_hit_pct = if total_cacheable > 0 {
                    ((hits_304 as f64 / total_cacheable as f64) * 1000.0).round() / 10.0
                } else {
                    0.0
                };
                Some(AssetTrafficStat {
                    web_path: asset.web_path.clone(),
                    size_bytes: asset.size_bytes,
                    hits_200,
                    hits_304,
                    bytes_served,
                    cache_hit_pct,
                })
            })
            .collect();
        heavy_assets.sort_by(|a, b| {
            b.bytes_served
                .cmp(&a.bytes_served)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.web_path.cmp(&b.web_path))
        });
        heavy_assets.truncate(top_n.min(12));

        let mut unhit_assets: Vec<UnhitAssetInfo> = self
            .webroot
            .assets
            .values()
            .filter(|asset| {
                if asset.is_download {
                    return false;
                }
                let lower = asset.web_path.to_ascii_lowercase();
                if lower.starts_with("/.well-known/")
                    || lower == "/robots.txt"
                    || lower.starts_with("/sitemap")
                    || lower.starts_with("/llms")
                    || lower.ends_with("sha256sums.txt")
                {
                    return false;
                }
                let total_hits = self
                    .traffic_by_asset
                    .get(asset.web_path.as_str())
                    .map_or(0, |a| a.hits_200 + a.hits_304 + a.other_ok_hits);
                total_hits == 0
                    && !full_asset_hits.is_some_and(|set| set.contains(asset.web_path.as_str()))
            })
            .map(|asset| UnhitAssetInfo {
                web_path: asset.web_path.clone(),
                size_bytes: asset.size_bytes,
                referenced_in_source: asset.referenced_in_source,
            })
            .collect();
        unhit_assets.sort_by(|a, b| {
            a.referenced_in_source
                .cmp(&b.referenced_in_source)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.web_path.cmp(&b.web_path))
        });
        unhit_assets.truncate(top_n);

        ContentAuditReport {
            web_root: self.webroot.web_root.clone(),
            total_files: self.webroot.total_files,
            total_bytes: self.webroot.total_bytes,
            html_pages: self.webroot.html_pages,
            checked_references: self.webroot.checked_references,
            broken_source_links: self.webroot.broken_source_links.clone(),
            exposed_artifacts: self.webroot.exposed_artifacts.clone(),
            sitemap: self.webroot.sitemap.clone(),
            security_txt: self.webroot.security_txt.clone(),
            downloads,
            heavy_assets,
            unhit_assets,
        }
    }
}

fn top_paths_vec(map: HashMap<Arc<str>, PathAccum>, limit: usize) -> Vec<PathStat> {
    let mut rows: Vec<PathStat> = map
        .into_iter()
        .map(|(path, acc)| PathStat {
            path: path.to_string(),
            hits: acc.hits,
            unique_visitors: acc.visitors.len() as u64,
            bytes: acc.bytes,
            errors: acc.errors,
        })
        .collect();
    rows.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.path.cmp(&b.path)));
    rows.truncate(limit);
    rows
}

fn top_key_vec(map: HashMap<Arc<str>, KeyAccum>, limit: usize) -> Vec<KeyStat> {
    let mut rows: Vec<KeyStat> = map
        .into_iter()
        .map(|(key, acc)| KeyStat {
            key: key.to_string(),
            hits: acc.hits,
            bytes: acc.bytes,
            errors: acc.errors,
            is_bot: acc.bot_hits * 2 > acc.hits,
            country_code: None,
            country_name: None,
            city: None,
            asn: None,
            as_org: None,
            network_type: None,
        })
        .collect();
    rows.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.key.cmp(&b.key)));
    rows.truncate(limit);
    rows
}

fn top_ip_vec(map: HashMap<Arc<str>, KeyAccum>, limit: usize, snap: &Snapshot) -> Vec<KeyStat> {
    let mut rows = top_key_vec(map, limit);
    for row in &mut rows {
        if let Some(geo) = snap.lookup_ip_geo(&row.key) {
            row.country_code = geo.country_code.clone();
            row.country_name = geo.country_name.clone();
            row.city = geo.city.clone();
            row.asn = geo.asn;
            row.as_org = geo.as_org.clone();
            if geo.network_type != "unknown" {
                row.network_type = Some(geo.network_type);
            }
        }
    }
    rows
}

#[derive(Default)]
struct CountryAccum {
    country_name: String,
    hits: u64,
    bytes: u64,
    errors: u64,
    ips: HashSet<Arc<str>>,
}

#[derive(Default)]
struct AsnAccum {
    as_org: String,
    network_type: &'static str,
    hits: u64,
    bytes: u64,
    errors: u64,
    ips: HashSet<Arc<str>>,
    countries: HashMap<String, u64>,
}

#[derive(Default)]
struct NetTypeAccum {
    hits: u64,
    bytes: u64,
    ips: HashSet<Arc<str>>,
}

#[derive(Default)]
struct GeoSetAccum {
    countries: HashMap<String, CountryAccum>,
    asns: HashMap<u32, AsnAccum>,
    net_types: HashMap<&'static str, NetTypeAccum>,
}

impl GeoSetAccum {
    fn record(&mut self, ip: &Arc<str>, bytes: u64, is_err: bool, geo: Option<&IpGeoInfo>) {
        let net_type = geo.map_or("unknown", |g| g.network_type);
        let nt = self.net_types.entry(net_type).or_default();
        nt.hits += 1;
        nt.bytes += bytes;
        insert_arc_str(&mut nt.ips, ip);

        let Some(g) = geo else {
            return;
        };

        if let Some(ref cc) = g.country_code {
            let cname = g.country_name.as_deref().unwrap_or(cc.as_str());
            let c = self
                .countries
                .entry(cc.clone())
                .or_insert_with(|| CountryAccum {
                    country_name: cname.to_string(),
                    ..CountryAccum::default()
                });
            c.hits += 1;
            c.bytes += bytes;
            if is_err {
                c.errors += 1;
            }
            insert_arc_str(&mut c.ips, ip);
        }

        if let Some(asn) = g.asn {
            let org = g
                .as_org
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("Unknown Organization");
            let a = self.asns.entry(asn).or_insert_with(|| AsnAccum {
                as_org: org.to_string(),
                network_type: g.network_type,
                ..AsnAccum::default()
            });
            a.hits += 1;
            a.bytes += bytes;
            if is_err {
                a.errors += 1;
            }
            insert_arc_str(&mut a.ips, ip);
            if let Some(ref cc) = g.country_code {
                *a.countries.entry(cc.clone()).or_insert(0) += 1;
            }
        }
    }
}

fn geo_share_pct(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        ((part as f64 / total as f64) * 1000.0).round() / 10.0
    }
}

fn network_type_label(nt: &str) -> &'static str {
    match nt {
        "isp" => "ISP / Enterprise",
        "cloud" => "Cloud / Datacenter",
        "cdn" => "CDN / Edge Proxy",
        "lan" => "Local / Private LAN",
        _ => "Unclassified",
    }
}

fn finalize_country_vec(
    map: HashMap<String, CountryAccum>,
    denom: u64,
    limit: usize,
) -> Vec<CountryTrafficStat> {
    let mut out: Vec<CountryTrafficStat> = map
        .into_iter()
        .map(|(country_code, acc)| CountryTrafficStat {
            country_code,
            country_name: acc.country_name,
            hits: acc.hits,
            unique_ips: acc.ips.len() as u64,
            bytes: acc.bytes,
            errors: acc.errors,
            share_pct: geo_share_pct(acc.hits, denom),
        })
        .collect();
    out.sort_by(|a, b| {
        b.hits
            .cmp(&a.hits)
            .then_with(|| b.unique_ips.cmp(&a.unique_ips))
            .then_with(|| a.country_code.cmp(&b.country_code))
    });
    out.truncate(limit);
    out
}

fn finalize_asn_vec(map: HashMap<u32, AsnAccum>, denom: u64, limit: usize) -> Vec<AsnTrafficStat> {
    let mut out: Vec<AsnTrafficStat> = map
        .into_iter()
        .map(|(asn, acc)| {
            let top_country = acc
                .countries
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                .map(|(cc, _)| cc);
            AsnTrafficStat {
                asn,
                as_org: acc.as_org,
                network_type: acc.network_type,
                top_country,
                hits: acc.hits,
                unique_ips: acc.ips.len() as u64,
                bytes: acc.bytes,
                errors: acc.errors,
                share_pct: geo_share_pct(acc.hits, denom),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.hits
            .cmp(&a.hits)
            .then_with(|| b.unique_ips.cmp(&a.unique_ips))
            .then_with(|| a.asn.cmp(&b.asn))
    });
    out.truncate(limit);
    out
}

fn finalize_network_type_vec(
    map: HashMap<&'static str, NetTypeAccum>,
    denom: u64,
    has_asn_db: bool,
) -> Vec<NetworkTypeStat> {
    let mut out: Vec<NetworkTypeStat> = map
        .into_iter()
        .filter(|&(nt, ref acc)| acc.hits > 0 && (has_asn_db || nt == "lan"))
        .map(|(nt, acc)| NetworkTypeStat {
            network_type: nt,
            label: network_type_label(nt),
            hits: acc.hits,
            unique_ips: acc.ips.len() as u64,
            bytes: acc.bytes,
            share_pct: geo_share_pct(acc.hits, denom),
        })
        .collect();
    out.sort_by(|a, b| {
        b.hits
            .cmp(&a.hits)
            .then_with(|| a.network_type.cmp(b.network_type))
    });
    out
}

fn build_geo_report(
    snap: &Snapshot,
    traffic: GeoSetAccum,
    total_requests: u64,
    scanner: GeoSetAccum,
    scanner_requests: u64,
    top_n: usize,
) -> GeoReport {
    let (loaded, has_country_db, has_asn_db, databases) = match snap.geoip.as_ref() {
        Some(g) => (
            g.is_loaded(),
            g.has_country_db,
            g.has_asn_db,
            g.databases.clone(),
        ),
        None => (false, false, false, Vec::new()),
    };

    GeoReport {
        loaded,
        has_country_db,
        has_asn_db,
        databases,
        top_countries: finalize_country_vec(traffic.countries, total_requests, top_n),
        top_asns: finalize_asn_vec(traffic.asns, total_requests, top_n),
        network_types: finalize_network_type_vec(traffic.net_types, total_requests, has_asn_db),
        scanner_countries: finalize_country_vec(scanner.countries, scanner_requests, top_n),
        scanner_asns: finalize_asn_vec(scanner.asns, scanner_requests, top_n),
        scanner_network_types: finalize_network_type_vec(
            scanner.net_types,
            scanner_requests,
            has_asn_db,
        ),
    }
}

#[derive(Debug, Serialize)]
pub struct StatsReport {
    pub summary: Summary,
    pub available_vhosts: Vec<String>,
    pub timeline: Vec<TimelineBucket>,
    pub status_codes: Vec<StatusCount>,
    pub methods: Vec<MethodCount>,
    pub actionable_issues: Vec<ActionableIssue>,
    pub resolved_issues: Vec<ActionableIssue>,
    pub ignored_issues: Vec<ActionableIssue>,
    pub top_scanner_noise: Vec<PathStat>,
    pub top_paths: Vec<PathStat>,
    pub top_not_found: Vec<PathStat>,
    pub top_ips: Vec<KeyStat>,
    pub top_referers: Vec<KeyStat>,
    pub top_user_agents: Vec<KeyStat>,
    pub top_vhosts: Vec<KeyStat>,
    pub source_files: Vec<SourceFileInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub httpd_audit: Option<HttpdAuditReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_audit: Option<ContentAuditReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_logs: Option<ErrorLogSummary>,
    pub analytics: AnalyticsReport,
    pub geoip: GeoReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub github_releases: Option<GitHubReleasesReport>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub version: &'static str,
    pub log_dir: String,
    pub range: String,
    pub granularity: String,
    pub total_requests: u64,
    pub unique_visitors: u64,
    pub total_bytes: u64,
    pub bot_requests: u64,
    pub human_requests: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub error_rate_pct: f64,
    pub actionable_errors: u64,
    pub open_actionable_errors: u64,
    pub open_issue_count: usize,
    pub resolved_actionable_errors: u64,
    pub ignored_actionable_errors: u64,
    pub actionable_error_rate_pct: f64,
    pub scanner_noise_requests: u64,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_age_secs: Option<u64>,
    pub scanned_at: String,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct TimelineBucket {
    pub label: String,
    pub requests: u64,
    pub unique_visitors: u64,
    pub bytes: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub actionable_errors: u64,
}

#[derive(Debug, Serialize)]
pub struct ActionableIssue {
    pub path: String,
    pub category: &'static str,
    pub primary_status: u16,
    pub hits: u64,
    pub unique_visitors: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sample_ips: Vec<String>,
    pub top_source: Option<String>,
    pub resolution_status: &'static str,
    pub resolution_detail: Option<String>,
    pub suggestion: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignore_source: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpFacetStat {
    pub name: String,
    pub hits: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpUserAgentStat {
    pub user_agent: String,
    pub hits: u64,
    pub is_bot: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpTimelineEvent {
    /// `"access"` or `"error_log"`
    pub kind: &'static str,
    pub timestamp: String,
    pub source_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vhost: Option<String>,
    /// `"clean"`, `"actionable"`, `"noise"`, `"sinkhole"`, `"blocked"`, or `"server_error"`
    pub disposition: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_http10: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpInspectorReport {
    pub ip: String,
    pub range: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vhost_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo: Option<IpGeoInfo>,
    /// `"human"`, `"crawler"`, `"bot"`, `"scanner"`, or `"none"`
    pub classification: &'static str,
    pub classification_label: &'static str,
    pub classification_reason: String,
    pub total_requests: u64,
    pub error_log_events: u64,
    pub all_time_requests: u64,
    pub all_time_error_events: u64,
    pub total_bytes: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub clean_hits: u64,
    pub actionable_hits: u64,
    pub noise_hits: u64,
    pub sinkhole_hits: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    pub span_secs: u64,
    pub vhosts: Vec<IpFacetStat>,
    pub status_codes: Vec<StatusCount>,
    pub methods: Vec<MethodCount>,
    pub user_agents: Vec<IpUserAgentStat>,
    pub total_events: usize,
    pub events_truncated: bool,
    pub events: Vec<IpTimelineEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleAuditStat {
    pub source: String,
    pub vhost: Option<String>,
    pub port: Option<u16>,
    pub kind: RoutingRuleKind,
    pub status_code: Option<u16>,
    pub pattern: String,
    pub target: String,
    pub host_only_condition: bool,
    pub target_exists_on_disk: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpdAuditReport {
    pub httpd_dir: String,
    pub files_loaded: Vec<String>,
    pub document_root: Option<String>,
    pub directory_indexes: Vec<String>,
    pub protocols: Vec<String>,
    pub server_tokens: Option<String>,
    pub server_signature_off: bool,
    pub trace_off: bool,
    pub deflate_enabled: bool,
    pub cache_control_configured: bool,
    pub dotfiles_blocked: bool,
    pub remote_ip_header: Option<String>,
    pub log_formats: Vec<LogFormatInfo>,
    pub vhosts: Vec<VHostInfo>,
    pub rules: Vec<RuleAuditStat>,
    pub findings: Vec<ConfigFinding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadArtifactStat {
    pub web_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256_status: &'static str,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub completed_downloads: u64,
    pub human_downloads: u64,
    pub partial_or_head_hits: u64,
    pub unique_downloaders: u64,
    pub bytes_served: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetTrafficStat {
    pub web_path: String,
    pub size_bytes: u64,
    pub hits_200: u64,
    pub hits_304: u64,
    pub bytes_served: u64,
    pub cache_hit_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnhitAssetInfo {
    pub web_path: String,
    pub size_bytes: u64,
    pub referenced_in_source: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContentAuditReport {
    pub web_root: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub html_pages: usize,
    pub checked_references: usize,
    pub broken_source_links: Vec<BrokenSourceLink>,
    pub exposed_artifacts: Vec<ExposedArtifact>,
    pub sitemap: SitemapAudit,
    pub security_txt: Option<SecurityTxtInfo>,
    pub downloads: Vec<DownloadArtifactStat>,
    pub heavy_assets: Vec<AssetTrafficStat>,
    pub unhit_assets: Vec<UnhitAssetInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusCount {
    pub code: u16,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MethodCount {
    pub method: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct PathStat {
    pub path: String,
    pub hits: u64,
    pub unique_visitors: u64,
    pub bytes: u64,
    pub errors: u64,
}

#[derive(Debug, Serialize)]
pub struct KeyStat {
    pub key: String,
    pub hits: u64,
    pub bytes: u64,
    pub errors: u64,
    pub is_bot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_type: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryTrafficStat {
    pub country_code: String,
    pub country_name: String,
    pub hits: u64,
    pub unique_ips: u64,
    pub bytes: u64,
    pub errors: u64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnTrafficStat {
    pub asn: u32,
    pub as_org: String,
    pub network_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_country: Option<String>,
    pub hits: u64,
    pub unique_ips: u64,
    pub bytes: u64,
    pub errors: u64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkTypeStat {
    pub network_type: &'static str,
    pub label: &'static str,
    pub hits: u64,
    pub unique_ips: u64,
    pub bytes: u64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoReport {
    pub loaded: bool,
    pub has_country_db: bool,
    pub has_asn_db: bool,
    pub databases: Vec<LoadedGeoDbInfo>,
    pub top_countries: Vec<CountryTrafficStat>,
    pub top_asns: Vec<AsnTrafficStat>,
    pub network_types: Vec<NetworkTypeStat>,
    pub scanner_countries: Vec<CountryTrafficStat>,
    pub scanner_asns: Vec<AsnTrafficStat>,
    pub scanner_network_types: Vec<NetworkTypeStat>,
}

enum ReclassifiedProbeKind {
    Ah01630Method {
        web_path: String,
        exists_on_disk: bool,
        disallowed_methods: BTreeMap<&'static str, u64>,
    },
    Ah01276Directory {
        web_dir: String,
    },
}

fn is_scanner_403_probe_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let has_dot_probe = lower
        .split('/')
        .any(|seg| seg.starts_with('.') && seg != "." && seg != ".." && seg != ".well-known");
    has_dot_probe
        || lower.contains("xmlrpc")
        || lower.contains("wp-")
        || lower.contains(".php")
        || lower.contains(".env")
}

type Ip403MethodMap<'a> = HashMap<&'a str, HashMap<Option<&'a str>, BTreeMap<&'static str, u64>>>;
type IpPath403MethodMap<'a> =
    HashMap<&'a str, HashMap<(Option<&'a str>, String), BTreeMap<&'static str, u64>>>;

fn enrich_error_log_summary<'a>(
    summary: &mut ErrorLogSummary,
    snap: &'a Snapshot,
    cutoff: Option<DateTime<Utc>>,
    vhost_filter: Option<&str>,
    top_n: usize,
) {
    let httpd = snap.httpd.as_ref();
    let ctx = &snap.site_context;

    let mut needed_ips: HashSet<&str> = HashSet::new();
    for g in summary
        .actionable_groups
        .iter()
        .chain(summary.blocked_groups.iter())
    {
        for ip in &g.all_ips {
            needed_ips.insert(ip.as_str());
        }
    }

    let mut ip_vh_403_methods: Ip403MethodMap<'a> = HashMap::new();
    let mut ip_vh_403_path_methods: IpPath403MethodMap<'a> = HashMap::new();

    if !needed_ips.is_empty() {
        let mut record_403 = |ip_str: &'a str,
                              effective_vh: Option<&'a str>,
                              raw_path: &str,
                              method: &'static str| {
            let is_bare_dir_get =
                raw_path != "/" && raw_path.ends_with('/') && matches!(method, "GET" | "HEAD");
            if !is_scanner_403_probe_path(raw_path) && !is_bare_dir_get {
                *ip_vh_403_methods
                    .entry(ip_str)
                    .or_default()
                    .entry(effective_vh)
                    .or_default()
                    .entry(method)
                    .or_insert(0) += 1;
            }

            let mut alias_paths: Vec<String> = Vec::with_capacity(4);
            alias_paths.push(raw_path.to_string());
            if raw_path == "/" {
                alias_paths.push("/index.html".to_string());
            } else if raw_path.ends_with('/') {
                alias_paths.push(raw_path.trim_end_matches('/').to_string());
                alias_paths.push(format!("{}index.html", raw_path));
            } else {
                alias_paths.push(format!("{}/", raw_path));
            }
            if let Some(h) = httpd
                && let Some(RuleResolution::Passthrough { internal_path, .. }) =
                    h.resolve_url_rule(effective_vh, raw_path)
            {
                alias_paths.push(internal_path);
            }
            alias_paths.sort();
            alias_paths.dedup();

            let per_ip_targets = ip_vh_403_path_methods.entry(ip_str).or_default();
            for candidate in alias_paths {
                *per_ip_targets
                    .entry((effective_vh, candidate))
                    .or_default()
                    .entry(method)
                    .or_insert(0) += 1;
            }
        };

        for (chunk, inferred_chunk_vhost) in
            snap.chunks.iter().zip(snap.chunk_inferred_vhosts.iter())
        {
            if chunk.is_sinkhole {
                continue;
            }
            for entry in chunk.entries.iter() {
                if entry.status != 403 {
                    continue;
                }
                if let Some(c) = cutoff
                    && entry.timestamp < c
                {
                    continue;
                }
                let effective_vh = snap.entry_vhost(entry, inferred_chunk_vhost.as_deref());
                if let Some(target_vh) = vhost_filter
                    && !target_vh.is_empty()
                    && effective_vh != Some(target_vh)
                {
                    continue;
                }
                if needed_ips.contains(entry.ip.as_ref()) {
                    record_403(
                        entry.ip.as_ref(),
                        effective_vh,
                        entry.path.as_ref(),
                        entry.method,
                    );
                }
            }
        }

        let cutoff_secs = cutoff.map(|c| c.timestamp());
        for (folded, inferred_chunk_vhost) in snap
            .folded_noise
            .iter()
            .zip(snap.chunk_inferred_vhosts.iter())
        {
            if folded.is_sinkhole || folded.http_403s.is_empty() {
                continue;
            }
            if let Some(cs) = cutoff_secs
                && folded.max_ts_secs.is_some_and(|max_s| max_s < cs)
            {
                continue;
            }
            for hit in &folded.http_403s {
                if cutoff_secs.is_some_and(|cs| hit.ts_secs < cs) {
                    continue;
                }
                let effective_vh = if hit.vhost_idx == 0 {
                    inferred_chunk_vhost.as_deref()
                } else {
                    folded
                        .vhosts
                        .get((hit.vhost_idx - 1) as usize)
                        .map(|v| v.as_ref())
                };
                if let Some(target_vh) = vhost_filter
                    && !target_vh.is_empty()
                    && effective_vh != Some(target_vh)
                {
                    continue;
                }
                let Some(ip_arc) = folded.ips.get(hit.ip_idx as usize) else {
                    continue;
                };
                let ip_str = ip_arc.as_ref();
                if !needed_ips.contains(ip_str) {
                    continue;
                }
                let key_idx = hit.path_key_idx as usize;
                if key_idx >= SPECIAL_NOISE_KEYS_LEN
                    && let Some(raw_path) = folded.keys.get(key_idx)
                {
                    record_403(ip_str, effective_vh, raw_path.as_ref(), hit.method);
                }
            }
        }
    }

    let allowed_methods = httpd.map(|h| h.allowed_methods.as_slice()).unwrap_or(&[]);

    for g in &mut summary.blocked_groups {
        let _ = enrich_single_error_group(
            g,
            true,
            allowed_methods,
            &ip_vh_403_methods,
            &ip_vh_403_path_methods,
            snap,
        );
    }

    let mut still_actionable: Vec<ErrorGroupStat> = Vec::new();
    let mut method_block_groups: Vec<(ErrorGroupStat, String, bool, BTreeMap<&'static str, u64>)> =
        Vec::new();
    let mut dir_block_groups: Vec<(ErrorGroupStat, String)> = Vec::new();

    for mut g in std::mem::take(&mut summary.actionable_groups) {
        let meta = enrich_single_error_group(
            &mut g,
            false,
            allowed_methods,
            &ip_vh_403_methods,
            &ip_vh_403_path_methods,
            snap,
        );
        if g.verdict_kind == "ok" {
            summary.scanner_blocked_count += g.count;
            match meta {
                Some(ReclassifiedProbeKind::Ah01630Method {
                    web_path,
                    exists_on_disk,
                    disallowed_methods,
                }) => {
                    method_block_groups.push((g, web_path, exists_on_disk, disallowed_methods));
                }
                Some(ReclassifiedProbeKind::Ah01276Directory { web_dir }) => {
                    dir_block_groups.push((g, web_dir));
                }
                None => {
                    summary.blocked_groups.push(g);
                }
            }
        } else {
            still_actionable.push(g);
        }
    }

    if !method_block_groups.is_empty() {
        summary.blocked_groups.push(rollup_ah01630_method_blocks(
            method_block_groups,
            allowed_methods,
            ctx,
        ));
    }
    if !dir_block_groups.is_empty() {
        summary
            .blocked_groups
            .push(rollup_ah01276_directory_blocks(dir_block_groups, httpd));
    }

    summary.error_event_count = still_actionable
        .iter()
        .filter(|g| g.verdict_kind == "err")
        .map(|g| g.count)
        .sum();
    summary.warn_event_count = still_actionable
        .iter()
        .filter(|g| g.verdict_kind == "warn")
        .map(|g| g.count)
        .sum();
    summary.info_event_count = still_actionable
        .iter()
        .filter(|g| g.verdict_kind == "info")
        .map(|g| g.count)
        .sum();
    summary.actionable_count = summary.error_event_count + summary.warn_event_count;

    let severity_rank = |kind: &str| -> u8 {
        match kind {
            "err" => 0,
            "warn" => 1,
            "info" => 2,
            _ => 3,
        }
    };
    still_actionable.sort_by(|a, b| {
        severity_rank(&a.verdict_kind)
            .cmp(&severity_rank(&b.verdict_kind))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.message.cmp(&b.message))
    });
    still_actionable.truncate(top_n);
    summary.actionable_groups = still_actionable;

    summary.blocked_groups.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.message.cmp(&b.message))
    });
    summary.blocked_groups.truncate(top_n);

    for g in summary
        .actionable_groups
        .iter_mut()
        .chain(summary.blocked_groups.iter_mut())
    {
        populate_error_group_ip_geo(g, snap);
    }
}

fn populate_error_group_ip_geo(g: &mut ErrorGroupStat, snap: &Snapshot) {
    if g.ip_counts.is_empty() {
        return;
    }
    let mut ips_sorted: Vec<(&str, u64)> =
        g.ip_counts.iter().map(|(k, &v)| (k.as_str(), v)).collect();
    ips_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    g.sample_ip_details = ips_sorted
        .into_iter()
        .take(6)
        .map(|(ip, hits)| {
            let info = snap.lookup_ip_geo(ip);
            ErrorIpSample {
                ip: ip.to_string(),
                hits,
                geo_label: info.and_then(|i| i.short_label()),
                network_type: info.map(|i| i.network_type).filter(|&nt| nt != "unknown"),
            }
        })
        .collect();
}

struct MergedGroupStats {
    total_count: u64,
    unique_ips: u64,
    sample_ips: Vec<String>,
    all_ips: Vec<String>,
    ip_counts: HashMap<String, u64>,
    vhosts: Vec<String>,
    first_seen: String,
    last_seen: String,
}

fn merge_rolled_up_group_stats<'a>(
    groups: impl Iterator<Item = &'a ErrorGroupStat>,
) -> MergedGroupStats {
    let mut total_count = 0u64;
    let mut ip_counts: HashMap<String, u64> = HashMap::new();
    let mut vhosts: BTreeSet<String> = BTreeSet::new();
    let mut first_seen = String::new();
    let mut last_seen = String::new();

    for g in groups {
        total_count += g.count;
        for (ip, &cnt) in &g.ip_counts {
            *ip_counts.entry(ip.clone()).or_insert(0) += cnt;
        }
        for vh in &g.vhosts {
            vhosts.insert(vh.clone());
        }
        if first_seen.is_empty() || (!g.first_seen.is_empty() && g.first_seen < first_seen) {
            first_seen = g.first_seen.clone();
        }
        if last_seen.is_empty() || g.last_seen > last_seen {
            last_seen = g.last_seen.clone();
        }
    }

    let mut ips_sorted: Vec<(String, u64)> =
        ip_counts.iter().map(|(k, &v)| (k.clone(), v)).collect();
    ips_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let unique_ips = ips_sorted.len() as u64;
    let sample_ips: Vec<String> = ips_sorted
        .iter()
        .take(6)
        .map(|(ip, hits)| format!("{} ({})", ip, hits))
        .collect();
    let all_ips: Vec<String> = ips_sorted.into_iter().map(|(ip, _)| ip).collect();

    MergedGroupStats {
        total_count,
        unique_ips,
        sample_ips,
        all_ips,
        ip_counts,
        vhosts: vhosts.into_iter().collect(),
        first_seen,
        last_seen,
    }
}

fn rollup_ah01630_method_blocks(
    mut items: Vec<(ErrorGroupStat, String, bool, BTreeMap<&'static str, u64>)>,
    allowed_methods: &[String],
    ctx: &SiteContext,
) -> ErrorGroupStat {
    items.sort_by(|a, b| b.0.count.cmp(&a.0.count).then_with(|| a.1.cmp(&b.1)));
    let MergedGroupStats {
        total_count,
        unique_ips,
        sample_ips,
        all_ips,
        ip_counts,
        vhosts,
        first_seen,
        last_seen,
    } = merge_rolled_up_group_stats(items.iter().map(|(g, _, _, _)| g));

    let automated_ip_count = all_ips
        .iter()
        .filter(|ip| ctx.automated_ips.contains(ip.as_str()))
        .count();

    let mut agg_methods: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut saw_nonexistent = false;
    for (_, _, exists_on_disk, dm) in &items {
        if !*exists_on_disk {
            saw_nonexistent = true;
        }
        for (&m, &c) in dm {
            *agg_methods.entry(m).or_insert(0) += c;
        }
    }

    let methods_detail = if agg_methods.is_empty() {
        "non-whitelisted HTTP method probes".to_string()
    } else {
        let parts: Vec<String> = agg_methods
            .iter()
            .map(|(m, c)| format!("{} ({})", m, c))
            .collect();
        format!("disallowed {} request(s)", parts.join(", "))
    };
    let rule_part = if allowed_methods.is_empty() {
        "Apache method restrictions".to_string()
    } else {
        format!(
            "Your httpd config enforces 'Require method {}'",
            allowed_methods.join(" ")
        )
    };
    let scanner_note = if automated_ip_count > 0 {
        format!(
            " ({} of {} IP(s) profiled as automated scanners/bots)",
            automated_ip_count, unique_ips
        )
    } else {
        String::new()
    };
    let sample_targets: Vec<String> = items
        .iter()
        .take(6)
        .map(|(g, path, exists, _)| {
            if *exists {
                format!("{} ({})", path, g.count)
            } else {
                format!("{} ({}, not in DocumentRoot)", path, g.count)
            }
        })
        .collect();
    let nonexist_note = if saw_nonexistent {
        " Probes against paths that do not exist in DocumentRoot were rejected by <Directory> Require rules before touching disk."
    } else {
        ""
    };

    ErrorGroupStat {
        group_key: "AH01630:disallowed_method".to_string(),
        code: Some("AH01630".to_string()),
        observed_codes: vec!["AH01630".to_string()],
        module_level: "authz_core:error".to_string(),
        message: "Rejected disallowed HTTP method probe (Require method)".to_string(),
        count: total_count,
        unique_ips,
        sample_ips,
        sample_ip_details: Vec::new(),
        vhosts,
        first_seen,
        last_seen,
        title: "AH01630 — Disallowed HTTP Method Probes Blocked (403)".to_string(),
        verdict: "Disallowed HTTP Method Blocked (Working as Intended)".to_string(),
        verdict_kind: "ok".to_string(),
        explanation: "Apache's mod_authz_core rejected requests using non-whitelisted HTTP methods (such as POST, PUT, PROPFIND, or DELETE) because your httpd configuration enforces a 'Require method' whitelist, returning HTTP 403 Forbidden.".to_string(),
        diagnosis: format!(
            "{} and rejected {} ({}) across {} client IP(s){}. Top targeted path(s): {}.{}",
            rule_part,
            total_count,
            methods_detail,
            unique_ips,
            scanner_note,
            sample_targets.join(", "),
            nonexist_note
        ),
        recommendation: "No action needed. Static HTML pages do not accept POST/write submissions, and normal GET/HEAD visitors are served 200 OK.".to_string(),
        all_ips,
        ip_counts,
    }
}

fn rollup_ah01276_directory_blocks(
    mut items: Vec<(ErrorGroupStat, String)>,
    httpd: Option<&HttpdConfig>,
) -> ErrorGroupStat {
    items.sort_by(|a, b| b.0.count.cmp(&a.0.count).then_with(|| a.1.cmp(&b.1)));
    let MergedGroupStats {
        total_count,
        unique_ips,
        sample_ips,
        all_ips,
        ip_counts,
        vhosts,
        first_seen,
        last_seen,
    } = merge_rolled_up_group_stats(items.iter().map(|(g, _)| g));
    let idx_note = if httpd.is_some_and(|h| h.indexes_disabled) {
        "Your httpd config sets 'Options -Indexes'"
    } else {
        "Apache directory indexing is disabled"
    };
    let dirs: Vec<String> = items
        .iter()
        .take(6)
        .map(|(g, dir)| format!("{} ({})", dir, g.count))
        .collect();

    ErrorGroupStat {
        group_key: "AH01276:directory_index_blocked".to_string(),
        code: Some("AH01276".to_string()),
        observed_codes: vec!["AH01276".to_string()],
        module_level: "autoindex:error".to_string(),
        message: "Blocked bare-directory listing probe (Options -Indexes)".to_string(),
        count: total_count,
        unique_ips,
        sample_ips,
        sample_ip_details: Vec::new(),
        vhosts,
        first_seen,
        last_seen,
        title: "AH01276 — Asset Directory Enumeration Blocked (403)".to_string(),
        verdict: "Asset Directory Enumeration Blocked".to_string(),
        verdict_kind: "ok".to_string(),
        explanation: "A client requested a bare directory URL (ending in '/') that has no DirectoryIndex file (such as index.html), and mod_autoindex refused to generate a file listing because 'Options -Indexes' is active (returning HTTP 403 Forbidden).".to_string(),
        diagnosis: format!(
            "{} and blocked {} direct directory-browsing probe(s) across {} IP(s) with zero broken internal links. Probed folder(s): {}.",
            idx_note,
            total_count,
            unique_ips,
            dirs.join(", ")
        ),
        recommendation: "No action needed. Keeping 'Options -Indexes' active prevents visitors and scrapers from listing your asset folders.".to_string(),
        all_ips,
        ip_counts,
    }
}

fn enrich_single_error_group(
    g: &mut ErrorGroupStat,
    is_blocked: bool,
    allowed_methods: &[String],
    ip_vh_403_methods: &Ip403MethodMap<'_>,
    ip_vh_403_path_methods: &IpPath403MethodMap<'_>,
    snap: &Snapshot,
) -> Option<ReclassifiedProbeKind> {
    let httpd = snap.httpd.as_ref();
    let ctx = &snap.site_context;
    let scanner_ip_count = g
        .all_ips
        .iter()
        .filter(|ip| ctx.scanner_ips.contains(ip.as_str()))
        .count();
    let automated_ip_count = g
        .all_ips
        .iter()
        .filter(|ip| ctx.automated_ips.contains(ip.as_str()))
        .count();

    if g.group_key == "AH01630:denied_probe" {
        let mut protections = Vec::new();
        if httpd.is_some_and(|h| h.dotfiles_blocked) {
            protections.push("dotfile/hidden-directory deny rules");
        }
        if !allowed_methods.is_empty() {
            protections.push("HTTP method whitelist");
        }
        let rule_desc = if protections.is_empty() {
            "Apache authorization rules".to_string()
        } else {
            format!("Active httpd {}", protections.join(" and "))
        };
        g.diagnosis = format!(
            "{} rejected {} automated probe(s) across {} client IP(s) ({} flagged as automated scanners) targeting hidden dotfiles (.env, .git, .htaccess) or blocked script paths (xmlrpc.php, wp-*).",
            rule_desc, g.count, g.unique_ips, automated_ip_count
        );
        return None;
    }

    if is_blocked {
        return None;
    }

    let specific_vhosts: Vec<&str> = g
        .vhosts
        .iter()
        .map(String::as_str)
        .filter(|vh| !vh.starts_with('('))
        .collect();
    let webroot = specific_vhosts
        .first()
        .and_then(|vh| snap.webroot_for_vhost(Some(vh)))
        .or(snap.webroot.as_ref());
    let doc_roots = candidate_doc_roots_for_group(&specific_vhosts, httpd, webroot);

    match g.code.as_deref() {
        Some("AH01630") => {
            let fs_target = extract_after_marker(&g.message, "server configuration:")?;
            let (web_path, under_doc_root) = fs_path_to_web_path_checked(fs_target, &doc_roots);

            let mut methods_map: BTreeMap<&'static str, u64> = BTreeMap::new();
            for ip in &g.all_ips {
                if let Some(by_target) = ip_vh_403_path_methods.get(ip.as_str()) {
                    for ((vh_opt, path), pm) in by_target {
                        if path == &web_path
                            && (specific_vhosts.is_empty()
                                || vh_opt.is_some_and(|vh| specific_vhosts.contains(&vh)))
                        {
                            for (&m, &c) in pm {
                                *methods_map.entry(m).or_insert(0) += c;
                            }
                        }
                    }
                }
            }
            // Last-resort fallback (cleaned of dotfile & bare-directory 403s) when an unparsed
            // rewrite mapped the URI to a different filesystem path inside DocumentRoot.
            if methods_map.is_empty() && under_doc_root {
                for ip in &g.all_ips {
                    if let Some(by_vh) = ip_vh_403_methods.get(ip.as_str()) {
                        for (vh_opt, pm) in by_vh {
                            if specific_vhosts.is_empty()
                                || vh_opt.is_some_and(|vh| specific_vhosts.contains(&vh))
                            {
                                for (&m, &c) in pm {
                                    *methods_map.entry(m).or_insert(0) += c;
                                }
                            }
                        }
                    }
                }
            }

            let exists_on_disk = (under_doc_root
                && webroot.is_some_and(|wr| wr.exists_on_disk(&web_path)))
                || ctx.ok_paths.contains(&web_path);
            let group_get_403 = methods_map.get("GET").copied().unwrap_or(0)
                + methods_map.get("HEAD").copied().unwrap_or(0);
            let get_403_seen = group_get_403 > 0;

            let mut disallowed_map: BTreeMap<&'static str, u64> = BTreeMap::new();
            for (&m, &c) in &methods_map {
                let is_disallowed = if allowed_methods.is_empty() {
                    !matches!(m, "GET" | "HEAD")
                } else {
                    !allowed_methods.iter().any(|am| am == m)
                };
                if is_disallowed {
                    disallowed_map.insert(m, c);
                }
            }
            let disallowed_observed: Vec<String> = disallowed_map
                .iter()
                .map(|(m, c)| format!("{} ({})", m, c))
                .collect();

            let allow_clause = if allowed_methods.is_empty() {
                String::new()
            } else {
                format!("'Require method {}'", allowed_methods.join(" "))
            };
            let scanner_note = if automated_ip_count > 0 {
                format!(
                    " ({} of {} IP(s) profiled as automated scanners/bots)",
                    automated_ip_count, g.unique_ips
                )
            } else {
                String::new()
            };

            if exists_on_disk
                && !get_403_seen
                && (!disallowed_observed.is_empty() || !allowed_methods.is_empty())
            {
                g.verdict = "Disallowed HTTP Method Blocked (Working as Intended)".to_string();
                g.verdict_kind = "ok".to_string();
                let methods_detail = if disallowed_observed.is_empty() {
                    "non-whitelisted HTTP methods".to_string()
                } else {
                    format!("disallowed {} request(s)", disallowed_observed.join(", "))
                };
                let rule_part = if allow_clause.is_empty() {
                    "Apache method restrictions".to_string()
                } else {
                    format!("Your httpd config enforces {}", allow_clause)
                };
                g.diagnosis = format!(
                    "Target '{}' exists in DocumentRoot and serves GET/HEAD requests normally (200 OK). {}, and correlated access-log entries show these client IPs{} sent {} that Apache rejected with 403 Forbidden.",
                    web_path, rule_part, scanner_note, methods_detail
                );
                g.recommendation = "No action needed. Static HTML pages do not accept POST/write submissions, and normal GET/HEAD visitors are unaffected.".to_string();
                return Some(ReclassifiedProbeKind::Ah01630Method {
                    web_path,
                    exists_on_disk: true,
                    disallowed_methods: disallowed_map,
                });
            } else if ((under_doc_root && webroot.is_some()) || !disallowed_observed.is_empty())
                && !exists_on_disk
                && !get_403_seen
            {
                g.verdict = "Blocked Method Probe on Non-Existent Path".to_string();
                g.verdict_kind = "ok".to_string();
                let methods_detail = if disallowed_observed.is_empty() {
                    "disallowed HTTP method probes".to_string()
                } else {
                    format!("disallowed {} probe(s)", disallowed_observed.join(", "))
                };
                let rule_part = if allow_clause.is_empty() {
                    "Apache's <Directory> Require rules".to_string()
                } else {
                    format!("<Directory> {}", allow_clause)
                };
                g.diagnosis = format!(
                    "Path '{}' does not exist in DocumentRoot. Because Apache evaluates {} before checking whether the file exists on disk, {} from {} client IP(s){} returned 403 Forbidden (AH01630) instead of 404 Not Found.",
                    web_path, rule_part, methods_detail, g.unique_ips, scanner_note
                );
                g.recommendation = "No action needed. Unwanted method probes are being rejected before touching the filesystem.".to_string();
                return Some(ReclassifiedProbeKind::Ah01630Method {
                    web_path,
                    exists_on_disk: false,
                    disallowed_methods: disallowed_map,
                });
            } else if under_doc_root
                && !exists_on_disk
                && get_403_seen
                && webroot.is_some_and(|wr| {
                    !wr.broken_source_links
                        .iter()
                        .any(|b| b.target_path == web_path)
                })
                && automated_ip_count > 0
                && automated_ip_count as u64 == g.unique_ips
            {
                g.verdict = "Blocked Scanner Probe on Non-Existent Path".to_string();
                g.verdict_kind = "ok".to_string();
                g.diagnosis = format!(
                    "Path '{}' does not exist in DocumentRoot and is not referenced by any internal page. Apache rejected {} automated probe(s) from {} scanner IP(s) with 403 Forbidden.",
                    web_path, g.count, g.unique_ips
                );
                g.recommendation = "No action needed.".to_string();
                return Some(ReclassifiedProbeKind::Ah01630Method {
                    web_path,
                    exists_on_disk: false,
                    disallowed_methods: disallowed_map,
                });
            } else if exists_on_disk && get_403_seen {
                g.verdict = "Legitimate GET/HEAD Access Denied".to_string();
                g.verdict_kind = "err".to_string();
                g.diagnosis = format!(
                    "Target '{}' exists in DocumentRoot, and correlated access logs show GET/HEAD requests returning 403 Forbidden.",
                    web_path
                );
                g.recommendation = "Check <Directory>, <Files>, and <Location> Require directives in your httpd configuration so public GET/HEAD requests are allowed.".to_string();
            }
        }
        Some("AH01276") => {
            let after_dir = extract_after_marker(&g.message, "Cannot serve directory")?;
            let fs_dir = after_dir.split(':').next().unwrap_or(after_dir).trim();
            let (mut web_dir, _) = fs_path_to_web_path_checked(fs_dir, &doc_roots);
            if !web_dir.ends_with('/') {
                web_dir.push('/');
            }

            if let Some(wr) = webroot {
                if let Some(broken) = wr
                    .broken_source_links
                    .iter()
                    .find(|b| b.target_path == web_dir || format!("{}/", b.target_path) == web_dir)
                {
                    g.verdict = "Internal Link Points to Bare Asset Directory".to_string();
                    g.verdict_kind = "warn".to_string();
                    g.diagnosis = format!(
                        "Source file '{}:{}' links directly to '{}', which has no index.html while directory listings are disabled.",
                        broken.source_file, broken.line, web_dir
                    );
                    g.recommendation = "Update the link in your HTML/CSS source to reference a specific file or page rather than the asset directory.".to_string();
                    return None;
                }

                let has_children = wr.assets.keys().any(|k| k.starts_with(&web_dir));
                let idx_note = if httpd.is_some_and(|h| h.indexes_disabled) {
                    "Your httpd config sets 'Options -Indexes'"
                } else {
                    "Apache directory indexing is disabled"
                };
                if has_children {
                    g.verdict = "Asset Directory Enumeration Blocked".to_string();
                    g.verdict_kind = "ok".to_string();
                    g.diagnosis = format!(
                        "Directory '{}' holds static assets without an index.html, and zero internal site pages link to the bare folder URL. {} and blocked {} direct directory-browsing probe(s) across {} IP(s).",
                        web_dir, idx_note, g.count, g.unique_ips
                    );
                    g.recommendation = "No action needed. Keeping 'Options -Indexes' active prevents visitors and scrapers from listing your asset folders.".to_string();
                    return Some(ReclassifiedProbeKind::Ah01276Directory { web_dir });
                }
            }
            if g.verdict_kind == "ok" {
                return Some(ReclassifiedProbeKind::Ah01276Directory { web_dir });
            }
        }
        Some("AH01916") => {
            if let Some(h) = httpd {
                let broken_443: Vec<String> = h
                    .vhosts
                    .iter()
                    .filter(|vh| vh.port == Some(443) && !vh.ssl)
                    .map(|vh| {
                        format!(
                            "{} ({})",
                            vh.server_name.as_deref().unwrap_or("(default)"),
                            vh.source_file
                        )
                    })
                    .collect();
                if broken_443.is_empty() && h.vhosts.iter().any(|vh| vh.port == Some(443)) {
                    g.verdict = "Historical Warning — Resolved in Active Config".to_string();
                    g.verdict_kind = "info".to_string();
                    g.diagnosis = format!(
                        "Live httpd inspection confirms all active *:443 VirtualHosts currently have SSL/TLS enabled. These {} startup warning(s) are historical log entries from earlier configuration edits.",
                        g.count
                    );
                    g.recommendation = "No action needed — all current port 443 VirtualHosts are properly configured for HTTPS.".to_string();
                } else if !broken_443.is_empty() {
                    g.verdict = "Active Port 443 VHost Missing SSL".to_string();
                    g.verdict_kind = "err".to_string();
                    g.diagnosis = format!(
                        "Active *:443 VirtualHost(s) without SSLEngine/certificates: {}.",
                        broken_443.join(", ")
                    );
                }
            }
        }
        Some("AH10508") if automated_ip_count > 0 || scanner_ip_count > 0 => {
            g.diagnosis = format!(
                "Apache blocked {} '%3f' rewrite query-smuggling probe(s) from {} client IP(s) ({} profiled as automated scanners/bots) with HTTP 403 Forbidden.",
                g.count, g.unique_ips, automated_ip_count
            );
        }
        _ => {}
    }
    None
}

fn extract_after_marker<'a>(msg: &'a str, marker: &str) -> Option<&'a str> {
    let idx = msg.find(marker)?;
    let rest = msg[idx + marker.len()..].trim();
    if rest.is_empty() { None } else { Some(rest) }
}

fn candidate_doc_roots_for_group(
    specific_vhosts: &[&str],
    httpd: Option<&HttpdConfig>,
    webroot: Option<&WebRootAudit>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_clean = |raw: &str| {
        let clean = raw.trim().trim_end_matches('/');
        if !clean.is_empty() && !out.iter().any(|existing| existing == clean) {
            out.push(clean.to_string());
        }
    };

    if let Some(h) = httpd {
        for &vh_name in specific_vhosts {
            for vh in &h.vhosts {
                let matches_vh = vh
                    .server_name
                    .as_deref()
                    .is_some_and(|sn| sn.eq_ignore_ascii_case(vh_name))
                    || vh
                        .server_aliases
                        .iter()
                        .any(|al| al.eq_ignore_ascii_case(vh_name));
                if matches_vh && let Some(ref dr) = vh.document_root {
                    push_clean(dr);
                }
            }
        }
        for dr in h.configured_document_roots() {
            push_clean(&dr.to_string_lossy());
        }
    }
    if let Some(wr) = webroot {
        push_clean(&wr.web_root);
    }
    push_clean("/var/www/html");
    out
}

fn fs_path_to_web_path_checked(fs_path: &str, doc_roots: &[String]) -> (String, bool) {
    let trimmed = fs_path.trim();
    for doc_root in doc_roots {
        if let Some(stripped) = trimmed.strip_prefix(doc_root.as_str()) {
            if stripped.is_empty() {
                return ("/".to_string(), true);
            }
            if stripped.starts_with('/') {
                return (stripped.to_string(), true);
            }
        }
    }
    if trimmed.starts_with('/') {
        (trimmed.to_string(), false)
    } else {
        (format!("/{}", trimmed), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_line;
    use std::sync::Arc;

    fn snapshot_from_chunks(raw_chunks: &[(&str, bool, &[&str])]) -> Snapshot {
        let mut chunks = Vec::new();
        let mut total_entries = 0usize;
        for &(name, is_sinkhole, lines) in raw_chunks {
            let entries: Vec<LogEntry> = lines.iter().filter_map(|l| parse_line(l)).collect();
            total_entries += entries.len();
            chunks.push(EntryChunk {
                source_name: name.to_string(),
                is_sinkhole,
                entries: Arc::new(entries),
            });
        }
        let scan = ScanOutput {
            chunks,
            total_entries,
            files: Vec::new(),
            errors: Vec::new(),
            scanned_at: Utc::now(),
            scan_duration_ms: 3,
        };
        Snapshot::from_scan("/var/log/httpd".to_string(), scan)
    }

    fn snapshot_from_lines(lines: &[&str]) -> Snapshot {
        snapshot_from_chunks(&[("access_log", false, lines)])
    }

    #[test]
    fn filters_by_range_bots_and_vhost_and_zero_fills_hourly_timeline() {
        let snap = snapshot_from_lines(&[
            r#"app.example.com:443 203.0.113.1 - - [10/Dec/2026:10:00:00 +0000] "GET /old HTTP/1.1" 200 500 "-" "Mozilla/5.0 Firefox/132.0""#,
            r#"app.example.com:443 203.0.113.2 - - [13/Dec/2026:11:15:00 +0000] "GET /home HTTP/2.0" 200 1000 "https://ref.example/" "Mozilla/5.0 Firefox/132.0""#,
            r#"app.example.com:443 198.51.100.9 - - [13/Dec/2026:12:30:00 +0000] "GET /robots.txt HTTP/1.1" 200 100 "-" "Googlebot/2.1""#,
            r#"api.example.com:443 203.0.113.3 - - [13/Dec/2026:14:05:00 +0000] "GET /missing HTTP/2.0" 404 250 "-" "Mozilla/5.0 Chrome/131.0""#,
        ]);

        let report = snap.build_report(
            &ReportFilter {
                range: "24h".to_string(),
                exclude_bots: true,
                exclude_noise: false,
                vhost: None,
            },
            10,
        );

        assert_eq!(report.summary.total_requests, 2);
        assert_eq!(report.summary.bot_requests, 0);
        assert_eq!(report.summary.human_requests, 2);
        assert_eq!(report.summary.status_2xx, 1);
        assert_eq!(report.summary.status_4xx, 1);
        assert_eq!(report.summary.granularity, "hourly");
        assert_eq!(report.timeline.len(), 4);
        assert_eq!(report.timeline[0].requests, 1);
        assert_eq!(report.timeline[1].requests, 0);
        assert_eq!(report.timeline[2].requests, 0);
        assert_eq!(report.timeline[3].requests, 1);

        let vhost_report = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: false,
                exclude_noise: false,
                vhost: Some("api.example.com:443".to_string()),
            },
            10,
        );
        assert_eq!(vhost_report.summary.total_requests, 1);
        assert_eq!(vhost_report.available_vhosts.len(), 2);
    }

    #[test]
    fn switches_to_daily_granularity_and_uses_majority_ip_bot_flag() {
        let snap = snapshot_from_lines(&[
            r#"203.0.113.50 - - [01/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 100 "-" "Mozilla/5.0 Firefox/132.0""#,
            r#"203.0.113.50 - - [02/Dec/2026:10:00:00 +0000] "GET /b HTTP/1.1" 200 100 "-" "Mozilla/5.0 Firefox/132.0""#,
            r#"203.0.113.50 - - [05/Dec/2026:10:00:00 +0000] "GET /c HTTP/1.1" 200 100 "-" "Mozilla/5.0 Firefox/132.0""#,
            r#"203.0.113.50 - - [05/Dec/2026:10:05:00 +0000] "GET /health HTTP/1.1" 200 50 "-" "curl/8.7.1""#,
            r#"198.51.100.77 - - [05/Dec/2026:11:00:00 +0000] "GET /robots.txt HTTP/1.1" 200 50 "-" "Googlebot/2.1""#,
            r#"198.51.100.77 - - [05/Dec/2026:11:01:00 +0000] "GET /a HTTP/1.1" 200 100 "-" "Googlebot/2.1""#,
        ]);

        let report = snap.build_report(&ReportFilter::default(), 1);
        assert_eq!(report.summary.granularity, "daily");
        assert_eq!(report.timeline.len(), 5);
        assert_eq!(report.timeline[2].requests, 0);
        assert_eq!(report.timeline[3].requests, 0);
        assert_eq!(report.top_ips[0].key, "203.0.113.50");
        assert!(!report.top_ips[0].is_bot);

        let full = snap.build_report(&ReportFilter::default(), 5);
        let bot_ip = full
            .top_ips
            .iter()
            .find(|i| i.key == "198.51.100.77")
            .unwrap();
        assert!(bot_ip.is_bot);
    }

    #[test]
    fn separates_actionable_issues_from_scanner_and_sinkhole_noise() {
        let snap = snapshot_from_chunks(&[
            (
                "example.org-ssl_access.log",
                false,
                &[
                    // Valid site traffic
                    r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 4096 "-" "Mozilla/5.0 Firefox/132.0""#,
                    r#"203.0.113.10 - - [13/Dec/2026:10:00:01 +0000] "GET /css/style.css HTTP/2.0" 200 2048 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#,
                    r#"203.0.113.10 - - [13/Dec/2026:10:00:02 +0000] "GET /brochure.html HTTP/2.0" 200 5120 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#,
                    // Actionable 1: Server 500
                    r#"203.0.113.10 - - [13/Dec/2026:10:00:03 +0000] "POST /api/contact HTTP/2.0" 500 256 "https://example.org/brochure.html" "Mozilla/5.0 Firefox/132.0""#,
                    // Actionable 2: Missing /favicon.ico + broken /null asset from /brochure.html
                    r#"203.0.113.10 - - [13/Dec/2026:10:00:04 +0000] "GET /favicon.ico HTTP/2.0" 404 128 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#,
                    r#"203.0.113.10 - - [13/Dec/2026:10:00:05 +0000] "GET /null HTTP/2.0" 404 128 "https://example.org/brochure.html" "Mozilla/5.0 Firefox/132.0""#,
                    // Actionable 3: Broken inbound link from external blog
                    r#"203.0.113.11 - - [13/Dec/2026:10:01:00 +0000] "GET /legacy-post.html HTTP/2.0" 404 128 "https://techblog.example/links" "Mozilla/5.0 Safari/605.1""#,
                    // Actionable 4: Missing security.txt metadata
                    r#"203.0.113.12 - - [13/Dec/2026:10:02:00 +0000] "GET /.well-known/security.txt HTTP/2.0" 404 128 "-" "Mozilla/5.0 Chrome/131.0""#,
                    // Scanner noise: .env, wp-admin, and spoofed self-referer directory probe
                    r#"198.51.100.66 - - [13/Dec/2026:10:03:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "Mozilla/5.0""#,
                    r#"198.51.100.66 - - [13/Dec/2026:10:03:01 +0000] "GET /wp-admin/install.php HTTP/1.1" 404 128 "-" "Mozilla/5.0""#,
                    r#"198.51.100.66 - - [13/Dec/2026:10:03:02 +0000] "GET /backup HTTP/1.1" 404 128 "https://example.org/backup" "Mozilla/5.0""#,
                ],
            ),
            (
                "blocked_ip_access_log",
                true,
                &[
                    r#"198.51.100.88 - - [13/Dec/2026:10:04:00 +0000] "GET / HTTP/1.1" 403 199 "-" "Mozilla/5.0""#,
                    r#"198.51.100.88 - - [13/Dec/2026:10:04:01 +0000] "\x16\x03\x01\x05\xba\x01" 400 226 "-" "-""#,
                ],
            ),
        ]);

        let clean = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: false,
                exclude_noise: true,
                vhost: None,
            },
            25,
        );

        // 3 valid 200s + 5 actionable errors = 8 clean requests; 5 scanner/sinkhole requests filtered
        assert_eq!(clean.summary.total_requests, 8);
        assert_eq!(clean.summary.actionable_errors, 5);
        assert_eq!(clean.summary.scanner_noise_requests, 5);
        assert_eq!(clean.actionable_issues.len(), 5);

        // Verify priority ordering: server_5xx -> broken_link -> inbound_link -> metadata
        assert_eq!(clean.actionable_issues[0].category, "server_5xx");
        assert_eq!(clean.actionable_issues[0].path, "/api/contact");
        assert_eq!(
            clean.actionable_issues[0].top_source.as_deref(),
            Some("/brochure.html")
        );

        assert_eq!(clean.actionable_issues[1].category, "broken_link");
        assert_eq!(clean.actionable_issues[2].category, "broken_link");
        assert_eq!(clean.actionable_issues[3].category, "inbound_link");
        assert_eq!(clean.actionable_issues[3].path, "/legacy-post.html");
        assert_eq!(
            clean.actionable_issues[3].top_source.as_deref(),
            Some("techblog.example")
        );
        assert_eq!(clean.actionable_issues[4].category, "metadata");
        assert_eq!(clean.actionable_issues[4].path, "/.well-known/security.txt");

        // Top scanner noise is still populated even when exclude_noise=true
        assert!(
            clean
                .top_scanner_noise
                .iter()
                .any(|p| p.path == "(raw-IP sinkhole)" && p.hits == 2)
        );
        assert!(clean.top_scanner_noise.iter().any(|p| p.path == "/.env"));
    }

    #[test]
    fn preserves_visitors_on_pages_with_multiple_broken_assets_inbound_social_links_and_5xx_outages()
     {
        let snap = snapshot_from_chunks(&[(
            "docs.example.org/example.org.access.log",
            false,
            &[
                // Returning visitor loads a cached HTML page (304) referencing 4 broken images + missing favicon
                r#"203.0.113.55 - - [13/Dec/2026:10:00:00 +0000] "GET /gallery.html HTTP/2.0" 304 0 "-" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.55 - - [13/Dec/2026:10:00:01 +0000] "GET /img/a.png HTTP/2.0" 404 128 "https://example.org/gallery.html" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.55 - - [13/Dec/2026:10:00:01 +0000] "GET /img/b.png HTTP/2.0" 404 128 "https://example.org/gallery.html" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.55 - - [13/Dec/2026:10:00:01 +0000] "GET /img/c.png HTTP/2.0" 404 128 "https://example.org/gallery.html" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.55 - - [13/Dec/2026:10:00:01 +0000] "GET /img/d.png HTTP/2.0" 404 128 "https://example.org/gallery.html" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.55 - - [13/Dec/2026:10:00:02 +0000] "GET /favicon.ico HTTP/2.0" 404 128 "https://example.org/gallery.html" "Mozilla/5.0 Firefox/132.0""#,
                // Visitor clicking a broken link from GitHub README and Hacker News
                r#"203.0.113.70 - - [13/Dec/2026:10:05:00 +0000] "GET /old-guide HTTP/2.0" 404 128 "https://github.com/org/repo" "Mozilla/5.0 Chrome/131.0""#,
                r#"203.0.113.71 - - [13/Dec/2026:10:06:00 +0000] "GET /launch-post HTTP/2.0" 404 128 "https://news.ycombinator.com/item?id=1" "Mozilla/5.0 Safari/605.1""#,
                // GraphQL endpoint completely down (502 Bad Gateway, 0 successful 200s) + multi-byte UTF-8 referer boundary safety
                r#"203.0.113.80 - - [13/Dec/2026:10:07:00 +0000] "POST /api/graphql HTTP/2.0" 502 64 "abcdef——" "Mozilla/5.0 Chrome/131.0""#,
                // Crawler scraper quirk: meta-webindexer/1.1 requesting /null from a static page must NOT be actionable
                r#"57.141.6.30 - - [13/Dec/2026:10:08:00 +0000] "GET /null HTTP/1.1" 404 196 "https://example.org/gallery.html" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/145.0.0.0 (compatible; meta-webindexer/1.1)""#,
            ],
        )]);

        assert!(snap.site_context.site_hosts.contains("example.org"));
        assert!(snap.site_context.site_hosts.contains("docs.example.org"));
        assert!(!snap.site_context.scanner_ips.contains("203.0.113.55"));

        let clean = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: false,
                exclude_noise: true,
                vhost: None,
            },
            25,
        );

        assert_eq!(clean.summary.total_requests, 9);
        assert_eq!(clean.summary.scanner_noise_requests, 1);
        assert_eq!(clean.summary.actionable_errors, 8);
        assert!(clean.actionable_issues.iter().all(|i| i.path != "/null"));
        assert!(
            clean
                .actionable_issues
                .iter()
                .any(|i| i.path == "/api/graphql" && i.category == "server_5xx")
        );
        assert!(
            clean
                .actionable_issues
                .iter()
                .any(|i| i.path == "/img/a.png" && i.category == "broken_link")
        );
        assert!(clean.actionable_issues.iter().any(|i| {
            i.path == "/old-guide"
                && i.category == "inbound_link"
                && i.top_source.as_deref() == Some("github.com")
        }));
        assert!(clean.actionable_issues.iter().any(|i| {
            i.path == "/launch-post"
                && i.category == "inbound_link"
                && i.top_source.as_deref() == Some("news.ycombinator.com")
        }));
    }

    #[test]
    fn real_logs_directory_surfaces_actionable_issues_and_filters_noise_when_present() {
        let logs_dir = std::path::Path::new("logs");
        if !logs_dir.is_dir() {
            return;
        }

        let mut scanner = crate::scanner::LogScanner::new();
        let scan = scanner.scan(logs_dir, "access");
        if scan.total_entries < 100_000 {
            return;
        }

        let snap = Snapshot::from_scan("logs".to_string(), scan);
        assert!(!snap.site_context.site_hosts.is_empty());
        assert!(!snap.site_context.site_hosts.contains("www.google.com"));
        assert!(!snap.available_vhosts.is_empty());

        // Verify method hygiene across all raw logs
        let all_report = snap.build_report(&ReportFilter::default(), 25);
        assert!(all_report.methods.len() <= 15);
        for m in &all_report.methods {
            let valid_special = matches!(m.method.as_str(), "(malformed)" | "(empty)" | "(other)");
            let valid_standard = m
                .method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'-');
            assert!(
                valid_special || valid_standard,
                "unexpected garbage method token leaked into report: {}",
                m.method
            );
        }

        // Verify clean report with exclude_noise = true
        let clean_report = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: false,
                exclude_noise: true,
                vhost: None,
            },
            25,
        );
        assert!(clean_report.summary.total_requests < 30_000);
        assert!(clean_report.summary.scanner_noise_requests > 90_000);
        assert!(clean_report.summary.actionable_errors < 1_000);

        // Real site issues (/favicon.ico, /downloads/sha256sums.txt) must surface as broken_link,
        // whereas crawler quirks (meta-webindexer `/null`) and exploit probes must not.
        assert!(
            clean_report
                .actionable_issues
                .iter()
                .any(|i| i.path == "/favicon.ico" && i.category == "broken_link")
        );
        assert!(
            clean_report
                .actionable_issues
                .iter()
                .any(|i| i.path == "/downloads/sha256sums.txt" && i.category == "broken_link")
        );
        assert!(
            clean_report
                .actionable_issues
                .iter()
                .any(|i| i.path == "/.well-known/security.txt" && i.category == "metadata")
        );
        assert!(clean_report.actionable_issues.iter().all(|i| {
            i.path != "/null"
                && i.path != "/feed/"
                && !i.path.contains(".env")
                && !i.path.starts_with("/wp-")
        }));
    }

    #[test]
    fn correlates_issues_downloads_cache_rates_and_error_logs_with_httpd_and_webroot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let httpd_dir = dir.path().join("httpd");
        let web_root = dir.path().join("website");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        std::fs::create_dir_all(web_root.join("img")).unwrap();
        std::fs::create_dir_all(web_root.join("downloads")).unwrap();
        std::fs::create_dir_all(web_root.join(".well-known")).unwrap();

        std::fs::write(
            httpd_dir.join("conf/httpd.conf"),
            r#"
ServerTokens Prod
ServerSignature Off
DirectoryIndex index.html
<VirtualHost *:443>
    ServerName example.org
    DocumentRoot "/var/www/html"
    CustomLog logs/example.org-ssl_access.log combined
    ErrorLog logs/example.org-ssl_error.log
    Header always set Strict-Transport-Security "max-age=63072000"
    Header always set Content-Security-Policy "default-src 'self'"
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    RewriteEngine On
    RewriteRule ^/security\.txt$ /.well-known/security.txt [R=301,L]
</VirtualHost>
"#,
        )
        .unwrap();

        std::fs::write(
            web_root.join("index.html"),
            "<!doctype html><html><body><a href=\"/brochure.html\">Brochure</a></body></html>",
        )
        .unwrap();
        std::fs::write(
            web_root.join("brochure.html"),
            "<!doctype html>\n<html>\n<body><img src=\"/img/missing.png\"></body>\n</html>",
        )
        .unwrap();
        std::fs::write(web_root.join("favicon.ico"), b"ico").unwrap();
        std::fs::write(web_root.join("img/Logo.PNG"), b"png-bytes").unwrap();
        std::fs::write(web_root.join("img/unreadable.png"), b"png-bytes").unwrap();
        std::fs::write(
            web_root.join(".well-known/security.txt"),
            "Contact: mailto:sec@example.org\nExpires: 2028-01-01T00:00:00Z\n",
        )
        .unwrap();

        let archive_payload = vec![b'Z'; 1000];
        let digest = crate::webroot::sha256_bytes(&archive_payload);
        std::fs::write(web_root.join("downloads/app-1.0.tar.gz"), &archive_payload).unwrap();
        std::fs::write(
            web_root.join("downloads/SHA256SUMS.txt"),
            format!("{}  app-1.0.tar.gz\n", digest),
        )
        .unwrap();

        std::fs::write(
            log_dir.join("example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 80 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [13/Dec/2026:10:00:01 +0000] "GET /brochure.html HTTP/2.0" 200 80 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [13/Dec/2026:10:00:02 +0000] "GET /brochure.html HTTP/2.0" 304 0 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#, "\n",
                // Historical 404s already fixed on disk or by RewriteRule
                r#"203.0.113.10 - - [13/Dec/2026:10:00:03 +0000] "GET /favicon.ico HTTP/2.0" 404 128 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [13/Dec/2026:10:00:04 +0000] "GET /security.txt HTTP/2.0" 404 128 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                // Still-open issues (broken source link, case mismatch, and 403 permission denial on existing file)
                r#"203.0.113.10 - - [13/Dec/2026:10:00:05 +0000] "GET /img/missing.png HTTP/2.0" 404 128 "https://example.org/brochure.html" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [13/Dec/2026:10:00:06 +0000] "GET /img/logo.png HTTP/2.0" 404 128 "https://example.org/brochure.html" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [13/Dec/2026:10:00:07 +0000] "GET /img/unreadable.png HTTP/2.0" 403 128 "https://example.org/brochure.html" "Mozilla/5.0 Firefox/132.0""#, "\n",
                // Release download: 1 full GET (1000 bytes), 1 partial aborted GET (200 bytes), 1 HEAD
                r#"203.0.113.10 - - [13/Dec/2026:10:01:00 +0000] "GET /downloads/app-1.0.tar.gz HTTP/2.0" 200 1000 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.11 - - [13/Dec/2026:10:01:05 +0000] "GET /downloads/app-1.0.tar.gz HTTP/2.0" 200 200 "https://example.org/" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"203.0.113.12 - - [13/Dec/2026:10:01:10 +0000] "HEAD /downloads/app-1.0.tar.gz HTTP/2.0" 200 0 "-" "curl/8.7.1""#, "\n",
            ),
        )
        .unwrap();

        std::fs::write(
            log_dir.join("error_log"),
            concat!(
                "[Sun Dec 13 09:00:00.000000 2026] [mpm_event:notice] [pid 100:tid 100] AH00489: Apache/2.4.62 (Rocky Linux) OpenSSL/3.2.2 configured -- resuming normal operations\n",
                "[Sun Dec 13 10:02:00.000000 2026] [authz_core:error] [pid 101:tid 101] [client 198.51.100.99:55123] AH01630: client denied by server configuration: /var/www/html/.env\n",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir);
        let mut wr_scanner = crate::webroot::WebRootScanner::new();
        let webroot = wr_scanner.scan(&web_root, httpd.as_ref());
        let mut access_scanner = crate::scanner::LogScanner::new();
        let scan = access_scanner.scan(&log_dir, "access");
        let mut err_scanner = crate::errorlog::ErrorLogScanner::new();
        let err_chunks = err_scanner.scan(&log_dir, httpd.as_ref());

        let snap = Snapshot::from_system_scan(
            log_dir.to_string_lossy().into_owned(),
            scan,
            err_chunks,
            httpd,
            webroot,
        );
        let report = snap.build_report(&ReportFilter::default(), 25);

        // Active actionable_issues and error metrics only include genuinely open issues;
        // historical 404s fixed on disk or by httpd rules move to resolved_issues.
        assert_eq!(report.summary.actionable_errors, 3);
        assert_eq!(report.summary.open_actionable_errors, 3);
        assert_eq!(report.summary.resolved_actionable_errors, 2);
        assert_eq!(report.actionable_issues.len(), 3);
        assert!(
            report
                .actionable_issues
                .iter()
                .all(|i| i.resolution_status == "open")
        );
        assert_eq!(
            report
                .timeline
                .iter()
                .map(|b| b.actionable_errors)
                .sum::<u64>(),
            3
        );

        let logo_issue = report
            .actionable_issues
            .iter()
            .find(|i| i.path == "/img/logo.png")
            .unwrap();
        assert!(
            logo_issue
                .suggestion
                .as_deref()
                .unwrap()
                .contains("/img/Logo.PNG")
        );

        let missing_issue = report
            .actionable_issues
            .iter()
            .find(|i| i.path == "/img/missing.png")
            .unwrap();
        assert!(
            missing_issue
                .suggestion
                .as_deref()
                .unwrap()
                .contains("/brochure.html:3")
        );

        let unreadable_issue = report
            .actionable_issues
            .iter()
            .find(|i| i.path == "/img/unreadable.png")
            .unwrap();
        assert_eq!(unreadable_issue.primary_status, 403);
        assert_eq!(unreadable_issue.resolution_status, "open");

        assert!(
            !report
                .actionable_issues
                .iter()
                .any(|i| i.path == "/favicon.ico" || i.path == "/security.txt")
        );
        let fav_issue = report
            .resolved_issues
            .iter()
            .find(|i| i.path == "/favicon.ico")
            .unwrap();
        assert_eq!(fav_issue.resolution_status, "resolved_on_disk");

        let sec_issue = report
            .resolved_issues
            .iter()
            .find(|i| i.path == "/security.txt")
            .unwrap();
        assert_eq!(sec_issue.resolution_status, "handled_by_rule");

        let ca = report.content_audit.as_ref().unwrap();
        assert_eq!(ca.downloads.len(), 1);
        assert_eq!(ca.downloads[0].sha256_status, "verified");
        assert_eq!(ca.downloads[0].completed_downloads, 1);
        assert_eq!(ca.downloads[0].human_downloads, 1);
        assert_eq!(ca.downloads[0].partial_or_head_hits, 2);
        assert_eq!(ca.downloads[0].unique_downloaders, 1);

        let brochure_asset = ca
            .heavy_assets
            .iter()
            .find(|a| a.web_path == "/brochure.html")
            .unwrap();
        assert_eq!(brochure_asset.hits_200, 1);
        assert_eq!(brochure_asset.hits_304, 1);
        assert_eq!(brochure_asset.cache_hit_pct, 50.0);

        let el = report.error_logs.as_ref().unwrap();
        assert!(
            el.server_banner
                .as_deref()
                .unwrap()
                .contains("Apache/2.4.62")
        );
        assert_eq!(el.scanner_blocked_count, 1);
        assert_eq!(el.actionable_count, 0);
    }

    #[test]
    fn filters_ua_rotating_http10_and_cms_probing_scrapers_from_inbound_links() {
        let snap = snapshot_from_chunks(&[(
            "example.org-ssl_access.log",
            false,
            &[
                // Legitimate modern HTTP/2 site traffic
                r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 4096 "-" "Mozilla/5.0 Firefox/132.0""#,
                // Legitimate human clicking a broken inbound link from an external site
                r#"203.0.113.20 - - [13/Dec/2026:10:01:00 +0000] "GET /retired-page.html HTTP/2.0" 404 196 "https://blog.example.net/review" "Mozilla/5.0 Chrome/131.0""#,
                // Scraper A: fetches /robots.txt with bot UA, then rotates to spoofed Firefox/25.0 over HTTP/1.0
                // with fake external Referer to probe Shopify & WooCommerce feeds
                r#"198.51.100.40 - - [13/Dec/2026:10:02:00 +0000] "GET /robots.txt HTTP/1.0" 200 135 "http://www.scraper-a.example.org/" "Mozilla/5.0 (compatible; NuffstoresShoppingBot/1.0; +https://shoppingbot.example.org/bot)""#,
                r#"198.51.100.40 - - [13/Dec/2026:10:02:00 +0000] "GET / HTTP/1.0" 200 9624 "http://www.scraper-b.example.org/" "Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:25.0) Gecko/20100101 Firefox/25.0""#,
                r#"198.51.100.40 - - [13/Dec/2026:10:02:01 +0000] "GET /collections/all.atom HTTP/1.0" 404 196 "http://www.scraper-b.example.org/" "Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:25.0) Gecko/20100101 Firefox/25.0""#,
                r#"198.51.100.40 - - [13/Dec/2026:10:02:01 +0000] "GET /feed/?post_type=product HTTP/1.0" 404 196 "http://www.scraper-b.example.org/" "Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:25.0) Gecko/20100101 Firefox/25.0""#,
                // Scraper B: single spoofed Mozilla/5.0 request over HTTP/1.0 with fake external Referer
                r#"198.51.100.41 - - [13/Dec/2026:10:03:00 +0000] "GET /products.json HTTP/1.0" 404 196 "http://scraper-ref.example/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0""#,
                // Scraper C: UA-rotating bot over HTTP/1.1 without hitting a known probe prefix
                r#"198.51.100.42 - - [13/Dec/2026:10:04:00 +0000] "GET /robots.txt HTTP/1.1" 200 135 "-" "python-requests/2.32.0""#,
                r#"198.51.100.42 - - [13/Dec/2026:10:04:01 +0000] "GET /catalog-export HTTP/1.1" 404 196 "https://fake-directory.example/" "Mozilla/5.0 Chrome/131.0""#,
            ],
        )]);

        let report = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: false,
                exclude_noise: true,
                vhost: None,
            },
            25,
        );

        assert_eq!(report.actionable_issues.len(), 1);
        assert_eq!(report.actionable_issues[0].path, "/retired-page.html");
        assert_eq!(report.actionable_issues[0].category, "inbound_link");
        assert_eq!(
            report.actionable_issues[0].top_source.as_deref(),
            Some("blog.example.net")
        );
    }

    #[test]
    fn real_sample_httpd_and_website_audit_when_present() {
        let httpd_dir = std::path::Path::new("../httpd");
        let web_root = std::path::Path::new("../website");
        if !httpd_dir.is_dir() || !web_root.is_dir() {
            return;
        }

        let httpd = HttpdConfig::load(httpd_dir).expect("../httpd should parse");
        assert!(!httpd.all_site_hosts().is_empty());

        if httpd
            .files_loaded
            .iter()
            .any(|f| f.ends_with("zz-hardening.conf"))
        {
            assert!(httpd.dotfiles_blocked);
        }

        let mut wr_scanner = crate::webroot::WebRootScanner::new();
        let webroot = wr_scanner
            .scan(web_root, Some(&httpd))
            .expect("../website should scan");

        if web_root.join(".git").exists() {
            let expected_severity = if httpd.dotfiles_blocked {
                "info"
            } else {
                "err"
            };
            assert!(webroot.exposed_artifacts.iter().any(|e| {
                e.web_path == "/.git"
                    && e.severity == expected_severity
                    && e.protected_by_httpd == httpd.dotfiles_blocked
            }));
        }

        assert!(
            webroot
                .downloads
                .iter()
                .all(|d| d.sha256_status != "mismatch")
        );

        let logs_dir = std::path::Path::new("logs");
        if logs_dir.is_dir() {
            let mut access_scanner = crate::scanner::LogScanner::new();
            let scan = access_scanner.scan(logs_dir, "access");
            let mut err_scanner = crate::errorlog::ErrorLogScanner::new();
            let err_chunks = err_scanner.scan(logs_dir, Some(&httpd));

            let snap = Snapshot::from_system_scan(
                "logs".to_string(),
                scan,
                err_chunks,
                Some(httpd),
                Some(webroot),
            );
            let report = snap.build_report(
                &ReportFilter {
                    range: "all".to_string(),
                    exclude_bots: false,
                    exclude_noise: true,
                    vhost: None,
                },
                25,
            );

            assert!(
                report
                    .actionable_issues
                    .iter()
                    .all(|i| i.resolution_status == "open")
            );
            if web_root.join("favicon.ico").is_file() {
                assert!(
                    !report
                        .actionable_issues
                        .iter()
                        .any(|i| i.path == "/favicon.ico")
                );
                if let Some(fav) = report
                    .resolved_issues
                    .iter()
                    .find(|i| i.path == "/favicon.ico")
                {
                    assert_eq!(fav.resolution_status, "resolved_on_disk");
                }
            }
        }
    }

    #[test]
    fn multi_vhost_partial_rule_does_not_hide_unresolved_sibling_vhost() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let httpd_dir = dir.path().join("httpd");
        let web_root = dir.path().join("website");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        std::fs::create_dir_all(&web_root).unwrap();

        // alpha.example.org redirects /sitemap_index.xml -> /sitemap.xml,
        // while beta.example.org forgot the rule and still serves 404!
        std::fs::write(
            httpd_dir.join("conf/httpd.conf"),
            r#"
DocumentRoot "/var/www/html"
<VirtualHost *:443>
    ServerName alpha.example.org
    CustomLog logs/alpha.example.org-ssl_access.log combined
    RewriteEngine On
    RewriteRule ^/sitemap_index\.xml$ /sitemap.xml [R=301,L]
</VirtualHost>
<VirtualHost *:443>
    ServerName beta.example.org
    CustomLog logs/beta.example.org-ssl_access.log combined
</VirtualHost>
"#,
        )
        .unwrap();

        std::fs::write(web_root.join("index.html"), "<html></html>").unwrap();
        std::fs::write(web_root.join("sitemap.xml"), "<urlset></urlset>").unwrap();

        // alpha had 2 historical 404s (more hits than beta!)
        std::fs::write(
            log_dir.join("alpha.example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 32 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.11 - - [13/Dec/2026:10:01:00 +0000] "GET /sitemap_index.xml HTTP/2.0" 404 196 "-" "Googlebot/2.1""#, "\n",
                r#"203.0.113.12 - - [13/Dec/2026:10:02:00 +0000] "GET /sitemap_index.xml HTTP/2.0" 404 196 "-" "Applebot/0.1""#, "\n",
            ),
        )
        .unwrap();

        // beta has 1 still-open 404
        std::fs::write(
            log_dir.join("beta.example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.20 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 32 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.21 - - [13/Dec/2026:10:03:00 +0000] "GET /sitemap_index.xml HTTP/2.0" 404 196 "-" "Googlebot/2.1""#, "\n",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir);
        let mut wr_scanner = crate::webroot::WebRootScanner::new();
        let webroot = wr_scanner.scan(&web_root, httpd.as_ref());
        let mut access_scanner = crate::scanner::LogScanner::new();
        let scan = access_scanner.scan(&log_dir, "access");

        let snap = Snapshot::from_system_scan(
            log_dir.to_string_lossy().into_owned(),
            scan,
            Vec::new(),
            httpd,
            webroot,
        );
        let report = snap.build_report(&ReportFilter::default(), 25);

        // beta's 1 open 404 must remain visible in `All vhosts` while alpha's 2 resolved hits move to `resolved_issues`
        assert_eq!(report.summary.open_actionable_errors, 1);
        assert_eq!(report.summary.actionable_errors, 1);
        assert_eq!(report.summary.resolved_actionable_errors, 2);
        assert_eq!(report.actionable_issues.len(), 1);
        assert_eq!(report.actionable_issues[0].path, "/sitemap_index.xml");
        assert_eq!(report.actionable_issues[0].hits, 1);
        assert!(
            report.actionable_issues[0]
                .suggestion
                .as_deref()
                .unwrap_or("")
                .contains("beta.example.org")
        );
        assert_eq!(
            report
                .timeline
                .iter()
                .map(|b| b.actionable_errors)
                .sum::<u64>(),
            1
        );
        assert_eq!(report.resolved_issues.len(), 1);
        assert_eq!(report.resolved_issues[0].hits, 2);
    }

    #[test]
    fn enriches_error_log_explanations_with_httpd_webroot_and_access_logs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let httpd_dir = tmp.path().join("httpd");
        let conf_dir = httpd_dir.join("conf");
        let web_root = tmp.path().join("www");
        let log_dir = tmp.path().join("logs");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(web_root.join("assets")).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();

        std::fs::write(web_root.join("index.html"), "<html><body>ok</body></html>").unwrap();
        std::fs::write(web_root.join("app.html"), "<html><body>app</body></html>").unwrap();
        std::fs::write(web_root.join("assets").join("logo.png"), "PNG").unwrap();

        std::fs::write(
            conf_dir.join("httpd.conf"),
            r#"
DocumentRoot "/var/www/html"
<Directory "/var/www/html">
    Options -Indexes
    Require method GET HEAD OPTIONS
</Directory>
<VirtualHost *:443>
    ServerName app.example.org
    SSLEngine on
    ErrorLog /var/log/httpd/app.example.org-ssl_error.log
    CustomLog /var/log/httpd/app.example.org-ssl_access.log combined
    RewriteEngine On
    RewriteRule ^/$ /app.html [PT,L]
</VirtualHost>
"#,
        )
        .unwrap();

        std::fs::write(
            log_dir.join("app.example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 1024 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"198.51.100.50 - - [15/Dec/2026:10:05:00 +0000] "POST / HTTP/1.1" 403 199 "https://app.example.org/" "Mozilla/5.0""#, "\n",
                r#"198.51.100.51 - - [15/Dec/2026:10:05:30 +0000] "GET /.env HTTP/1.1" 403 199 "-" "python-httpx/0.28.1""#, "\n",
                r#"198.51.100.51 - - [15/Dec/2026:10:05:45 +0000] "GET /assets/ HTTP/1.1" 403 199 "-" "python-httpx/0.28.1""#, "\n",
                r#"198.51.100.51 - - [15/Dec/2026:10:06:00 +0000] "POST /mcp HTTP/1.1" 403 199 "-" "python-httpx/0.28.1""#, "\n",
                r#"198.51.100.51 - - [15/Dec/2026:10:06:15 +0000] "POST /api/ HTTP/1.1" 403 199 "-" "python-httpx/0.28.1""#, "\n",
            ),
        )
        .unwrap();

        std::fs::write(
            log_dir.join("app.example.org-ssl_error.log"),
            concat!(
                "[Tue Dec 15 10:05:00.100000 2026] [authz_core:error] [pid 100:tid 101] [client 198.51.100.50:1088] AH01630: client denied by server configuration: /var/www/html/app.html, referer: https://app.example.org/\n",
                "[Tue Dec 15 10:05:30.100000 2026] [authz_core:error] [pid 100:tid 101] [client 198.51.100.51:1088] AH01630: client denied by server configuration: /var/www/html/.env\n",
                "[Tue Dec 15 10:06:00.100000 2026] [authz_core:error] [pid 100:tid 102] [client 198.51.100.51:1089] AH01630: client denied by server configuration: /var/www/html/mcp\n",
                "[Tue Dec 15 10:06:15.100000 2026] [authz_core:error] [pid 100:tid 102] [client 198.51.100.51:1091] AH01630: client denied by server configuration: /var/www/html/api\n",
                "[Tue Dec 15 10:07:00.100000 2026] [autoindex:error] [pid 100:tid 103] [client 198.51.100.52:1090] AH01276: Cannot serve directory /var/www/html/assets/: No matching DirectoryIndex (index.html) found, and server-generated directory index forbidden by Options directive\n",
                "[Sun Nov 15 14:26:13.941680 2026] [ssl:warn] [pid 50:tid 50] AH01916: Init: (app.example.org:443) You configured HTTP(80) on the standard HTTPS(443) port!\n",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir);
        assert_eq!(
            httpd.as_ref().unwrap().allowed_methods,
            vec!["GET", "HEAD", "OPTIONS"]
        );
        assert!(httpd.as_ref().unwrap().indexes_disabled);

        let mut wr_scanner = crate::webroot::WebRootScanner::new();
        let webroot = wr_scanner.scan(&web_root, httpd.as_ref());
        let mut access_scanner = crate::scanner::LogScanner::new();
        let scan = access_scanner.scan(&log_dir, "access");
        let mut err_scanner = crate::errorlog::ErrorLogScanner::new();
        let err_chunks = err_scanner.scan(&log_dir, httpd.as_ref());

        let snap = Snapshot::from_system_scan(
            log_dir.to_string_lossy().into_owned(),
            scan,
            err_chunks,
            httpd,
            webroot,
        );
        let report = snap.build_report(&ReportFilter::default(), 25);
        let err_logs = report.error_logs.expect("error_logs");

        // All AH01630 disallowed-method probes (including trailing-slash `/api/` from an IP that
        // also hit GET /.env and GET /assets/ 403s) plus AH01276 directory-index probes move out
        // of actionable_groups into blocked_groups, leaving zero warn/err actionable events!
        assert_eq!(err_logs.actionable_count, 0);
        assert_eq!(err_logs.error_event_count, 0);
        assert_eq!(err_logs.warn_event_count, 0);
        assert_eq!(err_logs.info_event_count, 1);
        assert_eq!(err_logs.scanner_blocked_count, 5);
        assert_eq!(err_logs.actionable_groups.len(), 1);

        let method_rollup = err_logs
            .blocked_groups
            .iter()
            .find(|g| g.group_key == "AH01630:disallowed_method")
            .expect("rolled-up AH01630 disallowed method group");
        assert_eq!(method_rollup.verdict_kind, "ok");
        assert_eq!(method_rollup.count, 3);
        assert_eq!(method_rollup.unique_ips, 2);
        assert!(method_rollup.diagnosis.contains("POST (3)"));
        assert!(
            method_rollup
                .diagnosis
                .contains("Require method GET HEAD OPTIONS")
        );
        assert!(method_rollup.diagnosis.contains("/app.html"));
        assert!(method_rollup.diagnosis.contains("/mcp"));
        assert!(method_rollup.diagnosis.contains("/api"));
        assert!(method_rollup.diagnosis.contains("not in DocumentRoot"));

        let autoindex_group = err_logs
            .blocked_groups
            .iter()
            .find(|g| g.group_key == "AH01276:directory_index_blocked")
            .expect("rolled-up AH01276 directory index group");
        assert_eq!(autoindex_group.verdict_kind, "ok");
        assert_eq!(autoindex_group.count, 1);
        assert!(autoindex_group.diagnosis.contains("Options -Indexes"));
        assert!(autoindex_group.diagnosis.contains("/assets/"));

        let ah01916_group = err_logs
            .actionable_groups
            .iter()
            .find(|g| g.code.as_deref() == Some("AH01916"))
            .expect("AH01916");
        assert_eq!(ah01916_group.verdict_kind, "info");
        assert!(ah01916_group.diagnosis.contains("historical"));
    }

    #[test]
    fn probe_prefixes_require_segment_boundaries_and_recovered_5xx_moves_to_resolved() {
        let _ = SiteContext::from_chunks(&[]);
        let snap = snapshot_from_chunks(&[(
            "example.org-ssl_access.log",
            false,
            &[
                r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 2048 "-" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.10 - - [13/Dec/2026:10:00:01 +0000] "GET /css/app.css HTTP/2.0" 200 1024 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#,
                // Legitimate pages sharing prefixes with /solr, /owa, /console, /debug must NOT be treated as scanner probes!
                r#"203.0.113.10 - - [13/Dec/2026:10:00:02 +0000] "GET /solar-panels HTTP/2.0" 404 196 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.10 - - [13/Dec/2026:10:00:03 +0000] "GET /owasp-guide HTTP/2.0" 404 196 "https://example.org/" "Mozilla/5.0 Firefox/132.0""#,
                // Historical 502 outage on /api/health followed by a 200 OK recovery
                r#"203.0.113.10 - - [13/Dec/2026:10:01:00 +0000] "GET /api/health HTTP/2.0" 502 128 "-" "Mozilla/5.0 Firefox/132.0""#,
                r#"203.0.113.10 - - [13/Dec/2026:10:05:00 +0000] "GET /api/health HTTP/2.0" 200 64 "-" "Mozilla/5.0 Firefox/132.0""#,
            ],
        )]);

        assert!(!snap.site_context.scanner_ips.contains("203.0.113.10"));
        assert!(!snap.site_context.automated_ips.contains("203.0.113.10"));

        let report = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: false,
                exclude_noise: true,
                vhost: None,
            },
            25,
        );

        assert!(
            report
                .actionable_issues
                .iter()
                .any(|i| i.path == "/solar-panels" && i.category == "broken_link")
        );
        assert!(
            report
                .actionable_issues
                .iter()
                .any(|i| i.path == "/owasp-guide" && i.category == "broken_link")
        );
        assert!(
            !report
                .actionable_issues
                .iter()
                .any(|i| i.path == "/api/health")
        );
        let recovered = report
            .resolved_issues
            .iter()
            .find(|i| i.path == "/api/health")
            .expect("recovered 5xx issue");
        assert_eq!(recovered.resolution_status, "recovered");
        assert!(recovered.first_seen.is_some());
        assert!(recovered.last_seen.is_some());
    }

    #[test]
    fn multi_docroot_vhosts_isolate_ground_truth_and_sum_multi_206_downloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let httpd_dir = dir.path().join("httpd");
        let alpha_root = dir.path().join("alpha_www");
        let beta_root = dir.path().join("beta_www");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        std::fs::create_dir_all(alpha_root.join("downloads")).unwrap();
        std::fs::create_dir_all(&beta_root).unwrap();

        std::fs::write(
            httpd_dir.join("conf/httpd.conf"),
            format!(
                r#"
<VirtualHost *:443>
    ServerName alpha.example.org
    SSLEngine on
    DocumentRoot "{alpha}"
    CustomLog logs/alpha.example.org-ssl_access.log combined
</VirtualHost>
<VirtualHost *:443>
    ServerName beta.example.org
    SSLEngine on
    DocumentRoot "{beta}"
    CustomLog logs/beta.example.org-ssl_access.log combined
</VirtualHost>
"#,
                alpha = alpha_root.display(),
                beta = beta_root.display(),
            ),
        )
        .unwrap();

        std::fs::write(alpha_root.join("index.html"), "<html>alpha</html>").unwrap();
        // favicon.ico exists ONLY in alpha_root, NOT in beta_root!
        std::fs::write(alpha_root.join("favicon.ico"), b"ico").unwrap();
        let pkg = vec![b'P'; 1000];
        std::fs::write(alpha_root.join("downloads/tool-1.0.zip"), &pkg).unwrap();

        std::fs::write(beta_root.join("index.html"), "<html>beta</html>").unwrap();

        // alpha had a historical /favicon.ico 404 (now fixed on alpha's disk) + 2x500B 206 range GETs
        std::fs::write(
            log_dir.join("alpha.example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 20 "-" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [15/Dec/2026:10:00:01 +0000] "GET /favicon.ico HTTP/2.0" 404 196 "https://alpha.example.org/" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [15/Dec/2026:10:00:02 +0000] "GET /downloads/tool-1.0.zip HTTP/2.0" 206 500 "https://alpha.example.org/" "Mozilla/5.0 Firefox/132.0""#, "\n",
                r#"203.0.113.10 - - [15/Dec/2026:10:00:03 +0000] "GET /downloads/tool-1.0.zip HTTP/2.0" 206 500 "https://alpha.example.org/" "Mozilla/5.0 Firefox/132.0""#, "\n",
            ),
        )
        .unwrap();

        // beta still lacks /favicon.ico on beta_root!
        std::fs::write(
            log_dir.join("beta.example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.20 - - [15/Dec/2026:10:01:00 +0000] "GET / HTTP/2.0" 200 19 "-" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"203.0.113.20 - - [15/Dec/2026:10:01:01 +0000] "GET /favicon.ico HTTP/2.0" 404 196 "https://beta.example.org/" "Mozilla/5.0 Chrome/131.0""#, "\n",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir);
        let mut wr_scanner = crate::webroot::WebRootScanner::new();
        let (primary_wr, extra_wrs) = wr_scanner.scan_all_roots(Some(&alpha_root), httpd.as_ref());
        assert_eq!(extra_wrs.len(), 1);

        let mut access_scanner = crate::scanner::LogScanner::new();
        let scan = access_scanner.scan(&log_dir, "access");
        let snap = Snapshot::from_system_scan_full(
            log_dir.to_string_lossy().into_owned(),
            scan,
            Vec::new(),
            httpd,
            primary_wr,
            extra_wrs,
        );

        let all_report = snap.build_report(&ReportFilter::default(), 25);
        // alpha's /favicon.ico 404 is resolved_on_disk, while beta's /favicon.ico 404 stays open!
        assert_eq!(all_report.summary.open_actionable_errors, 1);
        assert_eq!(all_report.summary.open_issue_count, 1);
        assert_eq!(all_report.summary.resolved_actionable_errors, 1);
        assert_eq!(all_report.actionable_issues[0].path, "/favicon.ico");
        assert!(
            all_report.actionable_issues[0]
                .suggestion
                .as_deref()
                .unwrap_or("")
                .contains("beta.example.org")
        );

        // Two 500-byte 206 Range chunks from 203.0.113.10 sum to 1000 bytes (100% of tool-1.0.zip)
        // in BOTH `content_audit` AND `analytics`!
        let ca = all_report.content_audit.as_ref().unwrap();
        assert_eq!(ca.downloads[0].completed_downloads, 1);
        assert_eq!(ca.downloads[0].human_downloads, 1);
        assert_eq!(all_report.analytics.completed_human_downloads, 1);
    }

    #[test]
    fn post_5xx_is_not_recovered_by_get_200_and_mixed_5xx_4xx_stay_separate_and_ports_merge() {
        let snap = snapshot_from_lines(&[
            // `%v:%p` across `:80` and `:443` must merge into one canonical `app.example.org` vhost
            r#"app.example.org:80 203.0.113.10 - - [14/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 301 0 "-" "Mozilla/5.0 Firefox/133.0""#,
            r#"app.example.org:443 203.0.113.10 - - [14/Dec/2026:10:00:01 +0000] "GET / HTTP/2.0" 200 4096 "-" "Mozilla/5.0 Firefox/133.0""#,
            // Same route `/api/submit` sees both a 404 (broken internal link) and a POST 500
            r#"app.example.org:443 203.0.113.10 - - [14/Dec/2026:10:01:00 +0000] "GET /api/submit HTTP/2.0" 404 128 "https://app.example.org/" "Mozilla/5.0 Firefox/133.0""#,
            r#"app.example.org:443 203.0.113.10 - - [14/Dec/2026:10:02:00 +0000] "POST /api/submit HTTP/2.0" 500 256 "https://app.example.org/" "Mozilla/5.0 Firefox/133.0""#,
            // A subsequent GET 200 on `/api/submit` must NOT mark the POST 500 as recovered!
            r#"app.example.org:443 203.0.113.10 - - [14/Dec/2026:10:03:00 +0000] "GET /api/submit HTTP/2.0" 200 64 "https://app.example.org/" "Mozilla/5.0 Firefox/133.0""#,
            // Visitor arriving strictly via 4 dead external inbound links must NOT be flagged as scanner_ips
            r#"app.example.org:443 203.0.113.88 - - [14/Dec/2026:10:05:00 +0000] "GET /dead-1 HTTP/2.0" 404 128 "https://blog.partner.example/post" "Mozilla/5.0 Chrome/131.0""#,
            r#"app.example.org:443 203.0.113.88 - - [14/Dec/2026:10:05:02 +0000] "GET /dead-2 HTTP/2.0" 404 128 "https://blog.partner.example/post" "Mozilla/5.0 Chrome/131.0""#,
            r#"app.example.org:443 203.0.113.88 - - [14/Dec/2026:10:05:04 +0000] "GET /dead-3 HTTP/2.0" 404 128 "https://blog.partner.example/post" "Mozilla/5.0 Chrome/131.0""#,
            r#"app.example.org:443 203.0.113.88 - - [14/Dec/2026:10:05:06 +0000] "GET /dead-4 HTTP/2.0" 404 128 "https://blog.partner.example/post" "Mozilla/5.0 Chrome/131.0""#,
        ]);

        let report = snap.build_report(&ReportFilter::default(), 25);
        assert_eq!(report.available_vhosts, vec!["app.example.org".to_string()]);
        assert!(!snap.site_context.scanner_ips.contains("203.0.113.88"));

        let post_500 = report
            .actionable_issues
            .iter()
            .find(|i| i.path == "/api/submit" && i.category == "server_5xx")
            .expect("POST 500 must remain open despite later GET 200");
        assert_eq!(post_500.hits, 1);
        assert_eq!(post_500.primary_status, 500);

        let get_404 = report
            .actionable_issues
            .iter()
            .find(|i| i.path == "/api/submit" && i.category == "broken_link")
            .expect("404 broken_link must not be merged into server_5xx");
        assert_eq!(get_404.hits, 1);
        assert_eq!(get_404.primary_status, 404);
    }

    #[test]
    fn unreferenced_local_referer_scrapes_are_filtered_while_html_css_js_broken_links_stay_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let httpd_dir = dir.path().join("httpd");
        let web_root = dir.path().join("www");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        std::fs::create_dir_all(web_root.join("js")).unwrap();
        std::fs::create_dir_all(web_root.join("downloads")).unwrap();

        std::fs::write(
            httpd_dir.join("conf/httpd.conf"),
            r#"
<VirtualHost *:443>
    ServerName example.org
    SSLEngine on
    DocumentRoot "/var/www/html"
    CustomLog logs/example.org-ssl_access.log combined
</VirtualHost>
"#,
        )
        .unwrap();

        // tool.html mentions `tool.exe` ONLY in `<code>` prose and `data-copy-text`,
        // while having one genuine broken `<img>`, one `<form action>`, and one inline `<script>` template fetch.
        std::fs::write(
            web_root.join("tool.html"),
            r#"<!doctype html>
<html>
<body>
    <p>Standalone <code>tool.exe</code> binary.</p>
    <button data-copy-text=".\tool.exe status">Copy</button>
    <pre><code>.\tool.exe status</code></pre>
    <a href="/downloads/manual.pdf">Manual</a>
    <img src="/assets/broken-diagram.png">
    <form action="/api/feedback" method="post"></form>
    <script src="js/app.js"></script>
    <script>
        const id = 42;
        fetch(`/api/telemetry/${id}`);
    </script>
</body>
</html>"#,
        )
        .unwrap();

        std::fs::write(
            web_root.join("js/app.js"),
            r#"
// Comment mentioning /ignored-comment.exe should not count
const shellCmd = "tar -xzf archive.tar.gz && ./install.sh";
fetch('/api/version.json');
"#,
        )
        .unwrap();

        // /downloads/manual.pdf exists on disk (historical 404 now fixed)
        std::fs::write(web_root.join("downloads/manual.pdf"), b"pdf").unwrap();

        std::fs::write(
            log_dir.join("example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [16/Dec/2026:07:40:00 +0000] "GET /tool.html HTTP/2.0" 200 4096 "-" "Mozilla/5.0 Chrome/131.0""#, "\n",
                // Unreferenced prose/scraper 404s with valid local Referer — must be filtered as noise!
                r#"198.51.100.70 - - [16/Dec/2026:07:43:00 +0000] "GET /tool.exe HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"198.51.100.71 - - [16/Dec/2026:07:43:05 +0000] "GET /null HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"198.51.100.72 - - [16/Dec/2026:07:43:10 +0000] "GET /ignored-comment.exe HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
                // Historical 404 fixed on disk — must still appear in resolved_issues!
                r#"203.0.113.10 - - [16/Dec/2026:07:41:00 +0000] "GET /downloads/manual.pdf HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
                // Real broken HTML img, form action, external JS fetch, and inline template JS fetch — must stay OPEN!
                r#"203.0.113.10 - - [16/Dec/2026:07:41:01 +0000] "GET /assets/broken-diagram.png HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"203.0.113.10 - - [16/Dec/2026:07:41:02 +0000] "GET /api/feedback HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"203.0.113.10 - - [16/Dec/2026:07:41:03 +0000] "GET /api/version.json HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"203.0.113.10 - - [16/Dec/2026:07:41:04 +0000] "GET /api/telemetry/42 HTTP/2.0" 404 196 "https://example.org/tool.html" "Mozilla/5.0 Chrome/131.0""#, "\n",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir);
        let mut wr_scanner = crate::webroot::WebRootScanner::new();
        let webroot = wr_scanner.scan(&web_root, httpd.as_ref());
        let mut access_scanner = crate::scanner::LogScanner::new();
        let scan = access_scanner.scan(&log_dir, "access");

        let snap = Snapshot::from_system_scan(
            log_dir.to_string_lossy().into_owned(),
            scan,
            Vec::new(),
            httpd,
            webroot,
        );
        let report = snap.build_report(&ReportFilter::default(), 25);

        let open_paths: Vec<&str> = report
            .actionable_issues
            .iter()
            .map(|i| i.path.as_str())
            .collect();
        assert!(open_paths.contains(&"/assets/broken-diagram.png"));
        assert!(open_paths.contains(&"/api/feedback"));
        assert!(open_paths.contains(&"/api/version.json"));
        assert!(open_paths.contains(&"/api/telemetry/42"));

        assert!(!open_paths.contains(&"/tool.exe"));
        assert!(!open_paths.contains(&"/null"));
        assert!(!open_paths.contains(&"/ignored-comment.exe"));
        assert_eq!(open_paths.len(), 4);

        assert!(report.resolved_issues.iter().any(
            |i| i.path == "/downloads/manual.pdf" && i.resolution_status == "resolved_on_disk"
        ));
        assert!(
            !report
                .resolved_issues
                .iter()
                .any(|i| i.path == "/tool.exe" || i.path == "/null")
        );
    }

    #[test]
    fn geoip_and_asn_enrichment_populates_countries_asns_sessions_scanners_and_error_logs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        let log_dir = dir.path().join("logs");
        let web_root = dir.path().join("www");
        std::fs::create_dir_all(&geo_dir).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(web_root.join("downloads")).unwrap();

        std::fs::write(
            geo_dir.join("GeoLite2-City.mmdb"),
            crate::geoip::tests::build_synthetic_country_mmdb(),
        )
        .unwrap();
        std::fs::write(
            geo_dir.join("GeoLite2-ASN.mmdb"),
            crate::geoip::tests::build_synthetic_asn_mmdb(),
        )
        .unwrap();
        std::fs::write(web_root.join("index.html"), "<html><body>ok</body></html>").unwrap();
        std::fs::write(web_root.join("downloads/app.zip"), vec![b'Z'; 4096]).unwrap();

        // Access log:
        // - `203.0.113.10` (US, Atlanta, AS7922 Comcast ISP): human session + completed download
        // - `10.0.0.22` (LAN): internal human session
        // - `80.94.95.211` (NL, AS14061 DigitalOcean Cloud): exploit probes (/.env, /wp-login.php)
        std::fs::write(
            log_dir.join("example.org-ssl_access.log"),
            concat!(
                r#"203.0.113.10 - - [16/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 1024 "-" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"203.0.113.10 - - [16/Dec/2026:10:00:15 +0000] "GET /downloads/app.zip HTTP/2.0" 200 4096 "https://example.org/" "Mozilla/5.0 Chrome/131.0""#, "\n",
                r#"10.0.0.22 - - [16/Dec/2026:10:05:00 +0000] "GET / HTTP/2.0" 200 1024 "-" "Mozilla/5.0 Firefox/133.0""#, "\n",
                r#"80.94.95.211 - - [16/Dec/2026:10:10:00 +0000] "GET /.env HTTP/1.1" 403 199 "-" "Mozilla/5.0""#, "\n",
                r#"80.94.95.211 - - [16/Dec/2026:10:10:02 +0000] "GET /wp-login.php HTTP/1.1" 404 196 "-" "Mozilla/5.0""#, "\n",
            ),
        )
        .unwrap();

        std::fs::write(
            log_dir.join("example.org-ssl_error.log"),
            "[Wed Dec 16 10:10:00.000000 2026] [authz_core:error] [pid 100:tid 101] [client 80.94.95.211:44123] AH01630: client denied by server configuration: /var/www/html/.env\n",
        )
        .unwrap();

        let mut geo_scanner = crate::geoip::GeoIpScanner::new();
        let geoip = geo_scanner.scan(Some(&geo_dir));
        let mut wr_scanner = crate::webroot::WebRootScanner::new();
        let webroot = wr_scanner.scan(&web_root, None);
        let mut access_scanner = crate::scanner::LogScanner::new();
        let scan = access_scanner.scan(&log_dir, "access");
        let mut err_scanner = crate::errorlog::ErrorLogScanner::new();
        let err_chunks = err_scanner.scan(&log_dir, None);

        let snap = Snapshot::from_system_scan_with_geoip(
            log_dir.to_string_lossy().into_owned(),
            scan,
            err_chunks,
            None,
            webroot,
            HashMap::new(),
            geoip,
        );

        let report = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: false,
                exclude_noise: true,
                vhost: None,
            },
            25,
        );

        assert!(report.geoip.loaded);
        assert!(report.geoip.has_country_db);
        assert!(report.geoip.has_asn_db);
        assert_eq!(report.geoip.databases.len(), 2);

        // Clean traffic countries: US (2 hits) + LAN (1 hit)
        assert_eq!(report.geoip.top_countries.len(), 2);
        assert_eq!(report.geoip.top_countries[0].country_code, "US");
        assert_eq!(report.geoip.top_countries[0].hits, 2);
        assert_eq!(report.geoip.top_countries[1].country_code, "LAN");

        // Clean traffic ASNs: AS7922 Comcast (`isp`)
        assert_eq!(report.geoip.top_asns.len(), 1);
        assert_eq!(report.geoip.top_asns[0].asn, 7922);
        assert_eq!(report.geoip.top_asns[0].network_type, "isp");
        assert_eq!(report.geoip.top_asns[0].top_country.as_deref(), Some("US"));

        // Scanner traffic attribution works even when `exclude_noise: true`!
        assert_eq!(report.geoip.scanner_countries.len(), 1);
        assert_eq!(report.geoip.scanner_countries[0].country_code, "NL");
        assert_eq!(report.geoip.scanner_countries[0].hits, 2);
        assert_eq!(report.geoip.scanner_asns.len(), 1);
        assert_eq!(report.geoip.scanner_asns[0].asn, 14061);
        assert_eq!(report.geoip.scanner_asns[0].network_type, "cloud");
        assert_eq!(report.geoip.scanner_network_types[0].network_type, "cloud");
        assert_eq!(report.geoip.scanner_network_types[0].share_pct, 100.0);

        // Top IPs carry enriched Geo/ASN fields
        let top_us_ip = report
            .top_ips
            .iter()
            .find(|i| i.key == "203.0.113.10")
            .expect("US IP in top_ips");
        assert_eq!(top_us_ip.country_code.as_deref(), Some("US"));
        assert_eq!(top_us_ip.city.as_deref(), Some("Atlanta"));
        assert_eq!(top_us_ip.asn, Some(7922));
        assert_eq!(top_us_ip.network_type, Some("isp"));

        // Audience Analytics tracks human sessions & conversions by country
        let us_visitors = report
            .analytics
            .visitor_countries
            .iter()
            .find(|c| c.country_code == "US")
            .expect("US visitor country");
        assert_eq!(us_visitors.visitors, 1);
        assert_eq!(us_visitors.sessions, 1);
        assert_eq!(us_visitors.conversions, 1);
        assert_eq!(us_visitors.downloads, 1);

        // Apache Error Log groups include enriched Geo/ASN details for offending client IPs
        let err_logs = report.error_logs.expect("error_logs");
        let blocked = &err_logs.blocked_groups[0];
        assert_eq!(blocked.sample_ip_details.len(), 1);
        assert_eq!(blocked.sample_ip_details[0].ip, "80.94.95.211");
        assert_eq!(
            blocked.sample_ip_details[0].geo_label.as_deref(),
            Some("NL · AS14061 DIGITALOCEAN-ASN")
        );
        assert_eq!(blocked.sample_ip_details[0].network_type, Some("cloud"));

        // Per-IP forensic inspector merges access + error_log timeline and profiles scanner vs human
        let scanner_ip = snap.inspect_ip("80.94.95.211", &ReportFilter::default(), 50);
        assert_eq!(scanner_ip.classification, "scanner");
        assert_eq!(scanner_ip.total_requests, 2);
        assert_eq!(scanner_ip.error_log_events, 1);
        assert_eq!(scanner_ip.events.len(), 3);
        assert!(
            scanner_ip
                .events
                .iter()
                .any(|e| e.kind == "error_log" && e.code.as_deref() == Some("AH01630"))
        );

        let human_ip = snap.inspect_ip("203.0.113.10", &ReportFilter::default(), 50);
        assert_eq!(human_ip.classification, "human");
        assert_eq!(human_ip.total_requests, 2);
        assert_eq!(human_ip.clean_hits, 2);
        assert_eq!(
            human_ip.geo.as_ref().and_then(|g| g.city.as_deref()),
            Some("Atlanta")
        );
    }

    #[test]
    fn flags_browser_ua_directory_and_contact_scrapers_as_scanner_or_bot() {
        let chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
        let mut lines: Vec<String> = Vec::new();
        // Known valid paths
        lines.push(format!(
            r#"203.0.113.10 - - [15/Dec/2026:08:00:00 +0000] "GET / HTTP/2.0" 200 3850 "-" "{}""#,
            chrome_ua
        ));
        lines.push(format!(r#"203.0.113.10 - - [15/Dec/2026:08:00:01 +0000] "GET /sitemap.xml HTTP/2.0" 200 264 "-" "{}""#, chrome_ua));
        lines.push(format!(r#"203.0.113.10 - - [15/Dec/2026:08:00:02 +0000] "GET /.well-known/security.txt HTTP/2.0" 200 236 "-" "{}""#, chrome_ua));
        // Referred broken link from external site: real human on 1 path must stay human
        lines.push(format!(r#"203.0.113.99 - - [15/Dec/2026:08:05:00 +0000] "GET /old-link HTTP/2.0" 404 196 "https://partner.example/post" "{}""#, chrome_ua));

        // Directory/contact scraper (152.53.81.27 pattern): 8 clean 200s + 2 metadata 404s + 10 unreferred 404s (55.6% < 60% overall)
        for sec in 0..4 {
            lines.push(format!(r#"152.53.81.27 - - [15/Dec/2026:08:20:{:02} +0000] "GET / HTTP/1.1" 200 3850 "-" "{}""#, sec, chrome_ua));
            lines.push(format!(r#"152.53.81.27 - - [15/Dec/2026:08:20:{:02} +0000] "GET /sitemap.xml HTTP/1.1" 200 264 "-" "{}""#, sec, chrome_ua));
        }
        lines.push(format!(r#"152.53.81.27 - - [15/Dec/2026:08:20:10 +0000] "GET /favicon.ico HTTP/1.1" 404 196 "-" "{}""#, chrome_ua));
        lines.push(format!(r#"152.53.81.27 - - [15/Dec/2026:08:20:11 +0000] "GET /app-ads.txt HTTP/1.1" 404 196 "-" "{}""#, chrome_ua));
        for (idx, p) in [
            "/people",
            "/about",
            "/team",
            "/contact",
            "/staff",
            "/leadership",
            "/people",
            "/about",
            "/team",
            "/contact",
        ]
        .iter()
        .enumerate()
        {
            lines.push(format!(
                r#"152.53.81.27 - - [15/Dec/2026:08:20:{:02} +0000] "GET {} HTTP/1.1" 404 196 "-" "{}""#,
                12 + idx,
                p,
                chrome_ua
            ));
        }

        // Softer directory scraper (20%..50% unreferred 404 ratio across >= 5 distinct paths, >= 6 errs)
        for sec in 0..12 {
            lines.push(format!(r#"198.51.100.70 - - [15/Dec/2026:09:00:{:02} +0000] "GET / HTTP/1.1" 200 3850 "-" "{}""#, sec, chrome_ua));
        }
        for (idx, p) in [
            "/people",
            "/about",
            "/team",
            "/contact",
            "/staff",
            "/leadership",
        ]
        .iter()
        .enumerate()
        {
            lines.push(format!(
                r#"198.51.100.70 - - [15/Dec/2026:09:00:{:02} +0000] "GET {} HTTP/1.1" 404 196 "-" "{}""#,
                20 + idx,
                p,
                chrome_ua
            ));
        }

        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let snap = snapshot_from_chunks(&[("example.org-ssl_access.log", false, &refs)]);

        assert!(snap.site_context.scanner_ips.contains("152.53.81.27"));
        assert!(snap.site_context.automated_ips.contains("198.51.100.70"));
        assert!(!snap.site_context.scanner_ips.contains("203.0.113.99"));
        assert!(!snap.site_context.automated_ips.contains("203.0.113.99"));

        assert_eq!(
            snap.inspect_ip("152.53.81.27", &ReportFilter::default(), 50)
                .classification,
            "scanner"
        );
        assert_eq!(
            snap.inspect_ip("198.51.100.70", &ReportFilter::default(), 50)
                .classification,
            "bot"
        );
        assert_eq!(
            snap.inspect_ip("203.0.113.99", &ReportFilter::default(), 50)
                .classification,
            "human"
        );

        let clean = snap.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: true,
                exclude_noise: true,
                vhost: None,
            },
            25,
        );
        assert_eq!(clean.analytics.human_visitors, 1); // 203.0.113.10 (the only human IP with a 200 pageview)
        assert_eq!(clean.summary.total_requests, 4); // 203.0.113.10 (3) + 203.0.113.99 (1)
    }

    fn normalize_volatile_report_fields(v: &mut serde_json::Value) {
        if let Some(summary) = v.get_mut("summary").and_then(|s| s.as_object_mut()) {
            summary.insert("scanned_at".to_string(), serde_json::Value::Null);
            summary.insert("scan_duration_ms".to_string(), serde_json::json!(0));
            summary.insert("data_age_secs".to_string(), serde_json::json!(0));
        }
        if let Some(files) = v.get_mut("source_files").and_then(|f| f.as_array_mut()) {
            for item in files {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("cached".to_string(), serde_json::json!(false));
                }
            }
        }
    }

    #[test]
    fn compact_snapshot_matches_full_in_memory_snapshot_across_all_filters_and_ip_inspector() {
        use std::fs;
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let httpd_dir = dir.path().join("httpd");
        let web_root = dir.path().join("www");
        fs::create_dir_all(log_dir.clone()).unwrap();
        fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        fs::create_dir_all(web_root.join(".well-known")).unwrap();

        fs::write(
            httpd_dir.join("conf/httpd.conf"),
            format!(
                "ServerName example.org\nDocumentRoot \"{0}\"\nErrorLog \"{1}\"\nCustomLog \"blocked_ip_access_log\" combined\n<Directory \"{0}\">\n    Require method GET HEAD OPTIONS\n</Directory>\n",
                web_root.display(),
                log_dir.join("error_log").display()
            ),
        )
        .unwrap();
        fs::write(
            web_root.join("index.html"),
            "<html><body><a href=\"/docs.html\">Docs</a><a href=\"/broken-internal\">Broken</a></body></html>",
        )
        .unwrap();
        fs::write(
            web_root.join("docs.html"),
            "<html><body>Docs page</body></html>",
        )
        .unwrap();
        fs::write(
            web_root.join("locked.html"),
            "<html><body>Restricted page</body></html>",
        )
        .unwrap();

        let firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0";
        let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36";

        // Historical archive (prior window / > 7 days ago) + recent (within 24h & 7d)
        let gz_path = log_dir.join("example.org-ssl_access_log-20261205.gz");
        {
            use flate2::Compression;
            use flate2::write::GzEncoder;
            use std::io::Write;
            let f = std::fs::File::create(&gz_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::default());
            writeln!(
                enc,
                r#"203.0.113.10 - - [05/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 4096 "-" "{}""#,
                firefox
            )
            .unwrap();
            writeln!(
                enc,
                r#"198.51.100.55 - - [05/Dec/2026:10:05:00 +0000] "GET / HTTP/2.0" 200 4096 "-" "{}""#,
                chrome
            )
            .unwrap();
            writeln!(
                enc,
                r#"198.51.100.55 - - [05/Dec/2026:10:06:00 +0000] "GET /.env HTTP/1.1" 404 196 "-" "curl/8.4.0""#
            )
            .unwrap();
            enc.finish().unwrap();
        }

        let mut main_log = String::new();
        // Prior 24h human session + 24h returning visitor
        main_log.push_str(&format!(
            r#"example.org:443 203.0.113.10 - - [14/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 4096 "https://duckduckgo.com/" "{}""#,
            firefox
        ));
        main_log.push('\n');
        main_log.push_str(&format!(
            r#"example.org:443 203.0.113.10 - - [15/Dec/2026:12:00:00 +0000] "GET /docs.html HTTP/2.0" 200 2048 "https://example.org/" "{}""#,
            firefox
        ));
        main_log.push('\n');
        // Actionable metadata, favicon, internal broken link, inbound external link, and 502 error
        main_log.push_str(&format!(
            r#"example.org:443 203.0.113.10 - - [15/Dec/2026:12:01:00 +0000] "GET /favicon.ico HTTP/2.0" 404 196 "https://example.org/" "{}""#,
            firefox
        ));
        main_log.push('\n');
        main_log.push_str(&format!(
            r#"example.org:443 203.0.113.10 - - [15/Dec/2026:12:02:00 +0000] "GET /.well-known/security.txt HTTP/2.0" 404 196 "-" "{}""#,
            firefox
        ));
        main_log.push('\n');
        main_log.push_str(&format!(
            r#"example.org:443 203.0.113.10 - - [15/Dec/2026:12:03:00 +0000] "GET /broken-internal HTTP/2.0" 404 196 "https://example.org/" "{}""#,
            firefox
        ));
        main_log.push('\n');
        main_log.push_str(&format!(
            r#"api.example.org:443 203.0.113.20 - - [15/Dec/2026:12:04:00 +0000] "GET /moved HTTP/2.0" 404 196 "https://news.ycombinator.com/item?id=1" "{}""#,
            chrome
        ));
        main_log.push('\n');
        main_log.push_str(&format!(
            r#"api.example.org:443 203.0.113.20 - - [15/Dec/2026:12:05:00 +0000] "GET /api/fail HTTP/2.0" 502 512 "-" "{}""#,
            chrome
        ));
        main_log.push('\n');
        // Unreferred GET 403 on an existing on-disk file — must surface as actionable AH01630 `err`!
        main_log.push_str(&format!(
            r#"example.org:443 203.0.113.10 - - [15/Dec/2026:12:06:00 +0000] "GET /locked.html HTTP/2.0" 403 199 "-" "{}""#,
            firefox
        ));
        main_log.push('\n');
        // Legitimate verified crawler (200 OK + unreferred 404 on old URL -> crawler analytics)
        main_log.push_str(
            r#"example.org:443 66.249.66.1 - - [15/Dec/2026:12:10:00 +0000] "GET /robots.txt HTTP/1.1" 200 120 "-" "Googlebot/2.1 (+http://www.google.com/bot.html)""#,
        );
        main_log.push('\n');
        main_log.push_str(
            r#"example.org:443 66.249.66.1 - - [15/Dec/2026:12:11:00 +0000] "GET /legacy-url HTTP/1.1" 404 196 "-" "Googlebot/2.1 (+http://www.google.com/bot.html)""#,
        );
        main_log.push('\n');
        // Scanner IP with a 200 OK hit + 30 exploit probes (200 OK hit gets post-folded too!)
        main_log.push_str(&format!(
            r#"example.org:443 198.51.100.77 - - [15/Dec/2026:12:20:00 +0000] "GET / HTTP/1.1" 200 4096 "-" "{}""#,
            chrome
        ));
        main_log.push('\n');
        for i in 0..30 {
            main_log.push_str(&format!(
                r#"example.org:443 198.51.100.77 - - [15/Dec/2026:12:21:{:02} +0000] "GET /wp-admin/setup-{}.php HTTP/1.1" 404 196 "-" "Mozilla/5.0""#,
                i, i
            ));
            main_log.push('\n');
        }
        // Disallowed POST 403 probes (both referred post-folded and unreferred pre-folded)
        main_log.push_str(
            r#"example.org:443 198.51.100.77 - - [15/Dec/2026:12:22:00 +0000] "POST / HTTP/1.1" 403 199 "https://example.org/" "Mozilla/5.0""#,
        );
        main_log.push('\n');
        main_log.push_str(
            r#"example.org:443 198.51.100.77 - - [15/Dec/2026:12:22:05 +0000] "POST /mcp HTTP/1.1" 403 199 "-" "curl/8.4.0""#,
        );
        main_log.push('\n');
        // Browser-UA directory scraper
        for i in 0..6 {
            main_log.push_str(&format!(
                r#"example.org:443 198.51.100.27 - - [15/Dec/2026:12:25:{:02} +0000] "GET /team-{} HTTP/1.1" 404 196 "-" "{}""#,
                i, i, chrome
            ));
            main_log.push('\n');
        }
        fs::write(log_dir.join("example.org-ssl_access_log"), &main_log).unwrap();

        let mut sinkhole_log = String::new();
        for i in 0..40 {
            sinkhole_log.push_str(&format!(
                r#"198.51.100.77 - - [15/Dec/2026:12:30:{:02} +0000] "GET /probe-{} HTTP/1.1" 403 196 "-" "curl/8.4.0""#,
                i, i
            ));
            sinkhole_log.push('\n');
        }
        fs::write(log_dir.join("blocked_ip_access_log"), &sinkhole_log).unwrap();

        fs::write(
            log_dir.join("error_log"),
            format!(
                concat!(
                    "[Tue Dec 15 12:06:00.100000 2026] [authz_core:error] [pid 10] [client 203.0.113.10:50001] AH01630: client denied by server configuration: {0}/locked.html\n",
                    "[Tue Dec 15 12:22:00.100000 2026] [authz_core:error] [pid 10] [client 198.51.100.77:50002] AH01630: client denied by server configuration: {0}/index.html, referer: https://example.org/\n",
                    "[Tue Dec 15 12:22:05.100000 2026] [authz_core:error] [pid 10] [client 198.51.100.77:50003] AH01630: client denied by server configuration: {0}/mcp\n",
                    "[Tue Dec 15 12:30:05.123456 2026] [authz_core:error] [pid 10] [client 198.51.100.77:54321] AH01630: client denied by server configuration: /var/www/sinkhole\n",
                ),
                web_root.display()
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir);
        let mut webroot_scanner = crate::webroot::WebRootScanner::default();
        let (webroot, extra_webroots) =
            webroot_scanner.scan_roots(Some(&web_root), httpd.as_ref(), false);

        let mut err_scanner = crate::errorlog::ErrorLogScanner::default();
        let error_chunks = err_scanner.scan(&log_dir, httpd.as_ref());

        let mut full_scanner = crate::scanner::LogScanner::new();
        let full_scan = full_scanner.scan(&log_dir, "access");
        let full_snap = Snapshot::from_system_scan_with_geoip(
            log_dir.to_string_lossy().into_owned(),
            full_scan,
            error_chunks.clone(),
            httpd.clone(),
            webroot.clone(),
            extra_webroots.clone(),
            None,
        );

        let mut compact_scanner = crate::scanner::LogScanner::new();
        let compact_scan = compact_scanner.scan_compact(&log_dir, "access", httpd.as_ref());
        let compact_snap = Snapshot::from_compact_scan(
            log_dir.to_string_lossy().into_owned(),
            compact_scan,
            error_chunks,
            httpd,
            webroot,
            extra_webroots,
            None,
        );

        assert_eq!(compact_snap.entry_count(), full_snap.entry_count());
        assert!(
            compact_snap.retained_entry_count() < compact_snap.entry_count() / 3,
            "expected massive RAM reduction, got retained={} total={}",
            compact_snap.retained_entry_count(),
            compact_snap.entry_count()
        );

        for range in ["24h", "7d", "30d", "all"] {
            for exclude_noise in [true, false] {
                for exclude_bots in [false, true] {
                    for vhost in [None, Some("example.org"), Some("api.example.org")] {
                        let filter = ReportFilter {
                            range: range.to_string(),
                            exclude_bots,
                            exclude_noise,
                            vhost: vhost.map(str::to_string),
                        };
                        let mut full_val =
                            serde_json::to_value(full_snap.build_report(&filter, 25)).unwrap();
                        let mut compact_val =
                            serde_json::to_value(compact_snap.build_report(&filter, 25)).unwrap();
                        normalize_volatile_report_fields(&mut full_val);
                        normalize_volatile_report_fields(&mut compact_val);
                        assert_eq!(
                            compact_val, full_val,
                            "mismatch for range={}, exclude_noise={}, exclude_bots={}, vhost={:?}",
                            range, exclude_noise, exclude_bots, vhost
                        );
                    }
                }
            }
        }

        let compact_default = compact_snap.build_report(&ReportFilter::default(), 25);
        let compact_errs = compact_default.error_logs.as_ref().expect("error_logs");
        let method_rollup = compact_errs
            .blocked_groups
            .iter()
            .find(|g| g.group_key == "AH01630:disallowed_method")
            .expect("POST 403 rollup preserved under compact scan");
        assert!(
            method_rollup.diagnosis.contains("POST (2)"),
            "expected POST (2) in compact diagnosis, got: {}",
            method_rollup.diagnosis
        );
        let locked_get_err = compact_errs
            .actionable_groups
            .iter()
            .find(|g| g.message.contains("locked.html"))
            .expect("GET 403 on existing file must remain actionable under compact scan");
        assert_eq!(locked_get_err.verdict_kind, "err");
        assert_eq!(locked_get_err.verdict, "Legitimate GET/HEAD Access Denied");

        for ip in [
            "198.51.100.77",
            "198.51.100.27",
            "66.249.66.1",
            "203.0.113.10",
            "198.51.100.55",
        ] {
            for range in ["24h", "all"] {
                let filter = ReportFilter {
                    range: range.to_string(),
                    exclude_bots: false,
                    exclude_noise: false,
                    vhost: None,
                };
                let full_ip = serde_json::to_value(full_snap.inspect_ip(ip, &filter, 250)).unwrap();
                let compact_ip =
                    serde_json::to_value(compact_snap.inspect_ip(ip, &filter, 250)).unwrap();
                assert_eq!(
                    compact_ip, full_ip,
                    "IP inspector mismatch for {} ({})",
                    ip, range
                );
            }
        }

        // Simulate logrotate replacing active logs before next rescan: RAM fallbacks must
        // preserve scanner IP profiling/counts in `inspect_ip` and mark `stream_complete = false`
        // while keeping `exclude_noise=false` request totals intact.
        fs::remove_file(log_dir.join("example.org-ssl_access_log")).unwrap();
        fs::remove_file(log_dir.join("blocked_ip_access_log")).unwrap();
        let raw_all_filter = ReportFilter {
            range: "all".to_string(),
            exclude_bots: false,
            exclude_noise: false,
            vhost: None,
        };
        let empty_ig = HashSet::new();
        let (fallback_rep, stream_complete) = compact_snap.build_report_with_ignores_checked(
            &raw_all_filter,
            25,
            &empty_ig,
            &empty_ig,
        );
        assert!(!stream_complete);
        assert_eq!(
            fallback_rep.summary.total_requests,
            full_snap.entry_count() as u64
        );

        let fallback_ip = compact_snap.inspect_ip("198.51.100.77", &raw_all_filter, 250);
        assert_eq!(fallback_ip.classification, "scanner");
        assert_eq!(fallback_ip.total_requests, 73);
        assert_eq!(fallback_ip.sinkhole_hits, 40);
        assert_eq!(fallback_ip.noise_hits, 73);
        assert!(
            fallback_ip
                .user_agents
                .iter()
                .any(|u| u.user_agent == chrome),
            "expected post-folded human UA in fallback_ip.user_agents: {:?}",
            fallback_ip.user_agents
        );
        assert!(
            fallback_ip
                .user_agents
                .iter()
                .any(|u| u.user_agent == "curl/8.4.0" && u.is_bot),
            "expected bot UA in fallback_ip.user_agents: {:?}",
            fallback_ip.user_agents
        );
    }
}
