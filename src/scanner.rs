use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use flate2::read::MultiGzDecoder;
use serde::Serialize;

use crate::analytics::crawler_tag_for_ua;
use crate::httpd::HttpdConfig;
use crate::parser::{LogEntry, StringInterner, parse_line, parse_line_interned};
use crate::stats::{
    ProbeSyntaxKind, classify_unreferred_4xx_probe_syntax, is_non_foldable_4xx_discovery_path,
    is_verified_crawler_ua, normalize_entry_vhost_for_fold,
};

const MAX_SCAN_DEPTH: usize = 32;
const MAX_LINE_BYTES: usize = 64 * 1024;
const HEAD_FINGERPRINT_BYTES: usize = 8192;
const TAIL_FINGERPRINT_BYTES: usize = 4096;
const STREAM_BUF_BYTES: usize = 64 * 1024;
const ACTIVE_FILE_DEFER_WINDOW: Duration = Duration::from_secs(30);
const MAX_GZ_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ENTRIES_PER_FILE: usize = 2_500_000;

/// Metadata about a single discovered log file (or unreadable directory) in the log directory.
#[derive(Debug, Clone, Serialize)]
pub struct SourceFileInfo {
    pub name: String,
    pub size_bytes: u64,
    pub compressed: bool,
    pub sinkhole: bool,
    pub parsed_lines: u64,
    pub skipped_lines: u64,
    pub cached: bool,
    pub error: Option<String>,
}

/// A batch of parsed log entries originating from a single file.
#[derive(Debug, Clone)]
pub struct EntryChunk {
    pub source_name: String,
    pub is_sinkhole: bool,
    pub entries: Arc<Vec<LogEntry>>,
}

pub(crate) const FOLDED_FLAG_IS_BOT: u8 = 1 << 0;
pub(crate) const FOLDED_FLAG_LARGE_BYTES: u8 = 1 << 1;
pub(crate) const FOLDED_FLAG_HTTP10_MOZ: u8 = 1 << 2;
const MAX_NOISE_KEYS_PER_FILE: usize = 32_768;
const MAX_CONDITIONAL_PROBES_PER_IP: usize = 128;

const SPECIAL_NOISE_KEY_SINKHOLE: u32 = 0;
const SPECIAL_NOISE_KEY_MALFORMED: u32 = 1;
const SPECIAL_NOISE_KEY_FUZZED_VERB: u32 = 2;
const SPECIAL_NOISE_KEY_EMPTY: u32 = 3;
const SPECIAL_NOISE_KEY_OVERFLOW: u32 = 4;
pub(crate) const SPECIAL_NOISE_KEYS_LEN: usize = 5;

fn initial_noise_keys() -> Vec<Box<str>> {
    vec![
        Box::from("(raw-IP sinkhole)"),
        Box::from("(malformed request)"),
        Box::from("(fuzzed HTTP verb)"),
        Box::from("(empty / timeout)"),
        Box::from("(other fuzzed paths)"),
    ]
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FoldedNoiseHit {
    pub ts_secs: i64,
    pub bytes_lo: u32,
    pub ip_idx: u32,
    pub key_and_err: u32,
    pub vhost_idx: u16,
    pub crawler_tag: u8,
    pub flags: u8,
}

const _: () = assert!(std::mem::size_of::<FoldedNoiseHit>() == 24);

impl FoldedNoiseHit {
    #[inline]
    pub(crate) fn is_err(self) -> bool {
        (self.key_and_err & 0x8000_0000) != 0
    }

    #[inline]
    pub(crate) fn key_idx(self) -> usize {
        (self.key_and_err & 0x7FFF_FFFF) as usize
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FoldedIpProfile {
    pub bot_hits: u32,
    pub verified_crawler_hits: u32,
    pub http10_mozilla_hits: u32,
    pub http10_mozilla_verified_hits: u32,
    pub non_bot_hits: u32,
    pub human_uas: Vec<Box<str>>,
    pub http10_mozilla_uas: Vec<Box<str>>,
    pub bot_uas: Vec<Box<str>>,
    pub unconditional_probes: u32,
    pub unreferred_errs: u32,
    pub unreferred_err_paths: Vec<Box<str>>,
    pub conditional_probes: Vec<(Box<str>, u32)>,
    pub overflow_conditional_probes: u32,
}

impl FoldedIpProfile {
    fn record_ua(&mut self, entry: &LogEntry) {
        let ua_opt = entry.user_agent.as_deref();
        let is_http10_moz = !entry.is_bot
            && entry.is_http10
            && ua_opt.is_some_and(|ua| ua.starts_with("Mozilla/5.0"));
        if entry.is_bot {
            self.bot_hits = self.bot_hits.saturating_add(1);
            if ua_opt.is_some_and(is_verified_crawler_ua) {
                self.verified_crawler_hits = self.verified_crawler_hits.saturating_add(1);
            }
            if let Some(ua) = ua_opt
                && !ua.is_empty()
                && self.bot_uas.len() < 4
                && !self.bot_uas.iter().any(|u| u.as_ref() == ua)
            {
                self.bot_uas.push(Box::from(ua));
            }
        } else if is_http10_moz {
            self.http10_mozilla_hits = self.http10_mozilla_hits.saturating_add(1);
            if ua_opt.is_some_and(is_verified_crawler_ua) {
                self.http10_mozilla_verified_hits =
                    self.http10_mozilla_verified_hits.saturating_add(1);
            }
            if let Some(ua) = ua_opt
                && !ua.is_empty()
                && self.http10_mozilla_uas.len() < 4
                && !self.http10_mozilla_uas.iter().any(|u| u.as_ref() == ua)
            {
                self.http10_mozilla_uas.push(Box::from(ua));
            }
        } else {
            self.non_bot_hits = self.non_bot_hits.saturating_add(1);
            if let Some(ua) = ua_opt
                && !ua.is_empty()
                && self.human_uas.len() < 4
                && !self.human_uas.iter().any(|u| u.as_ref() == ua)
            {
                self.human_uas.push(Box::from(ua));
            }
        }
    }

    fn record_err(&mut self, effect: FoldErrEffect<'_>) {
        match effect {
            FoldErrEffect::None => {}
            FoldErrEffect::UnconditionalProbe(path) => {
                self.unconditional_probes = self.unconditional_probes.saturating_add(1);
                self.unreferred_errs = self.unreferred_errs.saturating_add(1);
                self.push_unreferred_path(path);
            }
            FoldErrEffect::ConditionalProbe(path) => {
                self.unreferred_errs = self.unreferred_errs.saturating_add(1);
                self.push_unreferred_path(path);
                if let Some((_, cnt)) = self
                    .conditional_probes
                    .iter_mut()
                    .find(|(p, _)| p.as_ref() == path)
                {
                    *cnt = cnt.saturating_add(1);
                } else if self.conditional_probes.len() < MAX_CONDITIONAL_PROBES_PER_IP {
                    self.conditional_probes.push((Box::from(path), 1));
                } else {
                    self.overflow_conditional_probes =
                        self.overflow_conditional_probes.saturating_add(1);
                }
            }
            FoldErrEffect::Unreferred4xxOnly(path) => {
                self.unreferred_errs = self.unreferred_errs.saturating_add(1);
                self.push_unreferred_path(path);
            }
        }
    }

    fn push_unreferred_path(&mut self, path: &str) {
        if self.unreferred_err_paths.len() < 16
            && !self.unreferred_err_paths.iter().any(|p| p.as_ref() == path)
        {
            self.unreferred_err_paths.push(Box::from(path));
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Folded403Hit {
    pub ts_secs: i64,
    pub ip_idx: u32,
    pub path_key_idx: u32,
    pub vhost_idx: u16,
    pub method: &'static str,
}

#[derive(Debug, Clone)]
pub(crate) struct FoldedFileNoise {
    pub is_sinkhole: bool,
    pub has_modern_http: bool,
    pub latest_any_ts: Option<DateTime<Utc>>,
    pub latest_reasonable_ts: Option<DateTime<Utc>>,
    pub min_ts_secs: Option<i64>,
    pub max_ts_secs: Option<i64>,
    pub ips: Vec<Arc<str>>,
    pub keys: Vec<Box<str>>,
    pub vhosts: Vec<Box<str>>,
    pub raw_uppercase_vhosts: Vec<Box<str>>,
    pub hits: Vec<FoldedNoiseHit>,
    pub http_403s: Vec<Folded403Hit>,
    pub large_bytes: HashMap<u32, u64>,
    pub ip_profiles: Vec<FoldedIpProfile>,
}

impl FoldedFileNoise {
    fn new(is_sinkhole: bool) -> Self {
        Self {
            is_sinkhole,
            has_modern_http: false,
            latest_any_ts: None,
            latest_reasonable_ts: None,
            min_ts_secs: None,
            max_ts_secs: None,
            ips: Vec::new(),
            keys: initial_noise_keys(),
            vhosts: Vec::new(),
            raw_uppercase_vhosts: Vec::new(),
            hits: Vec::new(),
            http_403s: Vec::new(),
            large_bytes: HashMap::new(),
            ip_profiles: Vec::new(),
        }
    }

    pub(crate) fn hit_bytes(&self, hit_idx: usize, hit: &FoldedNoiseHit) -> u64 {
        if (hit.flags & FOLDED_FLAG_LARGE_BYTES) != 0 {
            self.large_bytes
                .get(&(hit_idx as u32))
                .copied()
                .unwrap_or(u64::from(hit.bytes_lo))
        } else {
            u64::from(hit.bytes_lo)
        }
    }

    pub(crate) fn hit_key(&self, hit: &FoldedNoiseHit) -> &str {
        self.keys
            .get(hit.key_idx())
            .map(|k| k.as_ref())
            .unwrap_or("(other fuzzed paths)")
    }

    fn shrink_to_fit(&mut self) {
        self.ips.shrink_to_fit();
        self.keys.shrink_to_fit();
        self.vhosts.shrink_to_fit();
        self.raw_uppercase_vhosts.shrink_to_fit();
        self.hits.shrink_to_fit();
        self.http_403s.shrink_to_fit();
        self.ip_profiles.shrink_to_fit();
        self.large_bytes.shrink_to_fit();
    }
}

fn entry_fold_flags(entry: &LogEntry) -> u8 {
    let mut flags = 0u8;
    if entry.is_bot {
        flags |= FOLDED_FLAG_IS_BOT;
    }
    if entry.is_http10
        && entry
            .user_agent
            .as_deref()
            .is_some_and(|ua| ua.starts_with("Mozilla/5.0"))
    {
        flags |= FOLDED_FLAG_HTTP10_MOZ;
    }
    flags
}

enum FoldKeySpec<'a> {
    Special(u32),
    Path(&'a str),
}

enum FoldErrEffect<'a> {
    None,
    UnconditionalProbe(&'a str),
    ConditionalProbe(&'a str),
    Unreferred4xxOnly(&'a str),
}

struct FoldPlan<'a> {
    key: FoldKeySpec<'a>,
    crawler_tag: u8,
    err: FoldErrEffect<'a>,
}

fn plan_fold_entry<'a>(entry: &'a LogEntry, is_sinkhole: bool) -> Option<FoldPlan<'a>> {
    if is_sinkhole {
        return Some(FoldPlan {
            key: FoldKeySpec::Special(SPECIAL_NOISE_KEY_SINKHOLE),
            crawler_tag: 0,
            err: FoldErrEffect::UnconditionalProbe(entry.path.as_ref()),
        });
    }
    if entry.status < 400 {
        return None;
    }
    if entry.method == "(malformed)" {
        return Some(FoldPlan {
            key: FoldKeySpec::Special(SPECIAL_NOISE_KEY_MALFORMED),
            crawler_tag: 0,
            err: FoldErrEffect::UnconditionalProbe(entry.path.as_ref()),
        });
    }
    if entry.method == "(other)" {
        return Some(FoldPlan {
            key: FoldKeySpec::Special(SPECIAL_NOISE_KEY_FUZZED_VERB),
            crawler_tag: 0,
            err: FoldErrEffect::UnconditionalProbe(entry.path.as_ref()),
        });
    }
    if entry.method == "(empty)" && entry.referer.is_none() {
        let err = if (400..500).contains(&entry.status) {
            FoldErrEffect::Unreferred4xxOnly(entry.path.as_ref())
        } else {
            FoldErrEffect::None
        };
        return Some(FoldPlan {
            key: FoldKeySpec::Special(SPECIAL_NOISE_KEY_EMPTY),
            crawler_tag: 0,
            err,
        });
    }
    if entry.has_probe_query && (400..500).contains(&entry.status) {
        return Some(FoldPlan {
            key: FoldKeySpec::Path(entry.path.as_ref()),
            crawler_tag: 0,
            err: FoldErrEffect::UnconditionalProbe(entry.path.as_ref()),
        });
    }
    if (400..500).contains(&entry.status)
        && entry.method != "(empty)"
        && !entry.has_probe_query
        && entry.referer.is_none()
        && !is_non_foldable_4xx_discovery_path(&entry.path)
    {
        let err = match classify_unreferred_4xx_probe_syntax(&entry.path) {
            ProbeSyntaxKind::UnconditionalProbe => {
                FoldErrEffect::UnconditionalProbe(entry.path.as_ref())
            }
            ProbeSyntaxKind::ConditionalOnSiteContext => {
                FoldErrEffect::ConditionalProbe(entry.path.as_ref())
            }
            ProbeSyntaxKind::NotObviousProbe => {
                FoldErrEffect::Unreferred4xxOnly(entry.path.as_ref())
            }
        };
        return Some(FoldPlan {
            key: FoldKeySpec::Path(entry.path.as_ref()),
            crawler_tag: crawler_tag_for_ua(entry.user_agent.as_deref()),
            err,
        });
    }
    None
}

struct FoldedFileBuilder {
    folded: FoldedFileNoise,
    ip_lookup: HashMap<Arc<str>, u32>,
    key_lookup: HashMap<Box<str>, u32>,
    vhost_lookup: HashMap<Box<str>, u16>,
    max_reasonable_now: DateTime<Utc>,
}

impl FoldedFileBuilder {
    fn from_existing(folded: FoldedFileNoise) -> Self {
        let mut ip_lookup = HashMap::with_capacity(folded.ips.len());
        for (i, ip) in folded.ips.iter().enumerate() {
            ip_lookup.insert(Arc::clone(ip), i as u32);
        }
        let mut key_lookup = HashMap::with_capacity(folded.keys.len());
        for (i, k) in folded.keys.iter().enumerate() {
            if i >= initial_noise_keys().len() {
                key_lookup.insert(k.clone(), i as u32);
            }
        }
        let mut vhost_lookup = HashMap::with_capacity(folded.vhosts.len());
        for (i, vh) in folded.vhosts.iter().enumerate() {
            vhost_lookup.insert(vh.clone(), (i + 1) as u16);
        }
        Self {
            folded,
            ip_lookup,
            key_lookup,
            vhost_lookup,
            max_reasonable_now: Utc::now() + ChronoDuration::hours(24),
        }
    }

    fn new(is_sinkhole: bool) -> Self {
        Self::from_existing(FoldedFileNoise::new(is_sinkhole))
    }

    fn intern_ip(&mut self, ip: &Arc<str>) -> u32 {
        if let Some(&idx) = self.ip_lookup.get(ip.as_ref()) {
            return idx;
        }
        let idx = self.folded.ips.len() as u32;
        self.folded.ips.push(Arc::clone(ip));
        self.folded.ip_profiles.push(FoldedIpProfile::default());
        self.ip_lookup.insert(Arc::clone(ip), idx);
        idx
    }

    fn intern_key(&mut self, spec: FoldKeySpec<'_>) -> u32 {
        match spec {
            FoldKeySpec::Special(idx) => idx,
            FoldKeySpec::Path(path) => {
                if let Some(&idx) = self.key_lookup.get(path) {
                    return idx;
                }
                if self.folded.keys.len() >= MAX_NOISE_KEYS_PER_FILE {
                    return SPECIAL_NOISE_KEY_OVERFLOW;
                }
                let idx = self.folded.keys.len() as u32;
                let boxed: Box<str> = Box::from(path);
                self.folded.keys.push(boxed.clone());
                self.key_lookup.insert(boxed, idx);
                idx
            }
        }
    }

    fn intern_vhost(&mut self, raw_vh: &str) -> u16 {
        if raw_vh.bytes().any(|b| b.is_ascii_uppercase())
            && !self
                .folded
                .raw_uppercase_vhosts
                .iter()
                .any(|s| s.as_ref() == raw_vh)
        {
            self.folded.raw_uppercase_vhosts.push(Box::from(raw_vh));
        }
        let Some(norm) = normalize_entry_vhost_for_fold(raw_vh) else {
            return 0;
        };
        if let Some(&idx) = self.vhost_lookup.get(norm.as_str()) {
            return idx;
        }
        if self.folded.vhosts.len() >= (u16::MAX as usize - 1) {
            return 0;
        }
        let idx = (self.folded.vhosts.len() + 1) as u16;
        let boxed: Box<str> = Box::from(norm);
        self.folded.vhosts.push(boxed.clone());
        self.vhost_lookup.insert(boxed, idx);
        idx
    }

    fn try_fold(&mut self, entry: &LogEntry) -> bool {
        let Some(plan) = plan_fold_entry(entry, self.folded.is_sinkhole) else {
            return false;
        };

        let ts = entry.timestamp;
        let vhost_idx = if !self.folded.is_sinkhole {
            if !entry.is_http10 && !matches!(entry.method, "(empty)" | "(malformed)" | "(other)") {
                self.folded.has_modern_http = true;
            }
            match entry.vhost.as_deref() {
                Some(raw_vh) => self.intern_vhost(raw_vh),
                None => 0,
            }
        } else {
            0
        };

        let ip_idx = self.intern_ip(&entry.ip);
        let prof = &mut self.folded.ip_profiles[ip_idx as usize];
        prof.record_ua(entry);
        prof.record_err(plan.err);

        let key_idx = self.intern_key(plan.key);
        self.record_403_hit(entry, ip_idx, vhost_idx);
        self.push_hit(
            ts,
            ip_idx,
            key_idx,
            vhost_idx,
            entry.status >= 400,
            entry.bytes,
            plan.crawler_tag,
            entry_fold_flags(entry),
        );
        true
    }

    fn record_403_hit(&mut self, entry: &LogEntry, ip_idx: u32, vhost_idx: u16) {
        if self.folded.is_sinkhole || entry.status != 403 {
            return;
        }
        let path_key_idx = self.intern_key(FoldKeySpec::Path(entry.path.as_ref()));
        self.folded.http_403s.push(Folded403Hit {
            ts_secs: entry.timestamp.timestamp(),
            ip_idx,
            path_key_idx,
            vhost_idx,
            method: entry.method,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn push_hit(
        &mut self,
        ts: DateTime<Utc>,
        ip_idx: u32,
        key_idx: u32,
        vhost_idx: u16,
        is_err: bool,
        bytes: u64,
        crawler_tag: u8,
        base_flags: u8,
    ) {
        if self.folded.latest_any_ts.is_none_or(|cur| ts > cur) {
            self.folded.latest_any_ts = Some(ts);
        }
        if ts <= self.max_reasonable_now
            && self.folded.latest_reasonable_ts.is_none_or(|cur| ts > cur)
        {
            self.folded.latest_reasonable_ts = Some(ts);
        }
        let ts_secs = ts.timestamp();
        self.folded.min_ts_secs = Some(
            self.folded
                .min_ts_secs
                .map_or(ts_secs, |cur| cur.min(ts_secs)),
        );
        self.folded.max_ts_secs = Some(
            self.folded
                .max_ts_secs
                .map_or(ts_secs, |cur| cur.max(ts_secs)),
        );

        let err_bit = if is_err { 0x8000_0000u32 } else { 0 };
        let hit_idx = self.folded.hits.len() as u32;
        let mut flags = base_flags;
        let bytes_lo = if bytes <= u64::from(u32::MAX) {
            bytes as u32
        } else {
            flags |= FOLDED_FLAG_LARGE_BYTES;
            self.folded.large_bytes.insert(hit_idx, bytes);
            u32::MAX
        };

        self.folded.hits.push(FoldedNoiseHit {
            ts_secs,
            bytes_lo,
            ip_idx,
            key_and_err: err_bit | (key_idx & 0x7FFF_FFFF),
            vhost_idx,
            crawler_tag,
            flags,
        });
    }

    fn finish(mut self) -> FoldedFileNoise {
        self.folded.shrink_to_fit();
        self.folded
    }
}

/// Folds `SiteContext`-classified noise entries into an existing `FoldedFileNoise` so `Snapshot`
/// drops them from resident `EntryChunk` vectors too.
pub(crate) fn append_post_classified_noise<'a, I>(
    base: &Arc<FoldedFileNoise>,
    hits_iter: I,
) -> Arc<FoldedFileNoise>
where
    I: IntoIterator<Item = (&'a LogEntry, &'a str)>,
{
    let mut builder = FoldedFileBuilder::from_existing((**base).clone());
    for (entry, noise_key) in hits_iter {
        let vhost_idx = if !builder.folded.is_sinkhole {
            match entry.vhost.as_deref() {
                Some(raw_vh) => builder.intern_vhost(raw_vh),
                None => 0,
            }
        } else {
            0
        };
        let ip_idx = builder.intern_ip(&entry.ip);
        builder.folded.ip_profiles[ip_idx as usize].record_ua(entry);
        let key_spec = match noise_key {
            "(raw-IP sinkhole)" => FoldKeySpec::Special(SPECIAL_NOISE_KEY_SINKHOLE),
            "(malformed request)" => FoldKeySpec::Special(SPECIAL_NOISE_KEY_MALFORMED),
            "(fuzzed HTTP verb)" => FoldKeySpec::Special(SPECIAL_NOISE_KEY_FUZZED_VERB),
            "(empty / timeout)" => FoldKeySpec::Special(SPECIAL_NOISE_KEY_EMPTY),
            other => FoldKeySpec::Path(other),
        };
        let key_idx = builder.intern_key(key_spec);
        builder.record_403_hit(entry, ip_idx, vhost_idx);
        builder.push_hit(
            entry.timestamp,
            ip_idx,
            key_idx,
            vhost_idx,
            entry.status >= 400,
            entry.bytes,
            0,
            entry_fold_flags(entry),
        );
    }
    Arc::new(builder.finish())
}

/// On-disk identity and snapshot-consistent read bound for a single log file.
#[derive(Debug, Clone)]
pub struct FileStreamSlice {
    pub path: PathBuf,
    pub source_name: String,
    pub is_sinkhole: bool,
    pub compressed: bool,
    pub plain_limit_offset: Option<u64>,
    pub gz_decompressed_limit: Option<u64>,
    pub(crate) expected_id: FileId,
}

/// Result of scanning the entire log directory with raw scanner/sinkhole noise folded.
#[derive(Debug)]
pub(crate) struct CompactScanOutput {
    pub chunks: Vec<EntryChunk>,
    pub folded_noise: Vec<Arc<FoldedFileNoise>>,
    pub stream_files: Vec<FileStreamSlice>,
    pub total_entries: usize,
    #[cfg(test)]
    pub retained_entries: usize,
    pub files: Vec<SourceFileInfo>,
    pub errors: Vec<String>,
    pub scanned_at: DateTime<Utc>,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Clone)]
struct CachedCompactGzFile {
    sinkhole: bool,
    entries: Arc<Vec<LogEntry>>,
    folded: Arc<FoldedFileNoise>,
    parsed_lines: u64,
    skipped_lines: u64,
    error: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedCompactPlainFile {
    sinkhole: bool,
    last_offset: u64,
    head_len: usize,
    head_fingerprint: u64,
    tail_len: usize,
    tail_fingerprint: u64,
    entries: Arc<Vec<LogEntry>>,
    folded: Arc<FoldedFileNoise>,
    parsed_lines: u64,
    skipped_lines: u64,
}

/// Result of scanning the entire log directory.
#[cfg(test)]
#[derive(Debug)]
pub struct ScanOutput {
    pub chunks: Vec<EntryChunk>,
    pub total_entries: usize,
    pub files: Vec<SourceFileInfo>,
    pub errors: Vec<String>,
    pub scanned_at: DateTime<Utc>,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FileId {
    dev: u64,
    ino: u64,
}

pub(crate) fn file_identity(metadata: &fs::Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    FileId {
        dev: metadata.dev(),
        ino: metadata.ino(),
    }
}

pub(crate) type DirId = FileId;

pub(crate) fn dir_identity(metadata: &fs::Metadata) -> DirId {
    file_identity(metadata)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GzCacheKey {
    id: FileId,
    size_bytes: u64,
    modified: Option<SystemTime>,
}

#[cfg(test)]
#[derive(Debug, Clone)]
struct CachedGzFile {
    entries: Arc<Vec<LogEntry>>,
    parsed_lines: u64,
    skipped_lines: u64,
    error: Option<String>,
}

#[cfg(test)]
#[derive(Debug, Clone)]
struct CachedPlainFile {
    last_offset: u64,
    head_len: usize,
    head_fingerprint: u64,
    tail_len: usize,
    tail_fingerprint: u64,
    entries: Arc<Vec<LogEntry>>,
    parsed_lines: u64,
    skipped_lines: u64,
}

/// Scans a log directory (such as `/var/log/httpd/`), caches rotated `.gz` archives by
/// `(dev, ino, size, mtime)` across renames, incrementally tails growing active plain log
/// files from their last complete newline byte offset, and shares a persistent per-field
/// `StringInterner` across scans.
#[derive(Default)]
pub struct LogScanner {
    #[cfg(test)]
    gz_cache: HashMap<GzCacheKey, CachedGzFile>,
    #[cfg(test)]
    plain_cache: HashMap<FileId, CachedPlainFile>,
    compact_gz_cache: HashMap<GzCacheKey, CachedCompactGzFile>,
    compact_plain_cache: HashMap<FileId, CachedCompactPlainFile>,
    interner: StringInterner,
}

impl LogScanner {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn scan(&mut self, log_dir: &Path, include_pattern: &str) -> ScanOutput {
        let start = Instant::now();
        let mut discovered = Vec::new();
        let mut files_info = Vec::new();
        let mut errors = Vec::new();
        let mut visited_dirs = HashSet::new();

        collect_files(
            log_dir,
            log_dir,
            include_pattern,
            0,
            &mut visited_dirs,
            &mut discovered,
            &mut files_info,
            &mut errors,
        );
        discovered.sort();

        let discovered_set: HashSet<PathBuf> = discovered.iter().cloned().collect();
        let mut chunks: Vec<EntryChunk> = Vec::with_capacity(discovered.len());
        let mut total_entries = 0usize;
        let mut live_gz_keys: HashSet<GzCacheKey> = HashSet::new();
        let mut live_plain_ids: HashSet<FileId> = HashSet::new();
        let mut seen_file_ids: HashSet<FileId> = HashSet::new();

        for path in discovered {
            let name = relative_display_name(log_dir, &path);
            let sinkhole = is_sinkhole_filename(&name);
            let gzip = is_gzip(&path);
            let unsupported_ext = unsupported_archive_ext(&path);

            // Open file handle FIRST and `fstat` (`file.metadata()`) on the open descriptor
            // so a concurrent logrotate swap between `stat` and `open` can never alias FileIds.
            let mut file = match File::open(&path) {
                Ok(f) => f,
                Err(err) => {
                    let msg = format!("{}: {}", name, err);
                    errors.push(msg);
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes: 0,
                        compressed: gzip || unsupported_ext.is_some(),
                        sinkhole,
                        parsed_lines: 0,
                        skipped_lines: 0,
                        cached: false,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };

            let metadata = match file.metadata() {
                Ok(m) => m,
                Err(err) => {
                    let msg = format!("{}: {}", name, err);
                    errors.push(msg);
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes: 0,
                        compressed: gzip || unsupported_ext.is_some(),
                        sinkhole,
                        parsed_lines: 0,
                        skipped_lines: 0,
                        cached: false,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };

            if !metadata.is_file() {
                continue;
            }

            let fid = file_identity(&metadata);
            if !seen_file_ids.insert(fid) {
                // Skip duplicate symlink or hardlink pointing to an already-processed inode
                continue;
            }

            let size_bytes = metadata.len();
            let modified = metadata.modified().ok();

            if let Some(ext) = unsupported_ext {
                let msg = format!(
                    "unsupported compressed archive (.{}); only .gz is supported",
                    ext
                );
                errors.push(format!("{}: {}", name, msg));
                files_info.push(SourceFileInfo {
                    name,
                    size_bytes,
                    compressed: true,
                    sinkhole,
                    parsed_lines: 0,
                    skipped_lines: 0,
                    cached: false,
                    error: Some(msg),
                });
                continue;
            }

            if gzip {
                let has_plain_sibling = path
                    .file_stem()
                    .map(|stem| path.with_file_name(stem))
                    .is_some_and(|plain| discovered_set.contains(&plain) || plain.is_file());

                let gz_key = GzCacheKey {
                    id: fid,
                    size_bytes,
                    modified,
                };
                if let Some(cached) = self.gz_cache.get(&gz_key) {
                    live_gz_keys.insert(gz_key);
                    if !has_plain_sibling {
                        total_entries += cached.entries.len();
                        chunks.push(EntryChunk {
                            source_name: name.clone(),
                            is_sinkhole: sinkhole,
                            entries: Arc::clone(&cached.entries),
                        });
                        if let Some(ref warn_err) = cached.error {
                            errors.push(format!("{}: {}", name, warn_err));
                        }
                    }
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes,
                        compressed: true,
                        sinkhole,
                        parsed_lines: cached.parsed_lines,
                        skipped_lines: cached.skipped_lines,
                        cached: true,
                        error: if has_plain_sibling {
                            None
                        } else {
                            cached.error.clone()
                        },
                    });
                    continue;
                }

                match read_and_parse_gz_file(file, &mut self.interner) {
                    Ok((mut entries, parsed_lines, skipped_lines, stream_err)) => {
                        entries.shrink_to_fit();
                        let shared = Arc::new(entries);
                        if !has_plain_sibling {
                            total_entries += shared.len();
                            chunks.push(EntryChunk {
                                source_name: name.clone(),
                                is_sinkhole: sinkhole,
                                entries: Arc::clone(&shared),
                            });
                            if let Some(ref warn_err) = stream_err {
                                errors.push(format!("{}: {}", name, warn_err));
                            }
                        }
                        if stream_err.is_none() {
                            live_gz_keys.insert(gz_key.clone());
                            self.gz_cache.insert(
                                gz_key,
                                CachedGzFile {
                                    entries: shared,
                                    parsed_lines,
                                    skipped_lines,
                                    error: None,
                                },
                            );
                        }
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: true,
                            sinkhole,
                            parsed_lines,
                            skipped_lines,
                            cached: false,
                            error: if has_plain_sibling { None } else { stream_err },
                        });
                    }
                    Err(err) => {
                        if !has_plain_sibling {
                            errors.push(format!("{}: {}", name, err));
                        }
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: true,
                            sinkhole,
                            parsed_lines: 0,
                            skipped_lines: 0,
                            cached: false,
                            error: if has_plain_sibling { None } else { Some(err) },
                        });
                    }
                }
                continue;
            }

            let is_active_recent = modified
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .is_none_or(|age| age <= ACTIVE_FILE_DEFER_WINDOW);

            // Plain uncompressed log file: support exact cache hit and incremental byte-offset tailing
            match scan_plain_file(
                &mut file,
                size_bytes,
                is_active_recent,
                self.plain_cache.get(&fid),
                &mut self.interner,
            ) {
                Ok((updated_cache, was_full_cache_hit)) => {
                    live_plain_ids.insert(fid);
                    total_entries += updated_cache.entries.len();
                    chunks.push(EntryChunk {
                        source_name: name.clone(),
                        is_sinkhole: sinkhole,
                        entries: Arc::clone(&updated_cache.entries),
                    });
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes: size_bytes.max(updated_cache.last_offset),
                        compressed: false,
                        sinkhole,
                        parsed_lines: updated_cache.parsed_lines,
                        skipped_lines: updated_cache.skipped_lines,
                        cached: was_full_cache_hit,
                        error: None,
                    });
                    self.plain_cache.insert(fid, updated_cache);
                }
                Err(err) => {
                    errors.push(format!("{}: {}", name, err));
                    if let Some(prev_cached) = self.plain_cache.get(&fid).cloned() {
                        live_plain_ids.insert(fid);
                        total_entries += prev_cached.entries.len();
                        chunks.push(EntryChunk {
                            source_name: name.clone(),
                            is_sinkhole: sinkhole,
                            entries: Arc::clone(&prev_cached.entries),
                        });
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: false,
                            sinkhole,
                            parsed_lines: prev_cached.parsed_lines,
                            skipped_lines: prev_cached.skipped_lines,
                            cached: true,
                            error: Some(err),
                        });
                    } else {
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: false,
                            sinkhole,
                            parsed_lines: 0,
                            skipped_lines: 0,
                            cached: false,
                            error: Some(err),
                        });
                    }
                }
            }
        }

        // Evict deleted or rotated-out files from caches
        self.gz_cache.retain(|k, _| live_gz_keys.contains(k));
        self.plain_cache.retain(|id, _| live_plain_ids.contains(id));

        files_info.sort_by(|a, b| a.name.cmp(&b.name));

        ScanOutput {
            chunks,
            total_entries,
            files: files_info,
            errors,
            scanned_at: Utc::now(),
            scan_duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    pub(crate) fn scan_compact(
        &mut self,
        log_dir: &Path,
        include_pattern: &str,
        httpd: Option<&HttpdConfig>,
    ) -> CompactScanOutput {
        let start = Instant::now();
        let mut discovered = Vec::new();
        let mut files_info = Vec::new();
        let mut errors = Vec::new();
        let mut visited_dirs = HashSet::new();

        collect_files(
            log_dir,
            log_dir,
            include_pattern,
            0,
            &mut visited_dirs,
            &mut discovered,
            &mut files_info,
            &mut errors,
        );
        discovered.sort();

        let discovered_set: HashSet<PathBuf> = discovered.iter().cloned().collect();
        let mut chunks: Vec<EntryChunk> = Vec::with_capacity(discovered.len());
        let mut folded_noise: Vec<Arc<FoldedFileNoise>> = Vec::with_capacity(discovered.len());
        let mut stream_files: Vec<FileStreamSlice> = Vec::with_capacity(discovered.len());
        let mut total_entries = 0usize;
        #[cfg(test)]
        let mut retained_entries = 0usize;
        let mut live_gz_keys: HashSet<GzCacheKey> = HashSet::new();
        let mut live_plain_ids: HashSet<FileId> = HashSet::new();
        let mut seen_file_ids: HashSet<FileId> = HashSet::new();

        for path in discovered {
            let name = relative_display_name(log_dir, &path);
            let sinkhole = is_sinkhole_filename(&name)
                || httpd.is_some_and(|h| matches!(h.match_log_source(&name), Some((_, true))));
            let gzip = is_gzip(&path);
            let unsupported_ext = unsupported_archive_ext(&path);

            let mut file = match File::open(&path) {
                Ok(f) => f,
                Err(err) => {
                    let msg = format!("{}: {}", name, err);
                    errors.push(msg);
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes: 0,
                        compressed: gzip || unsupported_ext.is_some(),
                        sinkhole,
                        parsed_lines: 0,
                        skipped_lines: 0,
                        cached: false,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };

            let metadata = match file.metadata() {
                Ok(m) => m,
                Err(err) => {
                    let msg = format!("{}: {}", name, err);
                    errors.push(msg);
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes: 0,
                        compressed: gzip || unsupported_ext.is_some(),
                        sinkhole,
                        parsed_lines: 0,
                        skipped_lines: 0,
                        cached: false,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };

            if !metadata.is_file() {
                continue;
            }

            let fid = file_identity(&metadata);
            if !seen_file_ids.insert(fid) {
                continue;
            }

            let size_bytes = metadata.len();
            let modified = metadata.modified().ok();

            if let Some(ext) = unsupported_ext {
                let msg = format!(
                    "unsupported compressed archive (.{}); only .gz is supported",
                    ext
                );
                errors.push(format!("{}: {}", name, msg));
                files_info.push(SourceFileInfo {
                    name,
                    size_bytes,
                    compressed: true,
                    sinkhole,
                    parsed_lines: 0,
                    skipped_lines: 0,
                    cached: false,
                    error: Some(msg),
                });
                continue;
            }

            if gzip {
                let has_plain_sibling = path
                    .file_stem()
                    .map(|stem| path.with_file_name(stem))
                    .is_some_and(|plain| discovered_set.contains(&plain) || plain.is_file());

                let gz_key = GzCacheKey {
                    id: fid,
                    size_bytes,
                    modified,
                };
                if let Some(cached) = self.compact_gz_cache.get(&gz_key)
                    && cached.sinkhole == sinkhole
                {
                    live_gz_keys.insert(gz_key);
                    if !has_plain_sibling {
                        #[cfg(test)]
                        {
                            retained_entries += cached.entries.len();
                        }
                        total_entries += cached.entries.len() + cached.folded.hits.len();
                        chunks.push(EntryChunk {
                            source_name: name.clone(),
                            is_sinkhole: sinkhole,
                            entries: Arc::clone(&cached.entries),
                        });
                        folded_noise.push(Arc::clone(&cached.folded));
                        stream_files.push(FileStreamSlice {
                            path: path.clone(),
                            source_name: name.clone(),
                            is_sinkhole: sinkhole,
                            compressed: true,
                            plain_limit_offset: None,
                            gz_decompressed_limit: None,
                            expected_id: fid,
                        });
                        if let Some(ref warn_err) = cached.error {
                            errors.push(format!("{}: {}", name, warn_err));
                        }
                    }
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes,
                        compressed: true,
                        sinkhole,
                        parsed_lines: cached.parsed_lines,
                        skipped_lines: cached.skipped_lines,
                        cached: true,
                        error: if has_plain_sibling {
                            None
                        } else {
                            cached.error.clone()
                        },
                    });
                    continue;
                }

                let mut retained = Vec::new();
                let mut builder = FoldedFileBuilder::new(sinkhole);
                match read_and_parse_gz_with(file, &mut self.interner, |entry| {
                    if !builder.try_fold(&entry) {
                        retained.push(entry);
                    }
                }) {
                    Ok((parsed_lines, skipped_lines, decompressed_bytes, stream_err)) => {
                        retained.shrink_to_fit();
                        let shared_entries = Arc::new(retained);
                        let shared_folded = Arc::new(builder.finish());
                        let gz_decompressed_limit = (parsed_lines >= MAX_ENTRIES_PER_FILE as u64)
                            .then_some(decompressed_bytes);
                        if !has_plain_sibling {
                            #[cfg(test)]
                            {
                                retained_entries += shared_entries.len();
                            }
                            total_entries += shared_entries.len() + shared_folded.hits.len();
                            chunks.push(EntryChunk {
                                source_name: name.clone(),
                                is_sinkhole: sinkhole,
                                entries: Arc::clone(&shared_entries),
                            });
                            folded_noise.push(Arc::clone(&shared_folded));
                            stream_files.push(FileStreamSlice {
                                path: path.clone(),
                                source_name: name.clone(),
                                is_sinkhole: sinkhole,
                                compressed: true,
                                plain_limit_offset: None,
                                gz_decompressed_limit,
                                expected_id: fid,
                            });
                            if let Some(ref warn_err) = stream_err {
                                errors.push(format!("{}: {}", name, warn_err));
                            }
                        }
                        if stream_err.is_none() {
                            live_gz_keys.insert(gz_key.clone());
                            self.compact_gz_cache.insert(
                                gz_key,
                                CachedCompactGzFile {
                                    sinkhole,
                                    entries: shared_entries,
                                    folded: shared_folded,
                                    parsed_lines,
                                    skipped_lines,
                                    error: None,
                                },
                            );
                        }
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: true,
                            sinkhole,
                            parsed_lines,
                            skipped_lines,
                            cached: false,
                            error: if has_plain_sibling { None } else { stream_err },
                        });
                    }
                    Err(err) => {
                        if !has_plain_sibling {
                            errors.push(format!("{}: {}", name, err));
                        }
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: true,
                            sinkhole,
                            parsed_lines: 0,
                            skipped_lines: 0,
                            cached: false,
                            error: if has_plain_sibling { None } else { Some(err) },
                        });
                    }
                }
                continue;
            }

            let is_active_recent = modified
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .is_none_or(|age| age <= ACTIVE_FILE_DEFER_WINDOW);

            match scan_compact_plain_file(
                &mut file,
                size_bytes,
                sinkhole,
                is_active_recent,
                self.compact_plain_cache.get(&fid),
                &mut self.interner,
            ) {
                Ok((updated_cache, was_full_cache_hit)) => {
                    live_plain_ids.insert(fid);
                    #[cfg(test)]
                    {
                        retained_entries += updated_cache.entries.len();
                    }
                    total_entries += updated_cache.entries.len() + updated_cache.folded.hits.len();
                    chunks.push(EntryChunk {
                        source_name: name.clone(),
                        is_sinkhole: sinkhole,
                        entries: Arc::clone(&updated_cache.entries),
                    });
                    folded_noise.push(Arc::clone(&updated_cache.folded));
                    stream_files.push(FileStreamSlice {
                        path: path.clone(),
                        source_name: name.clone(),
                        is_sinkhole: sinkhole,
                        compressed: false,
                        plain_limit_offset: Some(updated_cache.last_offset),
                        gz_decompressed_limit: None,
                        expected_id: fid,
                    });
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes: size_bytes.max(updated_cache.last_offset),
                        compressed: false,
                        sinkhole,
                        parsed_lines: updated_cache.parsed_lines,
                        skipped_lines: updated_cache.skipped_lines,
                        cached: was_full_cache_hit,
                        error: None,
                    });
                    self.compact_plain_cache.insert(fid, updated_cache);
                }
                Err(err) => {
                    errors.push(format!("{}: {}", name, err));
                    if let Some(prev_cached) = self
                        .compact_plain_cache
                        .get(&fid)
                        .filter(|c| c.sinkhole == sinkhole)
                        .cloned()
                    {
                        live_plain_ids.insert(fid);
                        #[cfg(test)]
                        {
                            retained_entries += prev_cached.entries.len();
                        }
                        total_entries += prev_cached.entries.len() + prev_cached.folded.hits.len();
                        chunks.push(EntryChunk {
                            source_name: name.clone(),
                            is_sinkhole: sinkhole,
                            entries: Arc::clone(&prev_cached.entries),
                        });
                        folded_noise.push(Arc::clone(&prev_cached.folded));
                        stream_files.push(FileStreamSlice {
                            path: path.clone(),
                            source_name: name.clone(),
                            is_sinkhole: sinkhole,
                            compressed: false,
                            plain_limit_offset: Some(prev_cached.last_offset),
                            gz_decompressed_limit: None,
                            expected_id: fid,
                        });
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: false,
                            sinkhole,
                            parsed_lines: prev_cached.parsed_lines,
                            skipped_lines: prev_cached.skipped_lines,
                            cached: true,
                            error: Some(err),
                        });
                    } else {
                        files_info.push(SourceFileInfo {
                            name,
                            size_bytes,
                            compressed: false,
                            sinkhole,
                            parsed_lines: 0,
                            skipped_lines: 0,
                            cached: false,
                            error: Some(err),
                        });
                    }
                }
            }
        }

        // Evict deleted or rotated-out files from compact caches and prune dead interned strings
        self.compact_gz_cache
            .retain(|k, _| live_gz_keys.contains(k));
        self.compact_plain_cache
            .retain(|id, _| live_plain_ids.contains(id));
        self.interner.retain_shared();

        files_info.sort_by(|a, b| a.name.cmp(&b.name));

        CompactScanOutput {
            chunks,
            folded_noise,
            stream_files,
            total_entries,
            #[cfg(test)]
            retained_entries,
            files: files_info,
            errors,
            scanned_at: Utc::now(),
            scan_duration_ms: start.elapsed().as_millis() as u64,
        }
    }
}

fn relative_display_name(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let s = rel.to_string_lossy().into_owned();
    if s.is_empty() { ".".to_string() } else { s }
}

#[allow(clippy::too_many_arguments)]
fn collect_files(
    root: &Path,
    dir: &Path,
    include_pattern: &str,
    depth: usize,
    visited_dirs: &mut HashSet<DirId>,
    out: &mut Vec<PathBuf>,
    files_info: &mut Vec<SourceFileInfo>,
    errors: &mut Vec<String>,
) {
    if depth > MAX_SCAN_DEPTH {
        let name = format!("{}/", relative_display_name(root, dir));
        let msg = format!(
            "max directory recursion depth ({}) exceeded",
            MAX_SCAN_DEPTH
        );
        errors.push(format!("{}: {}", name, msg));
        files_info.push(SourceFileInfo {
            name,
            size_bytes: 0,
            compressed: false,
            sinkhole: false,
            parsed_lines: 0,
            skipped_lines: 0,
            cached: false,
            error: Some(msg),
        });
        return;
    }

    let dir_meta = match fs::metadata(dir) {
        Ok(m) => m,
        Err(err) => {
            let name = format!("{}/", relative_display_name(root, dir));
            let msg = format!("stat directory failed: {}", err);
            errors.push(format!("{}: {}", name, msg));
            files_info.push(SourceFileInfo {
                name,
                size_bytes: 0,
                compressed: false,
                sinkhole: false,
                parsed_lines: 0,
                skipped_lines: 0,
                cached: false,
                error: Some(msg),
            });
            return;
        }
    };

    if !visited_dirs.insert(dir_identity(&dir_meta)) {
        // Symlink cycle or duplicate symlinked directory already traversed
        return;
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            let name = format!("{}/", relative_display_name(root, dir));
            let msg = format!("read_dir failed: {}", err);
            errors.push(format!("{}: {}", name, msg));
            files_info.push(SourceFileInfo {
                name,
                size_bytes: 0,
                compressed: false,
                sinkhole: false,
                parsed_lines: 0,
                skipped_lines: 0,
                cached: false,
                error: Some(msg),
            });
            return;
        }
    };

    let pattern_lower = include_pattern.to_ascii_lowercase();

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                let name = format!("{}/", relative_display_name(root, dir));
                let msg = format!("directory entry error: {}", err);
                errors.push(format!("{}: {}", name, msg));
                files_info.push(SourceFileInfo {
                    name,
                    size_bytes: 0,
                    compressed: false,
                    sinkhole: false,
                    parsed_lines: 0,
                    skipped_lines: 0,
                    cached: false,
                    error: Some(msg),
                });
                continue;
            }
        };

        let path = entry.path();
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                // Broken symlink or unreadable entry: report only if it matches include_pattern
                if matches_pattern(&path, &pattern_lower) {
                    let name = relative_display_name(root, &path);
                    let sinkhole = is_sinkhole_filename(&name);
                    let msg = format!("metadata failed: {}", err);
                    errors.push(format!("{}: {}", name, msg));
                    files_info.push(SourceFileInfo {
                        name,
                        size_bytes: 0,
                        compressed: is_gzip(&path),
                        sinkhole,
                        parsed_lines: 0,
                        skipped_lines: 0,
                        cached: false,
                        error: Some(msg),
                    });
                }
                continue;
            }
        };

        if meta.is_dir() {
            collect_files(
                root,
                &path,
                include_pattern,
                depth + 1,
                visited_dirs,
                out,
                files_info,
                errors,
            );
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if !matches_pattern(&path, &pattern_lower) {
            continue;
        }
        out.push(path);
    }
}

fn matches_pattern(path: &Path, pattern_lower: &str) -> bool {
    if pattern_lower.is_empty() {
        return true;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    file_name.contains(pattern_lower)
}

/// Detects catch-all / raw-IP rejection log files (such as `blocked_ip_access_log`).
pub fn is_sinkhole_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const SINKHOLE_MARKERS: &[&str] = &[
        "blocked_ip",
        "blocked-ip",
        "sinkhole",
        "catchall",
        "catch_all",
        "catch-all",
        "default_reject",
    ];
    SINKHOLE_MARKERS.iter().any(|m| lower.contains(m))
}

fn is_gzip(path: &Path) -> bool {
    path.extension()
        .map(|ext| ext.eq_ignore_ascii_case("gz"))
        .unwrap_or(false)
}

fn unsupported_archive_ext(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?;
    const UNSUPPORTED: &[&str] = &["zst", "zstd", "xz", "bz2", "lz4", "lzma", "zip"];
    UNSUPPORTED
        .iter()
        .copied()
        .find(|cand| ext.eq_ignore_ascii_case(cand))
}

pub(crate) fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub(crate) fn read_window_fingerprint(
    file: &mut File,
    offset: u64,
    len: usize,
) -> std::io::Result<u64> {
    if len == 0 {
        return Ok(0);
    }
    debug_assert!(len <= HEAD_FINGERPRINT_BYTES);
    file.seek(SeekFrom::Start(offset))?;
    let mut stack_buf = [0u8; HEAD_FINGERPRINT_BYTES];
    let target = &mut stack_buf[..len];
    file.read_exact(target)?;
    Ok(fnv1a_hash(target))
}

pub(crate) fn compute_offset_fingerprints(
    file: &mut File,
    consumed_offset: u64,
) -> (usize, u64, usize, u64) {
    let head_len = consumed_offset.min(HEAD_FINGERPRINT_BYTES as u64) as usize;
    let head_fp = read_window_fingerprint(file, 0, head_len).unwrap_or(0);
    let tail_len = consumed_offset.min(TAIL_FINGERPRINT_BYTES as u64) as usize;
    let tail_start = consumed_offset.saturating_sub(tail_len as u64);
    let tail_fp = read_window_fingerprint(file, tail_start, tail_len).unwrap_or(0);
    (head_len, head_fp, tail_len, tail_fp)
}

#[cfg(test)]
fn scan_plain_file(
    file: &mut File,
    size_bytes: u64,
    defer_unterminated_last_line: bool,
    prev: Option<&CachedPlainFile>,
    interner: &mut StringInterner,
) -> Result<(CachedPlainFile, bool), String> {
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
                return Ok((cached.clone(), true));
            }
            // File grew by appending new lines (`size_bytes > cached.last_offset`): tail from `last_offset`!
            if file.seek(SeekFrom::Start(cached.last_offset)).is_ok()
                && let Ok((new_entries, add_parsed, add_skipped, consumed_bytes)) =
                    parse_plain_stream(
                        BufReader::with_capacity(STREAM_BUF_BYTES, &mut *file),
                        defer_unterminated_last_line,
                        MAX_ENTRIES_PER_FILE.saturating_sub(cached.entries.len()),
                        interner,
                    )
            {
                let verify_head = read_window_fingerprint(file, 0, cached.head_len)
                    .is_ok_and(|fp| fp == cached.head_fingerprint);
                let verify_tail = verify_head
                    && read_window_fingerprint(file, tail_start, cached.tail_len)
                        .is_ok_and(|fp| fp == cached.tail_fingerprint);
                if verify_head && verify_tail {
                    if consumed_bytes == 0 {
                        return Ok((cached.clone(), true));
                    }
                    let new_offset = cached.last_offset + consumed_bytes;
                    let mut combined = Vec::with_capacity(cached.entries.len() + new_entries.len());
                    combined.extend_from_slice(&cached.entries);
                    combined.extend(new_entries);
                    let (new_head_len, new_head_fp, new_tail_len, new_tail_fp) =
                        compute_offset_fingerprints(file, new_offset);
                    return Ok((
                        CachedPlainFile {
                            last_offset: new_offset,
                            head_len: new_head_len,
                            head_fingerprint: new_head_fp,
                            tail_len: new_tail_len,
                            tail_fingerprint: new_tail_fp,
                            entries: Arc::new(combined),
                            parsed_lines: cached.parsed_lines + add_parsed,
                            skipped_lines: cached.skipped_lines + add_skipped,
                        },
                        false,
                    ));
                }
            }
        }
    }

    // Full reparse from byte 0 (initial read, copytruncate shrink, or head/tail fingerprint mismatch)
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek failed: {}", e))?;
    let (mut entries, parsed_lines, skipped_lines, consumed_bytes) = parse_plain_stream(
        BufReader::with_capacity(STREAM_BUF_BYTES, &mut *file),
        defer_unterminated_last_line,
        MAX_ENTRIES_PER_FILE,
        interner,
    )?;
    entries.shrink_to_fit();
    let (head_len, head_fingerprint, tail_len, tail_fingerprint) =
        compute_offset_fingerprints(file, consumed_bytes);
    Ok((
        CachedPlainFile {
            last_offset: consumed_bytes,
            head_len,
            head_fingerprint,
            tail_len,
            tail_fingerprint,
            entries: Arc::new(entries),
            parsed_lines,
            skipped_lines,
        },
        false,
    ))
}

fn scan_compact_plain_file(
    file: &mut File,
    size_bytes: u64,
    sinkhole: bool,
    defer_unterminated_last_line: bool,
    prev: Option<&CachedCompactPlainFile>,
    interner: &mut StringInterner,
) -> Result<(CachedCompactPlainFile, bool), String> {
    if let Some(cached) = prev
        && cached.sinkhole == sinkhole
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
                return Ok((cached.clone(), true));
            }
            if file.seek(SeekFrom::Start(cached.last_offset)).is_ok() {
                let mut new_retained = Vec::new();
                let mut builder = FoldedFileBuilder::from_existing((*cached.folded).clone());
                let prev_folded_len = cached.folded.hits.len();
                let max_remaining = MAX_ENTRIES_PER_FILE
                    .saturating_sub(cached.entries.len().saturating_add(prev_folded_len));
                if let Ok((add_parsed, add_skipped, consumed_bytes)) = parse_plain_stream_with(
                    BufReader::with_capacity(STREAM_BUF_BYTES, &mut *file),
                    defer_unterminated_last_line,
                    max_remaining,
                    interner,
                    |entry| {
                        if !builder.try_fold(&entry) {
                            new_retained.push(entry);
                        }
                    },
                ) {
                    let verify_head = read_window_fingerprint(file, 0, cached.head_len)
                        .is_ok_and(|fp| fp == cached.head_fingerprint);
                    let verify_tail = verify_head
                        && read_window_fingerprint(file, tail_start, cached.tail_len)
                            .is_ok_and(|fp| fp == cached.tail_fingerprint);
                    if verify_head && verify_tail {
                        if consumed_bytes == 0 {
                            return Ok((cached.clone(), true));
                        }
                        let new_offset = cached.last_offset + consumed_bytes;
                        let shared_entries = if new_retained.is_empty() {
                            Arc::clone(&cached.entries)
                        } else {
                            let mut combined =
                                Vec::with_capacity(cached.entries.len() + new_retained.len());
                            combined.extend_from_slice(&cached.entries);
                            combined.extend(new_retained);
                            Arc::new(combined)
                        };
                        let shared_folded = if builder.folded.hits.len() == prev_folded_len {
                            Arc::clone(&cached.folded)
                        } else {
                            Arc::new(builder.finish())
                        };
                        let (new_head_len, new_head_fp, new_tail_len, new_tail_fp) =
                            compute_offset_fingerprints(file, new_offset);
                        return Ok((
                            CachedCompactPlainFile {
                                sinkhole,
                                last_offset: new_offset,
                                head_len: new_head_len,
                                head_fingerprint: new_head_fp,
                                tail_len: new_tail_len,
                                tail_fingerprint: new_tail_fp,
                                entries: shared_entries,
                                folded: shared_folded,
                                parsed_lines: cached.parsed_lines + add_parsed,
                                skipped_lines: cached.skipped_lines + add_skipped,
                            },
                            false,
                        ));
                    }
                }
            }
        }
    }

    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek failed: {}", e))?;
    let mut retained = Vec::new();
    let mut builder = FoldedFileBuilder::new(sinkhole);
    let (parsed_lines, skipped_lines, consumed_bytes) = parse_plain_stream_with(
        BufReader::with_capacity(STREAM_BUF_BYTES, &mut *file),
        defer_unterminated_last_line,
        MAX_ENTRIES_PER_FILE,
        interner,
        |entry| {
            if !builder.try_fold(&entry) {
                retained.push(entry);
            }
        },
    )?;
    retained.shrink_to_fit();
    let (head_len, head_fingerprint, tail_len, tail_fingerprint) =
        compute_offset_fingerprints(file, consumed_bytes);
    Ok((
        CachedCompactPlainFile {
            sinkhole,
            last_offset: consumed_bytes,
            head_len,
            head_fingerprint,
            tail_len,
            tail_fingerprint,
            entries: Arc::new(retained),
            folded: Arc::new(builder.finish()),
            parsed_lines,
            skipped_lines,
        },
        false,
    ))
}

#[cfg(test)]
fn parse_plain_stream<R: BufRead>(
    reader: R,
    defer_unterminated_last_line: bool,
    max_entries: usize,
    interner: &mut StringInterner,
) -> Result<(Vec<LogEntry>, u64, u64, u64), String> {
    let mut entries = Vec::new();
    let (parsed_lines, skipped_lines, consumed_bytes) = parse_plain_stream_with(
        reader,
        defer_unterminated_last_line,
        max_entries,
        interner,
        |entry| entries.push(entry),
    )?;
    Ok((entries, parsed_lines, skipped_lines, consumed_bytes))
}

fn parse_plain_stream_with<R: BufRead, F: FnMut(LogEntry)>(
    mut reader: R,
    defer_unterminated_last_line: bool,
    max_entries: usize,
    interner: &mut StringInterner,
    mut on_entry: F,
) -> Result<(u64, u64, u64), String> {
    let mut parsed_lines = 0u64;
    let mut skipped_lines = 0u64;
    let mut consumed_bytes = 0u64;
    let mut raw_buf = Vec::with_capacity(512);

    loop {
        if parsed_lines >= max_entries as u64 {
            break;
        }
        let (n, overflowed) = read_bounded_line(&mut reader, &mut raw_buf, MAX_LINE_BYTES)
            .map_err(|e| format!("read failed: {}", e))?;
        if n == 0 {
            break;
        }
        let ended_with_nl = raw_buf.last() == Some(&b'\n');
        // Never advance past an unterminated trailing line on an active log file (even if its
        // quotes happen to balance mid-write!) so the complete line is parsed on the next pass.
        if !ended_with_nl && defer_unterminated_last_line {
            break;
        }
        consumed_bytes += n as u64;
        if overflowed {
            skipped_lines += 1;
            continue;
        }
        let line = String::from_utf8_lossy(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        match parse_line_interned(&line, interner) {
            Some(entry) => {
                parsed_lines += 1;
                on_entry(entry);
            }
            None => {
                skipped_lines += 1;
            }
        }
    }

    Ok((parsed_lines, skipped_lines, consumed_bytes))
}

#[cfg(test)]
fn read_and_parse_gz_file(
    file: File,
    interner: &mut StringInterner,
) -> Result<(Vec<LogEntry>, u64, u64, Option<String>), String> {
    let mut entries = Vec::new();
    let (parsed_lines, skipped_lines, _, err) =
        read_and_parse_gz_with(file, interner, |entry| entries.push(entry))?;
    Ok((entries, parsed_lines, skipped_lines, err))
}

fn read_and_parse_gz_with<F: FnMut(LogEntry)>(
    file: File,
    interner: &mut StringInterner,
    mut on_entry: F,
) -> Result<(u64, u64, u64, Option<String>), String> {
    let capped = MultiGzDecoder::new(file).take(MAX_GZ_DECOMPRESSED_BYTES + 1);
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, capped);
    let mut parsed_lines = 0u64;
    let mut skipped_lines = 0u64;
    let mut decompressed_bytes = 0u64;
    let mut raw_buf = Vec::with_capacity(512);

    loop {
        if parsed_lines >= MAX_ENTRIES_PER_FILE as u64 {
            return Ok((
                parsed_lines,
                skipped_lines,
                decompressed_bytes,
                Some(format!(
                    "capped at {} entries per archive",
                    MAX_ENTRIES_PER_FILE
                )),
            ));
        }
        match read_bounded_line(&mut reader, &mut raw_buf, MAX_LINE_BYTES) {
            Ok((0, _)) => break,
            Ok((n, true)) => {
                decompressed_bytes += n as u64;
                if decompressed_bytes > MAX_GZ_DECOMPRESSED_BYTES {
                    return Ok((
                        parsed_lines,
                        skipped_lines,
                        decompressed_bytes,
                        Some("archive exceeded 512 MB decompression limit".to_string()),
                    ));
                }
                skipped_lines += 1;
            }
            Ok((n, false)) => {
                decompressed_bytes += n as u64;
                if decompressed_bytes > MAX_GZ_DECOMPRESSED_BYTES {
                    return Ok((
                        parsed_lines,
                        skipped_lines,
                        decompressed_bytes,
                        Some("archive exceeded 512 MB decompression limit".to_string()),
                    ));
                }
                let line = String::from_utf8_lossy(&raw_buf);
                if line.trim().is_empty() {
                    continue;
                }
                match parse_line_interned(&line, interner) {
                    Some(entry) => {
                        parsed_lines += 1;
                        on_entry(entry);
                    }
                    None => {
                        skipped_lines += 1;
                    }
                }
            }
            Err(err) => {
                let msg = format!("read failed: {}", err);
                if parsed_lines > 0 || skipped_lines > 0 {
                    return Ok((
                        parsed_lines,
                        skipped_lines,
                        decompressed_bytes,
                        Some(format!("partial gzip stream ({})", msg)),
                    ));
                }
                return Err(msg);
            }
        }
    }

    Ok((parsed_lines, skipped_lines, decompressed_bytes, None))
}

/// Fast byte-level token check (`t0` in Common/Combined or `t1` in VHost-Combined) so
/// `/api/ip` streaming skips 99.9% of non-matching lines before UTF-8 conversion or full parsing.
pub(crate) fn raw_line_may_match_ip(raw_line: &[u8], target_ip: &[u8]) -> bool {
    let mut i = 0;
    let len = raw_line.len();
    while i < len && raw_line[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= len || raw_line[i] == b'#' {
        return false;
    }

    let t0_start = i;
    while i < len && !raw_line[i].is_ascii_whitespace() {
        i += 1;
    }
    let t0 = &raw_line[t0_start..i];
    if t0 == target_ip || t0.iter().any(|&b| !b.is_ascii()) {
        return true;
    }

    while i < len && raw_line[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= len {
        return false;
    }
    let t1_start = i;
    while i < len && !raw_line[i].is_ascii_whitespace() {
        i += 1;
    }
    let t1 = &raw_line[t1_start..i];
    t1 == target_ip || t1.iter().any(|&b| !b.is_ascii())
}

fn open_verified_stream_slice(slice: &FileStreamSlice) -> std::io::Result<File> {
    let file = File::open(&slice.path)?;
    let meta = file.metadata()?;
    if file_identity(&meta) != slice.expected_id
        || slice.plain_limit_offset.is_some_and(|lim| meta.len() < lim)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "log file rotated since snapshot",
        ));
    }
    Ok(file)
}

/// Streams log entries from a snapshot's on-disk `FileStreamSlice` line by line without retaining
/// the entire dataset in memory or mutating `LogScanner` caches.
pub(crate) fn stream_slice_entries<F: FnMut(LogEntry)>(
    slice: &FileStreamSlice,
    interner: &mut StringInterner,
    mut on_entry: F,
) -> std::io::Result<()> {
    let file = open_verified_stream_slice(slice)?;
    if slice.compressed {
        return read_and_parse_gz_with(file, interner, on_entry)
            .map(|_| ())
            .map_err(std::io::Error::other);
    }
    let limit = slice.plain_limit_offset.unwrap_or(u64::MAX);
    let capped = file.take(limit);
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, capped);
    let mut raw_buf = Vec::with_capacity(512);
    let mut parsed_lines = 0usize;
    loop {
        if parsed_lines >= MAX_ENTRIES_PER_FILE {
            break;
        }
        let (n, overflowed) = read_bounded_line(&mut reader, &mut raw_buf, MAX_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        if overflowed {
            continue;
        }
        let line = String::from_utf8_lossy(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        if let Some(entry) = parse_line_interned(&line, interner) {
            parsed_lines += 1;
            on_entry(entry);
        }
    }
    Ok(())
}

/// Streams all matching log entries for `target_ip` from a single on-disk `FileStreamSlice`.
pub(crate) fn stream_slice_entries_for_ip(
    slice: &FileStreamSlice,
    target_ip: &str,
) -> std::io::Result<Vec<LogEntry>> {
    let file = open_verified_stream_slice(slice)?;
    let target_bytes = target_ip.as_bytes();
    let mut matched = Vec::new();
    let mut raw_buf = Vec::with_capacity(512);

    if slice.compressed {
        let gz_cap = slice
            .gz_decompressed_limit
            .unwrap_or(MAX_GZ_DECOMPRESSED_BYTES);
        let capped = MultiGzDecoder::new(file).take(gz_cap + 1);
        let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, capped);
        let mut decompressed_bytes = 0u64;
        let mut parsed_lines = 0usize;
        loop {
            if parsed_lines >= MAX_ENTRIES_PER_FILE {
                break;
            }
            match read_bounded_line(&mut reader, &mut raw_buf, MAX_LINE_BYTES) {
                Ok((0, _)) => break,
                Ok((n, overflowed)) => {
                    decompressed_bytes += n as u64;
                    if decompressed_bytes > gz_cap {
                        break;
                    }
                    if overflowed {
                        continue;
                    }
                    if !raw_line_may_match_ip(&raw_buf, target_bytes) {
                        continue;
                    }
                    let line = String::from_utf8_lossy(&raw_buf);
                    if let Some(entry) = parse_line(&line) {
                        parsed_lines += 1;
                        if entry.ip.as_ref() == target_ip {
                            matched.push(entry);
                        }
                    }
                }
                Err(_) => break,
            }
        }
        return Ok(matched);
    }

    let limit = slice.plain_limit_offset.unwrap_or(u64::MAX);
    let capped = file.take(limit);
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, capped);
    let mut parsed_lines = 0usize;
    loop {
        if parsed_lines >= MAX_ENTRIES_PER_FILE {
            break;
        }
        let (n, overflowed) = read_bounded_line(&mut reader, &mut raw_buf, MAX_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        if overflowed || !raw_line_may_match_ip(&raw_buf, target_bytes) {
            continue;
        }
        let line = String::from_utf8_lossy(&raw_buf);
        if let Some(entry) = parse_line(&line) {
            parsed_lines += 1;
            if entry.ip.as_ref() == target_ip {
                matched.push(entry);
            }
        }
    }
    Ok(matched)
}

/// Reads a single `\n`-terminated line up to `max_bytes`. If a line exceeds `max_bytes`,
/// drains the remainder of that line without allocating further memory and sets `overflowed`.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<(usize, bool)> {
    buf.clear();
    let mut total_read = 0usize;
    let mut overflowed = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok((total_read, overflowed));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if !overflowed {
                let remaining_cap = max_bytes.saturating_sub(buf.len());
                if take <= remaining_cap {
                    buf.extend_from_slice(&available[..take]);
                } else {
                    overflowed = true;
                }
            }
            // Guarantee `buf.last() == Some(&b'\n')` even on overflowed lines that ended in `\n`
            // so callers can distinguish complete overflowed lines from unterminated active writes.
            if overflowed && buf.last() != Some(&b'\n') {
                buf.push(b'\n');
            }
            reader.consume(take);
            total_read += take;
            return Ok((total_read, overflowed));
        }

        let len = available.len();
        if !overflowed {
            let remaining_cap = max_bytes.saturating_sub(buf.len());
            if len <= remaining_cap {
                buf.extend_from_slice(available);
            } else {
                overflowed = true;
            }
        }
        reader.consume(len);
        total_read += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    const SAMPLE_LINE_1: &str = r#"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1024 "-" "Mozilla/5.0 Firefox/132.0""#;
    const SAMPLE_LINE_2: &str = r#"198.51.100.20 - - [13/Dec/2026:11:00:00 +0000] "GET /robots.txt HTTP/1.1" 200 128 "-" "Googlebot/2.1""#;

    #[test]
    fn scans_plain_and_gzip_logs_with_arc_caching_invalidation_and_eviction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plain_path = dir.path().join("access_log");
        fs::write(&plain_path, format!("{}\nmalformed line\n", SAMPLE_LINE_1)).unwrap();

        let gz_path = dir.path().join("access_log-20261212.gz");
        {
            let f = File::create(&gz_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::default());
            writeln!(enc, "{}", SAMPLE_LINE_2).unwrap();
            enc.finish().unwrap();
        }

        // Unrelated file that should be ignored by include_pattern="access"
        fs::write(dir.path().join("error_log"), "ignored error line\n").unwrap();

        let mut scanner = LogScanner::new();
        let first = scanner.scan(dir.path(), "access");
        assert_eq!(first.total_entries, 2);
        assert_eq!(first.files.len(), 2);
        assert!(first.errors.is_empty());

        let gz_info_1 = first.files.iter().find(|f| f.compressed).unwrap();
        assert!(!gz_info_1.cached);
        assert_eq!(gz_info_1.parsed_lines, 1);

        let plain_info_1 = first.files.iter().find(|f| !f.compressed).unwrap();
        assert!(!plain_info_1.cached);
        assert_eq!(plain_info_1.parsed_lines, 1);
        assert_eq!(plain_info_1.skipped_lines, 1);

        let first_gz_arc = &first
            .chunks
            .iter()
            .find(|c| {
                c.entries.first().and_then(|e| e.user_agent.as_deref()) == Some("Googlebot/2.1")
            })
            .expect("gz chunk")
            .entries;
        let first_plain_arc = &first
            .chunks
            .iter()
            .find(|c| c.source_name == "access_log")
            .expect("plain chunk")
            .entries;

        // Second scan reuses cached Arc<Vec<LogEntry>> for BOTH unchanged plain and .gz files
        let second = scanner.scan(dir.path(), "access");
        let gz_info_2 = second.files.iter().find(|f| f.compressed).unwrap();
        assert!(gz_info_2.cached);
        let plain_info_2 = second.files.iter().find(|f| !f.compressed).unwrap();
        assert!(plain_info_2.cached);

        let second_gz_arc = &second
            .chunks
            .iter()
            .find(|c| {
                c.entries.first().and_then(|e| e.user_agent.as_deref()) == Some("Googlebot/2.1")
            })
            .expect("gz chunk")
            .entries;
        let second_plain_arc = &second
            .chunks
            .iter()
            .find(|c| c.source_name == "access_log")
            .expect("plain chunk")
            .entries;
        assert!(Arc::ptr_eq(first_gz_arc, second_gz_arc));
        assert!(Arc::ptr_eq(first_plain_arc, second_plain_arc));
        assert_eq!(scanner.gz_cache.len() + scanner.plain_cache.len(), 2);

        // Overwriting plain access_log invalidates its head fingerprint and re-parses
        fs::write(
            &plain_path,
            format!("{}\n{}\n", SAMPLE_LINE_1, SAMPLE_LINE_2),
        )
        .unwrap();
        let updated = scanner.scan(dir.path(), "access");
        assert_eq!(updated.total_entries, 3);
        let plain_info_3 = updated.files.iter().find(|f| !f.compressed).unwrap();
        assert!(!plain_info_3.cached);
        assert_eq!(scanner.gz_cache.len() + scanner.plain_cache.len(), 2);

        // Appending a new line incrementally tails from last_offset without losing prior entries
        {
            let mut af = fs::OpenOptions::new()
                .append(true)
                .open(&plain_path)
                .unwrap();
            writeln!(af, "{}", SAMPLE_LINE_1).unwrap();
        }
        let tailed = scanner.scan(dir.path(), "access");
        assert_eq!(tailed.total_entries, 4);

        // Renaming access_log -> access_log-20261213 preserves the inode-keyed cache entry
        let rotated_plain = dir.path().join("access_log-20261213");
        fs::rename(&plain_path, &rotated_plain).unwrap();
        let after_rename = scanner.scan(dir.path(), "access");
        assert_eq!(after_rename.total_entries, 4);
        assert!(
            after_rename
                .files
                .iter()
                .find(|f| !f.compressed)
                .unwrap()
                .cached
        );

        // Removing the rotated .gz file evicts it from the cache on next scan
        fs::remove_file(&gz_path).unwrap();
        let fourth = scanner.scan(dir.path(), "access");
        assert_eq!(fourth.total_entries, 3);
        assert_eq!(scanner.gz_cache.len() + scanner.plain_cache.len(), 1);
    }

    #[test]
    fn skips_oversized_lines_and_flags_unsupported_archive_extensions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("access_log");
        let huge_line = "A".repeat(MAX_LINE_BYTES + 4096);
        fs::write(&log_path, format!("{}\n{}\n", huge_line, SAMPLE_LINE_1)).unwrap();

        let zst_path = dir.path().join("access_log-20261210.zst");
        fs::write(&zst_path, b"\x28\xb5\x2f\xfd\x00binary-zstd-frame").unwrap();

        let mut scanner = LogScanner::new();
        let out = scanner.scan(dir.path(), "access");
        assert_eq!(out.total_entries, 1);
        assert_eq!(out.files.len(), 2);

        let plain_info = out.files.iter().find(|f| f.name == "access_log").unwrap();
        assert_eq!(plain_info.parsed_lines, 1);
        assert_eq!(plain_info.skipped_lines, 1);

        let zst_info = out
            .files
            .iter()
            .find(|f| f.name == "access_log-20261210.zst")
            .unwrap();
        assert!(zst_info.compressed);
        assert!(
            zst_info
                .error
                .as_deref()
                .is_some_and(|e| e.contains("unsupported compressed archive"))
        );
    }

    #[test]
    fn tolerates_invalid_utf8_bytes_in_log_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("access_log");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] \"GET /bad");
        raw.extend_from_slice(&[0xFF, 0xFE]);
        raw.extend_from_slice(b" HTTP/1.1\" 400 128 \"-\" \"Mozilla/5.0\"\n");
        raw.extend_from_slice(SAMPLE_LINE_1.as_bytes());
        raw.push(b'\n');
        fs::write(&path, raw).unwrap();

        let mut scanner = LogScanner::new();
        let out = scanner.scan(dir.path(), "access");
        assert_eq!(out.total_entries, 2);
        assert!(out.errors.is_empty());
    }

    #[test]
    fn guards_against_symlink_directory_cycles() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join("access_log"),
            format!("{}\n", SAMPLE_LINE_1),
        )
        .unwrap();

        let sub = dir.path().join("nested");
        fs::create_dir(&sub).unwrap();
        symlink(dir.path(), sub.join("loop_back")).unwrap();

        let mut scanner = LogScanner::new();
        let out = scanner.scan(dir.path(), "access");
        assert_eq!(out.total_entries, 1);
        assert_eq!(out.files.len(), 1);
    }

    #[test]
    fn surfaces_error_for_missing_log_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does_not_exist");

        let mut scanner = LogScanner::new();
        let out = scanner.scan(&missing, "access");
        assert_eq!(out.total_entries, 0);
        assert!(!out.errors.is_empty());
        assert_eq!(out.files.len(), 1);
        assert!(out.files[0].error.is_some());
    }

    #[test]
    fn defers_half_written_balanced_quote_last_line_until_newline_flushes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plain_path = dir.path().join("access_log");

        // Line 1 is complete; Line 2 is cut right in the middle of the byte count ("10" of "1024")
        // where quotes ALREADY balance!
        let partial_balanced =
            r#"203.0.113.55 - - [13/Dec/2026:10:05:00 +0000] "GET /page HTTP/1.1" 200 10"#;
        fs::write(
            &plain_path,
            format!("{}\n{}", SAMPLE_LINE_1, partial_balanced),
        )
        .unwrap();

        let mut scanner = LogScanner::new();
        let first = scanner.scan(dir.path(), "access");
        assert_eq!(first.total_entries, 1);
        assert_eq!(first.files[0].skipped_lines, 0);

        // Writer flushes the rest of Line 2 + `\n`
        {
            let mut af = fs::OpenOptions::new()
                .append(true)
                .open(&plain_path)
                .unwrap();
            af.write_all(b"24 \"https://example.org/\" \"Mozilla/5.0 Firefox/132.0\"\n")
                .unwrap();
        }

        let second = scanner.scan(dir.path(), "access");
        assert_eq!(second.total_entries, 2);
        assert_eq!(second.files[0].skipped_lines, 0);
        let second_entry = &second.chunks[0].entries[1];
        assert_eq!(second_entry.ip.as_ref(), "203.0.113.55");
        assert_eq!(second_entry.bytes, 1024);
        assert_eq!(
            second_entry.referer.as_deref(),
            Some("https://example.org/")
        );
    }

    #[test]
    fn suppresses_gz_sibling_double_count_and_skips_partial_gz_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plain_path = dir.path().join("access_log");
        let gz_path = dir.path().join("access_log.gz");

        fs::write(&plain_path, format!("{}\n", SAMPLE_LINE_1)).unwrap();

        // Write a partial/truncated gzip file alongside the plain log (simulating mid-compression)
        let mut full_gz = Vec::new();
        {
            let mut enc = GzEncoder::new(&mut full_gz, Compression::default());
            writeln!(enc, "{}", SAMPLE_LINE_2).unwrap();
            enc.finish().unwrap();
        }
        let truncated_len = full_gz.len().saturating_sub(6).max(10);
        fs::write(&gz_path, &full_gz[..truncated_len]).unwrap();

        let mut scanner = LogScanner::new();
        let first = scanner.scan(dir.path(), "access");
        assert_eq!(first.total_entries, 1);
        assert!(
            first.errors.is_empty(),
            "unexpected errors: {:?}",
            first.errors
        );
        assert!(scanner.gz_cache.is_empty());

        // Even once the .gz finishes writing while the plain sibling still exists,
        // avoid double-counting both files in the same scan.
        fs::write(&gz_path, &full_gz).unwrap();
        let second = scanner.scan(dir.path(), "access");
        assert_eq!(second.total_entries, 1);
        assert!(second.errors.is_empty());

        // Once logrotate unlinks the plain sibling, the complete .gz entries are served.
        fs::remove_file(&plain_path).unwrap();
        let third = scanner.scan(dir.path(), "access");
        assert_eq!(third.total_entries, 1);
        assert_eq!(
            third.chunks[0].entries[0].user_agent.as_deref(),
            Some("Googlebot/2.1")
        );
    }

    #[test]
    fn consumes_unterminated_oversized_line_on_inactive_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("access_log-20261201");
        let huge_unterminated = "B".repeat(MAX_LINE_BYTES + 256);
        fs::write(&log_path, &huge_unterminated).unwrap();

        let mut file = File::open(&log_path).unwrap();
        let size = file.metadata().unwrap().len();
        let mut interner = StringInterner::default();
        let (cached, was_cached) =
            scan_plain_file(&mut file, size, false, None, &mut interner).expect("scan plain");

        assert!(!was_cached);
        assert_eq!(cached.skipped_lines, 1);
        assert_eq!(cached.last_offset, size);
    }

    #[test]
    fn compact_scan_drops_raw_noise_tails_incrementally_and_streams_ip_on_demand() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plain_path = dir.path().join("example.org-ssl_access_log");
        let gz_path = dir.path().join("example.org-ssl_access_log-20261212.gz");
        let sinkhole_gz_path = dir.path().join("blocked_ip_access_log-20261212.gz");

        let mut plain_body = String::new();
        plain_body.push_str(
            r#"example.org:443 203.0.113.10 - - [15/Dec/2026:12:00:00 +0000] "GET / HTTP/2.0" 200 4096 "-" "Mozilla/5.0 Firefox/132.0""#,
        );
        plain_body.push('\n');
        // Unreferred 404 probes folded immediately in compact scan
        for i in 0..20 {
            plain_body.push_str(&format!(
                r#"example.org:443 198.51.100.1 - - [15/Dec/2026:12:01:{:02} +0000] "GET /.env.{} HTTP/1.1" 404 196 "-" "curl/8.4.0""#,
                i, i
            ));
            plain_body.push('\n');
        }
        // Prefix-collision test: 198.51.100.10 must NOT be returned when streaming 198.51.100.1
        plain_body.push_str(
            r#"example.org:443 198.51.100.10 - - [15/Dec/2026:12:02:00 +0000] "GET /.git/config HTTP/1.1" 404 196 "-" "curl/8.4.0""#,
        );
        plain_body.push('\n');
        // Unterminated active trailing line that must stay excluded until `\n` flushes
        plain_body.push_str(
            r#"example.org:443 198.51.100.1 - - [15/Dec/2026:12:03:00 +0000] "GET /partial-line HTTP/1.1" 404 196 "-" "curl"#,
        );
        fs::write(&plain_path, &plain_body).unwrap();

        {
            let f = File::create(&gz_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::default());
            writeln!(
                enc,
                r#"example.org:443 203.0.113.10 - - [14/Dec/2026:10:00:00 +0000] "GET /docs.html HTTP/2.0" 200 1024 "-" "Mozilla/5.0 Firefox/132.0""#
            )
            .unwrap();
            writeln!(
                enc,
                r#"example.org:443 2001:db8::1 - - [14/Dec/2026:10:01:00 +0000] "GET /wp-login.php HTTP/1.1" 404 196 "-" "Mozilla/5.0""#
            )
            .unwrap();
            enc.finish().unwrap();
        }
        {
            let f = File::create(&sinkhole_gz_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::default());
            for i in 0..15 {
                writeln!(
                    enc,
                    r#"198.51.100.1 - - [14/Dec/2026:09:00:{:02} +0000] "GET / HTTP/1.1" 403 196 "-" "Mozilla/5.0""#,
                    i
                )
                .unwrap();
            }
            enc.finish().unwrap();
        }

        let mut scanner = LogScanner::new();
        let first = scanner.scan_compact(dir.path(), "access", None);
        assert_eq!(first.total_entries, 39);
        assert_eq!(first.retained_entries, 2); // only the two 200 OK human hits stay as raw LogEntry
        assert_eq!(first.stream_files.len(), 3);

        // Verify byte-level prefilter handles IPv4, IPv6, and rejects prefix collisions
        assert!(raw_line_may_match_ip(
            br#"example.org:443 198.51.100.1 - - [x] "GET /" 200 1"#,
            b"198.51.100.1"
        ));
        assert!(!raw_line_may_match_ip(
            br#"example.org:443 198.51.100.10 - - [x] "GET /" 200 1"#,
            b"198.51.100.1"
        ));
        assert!(raw_line_may_match_ip(
            br#"2001:db8::1 - - [x] "GET /" 404 1"#,
            b"2001:db8::1"
        ));

        // On-demand single-IP streaming recovers all 35 (20 plain + 15 sinkhole) complete hits,
        // skipping the unterminated trailing line and 198.51.100.10
        let mut streamed_ip1 = Vec::new();
        for slice in &first.stream_files {
            streamed_ip1.extend(stream_slice_entries_for_ip(slice, "198.51.100.1").unwrap());
        }
        assert_eq!(streamed_ip1.len(), 35);
        assert!(
            streamed_ip1
                .iter()
                .all(|e| e.ip.as_ref() == "198.51.100.1" && e.path.as_ref() != "/partial-line")
        );

        let mut streamed_ipv6 = Vec::new();
        for slice in &first.stream_files {
            streamed_ipv6.extend(stream_slice_entries_for_ip(slice, "2001:db8::1").unwrap());
        }
        assert_eq!(streamed_ipv6.len(), 1);
        assert_eq!(streamed_ipv6[0].path.as_ref(), "/wp-login.php");

        // Second scan hits both compact plain and .gz caches cleanly
        let second = scanner.scan_compact(dir.path(), "access", None);
        assert!(second.files.iter().all(|f| f.cached));
        assert_eq!(second.total_entries, 39);
        assert_eq!(second.retained_entries, 2);

        // Finishing the trailing line + adding a clean hit incrementally tails the plain file
        {
            let mut af = fs::OpenOptions::new()
                .append(true)
                .open(&plain_path)
                .unwrap();
            writeln!(af, "/1.0\"").unwrap();
            writeln!(
                af,
                r#"example.org:443 203.0.113.11 - - [15/Dec/2026:12:04:00 +0000] "GET / HTTP/2.0" 200 4096 "-" "Mozilla/5.0 Firefox/132.0""#
            )
            .unwrap();
        }
        let third = scanner.scan_compact(dir.path(), "access", None);
        assert_eq!(third.total_entries, 41);
        assert_eq!(third.retained_entries, 3);
    }
}
