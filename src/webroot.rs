use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::httpd::{HttpdConfig, RoutingRuleKind, RuleResolution};
use crate::scanner::{DirId, FileId, dir_identity, file_identity};

const MAX_WEBROOT_DEPTH: usize = 24;
const MAX_TEXT_INSPECT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SHA256_FILE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HashCacheKey {
    file_id: FileId,
    size_bytes: u64,
    modified: Option<SystemTime>,
}

/// Metadata for a public file discovered inside `DocumentRoot`.
#[derive(Debug, Clone, Serialize)]
pub struct DiskAsset {
    pub web_path: String,
    pub size_bytes: u64,
    pub is_html: bool,
    pub is_download: bool,
    pub referenced_in_source: bool,
}

/// A broken relative or same-site reference found inside an HTML or CSS file on disk.
#[derive(Debug, Clone, Serialize)]
pub struct BrokenSourceLink {
    pub source_file: String,
    pub line: usize,
    pub kind: &'static str,
    pub target_path: String,
    pub suggestion: Option<String>,
}

/// Sensitive or dotfile artifact present inside `DocumentRoot`.
#[derive(Debug, Clone, Serialize)]
pub struct ExposedArtifact {
    pub web_path: String,
    pub is_dir: bool,
    pub protected_by_httpd: bool,
    pub severity: &'static str,
    pub note: String,
}

/// Sitemap vs. on-disk HTML page audit summary.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SitemapAudit {
    pub sitemap_files: Vec<String>,
    pub total_urls: usize,
    pub missing_on_disk: Vec<String>,
    pub unlisted_html_pages: Vec<String>,
}

/// RFC 9116 `/.well-known/security.txt` status.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityTxtInfo {
    pub path: String,
    pub has_contact: bool,
    pub expires: Option<String>,
    pub expires_in_days: Option<i64>,
    /// "ok", "expiring_soon", "expired", or "invalid"
    pub status: &'static str,
}

/// A downloadable archive on disk or entry listed in `SHA256SUMS.txt`.
#[derive(Debug, Clone, Serialize)]
pub struct DownloadDiskArtifact {
    pub web_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    /// "verified", "mismatch", "missing_on_disk", or "unlisted"
    pub sha256_status: &'static str,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
}

/// A `/releases/download/<tag>/<asset>` link discovered inside an HTML file in `DocumentRoot`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct DiscoveredGitHubAssetLink {
    pub tag: String,
    pub asset_name: String,
    pub source_page: String,
}

/// A GitHub repository with `/releases...` links discovered inside `DocumentRoot` HTML pages.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct DiscoveredGitHubRepo {
    pub repo: String,
    pub linked_tags: Vec<String>,
    pub linked_assets: Vec<DiscoveredGitHubAssetLink>,
    pub source_pages: Vec<String>,
}

/// Full ground-truth audit of the website `DocumentRoot`.
#[derive(Debug, Clone, Default)]
pub struct WebRootAudit {
    pub web_root: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub html_pages: usize,
    pub checked_references: usize,
    pub assets: HashMap<String, DiskAsset>,
    pub dir_index_map: HashMap<String, String>,
    pub lower_to_exact: HashMap<String, String>,
    pub basename_to_paths: HashMap<String, Vec<String>>,
    pub broken_source_links: Vec<BrokenSourceLink>,
    pub script_referenced_paths: HashSet<String>,
    pub script_path_prefixes: Vec<String>,
    pub exposed_artifacts: Vec<ExposedArtifact>,
    pub sitemap: SitemapAudit,
    pub security_txt: Option<SecurityTxtInfo>,
    pub downloads: Vec<DownloadDiskArtifact>,
    pub github_repos: Vec<DiscoveredGitHubRepo>,
}

impl WebRootAudit {
    /// Checks whether `url_path` resolves directly to a file or directory index on disk.
    pub fn exists_on_disk(&self, url_path: &str) -> bool {
        if self.assets.contains_key(url_path) || self.dir_index_map.contains_key(url_path) {
            return true;
        }
        if url_path.len() > 1 {
            let with_slash = format!("{}/", url_path.trim_end_matches('/'));
            if self.dir_index_map.contains_key(&with_slash) {
                return true;
            }
        }
        false
    }

    /// Suggests a case-mismatch fix or relocated asset path on disk for a 404 `url_path`.
    pub fn suggest_for_missing(&self, url_path: &str) -> Option<String> {
        let lower = url_path.to_ascii_lowercase();
        if let Some(exact) = self.lower_to_exact.get(&lower)
            && exact != url_path
        {
            return Some(format!("Case mismatch: {} exists on disk", exact));
        }

        let base = url_path
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !base.is_empty()
            && base != "index.html"
            && let Some(candidates) = self.basename_to_paths.get(&base)
            && let Some(first) = candidates.first()
            && first != url_path
        {
            return Some(format!("Found at {}", first));
        }
        None
    }

    /// Returns `true` when `url_path` is referenced by a broken HTML/CSS link/asset attribute,
    /// matches a case-variant file on disk, or appears in a `<form action>` / inline `<script>` /
    /// `.js` / `.mjs` string or template literal in `DocumentRoot`.
    pub fn source_references_missing_path(&self, url_path: &str) -> bool {
        if self
            .broken_source_links
            .iter()
            .any(|b| b.target_path == url_path)
        {
            return true;
        }
        if self.script_referenced_paths.contains(url_path) {
            return true;
        }
        if self
            .script_path_prefixes
            .iter()
            .any(|prefix| url_path.starts_with(prefix.as_str()))
        {
            return true;
        }
        let lower = url_path.to_ascii_lowercase();
        self.lower_to_exact.contains_key(&lower)
    }
}

/// Stateful `DocumentRoot` scanner that caches SHA-256 digests of large download archives
/// across periodic refreshes unless file size or modification timestamp changes.
#[derive(Default)]
pub struct WebRootScanner {
    sha256_cache: HashMap<HashCacheKey, String>,
}

struct PendingRootScan {
    key: String,
    raw_files: Vec<(PathBuf, String, u64, Option<SystemTime>, FileId)>,
    serving_vhosts: Vec<String>,
    audit: WebRootAudit,
}

impl WebRootScanner {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn scan(&mut self, web_root: &Path, httpd: Option<&HttpdConfig>) -> Option<WebRootAudit> {
        let (primary, _) = self.scan_roots(Some(web_root), httpd, false);
        primary
    }

    #[cfg(test)]
    pub fn scan_all_roots(
        &mut self,
        primary_root: Option<&Path>,
        httpd: Option<&HttpdConfig>,
    ) -> (Option<WebRootAudit>, HashMap<String, WebRootAudit>) {
        self.scan_roots(primary_root, httpd, true)
    }

    /// Scans `primary_root` while optionally discovering additional `DocumentRoot` directories
    /// from `httpd` (disabled when an explicit `--web-root` override is active).
    pub fn scan_roots(
        &mut self,
        primary_root: Option<&Path>,
        httpd: Option<&HttpdConfig>,
        include_httpd_roots: bool,
    ) -> (Option<WebRootAudit>, HashMap<String, WebRootAudit>) {
        let mut live_hash_keys = HashSet::new();
        let mut ordered_roots: Vec<(String, PathBuf, bool)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();

        if let Some(pr) = primary_root {
            let key = normalize_docroot_key(&pr.to_string_lossy());
            seen_keys.insert(key.clone());
            ordered_roots.push((key, pr.to_path_buf(), true));
        }
        if include_httpd_roots && let Some(h) = httpd {
            for dr_path in h.configured_document_roots() {
                let key = normalize_docroot_key(&dr_path.to_string_lossy());
                if seen_keys.insert(key.clone()) {
                    ordered_roots.push((key, dr_path, false));
                }
            }
        }

        // Phase 1: Walk disk inventories for all configured DocumentRoots so cross-vhost links
        // and redirects can validate against the destination vhost's actual DocumentRoot.
        let mut pending: Vec<(bool, PendingRootScan)> = Vec::new();
        for (key, root_path, is_primary) in ordered_roots {
            if let Some(p) = build_root_inventory(&root_path, key, httpd) {
                pending.push((is_primary, p));
            }
        }

        let inventory_snapshot: HashMap<String, WebRootAudit> = pending
            .iter()
            .map(|(_, p)| (p.key.clone(), p.audit.clone()))
            .collect();

        // Phase 2: Audit HTML/CSS references, sitemaps, security.txt, and SHA256SUMS per root.
        let mut primary_out: Option<WebRootAudit> = None;
        let mut extra_out: HashMap<String, WebRootAudit> = HashMap::new();

        for (is_primary, p) in pending {
            let key = p.key.clone();
            let finalized =
                self.finalize_root_audit(p, httpd, &inventory_snapshot, &mut live_hash_keys);
            if is_primary {
                primary_out = Some(finalized);
            } else {
                extra_out.insert(key, finalized);
            }
        }

        self.sha256_cache.retain(|k, _| live_hash_keys.contains(k));
        (primary_out, extra_out)
    }

    fn finalize_root_audit(
        &mut self,
        mut pending: PendingRootScan,
        httpd: Option<&HttpdConfig>,
        all_inventories: &HashMap<String, WebRootAudit>,
        live_hash_keys: &mut HashSet<HashCacheKey>,
    ) -> WebRootAudit {
        let own_hosts: HashSet<String> = httpd.map(|h| h.all_site_hosts()).unwrap_or_default();
        let current_key = pending.key;
        let raw_files = pending.raw_files;
        let serving_vhosts = pending.serving_vhosts;
        let audit = &mut pending.audit;

        let mut referenced_paths: HashSet<String> = HashSet::new();
        // Mark root index files and httpd `[PT]` internal targets as referenced entrypoints
        for target in audit.dir_index_map.values() {
            referenced_paths.insert(target.clone());
        }
        if let Some(h) = httpd {
            for rule in &h.rules {
                if rule.kind == RoutingRuleKind::Passthrough && rule.target.starts_with('/') {
                    let clean_t = rule.target.split(['?', '#']).next().unwrap_or(&rule.target);
                    referenced_paths.insert(clean_t.to_string());
                }
            }
        }

        let mut sitemap_covered_html: HashSet<String> = HashSet::new();
        let mut checksum_entries: HashMap<String, String> = HashMap::new();
        let mut broken_links: Vec<BrokenSourceLink> = Vec::new();
        let mut script_prefixes_set: HashSet<String> = HashSet::new();
        let mut gh_builder: HashMap<String, GitHubRepoAccumulator> = HashMap::new();

        for (disk_path, web_path, size_bytes, _, _) in &raw_files {
            let lower = web_path.to_ascii_lowercase();

            if has_html_ext(web_path)
                && *size_bytes <= MAX_TEXT_INSPECT_BYTES
                && let Some(text) = read_text_lossy(disk_path)
            {
                let (refs, form_targets, script_blocks, gh_hrefs) =
                    extract_html_references_and_scripts(&text, web_path, &own_hosts, httpd);
                for gh_ref in gh_hrefs {
                    let acc = gh_builder.entry(gh_ref.repo).or_default();
                    if gh_ref.has_releases_path {
                        acc.has_release_link = true;
                        acc.release_pages.insert(web_path.clone());
                    } else {
                        acc.repo_pages.insert(web_path.clone());
                    }
                    if let Some(tag) = gh_ref.tag {
                        acc.tags.insert(tag.clone());
                        if let Some(asset_name) = gh_ref.asset_name {
                            acc.assets.insert(DiscoveredGitHubAssetLink {
                                tag,
                                asset_name,
                                source_page: web_path.clone(),
                            });
                        }
                    }
                }
                for ft in form_targets {
                    audit.script_referenced_paths.insert(ft);
                }
                let html_base = parent_web_dir(web_path);
                for script_body in script_blocks {
                    collect_js_references(
                        &script_body,
                        &html_base,
                        &own_hosts,
                        httpd,
                        &mut audit.script_referenced_paths,
                        &mut script_prefixes_set,
                    );
                }
                for (line, attr, explicit_host, target) in refs {
                    audit.checked_references += 1;
                    record_and_verify_reference(
                        web_path,
                        line,
                        attr,
                        explicit_host.as_deref(),
                        &target,
                        &current_key,
                        &serving_vhosts,
                        &own_hosts,
                        httpd,
                        all_inventories,
                        &mut referenced_paths,
                        audit,
                        &mut broken_links,
                    );
                }
            } else if Path::new(web_path)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("css"))
                && *size_bytes <= MAX_TEXT_INSPECT_BYTES
                && let Some(text) = read_text_lossy(disk_path)
            {
                let refs = extract_css_references(&text, web_path, &own_hosts, httpd);
                for (line, attr_kind, explicit_host, target) in refs {
                    audit.checked_references += 1;
                    record_and_verify_reference(
                        web_path,
                        line,
                        attr_kind,
                        explicit_host.as_deref(),
                        &target,
                        &current_key,
                        &serving_vhosts,
                        &own_hosts,
                        httpd,
                        all_inventories,
                        &mut referenced_paths,
                        audit,
                        &mut broken_links,
                    );
                }
            } else if Path::new(web_path)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("js") || e.eq_ignore_ascii_case("mjs"))
                && *size_bytes <= MAX_TEXT_INSPECT_BYTES
                && let Some(text) = read_text_lossy(disk_path)
            {
                let js_base = parent_web_dir(web_path);
                collect_js_references(
                    &text,
                    &js_base,
                    &own_hosts,
                    httpd,
                    &mut audit.script_referenced_paths,
                    &mut script_prefixes_set,
                );
            }

            let file_name_lower = lower.rsplit('/').next().unwrap_or("");
            if file_name_lower.starts_with("sitemap")
                && Path::new(file_name_lower)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
                && *size_bytes <= MAX_TEXT_INSPECT_BYTES
                && let Some(xml) = read_text_lossy(disk_path)
            {
                referenced_paths.insert(web_path.clone());
                audit.sitemap.sitemap_files.push(web_path.clone());
                for (vhost_opt, loc_path) in extract_sitemap_locs(&xml) {
                    audit.sitemap.total_urls += 1;
                    let Some((target_audit, is_same_root)) = lookup_audit_for_vhost(
                        vhost_opt.as_deref(),
                        &current_key,
                        audit,
                        httpd,
                        all_inventories,
                    ) else {
                        continue;
                    };
                    if let Some(resolved_disk) = resolve_web_path_to_disk_scoped(
                        &loc_path,
                        vhost_opt.as_deref(),
                        &serving_vhosts,
                        target_audit,
                        httpd,
                    ) {
                        if is_same_root && resolved_disk.starts_with('/') {
                            referenced_paths.insert(resolved_disk.clone());
                            sitemap_covered_html.insert(resolved_disk);
                        }
                    } else {
                        audit.sitemap.missing_on_disk.push(loc_path);
                    }
                }
            }

            if (web_path == "/.well-known/security.txt"
                || (web_path == "/security.txt" && audit.security_txt.is_none()))
                && *size_bytes <= 64 * 1024
                && let Some(txt) = read_text_lossy(disk_path)
            {
                referenced_paths.insert(web_path.clone());
                audit.security_txt = Some(parse_security_txt(web_path, &txt));
            }

            if matches!(
                file_name_lower,
                "sha256sums.txt" | "sha256sums" | "sha256sum.txt"
            ) && *size_bytes <= 1024 * 1024
                && let Some(txt) = read_text_lossy(disk_path)
            {
                referenced_paths.insert(web_path.clone());
                let parent_web = parent_web_dir(web_path);
                for (hash, rel_file) in parse_sha256sums(&txt) {
                    let full_web = resolve_relative_web_path(&parent_web, &rel_file);
                    checksum_entries.insert(full_web, hash);
                }
            }
        }
        audit.broken_source_links = broken_links;
        let mut sorted_prefixes: Vec<String> = script_prefixes_set.into_iter().collect();
        sorted_prefixes.sort();
        audit.script_path_prefixes = sorted_prefixes;

        let mut discovered_gh: Vec<DiscoveredGitHubRepo> = gh_builder
            .into_iter()
            .filter_map(|(repo, acc)| {
                if !acc.has_release_link {
                    return None;
                }
                let mut linked_tags: Vec<String> = acc.tags.into_iter().collect();
                linked_tags.sort();
                let mut linked_assets: Vec<DiscoveredGitHubAssetLink> =
                    acc.assets.into_iter().collect();
                linked_assets.sort();
                let mut pages_set = acc.release_pages;
                pages_set.extend(acc.repo_pages);
                let mut source_pages: Vec<String> = pages_set.into_iter().collect();
                source_pages.sort();
                Some(DiscoveredGitHubRepo {
                    repo,
                    linked_tags,
                    linked_assets,
                    source_pages,
                })
            })
            .collect();
        discovered_gh.sort_by(|a, b| a.repo.cmp(&b.repo));
        audit.github_repos = discovered_gh;

        // Standard root discovery metadata files are always implicit entrypoints
        for meta in [
            "/robots.txt",
            "/favicon.ico",
            "/llms.txt",
            "/llms-full.txt",
            "/site.webmanifest",
            "/manifest.json",
            "/ads.txt",
            "/app-ads.txt",
            "/browserconfig.xml",
        ] {
            if audit.assets.contains_key(meta) {
                referenced_paths.insert(meta.to_string());
            }
        }
        for path in audit.assets.keys() {
            let lower = path.to_ascii_lowercase();
            if !lower[1..].contains('/')
                && ((lower.starts_with("/favicon") && lower.ends_with(".ico"))
                    || (lower.starts_with("/llms-") && lower.ends_with(".txt")))
            {
                referenced_paths.insert(path.clone());
            }
        }

        for (path, asset) in &mut audit.assets {
            if referenced_paths.contains(path) {
                asset.referenced_in_source = true;
            }
        }

        // Check for HTML pages on disk not listed in any sitemap
        let mut unlisted: Vec<String> = audit
            .assets
            .values()
            .filter(|a| {
                a.is_html
                    && !sitemap_covered_html.contains(&a.web_path)
                    && !a.web_path.contains("404")
                    && !a.web_path.contains("error")
            })
            .map(|a| a.web_path.clone())
            .collect();
        unlisted.sort();
        if !audit.sitemap.sitemap_files.is_empty() {
            audit.sitemap.unlisted_html_pages = unlisted;
        }

        // Verify download archives & SHA256SUMS.txt entries (capped at MAX_SHA256_FILE_BYTES)
        let file_lookup: HashMap<&str, &(PathBuf, String, u64, Option<SystemTime>, FileId)> =
            raw_files.iter().map(|t| (t.1.as_str(), t)).collect();

        let mut all_download_paths: Vec<String> = audit
            .assets
            .values()
            .filter(|a| a.is_download)
            .map(|a| a.web_path.clone())
            .collect();
        for manifest_path in checksum_entries.keys() {
            if !all_download_paths.contains(manifest_path) {
                all_download_paths.push(manifest_path.clone());
            }
        }
        all_download_paths.sort();

        for dl_web_path in all_download_paths {
            let expected = checksum_entries.get(&dl_web_path).cloned();
            let file_name = dl_web_path
                .rsplit('/')
                .next()
                .unwrap_or(&dl_web_path)
                .to_string();

            if let Some(&&(ref disk_path, _, size_bytes, modified, ref file_id)) =
                file_lookup.get(dl_web_path.as_str())
            {
                let too_large = size_bytes > MAX_SHA256_FILE_BYTES;
                let actual = if !too_large {
                    let key = HashCacheKey {
                        file_id: *file_id,
                        size_bytes,
                        modified,
                    };
                    live_hash_keys.insert(key.clone());
                    if let Some(cached) = self.sha256_cache.get(&key) {
                        Some(cached.clone())
                    } else if let Ok(digest) = sha256_file(disk_path) {
                        self.sha256_cache.insert(key, digest.clone());
                        Some(digest)
                    } else {
                        None
                    }
                } else {
                    None
                };

                let sha256_status = match (&expected, &actual) {
                    (Some(exp), Some(act)) if exp.eq_ignore_ascii_case(act) => "verified",
                    (Some(_), Some(_)) => "mismatch",
                    (Some(_), None) if too_large => "skipped_large",
                    (Some(_), None) => "error",
                    (None, _) => "unlisted",
                };

                audit.downloads.push(DownloadDiskArtifact {
                    web_path: dl_web_path,
                    file_name,
                    size_bytes,
                    sha256_status,
                    expected_sha256: expected,
                    actual_sha256: actual,
                });
            } else {
                audit.downloads.push(DownloadDiskArtifact {
                    web_path: dl_web_path,
                    file_name,
                    size_bytes: 0,
                    sha256_status: "missing_on_disk",
                    expected_sha256: expected,
                    actual_sha256: None,
                });
            }
        }

        pending.audit
    }
}

fn build_root_inventory(
    web_root: &Path,
    key: String,
    httpd: Option<&HttpdConfig>,
) -> Option<PendingRootScan> {
    if !web_root.is_dir() {
        return None;
    }

    let (dotfiles_blocked, htfiles_blocked) = httpd
        .map(|h| h.protection_for_document_root(web_root))
        .unwrap_or((false, false));
    let dir_indexes: Vec<String> = httpd
        .map(|h| h.directory_indexes.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["index.html".to_string()]);
    let serving_vhosts = httpd
        .map(|h| h.vhosts_for_document_root(web_root))
        .unwrap_or_default();

    let mut audit = WebRootAudit {
        web_root: web_root.to_string_lossy().into_owned(),
        ..WebRootAudit::default()
    };

    let canon_root = fs::canonicalize(web_root).unwrap_or_else(|_| web_root.to_path_buf());
    let mut raw_files: Vec<(PathBuf, String, u64, Option<SystemTime>, FileId)> = Vec::new();
    let mut ancestor_dirs: HashSet<DirId> = HashSet::new();
    walk_webroot(
        web_root,
        &canon_root,
        web_root,
        0,
        dotfiles_blocked,
        htfiles_blocked,
        &mut ancestor_dirs,
        &mut raw_files,
        &mut audit.exposed_artifacts,
    );
    raw_files.sort_by(|a, b| a.1.cmp(&b.1));

    for (_, web_path, size_bytes, _, _) in &raw_files {
        audit.total_files += 1;
        audit.total_bytes += size_bytes;

        let lower = web_path.to_ascii_lowercase();
        let is_html = has_html_ext(web_path);
        if is_html {
            audit.html_pages += 1;
        }
        let is_download = is_download_archive_path(&lower);

        audit
            .lower_to_exact
            .entry(lower.clone())
            .or_insert_with(|| web_path.clone());
        if let Some(base) = lower.rsplit('/').next()
            && !base.is_empty()
        {
            audit
                .basename_to_paths
                .entry(base.to_string())
                .or_default()
                .push(web_path.clone());
        }

        // DirectoryIndex mapping (case-exact on POSIX filesystems)
        for idx_name in &dir_indexes {
            let suffix = format!("/{}", idx_name);
            let is_root_idx = web_path == &suffix;
            let is_sub_idx = !is_root_idx && web_path.ends_with(&suffix);

            if is_root_idx {
                audit
                    .dir_index_map
                    .entry("/".to_string())
                    .or_insert_with(|| web_path.clone());
            } else if is_sub_idx {
                let dir_with_slash = &web_path[..web_path.len() - idx_name.len()];
                audit
                    .dir_index_map
                    .entry(dir_with_slash.to_string())
                    .or_insert_with(|| web_path.clone());
                let without_slash = dir_with_slash.trim_end_matches('/');
                if !without_slash.is_empty() {
                    audit
                        .dir_index_map
                        .entry(without_slash.to_string())
                        .or_insert_with(|| web_path.clone());
                }
            }
        }

        audit.assets.insert(
            web_path.clone(),
            DiskAsset {
                web_path: web_path.clone(),
                size_bytes: *size_bytes,
                is_html,
                is_download,
                referenced_in_source: false,
            },
        );
    }

    Some(PendingRootScan {
        key,
        raw_files,
        serving_vhosts,
        audit,
    })
}

pub(crate) fn normalize_docroot_key(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    if let Ok(canon) = fs::canonicalize(trimmed) {
        let s = canon.to_string_lossy().trim_end_matches('/').to_string();
        if s.is_empty() { "/".to_string() } else { s }
    } else {
        trimmed.to_string()
    }
}

fn read_text_lossy(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let cow = String::from_utf8_lossy(&bytes);
    let stripped = cow.strip_prefix('\u{feff}').unwrap_or(&cow);
    Some(stripped.to_string())
}

fn has_html_ext(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"))
}

#[allow(clippy::too_many_arguments)]
fn walk_webroot(
    root: &Path,
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    dotfiles_blocked: bool,
    htfiles_blocked: bool,
    ancestor_dirs: &mut HashSet<DirId>,
    out_files: &mut Vec<(PathBuf, String, u64, Option<SystemTime>, FileId)>,
    exposed: &mut Vec<ExposedArtifact>,
) {
    if depth > MAX_WEBROOT_DEPTH {
        return;
    }
    let Ok(dir_meta) = fs::metadata(dir) else {
        return;
    };
    let dir_id = dir_identity(&dir_meta);
    if !ancestor_dirs.insert(dir_id) {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        ancestor_dirs.remove(&dir_id);
        return;
    };

    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
        let web_path = format!("/{}", rel);
        let name = entry.file_name().to_string_lossy().into_owned();
        let name_lower = name.to_ascii_lowercase();

        // Enforce DocumentRoot symlink sandbox boundary: follow internal symlinks (`Options +FollowSymLinks`),
        // but flag and skip symlinks whose target escapes outside `canon_root`.
        let is_link = fs::symlink_metadata(&path).is_ok_and(|sm| sm.file_type().is_symlink());
        if is_link {
            let Ok(canon_target) = fs::canonicalize(&path) else {
                // Broken symlink
                continue;
            };
            if !canon_target.starts_with(canon_root) {
                exposed.push(ExposedArtifact {
                    web_path,
                    is_dir: canon_target.is_dir(),
                    protected_by_httpd: false,
                    severity: "warn",
                    note: "Symlink points outside DocumentRoot".to_string(),
                });
                continue;
            }
        }

        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };

        // Check hidden dotfiles/directories (excluding RFC 8615 `.well-known`)
        if name.starts_with('.') && !name_lower.eq(".well-known") {
            let is_htfile = name_lower.starts_with(".ht");
            let protected = if is_htfile {
                htfiles_blocked
            } else {
                dotfiles_blocked
            };
            let severity = if protected { "info" } else { "err" };
            let note = if protected {
                "Present in DocumentRoot; blocked by httpd deny rule".to_string()
            } else {
                "Exposed in DocumentRoot without httpd dotfile deny rule!".to_string()
            };
            exposed.push(ExposedArtifact {
                web_path,
                is_dir: meta.is_dir(),
                protected_by_httpd: protected,
                severity,
                note,
            });
            // Do not index `.git/` internals or hidden directories as public web assets
            continue;
        }

        if meta.is_dir() {
            walk_webroot(
                root,
                canon_root,
                &path,
                depth + 1,
                dotfiles_blocked,
                htfiles_blocked,
                ancestor_dirs,
                out_files,
                exposed,
            );
            continue;
        }
        if !meta.is_file() {
            continue;
        }

        // Flag backup / swap / SQL dump artifacts left in DocumentRoot
        if is_sensitive_backup_filename(&name_lower) {
            exposed.push(ExposedArtifact {
                web_path: web_path.clone(),
                is_dir: false,
                protected_by_httpd: false,
                severity: "warn",
                note: "Backup, swap, or database dump file inside public DocumentRoot".to_string(),
            });
        }

        let fid = file_identity(&meta);
        out_files.push((path, web_path, meta.len(), meta.modified().ok(), fid));
    }

    ancestor_dirs.remove(&dir_id);
}

fn is_sensitive_backup_filename(name_lower: &str) -> bool {
    [
        ".bak", ".old", ".orig", ".swp", ".swo", ".save", ".sql", ".sql.gz", ".pem", ".key",
    ]
    .iter()
    .any(|ext| name_lower.ends_with(ext))
}

fn is_download_archive_path(lower_web_path: &str) -> bool {
    [
        ".tar.gz",
        ".tgz",
        ".tar.xz",
        ".tar.zst",
        ".zip",
        ".deb",
        ".rpm",
        ".msi",
        ".exe",
        ".dmg",
        ".appimage",
        ".apk",
    ]
    .iter()
    .any(|ext| lower_web_path.ends_with(ext))
}

fn lookup_audit_for_vhost<'a>(
    vhost: Option<&str>,
    current_key: &str,
    current_audit: &'a WebRootAudit,
    httpd: Option<&HttpdConfig>,
    all_inventories: &'a HashMap<String, WebRootAudit>,
) -> Option<(&'a WebRootAudit, bool)> {
    if let Some(vh) = vhost
        && let Some(h) = httpd
        && let Some(dr) = h.document_root_for_vhost(Some(vh))
    {
        let key = normalize_docroot_key(dr);
        if key == current_key {
            return Some((current_audit, true));
        }
        if let Some(target_audit) = all_inventories.get(&key) {
            return Some((target_audit, false));
        }
        // If `httpd` only configures a single shared DocumentRoot and none of its vhosts
        // matched the scanned `web_root` path (typical when `--web-root` overrides the
        // global DocumentRoot), validate cross-vhost links against `current_audit`.
        let is_single_root_override = h.configured_document_roots().len() <= 1
            && h.vhosts_for_document_root(Path::new(&current_audit.web_root))
                .is_empty();
        return if is_single_root_override {
            Some((current_audit, true))
        } else {
            None
        };
    }
    Some((current_audit, true))
}

fn resolve_rule_for_audit_context(
    httpd: &HttpdConfig,
    explicit_vhost: Option<&str>,
    serving_vhosts: &[String],
    url_path: &str,
) -> Option<RuleResolution> {
    if let Some(vh) = explicit_vhost {
        return httpd.resolve_url_rule(Some(vh), url_path);
    }
    if !serving_vhosts.is_empty() {
        for svh in serving_vhosts {
            if let Some(res) = httpd.resolve_url_rule(Some(svh), url_path) {
                return Some(res);
            }
        }
        return None;
    }
    httpd.resolve_url_rule(None, url_path)
}

#[allow(clippy::too_many_arguments)]
fn record_and_verify_reference(
    source_file: &str,
    line: usize,
    kind: &'static str,
    explicit_host: Option<&str>,
    target_path: &str,
    current_key: &str,
    serving_vhosts: &[String],
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
    all_inventories: &HashMap<String, WebRootAudit>,
    referenced_paths: &mut HashSet<String>,
    audit: &WebRootAudit,
    broken: &mut Vec<BrokenSourceLink>,
) {
    if verify_reference_chain(
        explicit_host,
        target_path,
        0,
        current_key,
        serving_vhosts,
        own_hosts,
        httpd,
        all_inventories,
        referenced_paths,
        audit,
    ) {
        return;
    }

    let suggestion =
        lookup_audit_for_vhost(explicit_host, current_key, audit, httpd, all_inventories)
            .and_then(|(dest_audit, _)| dest_audit.suggest_for_missing(target_path));
    broken.push(BrokenSourceLink {
        source_file: source_file.to_string(),
        line,
        kind,
        target_path: target_path.to_string(),
        suggestion,
    });
}

#[allow(clippy::too_many_arguments)]
fn verify_reference_chain(
    vhost: Option<&str>,
    target_path: &str,
    depth: usize,
    current_key: &str,
    serving_vhosts: &[String],
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
    all_inventories: &HashMap<String, WebRootAudit>,
    referenced_paths: &mut HashSet<String>,
    current_audit: &WebRootAudit,
) -> bool {
    if depth > 4 {
        return false;
    }
    let Some((active_audit, is_same_root)) =
        lookup_audit_for_vhost(vhost, current_key, current_audit, httpd, all_inventories)
    else {
        // Cross-vhost target points to a distinct DocumentRoot not in `all_inventories`
        return true;
    };
    if let Some(disk_file) =
        resolve_web_path_to_disk_scoped(target_path, vhost, serving_vhosts, active_audit, httpd)
    {
        if is_same_root && disk_file.starts_with('/') {
            referenced_paths.insert(disk_file);
        }
        return true;
    }
    let Some(h) = httpd else {
        return false;
    };
    let Some(RuleResolution::Redirect { target, .. }) =
        resolve_rule_for_audit_context(h, vhost, serving_vhosts, target_path)
    else {
        return false;
    };

    // Follow redirects carefully:
    // - If the redirect points to an external third-party domain (and NOT an unexpanded Apache
    //   `%{HTTP_HOST}` variable), accept it as valid.
    // - If it points to a relative path, `%{HTTP_HOST}`, or one of our own configured site hosts,
    //   verify that the redirect destination itself resolves on disk across the destination vhost's DocumentRoot.
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        let after_scheme = if lower.starts_with("https://") {
            &trimmed[8..]
        } else {
            &trimmed[7..]
        };
        let (host_port, rest_path) = match after_scheme.find(['/', '?', '#']) {
            Some(idx) if after_scheme.as_bytes()[idx] == b'/' => {
                (&after_scheme[..idx], &after_scheme[idx..])
            }
            Some(idx) => (&after_scheme[..idx], "/"),
            None => (after_scheme, "/"),
        };

        // Guard against `https://%{HTTP_HOST}/...` or `https://%{SERVER_NAME}/...` being treated
        // as an external third-party domain!
        if host_port.contains("%{") {
            if rest_path.contains("%{") {
                return false;
            }
            let clean_path = percent_decode_path(rest_path.split(['?', '#']).next().unwrap_or("/"));
            let next_path = resolve_relative_web_path("/", &clean_path);
            if next_path == target_path {
                return false;
            }
            return verify_reference_chain(
                vhost,
                &next_path,
                depth + 1,
                current_key,
                serving_vhosts,
                own_hosts,
                httpd,
                all_inventories,
                referenced_paths,
                current_audit,
            );
        }

        let dest_host = extract_host_only(host_port);
        let is_own = own_hosts.contains(&dest_host) || h.matches_site_host(&dest_host);
        if !is_own {
            return true;
        }
        if rest_path.contains("%{") {
            return false;
        }
        let clean_path = percent_decode_path(rest_path.split(['?', '#']).next().unwrap_or("/"));
        let next_path = resolve_relative_web_path("/", &clean_path);
        if next_path == target_path && vhost == Some(dest_host.as_str()) {
            return false;
        }
        return verify_reference_chain(
            Some(dest_host.as_str()),
            &next_path,
            depth + 1,
            current_key,
            serving_vhosts,
            own_hosts,
            httpd,
            all_inventories,
            referenced_paths,
            current_audit,
        );
    }

    if trimmed.starts_with('/') && !trimmed.contains("%{") {
        let clean_path = percent_decode_path(trimmed.split(['?', '#']).next().unwrap_or("/"));
        let next_path = resolve_relative_web_path("/", &clean_path);
        if next_path == target_path {
            return false;
        }
        return verify_reference_chain(
            vhost,
            &next_path,
            depth + 1,
            current_key,
            serving_vhosts,
            own_hosts,
            httpd,
            all_inventories,
            referenced_paths,
            current_audit,
        );
    }

    false
}

fn resolve_web_path_to_disk_scoped(
    url_path: &str,
    vhost: Option<&str>,
    serving_vhosts: &[String],
    audit: &WebRootAudit,
    httpd: Option<&HttpdConfig>,
) -> Option<String> {
    if let Some(h) = httpd {
        match resolve_rule_for_audit_context(h, vhost, serving_vhosts, url_path) {
            Some(RuleResolution::Passthrough { internal_path, .. }) => {
                if audit.assets.contains_key(&internal_path) {
                    return Some(internal_path);
                }
                if let Some(idx) = audit.dir_index_map.get(&internal_path) {
                    return Some(idx.clone());
                }
            }
            Some(RuleResolution::Alias { fs_path, .. }) if Path::new(&fs_path).exists() => {
                return Some(String::new());
            }
            _ => {}
        }
    }

    if audit.assets.contains_key(url_path) {
        return Some(url_path.to_string());
    }
    if let Some(idx) = audit.dir_index_map.get(url_path) {
        return Some(idx.clone());
    }
    if url_path.len() > 1 {
        let with_slash = format!("{}/", url_path.trim_end_matches('/'));
        if let Some(idx) = audit.dir_index_map.get(&with_slash) {
            return Some(idx.clone());
        }
    }
    None
}

fn parent_web_dir(web_path: &str) -> String {
    match web_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => format!("{}/", &web_path[..idx]),
    }
}

fn resolve_relative_web_path(base_dir: &str, rel: &str) -> String {
    let raw = if rel.starts_with('/') {
        rel.to_string()
    } else {
        format!("{}{}", base_dir, rel)
    };
    let mut stack: Vec<&str> = Vec::new();
    let trailing_slash = raw.len() > 1 && raw.ends_with('/');
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else if trailing_slash {
        format!("/{}/", stack.join("/"))
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if !bytes.contains(&b'%') {
        return raw.to_string();
    }
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_host_only(host_port: &str) -> String {
    let hp = host_port.trim();
    if let Some(rest) = hp.strip_prefix('[') {
        rest.split_once(']')
            .map(|(h, _)| h)
            .unwrap_or(hp)
            .to_ascii_lowercase()
    } else {
        hp.split(':')
            .next()
            .unwrap_or(hp)
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }
}

fn has_non_http_uri_scheme(s: &str) -> bool {
    let Some(colon_idx) = s.find(':') else {
        return false;
    };
    if colon_idx == 0 {
        return false;
    }
    // A path slash before `:` (e.g. `foo/bar:baz`) is a relative path, not a URI scheme.
    let scheme = &s[..colon_idx];
    let bytes = scheme.as_bytes();
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'-' | b'.'))
}

fn decode_html_entities(raw: &str) -> Cow<'_, str> {
    if !raw.contains('&') {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi > 0
            && semi <= 10
        {
            let entity = &after[..semi];
            let decoded_ch = if let Some(hex) = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
            {
                u32::from_str_radix(hex, 16)
                    .ok()
                    .filter(|&cp| cp != 0)
                    .and_then(char::from_u32)
            } else if let Some(dec) = entity.strip_prefix('#') {
                dec.parse::<u32>()
                    .ok()
                    .filter(|&cp| cp != 0)
                    .and_then(char::from_u32)
            } else {
                match entity.to_ascii_lowercase().as_str() {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "colon" => Some(':'),
                    "sol" => Some('/'),
                    _ => None,
                }
            };
            if let Some(ch) = decoded_ch {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn normalize_local_reference(
    raw_ref: &str,
    base_dir: &str,
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
) -> Option<(Option<String>, String)> {
    let entity_decoded = decode_html_entities(raw_ref);
    let trimmed = entity_decoded.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('?') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("http://") || lower.starts_with("https://") || trimmed.starts_with("//") {
        let after_scheme = if lower.starts_with("https://") {
            &trimmed[8..]
        } else if lower.starts_with("http://") {
            &trimmed[7..]
        } else {
            &trimmed[2..]
        };
        let (host_port, rest_path) = match after_scheme.find(['/', '?', '#']) {
            Some(idx) if after_scheme.as_bytes()[idx] == b'/' => {
                (&after_scheme[..idx], &after_scheme[idx..])
            }
            Some(idx) => (&after_scheme[..idx], "/"),
            None => (after_scheme, "/"),
        };
        let host = extract_host_only(host_port);
        let is_own = own_hosts.contains(&host) || httpd.is_some_and(|h| h.matches_site_host(&host));
        if !is_own {
            return None;
        }
        let clean = percent_decode_path(rest_path.split(['?', '#']).next().unwrap_or("/"));
        return Some((Some(host), resolve_relative_web_path("/", &clean)));
    }

    // Ignore any RFC 3986 non-http(s) URI scheme (`mailto:`, `tel:`, `javascript:`, `data:`,
    // `magnet:`, `irc:`, `steam:`, `vscode:`, `ftp:`, `sms:`, `geo:`, `webcal:`, etc.)
    if has_non_http_uri_scheme(trimmed) {
        return None;
    }

    let without_qf = trimmed.split(['?', '#']).next().unwrap_or("");
    if without_qf.is_empty() {
        return None;
    }
    let decoded = percent_decode_path(without_qf);
    Some((None, resolve_relative_web_path(base_dir, &decoded)))
}

type HtmlReference = (usize, &'static str, Option<String>, String);

#[derive(Default)]
struct GitHubRepoAccumulator {
    has_release_link: bool,
    tags: HashSet<String>,
    assets: HashSet<DiscoveredGitHubAssetLink>,
    release_pages: HashSet<String>,
    repo_pages: HashSet<String>,
}

struct ParsedGitHubHref {
    repo: String,
    has_releases_path: bool,
    tag: Option<String>,
    asset_name: Option<String>,
}

fn parse_github_href(raw_ref: &str) -> Option<ParsedGitHubHref> {
    let decoded = decode_html_entities(raw_ref);
    let trimmed = decoded.trim();
    let lower = trimmed.to_ascii_lowercase();
    let after_host = if lower.starts_with("https://github.com/") {
        &trimmed["https://github.com/".len()..]
    } else if lower.starts_with("http://github.com/") {
        &trimmed["http://github.com/".len()..]
    } else if lower.starts_with("//github.com/") {
        &trimmed["//github.com/".len()..]
    } else {
        return None;
    };

    let path_only = after_host.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path_only.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return None;
    }
    let owner = segs[0];
    let repo_clean = segs[1].strip_suffix(".git").unwrap_or(segs[1]);
    if !crate::config::is_valid_github_owner(owner)
        || !crate::config::is_valid_github_repo_name(repo_clean)
    {
        return None;
    }
    let repo = format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo_clean.to_ascii_lowercase()
    );

    if segs.len() == 2 {
        return Some(ParsedGitHubHref {
            repo,
            has_releases_path: false,
            tag: None,
            asset_name: None,
        });
    }

    if !segs[2].eq_ignore_ascii_case("releases") {
        return None;
    }

    if segs.len() == 3 || (segs.len() == 4 && segs[3].eq_ignore_ascii_case("latest")) {
        return Some(ParsedGitHubHref {
            repo,
            has_releases_path: true,
            tag: None,
            asset_name: None,
        });
    }

    if segs.len() >= 5 && segs[3].eq_ignore_ascii_case("tag") {
        let raw_tag = segs[4..].join("/");
        let tag = percent_decode_path(&raw_tag).trim().to_string();
        return Some(ParsedGitHubHref {
            repo,
            has_releases_path: true,
            tag: (!tag.is_empty()).then_some(tag),
            asset_name: None,
        });
    }

    if segs.len() >= 6 && segs[3].eq_ignore_ascii_case("download") {
        let asset_raw = segs[segs.len() - 1];
        let tag_raw = segs[4..segs.len() - 1].join("/");
        let tag = percent_decode_path(&tag_raw).trim().to_string();
        let asset = percent_decode_path(asset_raw).trim().to_string();
        if !tag.is_empty() && !asset.is_empty() {
            return Some(ParsedGitHubHref {
                repo,
                has_releases_path: true,
                tag: Some(tag),
                asset_name: Some(asset),
            });
        }
    }

    Some(ParsedGitHubHref {
        repo,
        has_releases_path: true,
        tag: None,
        asset_name: None,
    })
}

/// Extracts `(html_and_style_refs, form_action_targets, inline_script_blocks, github_hrefs)` from an HTML document.
/// Attributes are parsed strictly inside opening HTML tags (`<tag ...>`), while `<!-- ... -->`
/// comments and `<script>`/`<template>`/`<textarea>`/`<title>`/`<xmp>` raw-text blocks are masked
/// and `<style>...</style>` / `style="..."` CSS blocks are inspected for `url(...)` & `@import`.
fn extract_html_references_and_scripts(
    html: &str,
    source_web_path: &str,
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
) -> (
    Vec<HtmlReference>,
    Vec<String>,
    Vec<String>,
    Vec<ParsedGitHubHref>,
) {
    let mut base_dir = parent_web_dir(source_web_path);
    let (cleaned, style_blocks, script_blocks) = mask_html_and_collect_styles_and_scripts(html);
    let bytes = cleaned.as_bytes();
    let mut out = Vec::new();
    let mut form_targets = Vec::new();
    let mut github_hrefs = Vec::new();
    let mut line = 1usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let tag_start_line = line;
            let name_start = i + 1;
            let mut cursor = name_start;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'-')
            {
                cursor += 1;
            }
            let tag_lower = cleaned[name_start..cursor].to_ascii_lowercase();

            // Find end `>` of opening tag (respecting quotes inside attributes)
            let mut in_quote: Option<u8> = None;
            let mut tag_end = cursor;
            while tag_end < bytes.len() {
                let b = bytes[tag_end];
                if let Some(q) = in_quote {
                    if b == q {
                        in_quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                tag_end += 1;
            }

            let attrs_slice = &cleaned[cursor..tag_end.min(bytes.len())];
            let parsed_attrs = parse_html_tag_attributes(attrs_slice, tag_start_line);

            if tag_lower == "base" {
                for (_, attr_name, raw_val) in &parsed_attrs {
                    if attr_name == "href"
                        && let Some((_, new_base)) =
                            normalize_local_reference(raw_val, &base_dir, own_hosts, httpd)
                    {
                        base_dir = if new_base.ends_with('/') {
                            new_base
                        } else {
                            parent_web_dir(&new_base)
                        };
                    }
                }
            } else {
                let is_meta_refresh = tag_lower == "meta"
                    && parsed_attrs.iter().any(|(_, k, v)| {
                        k == "http-equiv" && v.trim().eq_ignore_ascii_case("refresh")
                    });

                for (attr_line, attr_name, raw_val) in parsed_attrs {
                    match attr_name.as_str() {
                        "href" => {
                            if let Some((h, norm)) =
                                normalize_local_reference(raw_val, &base_dir, own_hosts, httpd)
                            {
                                out.push((attr_line, "href", h, norm));
                            } else if tag_lower == "a"
                                && let Some(gh) = parse_github_href(raw_val)
                            {
                                github_hrefs.push(gh);
                            }
                        }
                        "src" => {
                            if let Some((h, norm)) =
                                normalize_local_reference(raw_val, &base_dir, own_hosts, httpd)
                            {
                                out.push((attr_line, "src", h, norm));
                            }
                        }
                        "poster" => {
                            if let Some((h, norm)) =
                                normalize_local_reference(raw_val, &base_dir, own_hosts, httpd)
                            {
                                out.push((attr_line, "poster", h, norm));
                            }
                        }
                        "data" if tag_lower == "object" => {
                            if let Some((h, norm)) =
                                normalize_local_reference(raw_val, &base_dir, own_hosts, httpd)
                            {
                                out.push((attr_line, "data", h, norm));
                            }
                        }
                        "action" | "formaction" => {
                            if let Some((_, norm)) =
                                normalize_local_reference(raw_val, &base_dir, own_hosts, httpd)
                            {
                                form_targets.push(norm);
                            }
                        }
                        "srcset" => {
                            for url_token in extract_srcset_urls(raw_val) {
                                if let Some((h, norm)) = normalize_local_reference(
                                    url_token, &base_dir, own_hosts, httpd,
                                ) {
                                    out.push((attr_line, "srcset", h, norm));
                                }
                            }
                        }
                        "style" => {
                            for (rel_ln, kind, h, norm) in extract_css_references_with_base(
                                raw_val, &base_dir, own_hosts, httpd,
                            ) {
                                out.push((attr_line + rel_ln - 1, kind, h, norm));
                            }
                        }
                        "content" if tag_lower == "meta" => {
                            if is_meta_refresh {
                                if let Some(refresh_url) = extract_meta_refresh_url(raw_val)
                                    && let Some((h, norm)) = normalize_local_reference(
                                        refresh_url,
                                        &base_dir,
                                        own_hosts,
                                        httpd,
                                    )
                                {
                                    out.push((attr_line, "meta", h, norm));
                                }
                            } else {
                                let trimmed_meta = raw_val.trim();
                                let lv = trimmed_meta.to_ascii_lowercase();
                                if (lv.starts_with("http://") || lv.starts_with("https://"))
                                    && !trimmed_meta.contains(char::is_whitespace)
                                    && let Some((h, norm)) = normalize_local_reference(
                                        trimmed_meta,
                                        &base_dir,
                                        own_hosts,
                                        httpd,
                                    )
                                {
                                    out.push((attr_line, "meta", h, norm));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            let resume_at = (tag_end + 1).min(bytes.len());
            for &b in &bytes[i..resume_at] {
                if b == b'\n' {
                    line += 1;
                }
            }
            i = resume_at;
            continue;
        }
        i += 1;
    }

    for (style_start_line, style_css) in style_blocks {
        for (rel_ln, kind, h, norm) in
            extract_css_references_with_base(&style_css, &base_dir, own_hosts, httpd)
        {
            out.push((style_start_line + rel_ln - 1, kind, h, norm));
        }
    }

    out.sort_by_key(|r| r.0);
    (out, form_targets, script_blocks, github_hrefs)
}

fn parse_html_tag_attributes(attrs: &str, start_line: usize) -> Vec<(usize, String, &str)> {
    let bytes = attrs.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = start_line;

    let advance_ws = |pos: &mut usize, ln: &mut usize| {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            if bytes[*pos] == b'\n' {
                *ln += 1;
            }
            *pos += 1;
        }
    };

    while i < bytes.len() {
        advance_ws(&mut i, &mut line);
        if i >= bytes.len() || bytes[i] == b'/' {
            i += 1;
            continue;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'>' | b'"' | b'\'')
        {
            i += 1;
        }
        if i == name_start {
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        let attr_line = line;
        let attr_name = attrs[name_start..i].to_ascii_lowercase();
        advance_ws(&mut i, &mut line);
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        advance_ws(&mut i, &mut line);
        if i >= bytes.len() {
            break;
        }
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            let val_start = i + 1;
            if let Some(rel_end) = bytes[val_start..].iter().position(|&b| b == q) {
                let val = &attrs[val_start..val_start + rel_end];
                out.push((attr_line, attr_name, val));
                for &b in &bytes[val_start..val_start + rel_end] {
                    if b == b'\n' {
                        line += 1;
                    }
                }
                i = val_start + rel_end + 1;
            } else {
                break;
            }
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            let val = &attrs[val_start..i];
            out.push((attr_line, attr_name, val));
        }
    }

    out
}

fn extract_meta_refresh_url(content: &str) -> Option<&str> {
    for part in content.split(';') {
        let t = part.trim();
        if t.len() >= 4 && t.as_bytes()[..4].eq_ignore_ascii_case(b"url=") {
            return Some(t[4..].trim().trim_matches(['"', '\'']));
        }
    }
    None
}

/// Replaces the interiors of `<!-- ... -->` and raw/inert blocks (`<script>`, `<template>`,
/// `<textarea>`, `<title>`, `<xmp>`, `<style>`) with spaces while preserving `\n` line counts,
/// returning `(masked_html, Vec<(style_start_line, style_css)>, Vec<script_body>)`.
fn mask_html_and_collect_styles_and_scripts(
    html: &str,
) -> (String, Vec<(usize, String)>, Vec<String>) {
    let bytes = html.as_bytes();
    let mut out = bytes.to_vec();
    let mut styles = Vec::new();
    let mut scripts = Vec::new();
    let mut line = 1usize;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let start = i;
            i += 4;
            while i < bytes.len() && !bytes[i..].starts_with(b"-->") {
                i += 1;
            }
            let end = (i + 3).min(bytes.len());
            for b in &mut out[start..end] {
                if *b == b'\n' {
                    line += 1;
                } else {
                    *b = b' ';
                }
            }
            i = end;
            continue;
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum RawKind {
            Style,
            Script,
            Other,
        }

        let mut matched_raw_tag: Option<(&[u8], RawKind)> = None;
        for &(tag_bytes, kind) in &[
            (b"script" as &[u8], RawKind::Script),
            (b"style", RawKind::Style),
            (b"template", RawKind::Other),
            (b"textarea", RawKind::Other),
            (b"title", RawKind::Other),
            (b"xmp", RawKind::Other),
        ] {
            let tlen = tag_bytes.len();
            if i + 1 + tlen <= bytes.len()
                && bytes[i] == b'<'
                && bytes[i + 1..i + 1 + tlen].eq_ignore_ascii_case(tag_bytes)
                && bytes
                    .get(i + 1 + tlen)
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
            {
                matched_raw_tag = Some((tag_bytes, kind));
                break;
            }
        }

        if let Some((tag_bytes, kind)) = matched_raw_tag {
            let tlen = tag_bytes.len();
            let mut attr_quote: Option<u8> = None;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'\n' {
                    line += 1;
                }
                if let Some(q) = attr_quote {
                    if b == q {
                        attr_quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    attr_quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                i += 1;
            }
            let body_start = (i + 1).min(bytes.len());
            let body_start_line = line;
            i = body_start;
            while i < bytes.len() {
                if i + 2 + tlen <= bytes.len()
                    && bytes[i..i + 2] == *b"</"
                    && bytes[i + 2..i + 2 + tlen].eq_ignore_ascii_case(tag_bytes)
                    && bytes
                        .get(i + 2 + tlen)
                        .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>')
                {
                    break;
                }
                i += 1;
            }
            if body_start < i {
                match kind {
                    RawKind::Style => {
                        styles.push((body_start_line, html[body_start..i].to_string()));
                    }
                    RawKind::Script => {
                        scripts.push(html[body_start..i].to_string());
                    }
                    RawKind::Other => {}
                }
            }
            for b in &mut out[body_start..i] {
                if *b == b'\n' {
                    line += 1;
                } else {
                    *b = b' ';
                }
            }
            continue;
        }

        i += 1;
    }

    (
        String::from_utf8(out).unwrap_or_else(|_| html.to_string()),
        styles,
        scripts,
    )
}

/// Scans JavaScript source (inline `<script>` blocks and `.js`/`.mjs` files) for URL/path
/// string and template literals so legitimate JS `fetch()` / XHR / dynamic asset 404s remain
/// recognized while non-code prose tokens (such as `<code>tool.exe</code>`) are ignored.
fn can_start_regex(last_sig: Option<u8>, last_ident: &str) -> bool {
    match last_sig {
        None => true,
        Some(b) => {
            matches!(
                b,
                b'(' | b'['
                    | b'{'
                    | b','
                    | b';'
                    | b':'
                    | b'='
                    | b'!'
                    | b'&'
                    | b'|'
                    | b'?'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'%'
                    | b'^'
                    | b'~'
                    | b'<'
                    | b'>'
                    | b'/'
            ) || (b.is_ascii_alphabetic()
                && matches!(
                    last_ident,
                    "return"
                        | "throw"
                        | "case"
                        | "delete"
                        | "void"
                        | "typeof"
                        | "in"
                        | "instanceof"
                        | "new"
                        | "else"
                        | "do"
                        | "await"
                        | "yield"
                        | "export"
                        | "default"
                        | "of"
                ))
        }
    }
}

fn collect_js_references(
    js: &str,
    base_dir: &str,
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
    paths_out: &mut HashSet<String>,
    prefixes_out: &mut HashSet<String>,
) {
    let bytes = js.as_bytes();
    let mut i = 0usize;
    let mut last_sig: Option<u8> = None;
    let mut last_ident = String::new();
    while i < bytes.len() {
        // Line comment `// ...`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // RegExp literal `/pattern/flags` (must precede `/` division vs regex ambiguity)
        if bytes[i] == b'/' && can_start_regex(last_sig, &last_ident) {
            let mut j = i + 1;
            let mut in_class = false;
            let mut closed = false;
            while j < bytes.len() {
                let b = bytes[j];
                if b == b'\n' || b == b'\r' {
                    break;
                }
                if b == b'\\' {
                    j = (j + 2).min(bytes.len());
                    continue;
                }
                if b == b'[' {
                    in_class = true;
                } else if b == b']' {
                    in_class = false;
                } else if b == b'/' && !in_class {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                        j += 1;
                    }
                    closed = true;
                    break;
                }
                j += 1;
            }
            if closed {
                last_sig = Some(b')');
                last_ident.clear();
                i = j;
                continue;
            }
        }
        let q = bytes[i];
        if q == b'\'' || q == b'"' || q == b'`' {
            let start = i + 1;
            i = start;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    break;
                }
                i += 1;
            }
            let raw_lit = js[start..i.min(bytes.len())].trim();
            i = (i + 1).min(bytes.len());
            last_sig = Some(q);
            last_ident.clear();
            record_js_literal(
                raw_lit,
                q == b'`',
                base_dir,
                own_hosts,
                httpd,
                paths_out,
                prefixes_out,
            );
            continue;
        }
        if q.is_ascii_alphabetic() || q == b'_' || q == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            last_ident.clear();
            last_ident.push_str(&js[start..i]);
            last_sig = Some(bytes[i - 1]);
            continue;
        }
        if !q.is_ascii_whitespace() {
            last_sig = Some(q);
            last_ident.clear();
        }
        i += 1;
    }
}

fn extract_srcset_urls(raw_val: &str) -> Vec<&str> {
    let mut urls = Vec::new();
    let bytes = raw_val.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let url_start = i;
        let is_data_uri = raw_val[i..]
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("data:"));
        if is_data_uri {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            urls.push(&raw_val[url_start..i]);
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b',' {
                i += 1;
            }
            if url_start < i {
                urls.push(&raw_val[url_start..i]);
            }
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
        }
        if i < bytes.len() && bytes[i] == b',' {
            i += 1;
        }
    }
    urls
}

fn record_js_literal(
    lit: &str,
    is_template: bool,
    base_dir: &str,
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
    paths_out: &mut HashSet<String>,
    prefixes_out: &mut HashSet<String>,
) {
    if lit.is_empty() || lit.len() > 512 {
        return;
    }
    if is_template && let Some(expr_idx) = lit.find("${") {
        let prefix = lit[..expr_idx].trim();
        let is_url_prefix =
            (prefix.starts_with('/') && !prefix.starts_with("//") && prefix.len() >= 2)
                || prefix.starts_with("./")
                || prefix.starts_with("../")
                || prefix.starts_with("http://")
                || prefix.starts_with("https://");
        if is_url_prefix
            && !prefix.chars().any(char::is_whitespace)
            && let Some((_, mut norm)) =
                normalize_local_reference(prefix, base_dir, own_hosts, httpd)
            && norm != "/"
        {
            if prefix.ends_with('/') && !norm.ends_with('/') {
                norm.push('/');
            }
            prefixes_out.insert(norm);
        }
        return;
    }

    if lit.bytes().any(|b| {
        b.is_ascii_whitespace()
            || b.is_ascii_control()
            || matches!(
                b,
                b'<' | b'>' | b';' | b'(' | b')' | b'[' | b']' | b'{' | b'}'
            )
    }) {
        return;
    }

    let path_part = lit.split(['?', '#']).next().unwrap_or("");
    if path_part.is_empty() {
        return;
    }
    let starts_alnum = path_part.as_bytes()[0].is_ascii_alphanumeric();
    let has_file_ext = path_part
        .rsplit('/')
        .next()
        .and_then(|seg| seg.rsplit_once('.'))
        .is_some_and(|(stem, ext)| {
            !stem.is_empty()
                && (2..=6).contains(&ext.len())
                && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        });

    let is_url_like = (lit.starts_with('/') && !lit.starts_with("//"))
        || lit.starts_with("./")
        || lit.starts_with("../")
        || lit.starts_with("http://")
        || lit.starts_with("https://")
        || (starts_alnum && (path_part.contains('/') || has_file_ext));

    if !is_url_like {
        return;
    }

    if let Some((_, norm)) = normalize_local_reference(lit, base_dir, own_hosts, httpd) {
        paths_out.insert(norm);
    }
    if !lit.starts_with('/')
        && !lit.starts_with("http://")
        && !lit.starts_with("https://")
        && base_dir != "/"
        && let Some((_, norm_root)) = normalize_local_reference(lit, "/", own_hosts, httpd)
    {
        paths_out.insert(norm_root);
    }
}

fn extract_css_references(
    css: &str,
    source_web_path: &str,
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
) -> Vec<(usize, &'static str, Option<String>, String)> {
    let base_dir = parent_web_dir(source_web_path);
    extract_css_references_with_base(css, &base_dir, own_hosts, httpd)
}

fn extract_css_references_with_base(
    css: &str,
    base_dir: &str,
    own_hosts: &HashSet<String>,
    httpd: Option<&HttpdConfig>,
) -> Vec<(usize, &'static str, Option<String>, String)> {
    let bytes = css.as_bytes();
    let mut cleaned = bytes.to_vec();
    let mut idx = 0;
    let mut in_quote: Option<u8> = None;
    while idx < bytes.len() {
        if let Some(q) = in_quote {
            if bytes[idx] == b'\\' {
                idx += 2;
                continue;
            }
            if bytes[idx] == q {
                in_quote = None;
            }
            idx += 1;
            continue;
        }
        if bytes[idx] == b'"' || bytes[idx] == b'\'' {
            in_quote = Some(bytes[idx]);
            idx += 1;
            continue;
        }
        if idx + 1 < bytes.len() && bytes[idx] == b'/' && bytes[idx + 1] == b'*' {
            let start = idx;
            idx += 2;
            while idx + 1 < bytes.len() && !(bytes[idx] == b'*' && bytes[idx + 1] == b'/') {
                idx += 1;
            }
            let end = (idx + 2).min(bytes.len());
            for b in &mut cleaned[start..end] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
            idx = end;
        } else {
            idx += 1;
        }
    }
    let clean_str = String::from_utf8(cleaned).unwrap_or_else(|_| css.to_string());
    let cb = clean_str.as_bytes();

    let mut out = Vec::new();
    let mut line = 1usize;
    let mut i = 0;
    while i < cb.len() {
        if cb[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        // `@import "foo.css"` or `@import 'foo.css'` (while `@import url(...)` falls through to `url(`)
        if i + 7 < cb.len() && cb[i..i + 7].eq_ignore_ascii_case(b"@import") {
            let mut j = i + 7;
            let mut add_lines = 0usize;
            while j < cb.len() && cb[j].is_ascii_whitespace() {
                if cb[j] == b'\n' {
                    add_lines += 1;
                }
                j += 1;
            }
            if j < cb.len() && (cb[j] == b'"' || cb[j] == b'\'') {
                let q = cb[j];
                let inner_start = j + 1;
                if let Some(rel_end) = cb[inner_start..].iter().position(|&b| b == q) {
                    let raw = &clean_str[inner_start..inner_start + rel_end];
                    if let Some((host_opt, norm)) =
                        normalize_local_reference(raw, base_dir, own_hosts, httpd)
                    {
                        out.push((line + add_lines, "@import", host_opt, norm));
                    }
                    for &b in &cb[i..inner_start + rel_end + 1] {
                        if b == b'\n' {
                            line += 1;
                        }
                    }
                    i = inner_start + rel_end + 1;
                    continue;
                }
            }
        }
        if i + 4 < cb.len()
            && cb[i..i + 4].eq_ignore_ascii_case(b"url(")
            && (i == 0 || !cb[i - 1].is_ascii_alphanumeric())
        {
            let mut p = i + 4;
            while p < cb.len() && cb[p].is_ascii_whitespace() {
                p += 1;
            }
            let parsed_arg = if p < cb.len() && (cb[p] == b'"' || cb[p] == b'\'') {
                let q = cb[p];
                let q_start = p + 1;
                let mut k = q_start;
                while k < cb.len() {
                    if cb[k] == b'\\' {
                        k = (k + 2).min(cb.len());
                        continue;
                    }
                    if cb[k] == q {
                        break;
                    }
                    k += 1;
                }
                if k < cb.len() && cb[k] == q {
                    let raw = &clean_str[q_start..k];
                    let mut close = k + 1;
                    while close < cb.len() && cb[close] != b')' {
                        close += 1;
                    }
                    if close < cb.len() {
                        Some((raw, close))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                cb[p..]
                    .iter()
                    .position(|&b| b == b')')
                    .map(|rel_close| (clean_str[p..p + rel_close].trim(), p + rel_close))
            };
            if let Some((raw, close_pos)) = parsed_arg {
                if let Some((host_opt, norm)) =
                    normalize_local_reference(raw, base_dir, own_hosts, httpd)
                {
                    out.push((line, "url()", host_opt, norm));
                }
                for &b in &cb[i..=close_pos] {
                    if b == b'\n' {
                        line += 1;
                    }
                }
                i = close_pos + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn extract_sitemap_locs(xml: &str) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(open) = rest.find("<loc>") {
        let after = &rest[open + 5..];
        let Some(close) = after.find("</loc>") else {
            break;
        };
        let raw_url = after[..close]
            .trim()
            .trim_start_matches("<![CDATA[")
            .trim_end_matches("]]>")
            .trim()
            .replace("&amp;", "&");
        if let Some((host, path)) = parse_sitemap_url(&raw_url) {
            out.push((host, path));
        }
        rest = &after[close + 6..];
    }
    out
}

fn parse_sitemap_url(url: &str) -> Option<(Option<String>, String)> {
    let trimmed = url.trim();
    let after = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        Some(&trimmed[8..])
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        Some(&trimmed[7..])
    } else {
        None
    };

    if let Some(after) = after {
        let (host_port, raw_path) = match after.find(['/', '?', '#']) {
            Some(idx) if after.as_bytes()[idx] == b'/' => (&after[..idx], &after[idx..]),
            Some(idx) => (&after[..idx], "/"),
            None => (after, "/"),
        };
        let host = extract_host_only(host_port);
        let clean = percent_decode_path(raw_path.split(['?', '#']).next().unwrap_or("/"));
        Some((Some(host), resolve_relative_web_path("/", &clean)))
    } else if trimmed.starts_with('/') {
        let clean = percent_decode_path(trimmed.split(['?', '#']).next().unwrap_or("/"));
        Some((None, resolve_relative_web_path("/", &clean)))
    } else {
        None
    }
}

fn parse_security_txt(web_path: &str, text: &str) -> SecurityTxtInfo {
    let mut has_contact = false;
    let mut expires_raw: Option<String> = None;
    let mut duplicate_expires = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "contact" && !val.is_empty() {
                has_contact = true;
            } else if key == "expires" && !val.is_empty() {
                if expires_raw.is_some() {
                    duplicate_expires = true;
                }
                expires_raw = Some(val.to_string());
            }
        }
    }

    let mut expires_in_days = None;
    let status = if duplicate_expires {
        "invalid"
    } else {
        match expires_raw.as_deref() {
            Some(exp_str) => match DateTime::parse_from_rfc3339(exp_str) {
                Ok(dt) => {
                    let delta = dt.with_timezone(&Utc) - Utc::now();
                    let days = delta.num_days();
                    expires_in_days = Some(if delta.num_seconds() < 0 && days == 0 {
                        -1
                    } else {
                        days
                    });
                    if delta.num_seconds() < 0 {
                        "expired"
                    } else if !has_contact {
                        "invalid"
                    } else if days <= 30 {
                        "expiring_soon"
                    } else {
                        "ok"
                    }
                }
                Err(_) => "invalid",
            },
            None => "invalid",
        }
    };

    SecurityTxtInfo {
        path: web_path.to_string(),
        has_contact,
        expires: expires_raw,
        expires_in_days,
        status,
    }
}

fn parse_sha256sums(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            let file_name = rest.trim().trim_start_matches('*').trim();
            if !file_name.is_empty() {
                out.push((hash.to_ascii_lowercase(), file_name.to_string()));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Zero-dependency RFC 6234 SHA-256 implementation for release checksum verification
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{:08x}", word);
        }
        hex
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[allow(dead_code)]
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_test_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn audits_html_css_links_sitemaps_security_txt_and_sha256sums() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join(".well-known")).unwrap();
        fs::create_dir_all(root.join("css")).unwrap();
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::create_dir_all(root.join("downloads")).unwrap();

        fs::write(
            root.join("index.html"),
            concat!(
                "<!doctype html><html><head>\n",
                "<link rel=\"stylesheet\" href=\"/css/app.css\">\n",
                "<!-- <img src=\"/commented-out.png\"> -->\n",
                "<script>const tpl = `<a href=\"${dynamic}\">`;</script>\n",
                "</head><body>\n",
                "<img src=\"/assets/logo.png\">\n",
                "<a href=\"/downloads/\">Downloads</a>\n",
                "<img src=\"/assets/missing-banner.png\">\n",
                "</body></html>\n",
            ),
        )
        .unwrap();

        fs::write(
            root.join("css/app.css"),
            "body { background: url('../assets/logo.png'); }\n",
        )
        .unwrap();
        fs::write(root.join("assets/logo.png"), b"PNGDATA").unwrap();
        fs::write(root.join("assets/orphan.png"), b"UNUSED").unwrap();
        fs::write(
            root.join("downloads/index.html"),
            "<a href=\"app.zip\">Download</a>\n",
        )
        .unwrap();

        let zip_bytes = b"PK\x03\x04dummy-release-archive";
        let zip_hash = sha256_bytes(zip_bytes);
        fs::write(root.join("downloads/app.zip"), zip_bytes).unwrap();
        fs::write(
            root.join("downloads/SHA256SUMS.txt"),
            format!("{}  app.zip\n", zip_hash),
        )
        .unwrap();

        fs::write(
            root.join(".well-known/security.txt"),
            "Contact: mailto:sec@example.org\nExpires: 2029-01-01T00:00:00Z\n",
        )
        .unwrap();

        fs::write(
            root.join("sitemap.xml"),
            "<urlset><url><loc>https://example.org/</loc></url></urlset>",
        )
        .unwrap();

        let mut scanner = WebRootScanner::new();
        let audit = scanner.scan(root, None).expect("webroot should scan");

        assert_eq!(audit.broken_source_links.len(), 1);
        assert_eq!(audit.broken_source_links[0].source_file, "/index.html");
        assert_eq!(audit.broken_source_links[0].line, 8);
        assert_eq!(
            audit.broken_source_links[0].target_path,
            "/assets/missing-banner.png"
        );

        assert!(audit.assets["/assets/logo.png"].referenced_in_source);
        assert!(!audit.assets["/assets/orphan.png"].referenced_in_source);

        // `.git` detected without httpd protection -> severity "err"
        assert!(
            audit
                .exposed_artifacts
                .iter()
                .any(|e| e.web_path == "/.git" && e.severity == "err")
        );

        // `/downloads/index.html` is unlisted in sitemap.xml
        assert_eq!(
            audit.sitemap.unlisted_html_pages,
            vec!["/downloads/index.html".to_string()]
        );

        // security.txt valid & non-expired
        assert_eq!(audit.security_txt.as_ref().unwrap().status, "ok");

        // SHA-256 verified
        assert_eq!(audit.downloads.len(), 1);
        assert_eq!(audit.downloads[0].sha256_status, "verified");
    }

    #[test]
    fn cross_vhost_redirect_to_missing_file_is_flagged_and_multiline_attr_lines_stay_exact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let httpd_dir = dir.path().join("httpd");
        let root = dir.path().join("www");
        fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        fs::create_dir_all(root.join("downloads")).unwrap();

        fs::write(
            httpd_dir.join("conf/httpd.conf"),
            r#"
DocumentRoot "/var/www/html"
<VirtualHost *:443>
    ServerName example.org
    SSLEngine on
    RewriteEngine On
    RewriteRule ^/(downloads(?:/.*)?)$ https://app.example.org/$1 [R=301,L]
</VirtualHost>
<VirtualHost *:443>
    ServerName app.example.org
    SSLEngine on
</VirtualHost>
"#,
        )
        .unwrap();

        fs::write(root.join("downloads/good.zip"), b"PK").unwrap();
        // Line 2 has an attribute ending right before `\n`!
        fs::write(
            root.join("index.html"),
            concat!(
                "<html><body>\n",
                "<a href=\"/downloads/good.zip\"\n",
                "   class=\"btn\">Good</a>\n",
                "<a href=\"/downloads/typo.zipp\">Bad</a>\n",
                "</body></html>\n",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir).unwrap();
        let mut scanner = WebRootScanner::new();
        let audit = scanner.scan(&root, Some(&httpd)).unwrap();

        // `/downloads/good.zip` redirects to app.example.org/downloads/good.zip (exists on disk -> ok),
        // while `/downloads/typo.zipp` redirects to app.example.org/downloads/typo.zipp (404 -> broken!)
        // and its line number must be 4 (not drifted to 3!).
        assert_eq!(audit.broken_source_links.len(), 1);
        assert_eq!(
            audit.broken_source_links[0].target_path,
            "/downloads/typo.zipp"
        );
        assert_eq!(audit.broken_source_links[0].line, 4);
    }

    #[test]
    fn non_cyclic_symlinks_escaping_symlinks_schemes_pre_code_and_separate_vhost_docroots_work() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let httpd_dir = dir.path().join("httpd");
        let main_root = dir.path().join("www-main");
        let dl_root = dir.path().join("www-dl");
        let outside = dir.path().join("outside-secret");

        fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        fs::create_dir_all(main_root.join("releases/v1.2")).unwrap();
        fs::create_dir_all(dl_root.join("files")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("passwd"), b"secret").unwrap();

        fs::write(
            httpd_dir.join("conf/httpd.conf"),
            format!(
                r#"
<VirtualHost *:443>
    ServerName main.example
    DocumentRoot "{}"
    SSLEngine on
    RewriteEngine On
    RewriteRule ^/self-var$ https://%{{HTTP_HOST}}/missing-after-var.html [R=301,L]
</VirtualHost>
<VirtualHost *:443>
    ServerName dl.example
    DocumentRoot "{}"
    SSLEngine on
    RewriteEngine On
    RewriteRule ^/only-on-dl$ /files/pkg.zip [PT,L]
</VirtualHost>
"#,
                main_root.display(),
                dl_root.display()
            ),
        )
        .unwrap();

        fs::write(main_root.join("releases/v1.2/guide.html"), "<h1>v1.2</h1>").unwrap();
        // Sibling non-cyclic directory symlink inside DocumentRoot -> MUST index under BOTH paths!
        symlink(
            main_root.join("releases/v1.2"),
            main_root.join("releases/latest"),
        )
        .unwrap();
        // Escaping symlink outside DocumentRoot -> MUST be flagged as exposed & NOT indexed!
        symlink(&outside, main_root.join("leak")).unwrap();

        fs::write(dl_root.join("files/pkg.zip"), b"PK").unwrap();

        fs::write(
            main_root.join("index.html"),
            concat!(
                "<html><head><style>@import 'theme.css';</style></head><body>\n",
                "<pre>curl -L href=\"/not-a-tag.png\" src=\"/also-not-a-tag.js\"</pre>\n",
                "<a href=\"magnet:?xt=urn:btih:12345\">Magnet</a>\n",
                "<a href=\"vscode://file/tmp/x\">VSCode</a>\n",
                "<a href=/releases/latest/guide.html>Latest Guide</a>\n",
                "<a href=\"https://dl.example/files/pkg.zip\">Cross-root OK</a>\n",
                "<a href=\"https://dl.example/files/missing.zip\">Cross-root Broken</a>\n",
                "<a href=\"/only-on-dl\">Wrong vhost rule</a>\n",
                "<a href=\"/self-var\">HTTP_HOST var to missing target</a>\n",
                "</body></html>\n",
            ),
        )
        .unwrap();
        fs::write(main_root.join("theme.css"), "body { color: #111; }\n").unwrap();

        let httpd = HttpdConfig::load(&httpd_dir).unwrap();
        let mut scanner = WebRootScanner::new();
        let (primary, extra) = scanner.scan_all_roots(Some(&main_root), Some(&httpd));
        let audit = primary.expect("primary audit");
        assert_eq!(extra.len(), 1);

        // Both `/releases/v1.2/guide.html` and `/releases/latest/guide.html` exist on disk!
        assert!(audit.exists_on_disk("/releases/v1.2/guide.html"));
        assert!(audit.exists_on_disk("/releases/latest/guide.html"));
        // Escaping symlink flagged and NOT indexed
        assert!(!audit.exists_on_disk("/leak/passwd"));
        assert!(
            audit
                .exposed_artifacts
                .iter()
                .any(|e| e.web_path == "/leak" && e.severity == "warn")
        );

        let broken_targets: Vec<&str> = audit
            .broken_source_links
            .iter()
            .map(|b| b.target_path.as_str())
            .collect();
        // Only the 3 real broken links are flagged (`<pre>` text, `magnet:`, `vscode://`,
        // `/releases/latest/guide.html`, `@import 'theme.css'`, and cross-root `pkg.zip` all pass!)
        assert_eq!(
            broken_targets,
            vec!["/files/missing.zip", "/only-on-dl", "/self-var"]
        );
    }

    #[test]
    fn shared_docroot_multi_vhost_sitemaps_mark_all_html_pages_covered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let httpd_dir = dir.path().join("httpd");
        let www_root = dir.path().join("html");
        fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        fs::create_dir_all(www_root.join("downloads")).unwrap();

        fs::write(
            httpd_dir.join("conf/httpd.conf"),
            format!(
                r#"
<VirtualHost *:443>
    ServerName example.org
    DocumentRoot "{docroot}"
    SSLEngine on
</VirtualHost>
<VirtualHost *:443>
    ServerName app.example.org
    DocumentRoot "{docroot}"
    SSLEngine on
    RewriteEngine On
    RewriteRule ^/$ /app.html [PT,L]
    RewriteRule ^/sitemap\.xml$ /sitemap-app.xml [PT,L]
</VirtualHost>
"#,
                docroot = www_root.display()
            ),
        )
        .unwrap();

        for page in [
            "index.html",
            "product.html",
            "privacy.html",
            "terms.html",
            "app.html",
            "security.html",
            "guide.html",
            "changelog.html",
            "brochure.html",
            "downloads/index.html",
        ] {
            fs::write(www_root.join(page), "<html><body>ok</body></html>").unwrap();
        }

        fs::write(
            www_root.join("sitemap.xml"),
            concat!(
                "<urlset>",
                "<url><loc>https://example.org/</loc></url>",
                "<url><loc>https://example.org/product.html</loc></url>",
                "<url><loc>https://example.org/privacy.html</loc></url>",
                "<url><loc>https://example.org/terms.html</loc></url>",
                "</urlset>",
            ),
        )
        .unwrap();

        fs::write(
            www_root.join("sitemap-app.xml"),
            concat!(
                "<urlset>",
                "<url><loc>https://app.example.org/</loc></url>",
                "<url><loc>https://app.example.org/security.html</loc></url>",
                "<url><loc>https://app.example.org/guide.html</loc></url>",
                "<url><loc>https://app.example.org/changelog.html</loc></url>",
                "<url><loc>https://app.example.org/brochure.html</loc></url>",
                "<url><loc>https://app.example.org/downloads/</loc></url>",
                "</urlset>",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir).expect("httpd load");
        let mut scanner = WebRootScanner::new();
        let (primary, extra) = scanner.scan_all_roots(Some(&www_root), Some(&httpd));
        let audit = primary.expect("primary audit");
        assert!(extra.is_empty());
        assert_eq!(audit.sitemap.total_urls, 10);
        assert!(
            audit.sitemap.missing_on_disk.is_empty(),
            "missing_on_disk should be empty: {:?}",
            audit.sitemap.missing_on_disk
        );
        assert!(
            audit.sitemap.unlisted_html_pages.is_empty(),
            "unlisted_html_pages should be empty when all 10 pages are in sitemaps: {:?}",
            audit.sitemap.unlisted_html_pages
        );

        // If local sample data (`../httpd` and `../website`) exists on this workstation, verify it too!
        let sample_httpd = Path::new("../httpd");
        let sample_website = Path::new("../website");
        if sample_httpd.is_dir() && sample_website.is_dir() {
            let real_httpd = HttpdConfig::load(sample_httpd).expect("sample httpd");
            let real_audit = scanner
                .scan(sample_website, Some(&real_httpd))
                .expect("sample website");
            assert!(
                real_audit.broken_source_links.is_empty(),
                "sample website broken links: {:?}",
                real_audit.broken_source_links
            );
            assert!(
                real_audit.sitemap.missing_on_disk.is_empty(),
                "sample website sitemap missing_on_disk: {:?}",
                real_audit.sitemap.missing_on_disk
            );
            assert!(
                real_audit.sitemap.unlisted_html_pages.is_empty(),
                "sample website sitemap unlisted_html_pages: {:?}",
                real_audit.sitemap.unlisted_html_pages
            );
        }
    }

    #[test]
    fn parser_edge_cases_entities_srcset_meta_css_js_regex_sitemap_and_security_txt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("img")).unwrap();
        fs::write(root.join("img/hero.png"), b"png").unwrap();
        fs::write(root.join("img/bg).png"), b"png").unwrap();
        fs::write(root.join("page.html"), "<html>ok</html>").unwrap();
        fs::write(root.join("api.json"), "{}").unwrap();
        fs::write(
            root.join("index.html"),
            concat!(
                "<html><head>\n",
                "<meta name=\"description\" content=\"https://example.org/ prose with spaces should be ignored\">\n",
                "<style>.hero{content:\"/* keep */\";background:url(\"/img/bg).png\")}</style>\n",
                "</head><body>\n",
                "<a href=\"&#106;&#97;vascript:void(0)\">js</a>\n",
                "<img srcset=\"data:image/png;base64,iVBORw0KGgo= 1x, /img/hero.png 2x\" src=\"/img/hero.png\">\n",
                "<a href=\"/page.html\">p</a>\n",
                "<script data-expr=\"a>b\">\n",
                "const re = /foo\\/\"bar/;\n",
                "fetch(\"/api.json\");\n",
                "</script>\n",
                "</body></html>\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("sitemap.xml"),
            "<urlset><url><loc>HTTPS://EXAMPLE.ORG/dir/../page.html?v=1</loc></url><url><loc>https://example.org/</loc></url></urlset>",
        )
        .unwrap();
        // Expiring within 15 days WITHOUT Contact must be "invalid", NOT "expiring_soon"
        let exp_soon = (Utc::now() + chrono::Duration::days(15)).to_rfc3339();
        fs::create_dir_all(root.join(".well-known")).unwrap();
        fs::write(
            root.join(".well-known/security.txt"),
            format!("Expires: {}\n", exp_soon),
        )
        .unwrap();

        let mut scanner = WebRootScanner::new();
        let audit = scanner.scan(root, None).expect("webroot scan");
        assert!(
            audit.broken_source_links.is_empty(),
            "unexpected broken links: {:?}",
            audit.broken_source_links
        );
        assert!(
            audit.sitemap.missing_on_disk.is_empty(),
            "unexpected missing sitemap urls: {:?}",
            audit.sitemap.missing_on_disk
        );
        assert_eq!(audit.security_txt.as_ref().unwrap().status, "invalid");
        assert!(audit.script_referenced_paths.contains("/api.json"));
    }

    #[test]
    fn discovers_github_release_projects_without_false_positive_prose_repos() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        fs::write(
            root.join("index.html"),
            concat!(
                "<html><body>\n",
                "<a href=\"https://github.com/ExampleOrg/AppOne\">AppOne</a>\n",
                "<a href=\"https://github.com/ExampleOrg/AppOne/releases/download/v1.2.0/AppOne-1.2.0-x64.exe\">Download</a>\n",
                "<a href=\"https://github.com/rust-lang/rust\">Unrelated Repo Without Releases</a>\n",
                "</body></html>\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("appone.html"),
            concat!(
                "<html><body>\n",
                "<a href=\"https://github.com/exampleorg/appone/releases/tag/v1.2.0\">v1.2.0</a>\n",
                "<a href=\"https://github.com/exampleorg/appone/releases/download/v1.2.0/SHA256SUMS.txt\">SHA256</a>\n",
                "</body></html>\n",
            ),
        )
        .unwrap();

        let mut scanner = WebRootScanner::new();
        let audit = scanner.scan(root, None).expect("webroot scan");
        assert_eq!(audit.github_repos.len(), 1);
        let gh = &audit.github_repos[0];
        assert_eq!(gh.repo, "exampleorg/appone");
        assert_eq!(gh.linked_tags, vec!["v1.2.0".to_string()]);
        assert_eq!(gh.linked_assets.len(), 2);
        assert_eq!(
            gh.source_pages,
            vec!["/appone.html".to_string(), "/index.html".to_string()]
        );
    }
}
