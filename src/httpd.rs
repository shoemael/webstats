use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::scanner::{DirId, dir_identity, is_sinkhole_filename};

const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_REGEX_STEPS: usize = 8192;
const MAX_CONF_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Parsed Apache `LogFormat` capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize)]
pub struct LogFormatInfo {
    pub nickname: String,
    pub format: String,
    pub has_vhost: bool,
    pub has_duration: bool,
    pub has_forwarded_for: bool,
}

/// Security headers configured inside a `<VirtualHost>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize)]
pub struct VHostSecurityHeaders {
    pub hsts: bool,
    pub csp: bool,
    pub x_content_type_options: bool,
    pub x_frame_options: bool,
    pub referrer_policy: bool,
    pub permissions_policy: bool,
}

impl VHostSecurityHeaders {
    fn merge_from(&mut self, global: &Self) {
        self.hsts |= global.hsts;
        self.csp |= global.csp;
        self.x_content_type_options |= global.x_content_type_options;
        self.x_frame_options |= global.x_frame_options;
        self.referrer_policy |= global.referrer_policy;
        self.permissions_policy |= global.permissions_policy;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingRuleKind {
    Redirect,
    Passthrough,
    Alias,
    Deny,
}

#[derive(Debug, Clone)]
pub struct UriCondition {
    pub pattern: String,
    pub negated: bool,
    pub case_insensitive: bool,
    compiled_rx: Option<RxNode>,
}

/// A parsed `RewriteRule`, `Redirect`, `RedirectMatch`, or `Alias` directive.
#[derive(Debug, Clone, Serialize)]
pub struct RoutingRule {
    pub source: String,
    pub vhost: Option<String>,
    pub port: Option<u16>,
    pub kind: RoutingRuleKind,
    pub status_code: Option<u16>,
    pub pattern: String,
    pub target: String,
    pub case_insensitive: bool,
    pub host_only_condition: bool,
    pub excluded_uri_pattern: Option<String>,
    #[serde(skip)]
    pub vhost_aliases: Vec<String>,
    #[serde(skip)]
    pub excluded_uri_case_insensitive: bool,
    #[serde(skip)]
    pub uri_conditions: Vec<UriCondition>,
    #[serde(skip)]
    pub negated_pattern: bool,
    #[serde(skip)]
    pub location_prefix: Option<String>,
    #[serde(skip)]
    pub directory_context: Option<String>,
    #[serde(skip)]
    pub conditional_front_controller: bool,
    #[serde(skip)]
    pub is_mod_rewrite: bool,
    #[serde(skip)]
    pub is_sinkhole: bool,
    #[serde(skip)]
    pub is_regex: bool,
    #[serde(skip)]
    pub vhost_ssl: bool,
    #[serde(skip)]
    pub from_unnamed_vhost: bool,
    #[serde(skip)]
    compiled_rx: Option<RxNode>,
}

impl RoutingRule {
    fn compile_patterns(mut self) -> Self {
        if self.is_regex {
            self.compiled_rx = parse_rx(&self.pattern);
        }
        for cond in &mut self.uri_conditions {
            cond.compiled_rx = parse_rx(&cond.pattern);
        }
        if self.uri_conditions.is_empty()
            && let Some(ref neg) = self.excluded_uri_pattern
        {
            let compiled_rx = parse_rx(neg);
            self.uri_conditions.push(UriCondition {
                pattern: neg.clone(),
                negated: true,
                case_insensitive: self.excluded_uri_case_insensitive,
                compiled_rx,
            });
        }
        self
    }
}

/// Summary of a single Apache `<VirtualHost>` block.
#[derive(Debug, Clone, Serialize)]
pub struct VHostInfo {
    pub listen: String,
    pub port: Option<u16>,
    pub ssl: bool,
    pub server_name: Option<String>,
    pub server_aliases: Vec<String>,
    pub document_root: Option<String>,
    pub access_log: Option<String>,
    pub access_log_format: Option<String>,
    pub error_log: Option<String>,
    pub is_sinkhole: bool,
    pub is_pure_redirect: bool,
    pub redirects_to_https: bool,
    pub security_headers: VHostSecurityHeaders,
    pub rule_count: usize,
    pub source_file: String,
    #[serde(skip)]
    pub raw_log_paths: Vec<String>,
    #[serde(skip)]
    pub rewrite_inherit: bool,
    #[serde(skip)]
    pub dotfiles_blocked: bool,
    #[serde(skip)]
    pub htfiles_blocked: bool,
}

/// Actionable or informational finding from auditing `httpd` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ConfigFinding {
    /// "ok", "info", "warn", or "err"
    pub severity: &'static str,
    pub scope: String,
    pub message: String,
}

/// Full parsed Apache/httpd server topology and security posture.
#[derive(Debug, Clone, Default)]
pub struct HttpdConfig {
    pub httpd_dir: String,
    pub server_root: Option<String>,
    pub files_loaded: Vec<String>,
    pub document_root: Option<String>,
    pub global_log_paths: Vec<String>,
    pub directory_indexes: Vec<String>,
    pub protocols: Vec<String>,
    pub server_tokens: Option<String>,
    pub server_signature_off: bool,
    pub trace_off: bool,
    pub deflate_enabled: bool,
    pub cache_control_configured: bool,
    pub dotfiles_blocked: bool,
    pub htfiles_blocked: bool,
    pub indexes_disabled: bool,
    pub allowed_methods: Vec<String>,
    pub remote_ip_header: Option<String>,
    pub log_formats: Vec<LogFormatInfo>,
    pub global_security_headers: VHostSecurityHeaders,
    pub vhosts: Vec<VHostInfo>,
    pub rules: Vec<RoutingRule>,
    pub findings: Vec<ConfigFinding>,
}

/// Resolution result when testing a URL path against configured Apache rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleResolution {
    Redirect {
        status: u16,
        target: String,
        source: String,
    },
    Passthrough {
        internal_path: String,
        source: String,
    },
    Alias {
        fs_path: String,
        source: String,
    },
    Deny {
        status: u16,
        source: String,
    },
}

#[derive(Clone)]
enum ScopeRestriction {
    SiteWide,
    Narrow,
    Location(String),
    Directory(String),
}

struct ContainerFrame {
    tag_name: String,
    restriction: ScopeRestriction,
    is_dotfile_guard: bool,
    is_htfile_guard: bool,
    suppresses_unconditional_rules: bool,
    is_inactive_conditional: bool,
    prev_rewrite_engine: Option<Option<bool>>,
}

#[derive(Clone)]
enum PostureAction {
    SecurityHeaders(VHostSecurityHeaders),
    AllowedMethods(Vec<String>),
    IndexesDisabled { disabled: bool },
    DotfileProtection { dotfiles: bool, htfiles: bool },
}

#[derive(Clone)]
struct ScopedPostureEvent {
    vhost_idx: Option<usize>,
    dirs: Vec<String>,
    action: PostureAction,
}

#[derive(Default)]
struct VHostBuilder {
    listen: String,
    port: Option<u16>,
    ssl: bool,
    server_name: Option<String>,
    server_aliases: Vec<String>,
    document_root: Option<String>,
    access_log: Option<String>,
    access_log_format: Option<String>,
    error_log: Option<String>,
    raw_log_paths: Vec<String>,
    has_root_deny: bool,
    has_catchall_redirect: bool,
    redirects_to_https: bool,
    rewrite_inherit: bool,
    security_headers: VHostSecurityHeaders,
    posture_events: Vec<(Vec<String>, PostureAction)>,
    rules: Vec<RoutingRule>,
    rule_count: usize,
    source_file: String,
    rewrite_engine: Option<bool>,
    pending_host_cond: bool,
    pending_https_upgrade_cond: bool,
    pending_uri_conds: Vec<(String, bool, bool)>,
    pending_front_controller_cond: bool,
}

#[derive(Default)]
struct ParseState {
    active_include_stack: Vec<PathBuf>,
    files_seen: HashSet<String>,
    defines: HashMap<String, String>,
    current_vhost: Option<VHostBuilder>,
    container_stack: Vec<ContainerFrame>,
    global_rewrite_engine: Option<bool>,
    global_pending_host_cond: bool,
    global_pending_https_upgrade_cond: bool,
    global_pending_uri_conds: Vec<(String, bool, bool)>,
    global_pending_front_controller_cond: bool,
}

impl HttpdConfig {
    /// Parses an Apache configuration root (such as `/etc/httpd`) following `Include` and
    /// `IncludeOptional` directives. Returns `None` if `httpd_dir` does not exist.
    pub fn load(httpd_dir: &Path) -> Option<Self> {
        if !httpd_dir.exists() {
            return None;
        }

        let mut cfg = Self {
            httpd_dir: httpd_dir.to_string_lossy().into_owned(),
            ..Self::default()
        };
        let mut state = ParseState::default();
        let mut log_format_map: HashMap<String, LogFormatInfo> = HashMap::new();
        let mut posture_events: Vec<ScopedPostureEvent> = Vec::new();

        let base_dir = if httpd_dir.is_file() {
            let parent = httpd_dir.parent().unwrap_or(httpd_dir);
            if parent.file_name().is_some_and(|n| n == "conf") {
                parent.parent().unwrap_or(parent).to_path_buf()
            } else {
                parent.to_path_buf()
            }
        } else {
            httpd_dir.to_path_buf()
        };

        // Pre-seed Debian/Ubuntu `/etc/apache2/envvars` definitions (`${APACHE_LOG_DIR}`, etc.)
        // when `apache2.conf` or `envvars` is present so `CustomLog ${APACHE_LOG_DIR}/access.log`
        // and `IncludeOptional sites-enabled/*.conf` resolve identically to live `apachectl`.
        let is_debian_layout = base_dir.join("apache2.conf").is_file()
            || base_dir.join("envvars").is_file()
            || httpd_dir
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("apache2.conf"));
        if is_debian_layout {
            seed_debian_apache2_envvars(&base_dir, &mut state.defines);
        }

        if httpd_dir.is_file() {
            parse_conf_file(
                &base_dir,
                httpd_dir,
                0,
                &mut state,
                &mut cfg,
                &mut log_format_map,
                &mut posture_events,
            );
        } else if httpd_dir.join("conf/httpd.conf").is_file() {
            parse_conf_file(
                &base_dir,
                &httpd_dir.join("conf/httpd.conf"),
                0,
                &mut state,
                &mut cfg,
                &mut log_format_map,
                &mut posture_events,
            );
        } else if httpd_dir.join("httpd.conf").is_file() {
            parse_conf_file(
                &base_dir,
                &httpd_dir.join("httpd.conf"),
                0,
                &mut state,
                &mut cfg,
                &mut log_format_map,
                &mut posture_events,
            );
        } else if httpd_dir.join("apache2.conf").is_file() {
            parse_conf_file(
                &base_dir,
                &httpd_dir.join("apache2.conf"),
                0,
                &mut state,
                &mut cfg,
                &mut log_format_map,
                &mut posture_events,
            );
        } else {
            for candidate in expand_conf_glob(&base_dir, None, "*.conf")
                .into_iter()
                .chain(expand_conf_glob(&base_dir, None, "conf.d/*.conf"))
                .chain(expand_conf_glob(&base_dir, None, "conf-enabled/*.conf"))
                .chain(expand_conf_glob(&base_dir, None, "sites-enabled/*.conf"))
            {
                parse_conf_file(
                    &base_dir,
                    &candidate,
                    0,
                    &mut state,
                    &mut cfg,
                    &mut log_format_map,
                    &mut posture_events,
                );
            }
        }

        if let Some(vh) = state.current_vhost.take() {
            finalize_vhost(
                vh,
                &cfg.document_root,
                &mut cfg.vhosts,
                &mut cfg.rules,
                &mut posture_events,
            );
        }

        if cfg.files_loaded.is_empty() {
            return None;
        }

        if cfg.directory_indexes.is_empty() {
            cfg.directory_indexes.push("index.html".to_string());
        }

        let mut formats: Vec<LogFormatInfo> = log_format_map.into_values().collect();
        formats.sort_by(|a, b| a.nickname.cmp(&b.nickname));
        cfg.log_formats = formats;

        // Tag rules belonging to finalized sinkhole VirtualHosts so URL rule resolution
        // never treats a catch-all sinkhole `Redirect 403 /` as handling normal site routes.
        for rule in &mut cfg.rules {
            if let Some(ref rvh) = rule.vhost
                && cfg.vhosts.iter().any(|vh| {
                    vh.is_sinkhole
                        && vh.port == rule.port
                        && vh
                            .server_name
                            .as_deref()
                            .is_some_and(|sn| sn.eq_ignore_ascii_case(rvh))
                })
            {
                rule.is_sinkhole = true;
            }
        }

        // Replay site-wide and `<Directory>`-scoped posture events now that global and per-VHost
        // DocumentRoots across all included files are finalized.
        apply_scoped_posture_events(&mut cfg, posture_events);

        cfg.findings = audit_httpd_posture(&cfg);
        Some(cfg)
    }

    /// Maps an access or error log filename (including rotated suffixes like `-20261122` or `.gz`)
    /// to `(Option<canonical_vhost>, is_sinkhole)` using configured `CustomLog` / `ErrorLog` directives.
    pub fn match_log_source(&self, source_name: &str) -> Option<(Option<&str>, bool)> {
        let base = strip_rotation_suffix(source_name);
        for vh in &self.vhosts {
            let matches_access = vh
                .access_log
                .as_deref()
                .is_some_and(|al| al.eq_ignore_ascii_case(&base));
            let matches_error = vh
                .error_log
                .as_deref()
                .is_some_and(|el| el.eq_ignore_ascii_case(&base));
            if matches_access || matches_error {
                if vh.is_sinkhole {
                    return Some((None, true));
                }
                return Some((vh.server_name.as_deref(), false));
            }
        }
        None
    }

    /// Returns all configured non-sinkhole exact or wildcard `ServerName` and `ServerAlias` hostnames.
    pub fn all_site_hosts(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for vh in &self.vhosts {
            if vh.is_sinkhole {
                continue;
            }
            if let Some(ref name) = vh.server_name {
                out.insert(name.clone());
            }
            for alias in &vh.server_aliases {
                out.insert(alias.clone());
            }
        }
        out
    }

    /// Checks whether `host` matches any configured non-sinkhole `ServerName` or `ServerAlias`
    /// (including wildcard `ServerAlias *.example.com` patterns).
    pub fn matches_site_host(&self, host: &str) -> bool {
        let norm = normalize_vhost_name(host);
        if norm.is_empty() {
            return false;
        }
        self.vhosts.iter().any(|vh| {
            !vh.is_sinkhole
                && (vh
                    .server_name
                    .as_deref()
                    .is_some_and(|sn| vhost_pattern_matches(sn, &norm))
                    || vh
                        .server_aliases
                        .iter()
                        .any(|al| vhost_pattern_matches(al, &norm)))
        })
    }

    /// Returns the primary `ServerName`s of all non-sinkhole `<VirtualHost>` blocks whose
    /// `DocumentRoot` resolves to `doc_root`.
    pub fn vhosts_for_document_root(&self, doc_root: &Path) -> Vec<String> {
        let target_canon = fs::canonicalize(doc_root)
            .unwrap_or_else(|_| doc_root.to_path_buf())
            .to_string_lossy()
            .trim_end_matches('/')
            .to_string();
        let mut out = Vec::new();
        for vh in &self.vhosts {
            if vh.is_sinkhole {
                continue;
            }
            if let Some(ref dr) = vh.document_root {
                let dr_path = Path::new(dr);
                let vh_canon = fs::canonicalize(dr_path)
                    .unwrap_or_else(|_| dr_path.to_path_buf())
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_string();
                if vh_canon == target_canon
                    && let Some(ref sn) = vh.server_name
                    && !out.contains(sn)
                {
                    out.push(sn.clone());
                }
            }
        }
        out
    }

    /// Returns `(dotfiles_blocked, htfiles_blocked)` effective for `doc_root`, combining global
    /// rules with any matching non-sinkhole `<VirtualHost>` rules.
    pub fn protection_for_document_root(&self, doc_root: &Path) -> (bool, bool) {
        let target_canon = fs::canonicalize(doc_root)
            .unwrap_or_else(|_| doc_root.to_path_buf())
            .to_string_lossy()
            .trim_end_matches('/')
            .to_string();
        let mut dotfiles = self.dotfiles_blocked;
        let mut htfiles = self.htfiles_blocked || dotfiles;
        for vh in &self.vhosts {
            if vh.is_sinkhole {
                continue;
            }
            let Some(ref dr) = vh.document_root else {
                continue;
            };
            let dr_path = Path::new(dr);
            let vh_canon = fs::canonicalize(dr_path)
                .unwrap_or_else(|_| dr_path.to_path_buf())
                .to_string_lossy()
                .trim_end_matches('/')
                .to_string();
            if vh_canon == target_canon {
                dotfiles |= vh.dotfiles_blocked;
                htfiles |= vh.htfiles_blocked || dotfiles;
            }
        }
        (dotfiles, htfiles)
    }

    /// Returns all distinct configured `DocumentRoot` paths (live non-sinkhole vhosts first,
    /// followed by global `DocumentRoot`).
    pub fn configured_document_roots(&self) -> Vec<PathBuf> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for vh in &self.vhosts {
            if vh.is_sinkhole {
                continue;
            }
            if let Some(ref dr) = vh.document_root
                && seen.insert(dr.clone())
            {
                out.push(PathBuf::from(dr));
            }
        }
        if let Some(ref dr) = self.document_root
            && seen.insert(dr.clone())
        {
            out.push(PathBuf::from(dr));
        }
        out
    }

    /// Returns all distinct log parent directories configured via `CustomLog` and `ErrorLog`
    /// (live non-sinkhole vhosts first, then global directives, then sinkhole vhosts), resolving
    /// relative paths such as `logs/access_log` against `httpd_dir` / `ServerRoot` and symlinks.
    pub fn configured_log_dirs(&self) -> Vec<PathBuf> {
        let httpd_path = Path::new(&self.httpd_dir);
        let httpd_base = if httpd_path.is_file() {
            httpd_path.parent().unwrap_or(httpd_path)
        } else {
            httpd_path
        };

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut push_raw = |raw: &str| {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('|')
                || trimmed.eq_ignore_ascii_case("syslog")
                || trimmed
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("syslog:"))
            {
                return;
            }
            let path = Path::new(trimmed);
            if path.is_absolute() {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let resolved =
                        fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                    if seen.insert(resolved.clone()) {
                        out.push(resolved);
                    }
                }
            } else {
                let rel_parent = path.parent().unwrap_or_else(|| Path::new(""));
                let mut bases: Vec<&Path> = vec![httpd_base];
                if let Some(ref sr) = self.server_root {
                    let sr_path = Path::new(sr.trim());
                    if !sr_path.as_os_str().is_empty() && sr_path != httpd_base {
                        bases.push(sr_path);
                    }
                }
                for base in bases {
                    let joined = base.join(rel_parent);
                    let resolved = fs::canonicalize(&joined).unwrap_or(joined);
                    if seen.insert(resolved.clone()) {
                        out.push(resolved);
                    }
                }
            }
        };

        for vh in &self.vhosts {
            if !vh.is_sinkhole {
                for raw in &vh.raw_log_paths {
                    push_raw(raw);
                }
            }
        }
        for raw in &self.global_log_paths {
            push_raw(raw);
        }
        for vh in &self.vhosts {
            if vh.is_sinkhole {
                for raw in &vh.raw_log_paths {
                    push_raw(raw);
                }
            }
        }
        out
    }

    /// Returns the configured `DocumentRoot` for a specific `vhost` (matching `ServerName` or
    /// `ServerAlias` including wildcards, preferring SSL `:443` blocks), falling back to global `DocumentRoot`.
    pub fn document_root_for_vhost(&self, vhost: Option<&str>) -> Option<&str> {
        if let Some(raw_vh) = vhost {
            let norm = normalize_vhost_name(raw_vh);
            if !norm.is_empty() {
                for exact_only in [true, false] {
                    for prefer_ssl in [true, false] {
                        for vh in &self.vhosts {
                            if vh.is_sinkhole || (prefer_ssl && !vh.ssl) || (!prefer_ssl && vh.ssl)
                            {
                                continue;
                            }
                            let matches = if exact_only {
                                vh.server_name
                                    .as_deref()
                                    .is_some_and(|sn| sn.eq_ignore_ascii_case(&norm))
                                    || vh
                                        .server_aliases
                                        .iter()
                                        .any(|al| al.eq_ignore_ascii_case(&norm))
                            } else {
                                vh.server_name
                                    .as_deref()
                                    .is_some_and(|sn| vhost_pattern_matches(sn, &norm))
                                    || vh
                                        .server_aliases
                                        .iter()
                                        .any(|al| vhost_pattern_matches(al, &norm))
                            };
                            if matches && let Some(ref dr) = vh.document_root {
                                return Some(dr.as_str());
                            }
                        }
                    }
                }
            }
        }
        self.document_root.as_deref().or_else(|| {
            self.vhosts
                .iter()
                .find(|v| !v.is_sinkhole && v.document_root.is_some())
                .and_then(|v| v.document_root.as_deref())
        })
    }

    fn vhost_has_rewrite_inherit(&self, norm_vhost: &str) -> bool {
        self.vhosts.iter().any(|vh| {
            !vh.is_sinkhole
                && vh.rewrite_inherit
                && (vh
                    .server_name
                    .as_deref()
                    .is_some_and(|sn| vhost_pattern_matches(sn, norm_vhost))
                    || vh
                        .server_aliases
                        .iter()
                        .any(|al| vhost_pattern_matches(al, norm_vhost)))
        })
    }

    /// Tests whether `url_path` is handled by an active Apache `RewriteRule`, `Redirect`, or `Alias`
    /// (excluding catch-all HTTP->HTTPS, `www`->apex host redirects, and conditional `!-f` front controllers).
    pub fn resolve_url_rule(&self, vhost: Option<&str>, url_path: &str) -> Option<RuleResolution> {
        let norm_target_vh = vhost.map(normalize_vhost_name).filter(|s| !s.is_empty());
        let effective_docroot = self.document_root_for_vhost(norm_target_vh.as_deref());

        // Prefer SSL (443) or port-agnostic rules over port-80 HTTP->HTTPS catch-alls
        for prefer_ssl in [true, false] {
            for rule in &self.rules {
                if rule.is_sinkhole || rule.host_only_condition || rule.conditional_front_controller
                {
                    continue;
                }
                let is_port80 = rule.port == Some(80);
                let is_non_ssl_vhost_port = !rule.vhost_ssl && rule.port.is_some();
                if prefer_ssl && is_non_ssl_vhost_port {
                    continue;
                }
                if !prefer_ssl && !is_non_ssl_vhost_port {
                    continue;
                }

                if let Some(ref target_vh) = norm_target_vh {
                    if let Some(ref rule_vh) = rule.vhost {
                        let matches_name = vhost_pattern_matches(rule_vh, target_vh)
                            || rule
                                .vhost_aliases
                                .iter()
                                .any(|al| vhost_pattern_matches(al, target_vh));
                        if !matches_name {
                            continue;
                        }
                    } else if rule.from_unnamed_vhost {
                        continue;
                    } else if rule.is_mod_rewrite
                        && !self.vhost_has_rewrite_inherit(target_vh)
                        && !self.vhosts.is_empty()
                    {
                        // Global server-scope RewriteRules do not inherit into VirtualHosts
                        // unless the VirtualHost configures `RewriteOptions Inherit`.
                        continue;
                    }
                }

                // Skip port-80 HTTP->HTTPS upgrade catch-alls (`RewriteRule .* https://...`)
                // and whole-vhost catch-all redirects when `vhost` is unspecified.
                if rule.kind == RoutingRuleKind::Redirect
                    && ((is_port80 && rule.target.to_ascii_lowercase().starts_with("https://"))
                        || norm_target_vh.is_none())
                    && rule_matches_catchall_probe(rule)
                {
                    continue;
                }

                if let Some(ref loc_pfx) = rule.location_prefix
                    && !prefix_path_matches(loc_pfx, url_path)
                {
                    continue;
                }

                // Determine `<Directory>`-scoped sub-prefix (if any) relative to `effective_docroot`.
                let mut dir_match_subpath: Option<&str> = None;
                if let Some(ref rule_dir) = rule.directory_context {
                    if let Some(dr) = effective_docroot {
                        let clean_dr = dr.trim().trim_end_matches('/');
                        if rule_dir == clean_dr {
                            dir_match_subpath = Some(url_path.trim_start_matches('/'));
                        } else if let Some(sub_rel) = rule_dir.strip_prefix(clean_dr)
                            && sub_rel.starts_with('/')
                        {
                            if !prefix_path_matches(sub_rel, url_path) {
                                continue;
                            }
                            let stripped = url_path
                                .strip_prefix(sub_rel)
                                .unwrap_or("")
                                .trim_start_matches('/');
                            dir_match_subpath = Some(stripped);
                        } else if !dir_covers_path(rule_dir, clean_dr) {
                            // Rule lives inside a `<Directory>` completely outside this DocumentRoot
                            continue;
                        } else {
                            dir_match_subpath = Some(url_path.trim_start_matches('/'));
                        }
                    } else {
                        dir_match_subpath = Some(url_path.trim_start_matches('/'));
                    }
                }

                if !uri_conditions_pass(&rule.uri_conditions, url_path) {
                    continue;
                }

                if rule.is_regex {
                    let Some(ref ast) = rule.compiled_rx else {
                        continue;
                    };
                    if rule.negated_pattern {
                        match eval_rx_for_rule(
                            ast,
                            url_path,
                            dir_match_subpath,
                            rule.case_insensitive,
                        ) {
                            RxOutcome::NoMatch => {
                                let empty_caps: CaptureSlots = [None; 10];
                                let expanded =
                                    expand_regex_target(&rule.target, url_path, &[], &empty_caps);
                                return Some(build_rule_resolution(rule, expanded));
                            }
                            RxOutcome::Matched(_) | RxOutcome::StepLimitExceeded => continue,
                        }
                    } else {
                        match eval_rx_for_rule(
                            ast,
                            url_path,
                            dir_match_subpath,
                            rule.case_insensitive,
                        ) {
                            RxOutcome::Matched(boxed) => {
                                let (matched_input, caps) = *boxed;
                                let expanded = expand_regex_target(
                                    &rule.target,
                                    url_path,
                                    &matched_input,
                                    &caps,
                                );
                                return Some(build_rule_resolution(rule, expanded));
                            }
                            RxOutcome::StepLimitExceeded => continue,
                            RxOutcome::NoMatch => {}
                        }
                    }
                } else if prefix_path_matches(&rule.pattern, url_path) {
                    let expanded = expand_prefix_target(&rule.pattern, &rule.target, url_path);
                    return Some(build_rule_resolution(rule, expanded));
                }
            }
        }
        None
    }
}

fn build_rule_resolution(rule: &RoutingRule, expanded: String) -> RuleResolution {
    match rule.kind {
        RoutingRuleKind::Redirect => RuleResolution::Redirect {
            status: rule.status_code.unwrap_or(302),
            target: expanded,
            source: rule.source.clone(),
        },
        RoutingRuleKind::Passthrough => {
            let clean_internal = expanded
                .split(['?', '#'])
                .next()
                .unwrap_or(&expanded)
                .to_string();
            RuleResolution::Passthrough {
                internal_path: clean_internal,
                source: rule.source.clone(),
            }
        }
        RoutingRuleKind::Alias => RuleResolution::Alias {
            fs_path: expanded,
            source: rule.source.clone(),
        },
        RoutingRuleKind::Deny => RuleResolution::Deny {
            status: rule.status_code.unwrap_or(403),
            source: rule.source.clone(),
        },
    }
}

fn uri_conditions_pass(conds: &[UriCondition], url_path: &str) -> bool {
    for cond in conds {
        let Some(ref ast) = cond.compiled_rx else {
            return false;
        };
        match eval_rx_single(ast, url_path, cond.case_insensitive) {
            RxOutcome::Matched(_) => {
                if cond.negated {
                    return false;
                }
            }
            RxOutcome::NoMatch => {
                if !cond.negated {
                    return false;
                }
            }
            RxOutcome::StepLimitExceeded => return false,
        }
    }
    true
}

fn rule_matches_catchall_probe(rule: &RoutingRule) -> bool {
    const PROBE: &str = "/__webstats_catchall_probe_9f3a__";
    if rule.location_prefix.is_some() || !uri_conditions_pass(&rule.uri_conditions, PROBE) {
        return false;
    }
    if rule.is_regex {
        let Some(ref ast) = rule.compiled_rx else {
            return false;
        };
        let sub = rule.directory_context.as_ref().map(|_| &PROBE[1..]);
        let outcome = eval_rx_for_rule(ast, PROBE, sub, rule.case_insensitive);
        if rule.negated_pattern {
            matches!(outcome, RxOutcome::NoMatch)
        } else {
            matches!(outcome, RxOutcome::Matched(_))
        }
    } else {
        prefix_path_matches(&rule.pattern, PROBE)
    }
}

fn vhost_pattern_matches(pattern: &str, target_host: &str) -> bool {
    if pattern.eq_ignore_ascii_case(target_host) {
        return true;
    }
    if pattern.contains('*') || pattern.contains('?') {
        return wildcard_match(
            &pattern.to_ascii_lowercase(),
            &target_host.to_ascii_lowercase(),
        );
    }
    false
}

fn strip_rotation_suffix(source_name: &str) -> String {
    let fname = Path::new(source_name)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| source_name.to_string());

    let no_gz = fname
        .strip_suffix(".gz")
        .or_else(|| fname.strip_suffix(".GZ"))
        .unwrap_or(&fname);

    // Strip `-YYYYMMDD` or `.1` rotation suffixes
    if let Some((base, tail)) = no_gz.rsplit_once('-')
        && tail.len() == 8
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        return base.to_string();
    }
    if let Some((base, tail)) = no_gz.rsplit_once('.')
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        return base.to_string();
    }
    no_gz.to_string()
}

fn parse_conf_file(
    base_dir: &Path,
    file_path: &Path,
    depth: usize,
    state: &mut ParseState,
    cfg: &mut HttpdConfig,
    log_format_map: &mut HashMap<String, LogFormatInfo>,
    posture_events: &mut Vec<ScopedPostureEvent>,
) {
    if depth > MAX_INCLUDE_DEPTH {
        return;
    }
    let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if state.active_include_stack.contains(&canonical) {
        return;
    }

    let Some(raw_bytes) = read_capped_conf_bytes(file_path) else {
        return;
    };
    let lossy = String::from_utf8_lossy(&raw_bytes);
    let raw_text = lossy.strip_prefix('\u{feff}').unwrap_or(&lossy);

    state.active_include_stack.push(canonical);

    let rel_name = file_path
        .strip_prefix(base_dir)
        .unwrap_or(file_path)
        .to_string_lossy()
        .into_owned();
    if state.files_seen.insert(rel_name.clone()) {
        cfg.files_loaded.push(rel_name.clone());
    }

    // Join backslash-continued lines while preserving starting line numbers
    let logical_lines = join_continued_lines(raw_text);

    for (line_no, line) in logical_lines {
        let comment_stripped = strip_apache_line_comment(&line).trim();
        if comment_stripped.is_empty() {
            continue;
        }
        let expanded_line = expand_apache_defines(comment_stripped, &state.defines);
        let trimmed = expanded_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Opening / closing XML-like container tags
        if let Some(tag_inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let tag_trim = tag_inner.trim();
            if let Some(close_name) = tag_trim.strip_prefix('/') {
                let close_lower = close_name.trim().to_ascii_lowercase();
                if close_lower == "virtualhost" {
                    state.container_stack.clear();
                    if let Some(vh) = state.current_vhost.take() {
                        finalize_vhost(
                            vh,
                            &cfg.document_root,
                            &mut cfg.vhosts,
                            &mut cfg.rules,
                            posture_events,
                        );
                    }
                } else if let Some(pos) = state
                    .container_stack
                    .iter()
                    .rposition(|frame| frame.tag_name == close_lower)
                {
                    for frame in state.container_stack.drain(pos..).rev() {
                        if let Some(prev_re) = frame.prev_rewrite_engine {
                            if let Some(ref mut vh) = state.current_vhost {
                                vh.rewrite_engine = prev_re;
                            } else {
                                state.global_rewrite_engine = prev_re;
                            }
                        }
                    }
                    if let Some(ref mut vh) = state.current_vhost {
                        vh.pending_host_cond = false;
                        vh.pending_https_upgrade_cond = false;
                        vh.pending_uri_conds.clear();
                        vh.pending_front_controller_cond = false;
                    } else {
                        state.global_pending_host_cond = false;
                        state.global_pending_https_upgrade_cond = false;
                        state.global_pending_uri_conds.clear();
                        state.global_pending_front_controller_cond = false;
                    }
                }
                continue;
            }

            let mut tag_parts = tag_trim.splitn(2, char::is_whitespace);
            let tag_name = tag_parts.next().unwrap_or("").to_ascii_lowercase();
            let raw_arg = tag_parts.next().unwrap_or("").trim();
            let (effective_tag_name, tag_arg) = if let Some(after_tilde) = raw_arg.strip_prefix('~')
                && matches!(tag_name.as_str(), "files" | "directory" | "location")
            {
                let mapped = match tag_name.as_str() {
                    "files" => "filesmatch",
                    "directory" => "directorymatch",
                    "location" => "locationmatch",
                    _ => unreachable!(),
                };
                (mapped, unquote(after_tilde.trim()))
            } else {
                (tag_name.as_str(), unquote(raw_arg))
            };

            if tag_name == "virtualhost" {
                if let Some(prev_vh) = state.current_vhost.take() {
                    finalize_vhost(
                        prev_vh,
                        &cfg.document_root,
                        &mut cfg.vhosts,
                        &mut cfg.rules,
                        posture_events,
                    );
                }
                state.container_stack.clear();
                let port = extract_port_from_listen(&tag_arg);
                state.current_vhost = Some(VHostBuilder {
                    listen: tag_arg,
                    port,
                    ssl: port == Some(443),
                    source_file: format!("{}:{}", rel_name, line_no),
                    ..VHostBuilder::default()
                });
            } else {
                let is_dotfile_guard =
                    matches!(
                        effective_tag_name,
                        "directorymatch" | "filesmatch" | "files"
                    ) && is_general_dotfile_guard_tag(effective_tag_name, &tag_arg);
                let is_htfile_guard = matches!(effective_tag_name, "files" | "filesmatch")
                    && is_htfile_guard_tag(&tag_arg);
                let suppresses_unconditional_rules = container_suppresses_unconditional_rules(
                    effective_tag_name,
                    &tag_arg,
                    &state.defines,
                );
                let is_inactive_conditional = matches!(effective_tag_name, "ifdefine" | "ifmodule")
                    && suppresses_unconditional_rules;
                let restriction = classify_container_scope(effective_tag_name, &tag_arg);
                state.container_stack.push(ContainerFrame {
                    tag_name,
                    restriction,
                    is_dotfile_guard,
                    is_htfile_guard,
                    suppresses_unconditional_rules,
                    is_inactive_conditional,
                    prev_rewrite_engine: None,
                });
            }
            continue;
        }

        let tokens = tokenize_apache_directive(trimmed);
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_ascii_lowercase();
        let args = &tokens[1..];

        if directive == "require"
            && args.len() >= 2
            && args[0].eq_ignore_ascii_case("all")
            && args[1].eq_ignore_ascii_case("denied")
        {
            let dotfiles = state.container_stack.iter().any(|f| f.is_dotfile_guard);
            let htfiles = dotfiles || state.container_stack.iter().any(|f| f.is_htfile_guard);
            if (dotfiles || htfiles)
                && let Some(dirs) = active_dotfile_dirs(&state.container_stack)
            {
                record_posture_event(
                    &mut state.current_vhost,
                    posture_events,
                    dirs,
                    PostureAction::DotfileProtection { dotfiles, htfiles },
                );
            }
        }

        match directive.as_str() {
            "include" | "includeoptional" => {
                if let Some(pattern) = args.first() {
                    let sr = cfg.server_root.clone();
                    for inc_path in expand_conf_glob(base_dir, sr.as_deref(), pattern) {
                        parse_conf_file(
                            base_dir,
                            &inc_path,
                            depth + 1,
                            state,
                            cfg,
                            log_format_map,
                            posture_events,
                        );
                    }
                }
            }
            "define" => {
                if let Some(var_name) = args.first()
                    && !var_name.is_empty()
                {
                    let val = args.get(1).cloned().unwrap_or_else(|| "1".to_string());
                    state.defines.insert(var_name.clone(), val);
                }
            }
            "undefine" => {
                if let Some(var_name) = args.first() {
                    state.defines.remove(var_name);
                }
            }
            "serverroot" => {
                if let Some(sr) = args.first()
                    && state.current_vhost.is_none()
                {
                    cfg.server_root = Some(sr.clone());
                }
            }
            "documentroot" => {
                if let Some(dr) = args.first() {
                    let resolved = resolve_docroot_path(base_dir, cfg.server_root.as_deref(), dr);
                    if let Some(ref mut vh) = state.current_vhost {
                        vh.document_root = Some(resolved);
                    } else {
                        cfg.document_root = Some(resolved);
                    }
                }
            }
            "servername" => {
                if let Some(raw_name) = args.first() {
                    let host = normalize_vhost_name(raw_name);
                    if let Some(ref mut vh) = state.current_vhost {
                        vh.server_name = Some(host);
                    }
                }
            }
            "serveralias" => {
                if let Some(ref mut vh) = state.current_vhost {
                    for raw_alias in args {
                        let host = normalize_vhost_name(raw_alias);
                        if !host.is_empty() {
                            vh.server_aliases.push(host);
                        }
                    }
                }
            }
            "sslengine" => {
                if args.first().is_some_and(|v| v.eq_ignore_ascii_case("on"))
                    && let Some(ref mut vh) = state.current_vhost
                {
                    vh.ssl = true;
                }
            }
            "sslcertificatefile" => {
                if let Some(ref mut vh) = state.current_vhost {
                    vh.ssl = true;
                }
            }
            "customlog" => {
                if let Some(raw_path) = args.first()
                    && !raw_path.starts_with('|')
                {
                    let base = basename_of(raw_path);
                    let fmt = args.get(1).cloned();
                    if let Some(ref mut vh) = state.current_vhost {
                        vh.access_log = Some(base);
                        vh.access_log_format = fmt;
                        vh.raw_log_paths.push(raw_path.clone());
                    } else {
                        cfg.global_log_paths.push(raw_path.clone());
                    }
                }
            }
            "errorlog" => {
                if let Some(raw_path) = args.first()
                    && !raw_path.starts_with('|')
                    && !raw_path.eq_ignore_ascii_case("syslog")
                    && !raw_path
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("syslog:"))
                {
                    let base = basename_of(raw_path);
                    if let Some(ref mut vh) = state.current_vhost {
                        vh.error_log = Some(base);
                        vh.raw_log_paths.push(raw_path.clone());
                    } else {
                        cfg.global_log_paths.push(raw_path.clone());
                    }
                }
            }
            "logformat" => {
                if args.len() >= 2 {
                    let fmt_str = &args[0];
                    let nick = &args[1];
                    log_format_map.insert(
                        nick.clone(),
                        LogFormatInfo {
                            nickname: nick.clone(),
                            format: fmt_str.clone(),
                            has_vhost: fmt_str.contains("%v") || fmt_str.contains("%V"),
                            has_duration: fmt_str.contains("%D")
                                || fmt_str.contains("%T")
                                || fmt_str.contains("}T"),
                            has_forwarded_for: fmt_str
                                .to_ascii_lowercase()
                                .contains("x-forwarded-for"),
                        },
                    );
                }
            }
            "remoteipheader" => {
                if let Some(hdr) = args.first() {
                    cfg.remote_ip_header = Some(hdr.clone());
                }
            }
            "directoryindex" => {
                if active_scope_dirs(&state.container_stack).is_some() {
                    if state.current_vhost.is_none()
                        && state
                            .container_stack
                            .iter()
                            .all(|f| matches!(f.restriction, ScopeRestriction::SiteWide))
                    {
                        cfg.directory_indexes.clear();
                    }
                    for idx_file in args {
                        if !idx_file.is_empty()
                            && !idx_file.eq_ignore_ascii_case("disabled")
                            && !cfg.directory_indexes.contains(idx_file)
                        {
                            cfg.directory_indexes.push(idx_file.clone());
                        }
                    }
                }
            }
            "protocols" => {
                cfg.protocols = args.to_vec();
            }
            "servertokens" => {
                if let Some(tok) = args.first() {
                    cfg.server_tokens = Some(tok.clone());
                }
            }
            "serversignature" => {
                if args.first().is_some_and(|v| v.eq_ignore_ascii_case("off")) {
                    cfg.server_signature_off = true;
                }
            }
            "traceenable" => {
                if args.first().is_some_and(|v| v.eq_ignore_ascii_case("off")) {
                    cfg.trace_off = true;
                }
            }
            "require" => {
                if args
                    .first()
                    .is_some_and(|a| a.eq_ignore_ascii_case("method"))
                    && let Some(dirs) = active_scope_dirs(&state.container_stack)
                {
                    let methods: Vec<String> = args[1..]
                        .iter()
                        .map(|m| m.trim().to_ascii_uppercase())
                        .filter(|m| !m.is_empty())
                        .collect();
                    if !methods.is_empty() {
                        record_posture_event(
                            &mut state.current_vhost,
                            posture_events,
                            dirs,
                            PostureAction::AllowedMethods(methods),
                        );
                    }
                }
            }
            "options" => {
                if let Some(dirs) = active_scope_dirs(&state.container_stack) {
                    let toggle = if args.iter().any(|a| {
                        a.eq_ignore_ascii_case("-indexes") || a.eq_ignore_ascii_case("none")
                    }) {
                        Some(true)
                    } else if args.iter().any(|a| {
                        a.eq_ignore_ascii_case("+indexes") || a.eq_ignore_ascii_case("indexes")
                    }) {
                        Some(false)
                    } else {
                        None
                    };
                    if let Some(disabled) = toggle {
                        record_posture_event(
                            &mut state.current_vhost,
                            posture_events,
                            dirs,
                            PostureAction::IndexesDisabled { disabled },
                        );
                    }
                }
            }
            "addoutputfilterbytype" | "setoutputfilter" => {
                if args.iter().any(|a| {
                    a.eq_ignore_ascii_case("DEFLATE") || a.eq_ignore_ascii_case("BROTLI_COMPRESS")
                }) {
                    cfg.deflate_enabled = true;
                }
            }
            "expiresactive" => {
                if args.first().is_some_and(|v| v.eq_ignore_ascii_case("on")) {
                    cfg.cache_control_configured = true;
                }
            }
            "header" => {
                if let Some(dirs) = active_scope_dirs(&state.container_stack) {
                    let mut parsed_headers = VHostSecurityHeaders::default();
                    inspect_header_directive(
                        args,
                        Some(&mut parsed_headers),
                        &mut cfg.cache_control_configured,
                    );
                    record_posture_event(
                        &mut state.current_vhost,
                        posture_events,
                        dirs,
                        PostureAction::SecurityHeaders(parsed_headers),
                    );
                } else {
                    inspect_header_directive(args, None, &mut cfg.cache_control_configured);
                }
            }
            "rewriteengine" => {
                if let Some(mode) = args.first() {
                    let enabled = if mode.eq_ignore_ascii_case("on") {
                        Some(true)
                    } else if mode.eq_ignore_ascii_case("off") {
                        Some(false)
                    } else {
                        None
                    };
                    if let Some(val) = enabled {
                        let in_inactive_cond = state
                            .container_stack
                            .iter()
                            .any(|f| f.is_inactive_conditional);
                        if !in_inactive_cond {
                            if let Some(top) = state.container_stack.last_mut() {
                                let cur = match state.current_vhost.as_ref() {
                                    Some(vh) => vh.rewrite_engine,
                                    None => state.global_rewrite_engine,
                                };
                                top.prev_rewrite_engine.get_or_insert(cur);
                            }
                            if let Some(ref mut vh) = state.current_vhost {
                                vh.rewrite_engine = Some(val);
                                if !val {
                                    vh.pending_host_cond = false;
                                    vh.pending_https_upgrade_cond = false;
                                    vh.pending_uri_conds.clear();
                                    vh.pending_front_controller_cond = false;
                                }
                            } else {
                                state.global_rewrite_engine = Some(val);
                                if !val {
                                    state.global_pending_host_cond = false;
                                    state.global_pending_https_upgrade_cond = false;
                                    state.global_pending_uri_conds.clear();
                                    state.global_pending_front_controller_cond = false;
                                }
                            }
                        }
                    }
                }
            }
            "rewriteoptions" => {
                if args
                    .iter()
                    .any(|a| a.to_ascii_lowercase().starts_with("inherit"))
                    && let Some(ref mut vh) = state.current_vhost
                {
                    vh.rewrite_inherit = true;
                }
            }
            "rewritecond" => {
                let engine_off = match state.current_vhost.as_ref() {
                    Some(vh) => vh.rewrite_engine == Some(false),
                    None => state.global_rewrite_engine == Some(false),
                };
                if args.len() >= 2 && !engine_off {
                    let test_str = &args[0];
                    let cond_pat = &args[1];
                    let cond_flags = args.get(2).map(String::as_str).unwrap_or("");
                    let flags_trimmed = cond_flags.trim_matches(|c| c == '[' || c == ']');
                    let cond_ci = flags_trimmed.split(',').any(|f| {
                        let ft = f.trim();
                        ft.eq_ignore_ascii_case("nc") || ft.eq_ignore_ascii_case("nocase")
                    });
                    let has_or = flags_trimmed
                        .split(',')
                        .any(|f| f.trim().eq_ignore_ascii_case("or"));

                    let test_lower = test_str.to_ascii_lowercase();
                    let is_https_upgrade_cond = test_lower.contains("server_name")
                        || test_lower.contains("%{https}")
                        || test_lower.contains("server_port")
                        || test_lower.contains("request_scheme");
                    let is_host_cond = test_lower.contains("http_host") || is_https_upgrade_cond;
                    let is_the_request = test_lower.contains("the_request");
                    let is_fs_test_op = matches!(
                        cond_pat.as_str(),
                        "-f" | "!-f"
                            | "-d"
                            | "!-d"
                            | "-s"
                            | "!-s"
                            | "-l"
                            | "!-l"
                            | "-F"
                            | "!-F"
                            | "-U"
                            | "!-U"
                    );
                    let uri_cond =
                        if test_lower.contains("request_uri") && !has_or && !is_fs_test_op {
                            if let Some(stripped) = cond_pat.strip_prefix('!') {
                                Some((stripped.to_string(), true, cond_ci))
                            } else {
                                Some((cond_pat.clone(), false, cond_ci))
                            }
                        } else {
                            None
                        };
                    let is_fs_or_query_cond = is_fs_test_op
                        || test_lower.contains("request_filename")
                        || test_lower.contains("query_string")
                        || (has_or && !is_host_cond)
                        || (!is_host_cond && !is_the_request && uri_cond.is_none());

                    if let Some(ref mut vh) = state.current_vhost {
                        if is_host_cond {
                            vh.pending_host_cond = true;
                        }
                        if is_https_upgrade_cond {
                            vh.pending_https_upgrade_cond = true;
                        }
                        if let Some(uc) = uri_cond {
                            vh.pending_uri_conds.push(uc);
                        }
                        if is_fs_or_query_cond {
                            vh.pending_front_controller_cond = true;
                        }
                    } else {
                        if is_host_cond {
                            state.global_pending_host_cond = true;
                        }
                        if is_https_upgrade_cond {
                            state.global_pending_https_upgrade_cond = true;
                        }
                        if let Some(uc) = uri_cond {
                            state.global_pending_uri_conds.push(uc);
                        }
                        if is_fs_or_query_cond {
                            state.global_pending_front_controller_cond = true;
                        }
                    }
                }
            }
            "rewriterule" => {
                let engine_off = match state.current_vhost.as_ref() {
                    Some(vh) => vh.rewrite_engine == Some(false),
                    None => state.global_rewrite_engine == Some(false),
                };
                if args.len() >= 2 {
                    let pattern = &args[0];
                    let target = &args[1];
                    let flags_raw = args.get(2).map(String::as_str).unwrap_or("");
                    let (host_only, https_upgrade_cond, uri_conds, fc_cond) =
                        if let Some(ref mut vh) = state.current_vhost {
                            let hc = vh.pending_host_cond;
                            let hu = vh.pending_https_upgrade_cond;
                            let uc = std::mem::take(&mut vh.pending_uri_conds);
                            let fc = vh.pending_front_controller_cond;
                            vh.pending_host_cond = false;
                            vh.pending_https_upgrade_cond = false;
                            vh.pending_front_controller_cond = false;
                            (hc, hu, uc, fc)
                        } else {
                            let hc = state.global_pending_host_cond;
                            let hu = state.global_pending_https_upgrade_cond;
                            let uc = std::mem::take(&mut state.global_pending_uri_conds);
                            let fc = state.global_pending_front_controller_cond;
                            state.global_pending_host_cond = false;
                            state.global_pending_https_upgrade_cond = false;
                            state.global_pending_front_controller_cond = false;
                            (hc, hu, uc, fc)
                        };

                    let suppressed_by_container = state
                        .container_stack
                        .iter()
                        .any(|f| f.suppresses_unconditional_rules);
                    if engine_off || suppressed_by_container {
                        continue;
                    }

                    let (loc_prefix, dir_ctx) =
                        active_rule_scope_constraints(&state.container_stack);

                    if let Some(mut rule) = build_rewrite_rule(
                        &format!("{}:{}", rel_name, line_no),
                        state.current_vhost.as_ref(),
                        pattern,
                        target,
                        flags_raw,
                        host_only,
                        uri_conds,
                        fc_cond,
                    ) {
                        rule.location_prefix = loc_prefix;
                        rule.directory_context = dir_ctx;

                        if rule.kind == RoutingRuleKind::Deny
                            && is_general_dotfile_rewrite_pattern(pattern)
                            && let Some(dirs) = active_dotfile_dirs(&state.container_stack)
                        {
                            record_posture_event(
                                &mut state.current_vhost,
                                posture_events,
                                dirs,
                                PostureAction::DotfileProtection {
                                    dotfiles: true,
                                    htfiles: true,
                                },
                            );
                        }

                        if let Some(ref mut vh) = state.current_vhost {
                            vh.rule_count += 1;
                            let target_https = target.to_ascii_lowercase().starts_with("https://");
                            if !fc_cond
                                && rule.kind == RoutingRuleKind::Redirect
                                && rule_matches_catchall_probe(&rule)
                                && (!host_only || (!vh.ssl && https_upgrade_cond && target_https))
                            {
                                vh.has_catchall_redirect = true;
                                if target_https {
                                    vh.redirects_to_https = true;
                                }
                            }
                            vh.rules.push(rule);
                        } else {
                            cfg.rules.push(rule);
                        }
                    }
                }
            }
            "redirect" | "redirectmatch" | "redirectpermanent" | "redirecttemp" => {
                if state
                    .container_stack
                    .iter()
                    .any(|f| f.suppresses_unconditional_rules)
                {
                    continue;
                }
                let is_regex = directive == "redirectmatch";
                let forced_status = match directive.as_str() {
                    "redirectpermanent" => Some(301),
                    "redirecttemp" => Some(302),
                    _ => None,
                };
                if let Some(mut rule) = build_redirect_directive(
                    &format!("{}:{}", rel_name, line_no),
                    state.current_vhost.as_ref(),
                    args,
                    is_regex,
                    forced_status,
                ) {
                    let (loc_prefix, dir_ctx) =
                        active_rule_scope_constraints(&state.container_stack);
                    rule.location_prefix = loc_prefix;
                    rule.directory_context = dir_ctx;

                    if let Some(ref mut vh) = state.current_vhost {
                        vh.rule_count += 1;
                        if rule.kind == RoutingRuleKind::Deny && rule_matches_catchall_probe(&rule)
                        {
                            vh.has_root_deny = true;
                        }
                        if rule.kind == RoutingRuleKind::Redirect
                            && rule_matches_catchall_probe(&rule)
                        {
                            vh.has_catchall_redirect = true;
                            if rule.target.to_ascii_lowercase().starts_with("https://") {
                                vh.redirects_to_https = true;
                            }
                        }
                        vh.rules.push(rule);
                    } else {
                        cfg.rules.push(rule);
                    }
                }
            }
            "alias" | "scriptalias" | "aliasmatch" | "scriptaliasmatch" if args.len() >= 2 => {
                if state
                    .container_stack
                    .iter()
                    .any(|f| f.suppresses_unconditional_rules)
                {
                    continue;
                }
                let is_regex = directive.ends_with("match");
                let (loc_prefix, dir_ctx) = active_rule_scope_constraints(&state.container_stack);
                let rule = RoutingRule {
                    source: format!("{}:{}", rel_name, line_no),
                    vhost: state
                        .current_vhost
                        .as_ref()
                        .and_then(|v| v.server_name.clone()),
                    vhost_aliases: state
                        .current_vhost
                        .as_ref()
                        .map(|v| v.server_aliases.clone())
                        .unwrap_or_default(),
                    port: state.current_vhost.as_ref().and_then(|v| v.port),
                    kind: RoutingRuleKind::Alias,
                    status_code: None,
                    pattern: args[0].clone(),
                    target: args[1].clone(),
                    case_insensitive: false,
                    host_only_condition: false,
                    excluded_uri_pattern: None,
                    excluded_uri_case_insensitive: false,
                    uri_conditions: Vec::new(),
                    negated_pattern: false,
                    location_prefix: loc_prefix,
                    directory_context: dir_ctx,
                    conditional_front_controller: false,
                    is_mod_rewrite: false,
                    is_sinkhole: false,
                    is_regex,
                    vhost_ssl: false,
                    from_unnamed_vhost: false,
                    compiled_rx: None,
                }
                .compile_patterns();
                if let Some(ref mut vh) = state.current_vhost {
                    vh.rule_count += 1;
                    vh.rules.push(rule);
                } else {
                    cfg.rules.push(rule);
                }
            }
            _ => {}
        }
    }

    state.active_include_stack.pop();
}

fn record_posture_event(
    current_vhost: &mut Option<VHostBuilder>,
    posture_events: &mut Vec<ScopedPostureEvent>,
    dirs: Vec<String>,
    action: PostureAction,
) {
    if let Some(vh) = current_vhost.as_mut() {
        vh.posture_events.push((dirs, action));
    } else {
        posture_events.push(ScopedPostureEvent {
            vhost_idx: None,
            dirs,
            action,
        });
    }
}

fn finalize_vhost(
    vh: VHostBuilder,
    global_doc_root: &Option<String>,
    out: &mut Vec<VHostInfo>,
    out_rules: &mut Vec<RoutingRule>,
    posture_events: &mut Vec<ScopedPostureEvent>,
) {
    let is_sinkhole = vh.has_root_deny
        || vh
            .server_name
            .as_deref()
            .is_some_and(|n| matches!(n, "null.localdomain" | "_default_" | "localhost"))
        || vh.access_log.as_deref().is_some_and(is_sinkhole_filename);

    let vhost_idx = out.len();
    for (dirs, action) in vh.posture_events {
        posture_events.push(ScopedPostureEvent {
            vhost_idx: Some(vhost_idx),
            dirs,
            action,
        });
    }

    for mut rule in vh.rules {
        rule.vhost = vh.server_name.clone();
        rule.vhost_aliases = vh.server_aliases.clone();
        rule.port = vh.port;
        rule.vhost_ssl = vh.ssl;
        rule.from_unnamed_vhost = vh.server_name.is_none();
        rule.is_sinkhole = is_sinkhole;
        out_rules.push(rule);
    }

    out.push(VHostInfo {
        listen: vh.listen,
        port: vh.port,
        ssl: vh.ssl,
        server_name: vh.server_name,
        server_aliases: vh.server_aliases,
        document_root: vh.document_root.or_else(|| global_doc_root.clone()),
        access_log: vh.access_log,
        access_log_format: vh.access_log_format,
        error_log: vh.error_log,
        is_sinkhole,
        is_pure_redirect: vh.has_catchall_redirect,
        redirects_to_https: vh.redirects_to_https,
        security_headers: vh.security_headers,
        rule_count: vh.rule_count,
        source_file: vh.source_file,
        raw_log_paths: vh.raw_log_paths,
        rewrite_inherit: vh.rewrite_inherit,
        dotfiles_blocked: false,
        htfiles_blocked: false,
    });
}

fn dir_covers_path(clean_dir: &str, doc_root: &str) -> bool {
    let clean_dr = doc_root.trim().trim_end_matches('/');
    !clean_dir.is_empty()
        && !clean_dr.is_empty()
        && (clean_dr == clean_dir
            || clean_dr
                .strip_prefix(clean_dir)
                .is_some_and(|rem| rem.starts_with('/')))
}

fn dirs_cover_docroot(dirs: &[String], doc_root: &str) -> bool {
    dirs.iter().all(|d| dir_covers_path(d, doc_root))
}

fn apply_scoped_posture_events(cfg: &mut HttpdConfig, events: Vec<ScopedPostureEvent>) {
    let default_global_dr = cfg
        .document_root
        .clone()
        .unwrap_or_else(|| "/var/www/html".to_string());

    let mut live_docroots: Vec<String> = Vec::new();
    if let Some(ref gdr) = cfg.document_root {
        live_docroots.push(gdr.clone());
    }
    for vh in &cfg.vhosts {
        if !vh.is_sinkhole
            && let Some(ref vdr) = vh.document_root
            && !live_docroots.contains(vdr)
        {
            live_docroots.push(vdr.clone());
        }
    }
    if live_docroots.is_empty() {
        live_docroots.push(default_global_dr.clone());
    }

    for ev in events {
        match (ev.vhost_idx, ev.action) {
            (Some(idx), PostureAction::SecurityHeaders(hdrs)) => {
                let vh = &mut cfg.vhosts[idx];
                let vh_dr = vh.document_root.as_deref().unwrap_or(&default_global_dr);
                if dirs_cover_docroot(&ev.dirs, vh_dr) {
                    vh.security_headers.merge_from(&hdrs);
                }
            }
            (None, PostureAction::SecurityHeaders(hdrs)) => {
                if dirs_cover_docroot(&ev.dirs, &default_global_dr) {
                    cfg.global_security_headers.merge_from(&hdrs);
                }
                for vh in &mut cfg.vhosts {
                    let vh_dr = vh.document_root.as_deref().unwrap_or(&default_global_dr);
                    if dirs_cover_docroot(&ev.dirs, vh_dr) {
                        vh.security_headers.merge_from(&hdrs);
                    }
                }
            }
            (Some(idx), PostureAction::AllowedMethods(methods)) => {
                let vh = &cfg.vhosts[idx];
                if !vh.is_sinkhole {
                    let vh_dr = vh.document_root.as_deref().unwrap_or(&default_global_dr);
                    if dirs_cover_docroot(&ev.dirs, vh_dr) {
                        for m in methods {
                            if !cfg.allowed_methods.contains(&m) {
                                cfg.allowed_methods.push(m);
                            }
                        }
                    }
                }
            }
            (None, PostureAction::AllowedMethods(methods)) => {
                if live_docroots
                    .iter()
                    .any(|dr| dirs_cover_docroot(&ev.dirs, dr))
                {
                    for m in methods {
                        if !cfg.allowed_methods.contains(&m) {
                            cfg.allowed_methods.push(m);
                        }
                    }
                }
            }
            (Some(idx), PostureAction::IndexesDisabled { disabled }) => {
                let vh = &cfg.vhosts[idx];
                if !vh.is_sinkhole {
                    let vh_dr = vh.document_root.as_deref().unwrap_or(&default_global_dr);
                    if dirs_cover_docroot(&ev.dirs, vh_dr) {
                        cfg.indexes_disabled = disabled;
                    }
                }
            }
            (None, PostureAction::IndexesDisabled { disabled }) => {
                if live_docroots
                    .iter()
                    .any(|dr| dirs_cover_docroot(&ev.dirs, dr))
                {
                    cfg.indexes_disabled = disabled;
                }
            }
            (Some(idx), PostureAction::DotfileProtection { dotfiles, htfiles }) => {
                let vh = &mut cfg.vhosts[idx];
                let vh_dr = vh.document_root.as_deref().unwrap_or(&default_global_dr);
                if ev.dirs.is_empty() || dirs_cover_docroot(&ev.dirs, vh_dr) {
                    vh.dotfiles_blocked |= dotfiles;
                    vh.htfiles_blocked |= htfiles;
                }
            }
            (None, PostureAction::DotfileProtection { dotfiles, htfiles }) => {
                if ev.dirs.is_empty() || dirs_cover_docroot(&ev.dirs, &default_global_dr) {
                    cfg.dotfiles_blocked |= dotfiles;
                    cfg.htfiles_blocked |= htfiles;
                }
                for vh in &mut cfg.vhosts {
                    let vh_dr = vh.document_root.as_deref().unwrap_or(&default_global_dr);
                    if ev.dirs.is_empty() || dirs_cover_docroot(&ev.dirs, vh_dr) {
                        vh.dotfiles_blocked |= dotfiles;
                        vh.htfiles_blocked |= htfiles;
                    }
                }
            }
        }
    }
}

fn is_general_dotfile_rewrite_pattern(pattern: &str) -> bool {
    let lower = pattern.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.starts_with(".ht")
        || lower.starts_with(r"^\.ht")
        || lower.starts_with(r"^/\.ht")
        || lower.contains(r"/\.ht")
        || lower.contains(r")?\.ht")
        || lower.contains(r"|/\.ht")
    {
        return false;
    }
    lower.starts_with(r"^\.")
        || lower.starts_with(r"^/\.")
        || lower.contains(r"/\.")
        || lower.contains(r")?\.")
        || lower.contains(r"(?:^|/)\.")
        || lower.contains(r"(^|/)\.")
        || lower == r"\."
}

/// Returns `true` only when a `<Files>`, `<FilesMatch>`, or `<DirectoryMatch>` pattern blocks
/// general hidden dotfiles/directories (such as `.git` and `.env`), rather than stock Apache
/// `<Files ".ht*">` rules (which only protect `.htaccess`/`.htpasswd`) or file-extension matches
/// such as `<FilesMatch "\.(?:bak|sql)$">`.
fn is_general_dotfile_guard_tag(tag_name: &str, tag_arg: &str) -> bool {
    let lower = tag_arg.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.starts_with(".ht")
        || lower.starts_with(r"^\.ht")
        || lower.contains(r"/\.ht")
        || lower.contains(r")?\.ht")
    {
        return false;
    }

    match tag_name {
        "files" => lower == ".*" || lower == ".?*",
        "filesmatch" => lower.starts_with(r"^\.") || lower.contains(r"/\."),
        "directorymatch" => {
            lower.starts_with(r"^\.")
                || lower.contains(r"/\.")
                || lower.contains(r")?\.")
                || lower == r"\."
        }
        _ => false,
    }
}

fn is_htfile_guard_tag(tag_arg: &str) -> bool {
    let lower = tag_arg.trim().to_ascii_lowercase();
    lower.starts_with(".ht")
        || lower.starts_with(r"^\.ht")
        || lower.contains(r"/\.ht")
        || lower.contains(r")?\.ht")
}

fn container_suppresses_unconditional_rules(
    tag_name: &str,
    tag_arg: &str,
    defines: &HashMap<String, String>,
) -> bool {
    match tag_name {
        "if" | "elseif" | "else" | "files" | "filesmatch" | "limit" | "limitexcept"
        | "directorymatch" | "locationmatch" | "proxy" | "proxymatch" => true,
        "ifdefine" => {
            let arg = tag_arg.trim();
            if let Some(neg_var) = arg.strip_prefix('!') {
                defines.contains_key(neg_var.trim())
            } else if !arg.is_empty() {
                !defines.contains_key(arg)
            } else {
                false
            }
        }
        "ifmodule" => {
            // `<IfModule !mod_rewrite.c>` / `<IfModule !rewrite_module>` disables fallback blocks
            // when mod_rewrite is loaded; skip rules inside negated core/rewrite guards.
            let arg = tag_arg.trim().to_ascii_lowercase();
            arg.starts_with('!')
                && (arg.contains("rewrite") || arg.contains("alias") || arg.contains("ssl"))
        }
        _ => false,
    }
}

/// Classifies an Apache container tag (`<Location>`, `<Directory>`, `<FilesMatch>`, etc.)
/// so sub-resource containers never inflate site-wide security headers, while `<Directory>`
/// blocks can be evaluated against finalized `DocumentRoot` paths regardless of directive order.
fn classify_container_scope(tag_name: &str, tag_arg: &str) -> ScopeRestriction {
    match tag_name {
        "files" | "filesmatch" | "directorymatch" | "locationmatch" | "limit" | "limitexcept"
        | "if" | "elseif" | "else" | "proxy" | "proxymatch" => ScopeRestriction::Narrow,
        "location" => {
            let clean = tag_arg.trim();
            if clean == "/" {
                ScopeRestriction::SiteWide
            } else if clean.starts_with('/') {
                ScopeRestriction::Location(clean.to_string())
            } else {
                ScopeRestriction::Narrow
            }
        }
        "directory" => {
            let clean_dir = tag_arg.trim().trim_end_matches('/');
            if clean_dir.is_empty() {
                // `<Directory />` is the root filesystem lockdown block, not DocumentRoot.
                ScopeRestriction::Narrow
            } else {
                ScopeRestriction::Directory(clean_dir.to_string())
            }
        }
        _ => ScopeRestriction::SiteWide,
    }
}

/// Returns `None` when any active container on `stack` narrows directives to a sub-resource;
/// otherwise returns `Some(directory_constraints)` (empty when unconditional).
fn active_scope_dirs(stack: &[ContainerFrame]) -> Option<Vec<String>> {
    if stack.iter().any(|f| {
        matches!(
            f.restriction,
            ScopeRestriction::Narrow | ScopeRestriction::Location(_)
        )
    }) {
        return None;
    }
    let dirs = stack
        .iter()
        .filter_map(|f| match &f.restriction {
            ScopeRestriction::Directory(d) => Some(d.clone()),
            _ => None,
        })
        .collect();
    Some(dirs)
}

fn active_dotfile_dirs(stack: &[ContainerFrame]) -> Option<Vec<String>> {
    if stack.iter().any(|f| {
        f.is_inactive_conditional || matches!(f.restriction, ScopeRestriction::Location(_))
    }) {
        return None;
    }
    let dirs = stack
        .iter()
        .filter_map(|f| match &f.restriction {
            ScopeRestriction::Directory(d) => Some(d.clone()),
            _ => None,
        })
        .collect();
    Some(dirs)
}

fn read_capped_conf_bytes(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CONF_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.by_ref()
        .take(MAX_CONF_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_CONF_FILE_BYTES {
        return None;
    }
    Some(buf)
}

fn active_rule_scope_constraints(stack: &[ContainerFrame]) -> (Option<String>, Option<String>) {
    let mut loc: Option<String> = None;
    let mut dir: Option<String> = None;
    for frame in stack {
        match &frame.restriction {
            ScopeRestriction::Location(l) => loc = Some(l.clone()),
            ScopeRestriction::Directory(d) => dir = Some(d.clone()),
            _ => {}
        }
    }
    (loc, dir)
}

fn resolve_docroot_path(base_dir: &Path, server_root: Option<&str>, raw_dr: &str) -> String {
    let trimmed = raw_dr.trim();
    if trimmed.is_empty() || Path::new(trimmed).is_absolute() {
        return trimmed.to_string();
    }
    if let Some(sr) = server_root {
        let sr_path = Path::new(sr.trim());
        if sr_path.is_dir() {
            return sr_path.join(trimmed).to_string_lossy().into_owned();
        }
    }
    base_dir.join(trimmed).to_string_lossy().into_owned()
}

fn seed_debian_apache2_envvars(base_dir: &Path, defines: &mut HashMap<String, String>) {
    let conf_dir_str = base_dir.to_string_lossy().into_owned();
    let suffix = conf_dir_str
        .strip_prefix("/etc/apache2-")
        .filter(|s| !s.is_empty() && !s.contains('/'))
        .map(|s| format!("-{}", s))
        .unwrap_or_default();

    defines.insert("APACHE_CONFDIR".to_string(), conf_dir_str);
    defines.insert("SUFFIX".to_string(), suffix.clone());
    defines.insert(
        "APACHE_LOG_DIR".to_string(),
        format!("/var/log/apache2{}", suffix),
    );
    defines.insert(
        "APACHE_RUN_DIR".to_string(),
        format!("/var/run/apache2{}", suffix),
    );
    defines.insert(
        "APACHE_LOCK_DIR".to_string(),
        format!("/var/lock/apache2{}", suffix),
    );
    defines.insert(
        "APACHE_PID_FILE".to_string(),
        format!("/var/run/apache2{}/apache2.pid", suffix),
    );
    defines.insert("APACHE_RUN_USER".to_string(), "www-data".to_string());
    defines.insert("APACHE_RUN_GROUP".to_string(), "www-data".to_string());

    let envvars_path = base_dir.join("envvars");
    let Some(raw_bytes) = read_capped_conf_bytes(&envvars_path) else {
        return;
    };
    let raw = String::from_utf8_lossy(&raw_bytes);

    let mut in_conditional = 0usize;
    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("if ") || trimmed.starts_with("if\t") {
            in_conditional += 1;
            continue;
        }
        if trimmed == "fi" || trimmed.starts_with("fi ") || trimmed.starts_with("fi;") {
            in_conditional = in_conditional.saturating_sub(1);
            continue;
        }
        if in_conditional > 0 {
            continue;
        }

        let assign = trimmed
            .strip_prefix("export ")
            .or_else(|| trimmed.strip_prefix("export\t"))
            .unwrap_or(trimmed)
            .trim();
        let Some((raw_k, raw_v)) = assign.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        // Strip inline `#` comment and surrounding single/double quotes
        let val_no_comment = raw_v
            .split_once(" #")
            .map_or(raw_v, |(before, _)| before)
            .trim();
        let unq = unquote(val_no_comment);
        // Ignore complex shell command/parameter expansions like `$(...)` or `${VAR##...}`
        if unq.contains("$(") || unq.contains('`') || unq.contains("##") {
            continue;
        }
        let expanded = expand_shell_vars(&unq, defines);
        defines.insert(key.to_string(), expanded);
    }
}

fn expand_shell_vars(input: &str, defines: &HashMap<String, String>) -> String {
    if !input.contains('$') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'{'
                && let Some(rel_close) = input[i + 2..].find('}')
            {
                let inner = &input[i + 2..i + 2 + rel_close];
                if let Some((raw_name, raw_default)) = inner.split_once(":-") {
                    let name = raw_name.trim();
                    if let Some(val) = defines.get(name).filter(|v| !v.is_empty()) {
                        out.push_str(val);
                    } else {
                        out.push_str(&expand_shell_vars(raw_default, defines));
                    }
                } else {
                    let name = inner.trim();
                    if let Some(val) = defines.get(name) {
                        out.push_str(val);
                    }
                }
                i += 2 + rel_close + 1;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                let name = &input[start..end];
                if let Some(val) = defines.get(name) {
                    out.push_str(val);
                }
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn expand_apache_defines(line: &str, defines: &HashMap<String, String>) -> String {
    if !line.contains("${") {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open) = rest.find("${") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        if let Some(close) = after_open.find('}') {
            let var_name = after_open[..close].trim();
            if let Some(val) = defines.get(var_name) {
                out.push_str(val);
            } else if let Ok(env_val) = std::env::var(var_name) {
                out.push_str(&env_val);
            } else {
                out.push_str(&rest[open..open + 2 + close + 1]);
            }
            rest = &after_open[close + 1..];
        } else {
            out.push_str(&rest[open..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn inspect_header_directive(
    args: &[String],
    security_headers: Option<&mut VHostSecurityHeaders>,
    cache_control_configured: &mut bool,
) {
    // Handles both `Header set Name "value"` and `Header always set Name "value"`
    let mut idx = 0;
    if args
        .first()
        .is_some_and(|a| a.eq_ignore_ascii_case("always") || a.eq_ignore_ascii_case("onsuccess"))
    {
        idx += 1;
    }
    let Some(action) = args.get(idx) else {
        return;
    };
    if !matches!(
        action.to_ascii_lowercase().as_str(),
        "set" | "add" | "append" | "merge" | "setifempty"
    ) {
        return;
    }
    let Some(hdr_name) = args.get(idx + 1) else {
        return;
    };
    let lower = hdr_name.to_ascii_lowercase();
    let val_lower = args
        .get(idx + 2)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if lower == "cache-control" {
        *cache_control_configured = true;
    }

    if let Some(security_headers) = security_headers {
        match lower.as_str() {
            "strict-transport-security" => security_headers.hsts = true,
            "content-security-policy" => {
                security_headers.csp = true;
                if val_lower.contains("frame-ancestors") {
                    security_headers.x_frame_options = true;
                }
            }
            "x-content-type-options" => security_headers.x_content_type_options = true,
            "x-frame-options" => security_headers.x_frame_options = true,
            "referrer-policy" => security_headers.referrer_policy = true,
            "permissions-policy" => security_headers.permissions_policy = true,
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_rewrite_rule(
    source: &str,
    vhost: Option<&VHostBuilder>,
    pattern: &str,
    target: &str,
    flags_raw: &str,
    host_only: bool,
    uri_conds: Vec<(String, bool, bool)>,
    conditional_front_controller: bool,
) -> Option<RoutingRule> {
    let flags_inner = flags_raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");

    let mut case_insensitive = false;
    let mut redirect_code: Option<u16> = None;
    let mut deny_code: Option<u16> = None;

    for flag in flags_inner.split(',') {
        let f = flag.trim();
        let f_upper = f.to_ascii_uppercase();
        if f_upper == "NC" || f_upper == "NOCASE" {
            case_insensitive = true;
        } else if f_upper == "R" || f_upper == "REDIRECT" {
            redirect_code = Some(302);
        } else if let Some(code_str) = f_upper
            .strip_prefix("R=")
            .or_else(|| f_upper.strip_prefix("REDIRECT="))
        {
            let parsed_code: u16 = match code_str {
                "PERMANENT" => 301,
                "TEMP" => 302,
                "SEEOTHER" => 303,
                "GONE" => 410,
                _ => code_str.parse().unwrap_or(302),
            };
            if (400..600).contains(&parsed_code) {
                deny_code = Some(parsed_code);
            } else {
                redirect_code = Some(parsed_code);
            }
        } else if f_upper == "F" || f_upper == "FORBIDDEN" {
            deny_code = Some(403);
        } else if f_upper == "G" || f_upper == "GONE" {
            deny_code = Some(410);
        }
    }

    if redirect_code.is_none()
        && deny_code.is_none()
        && target != "-"
        && (target.starts_with("http://") || target.starts_with("https://"))
    {
        redirect_code = Some(302);
    }

    // `RewriteRule ... -` without `[F]`, `[G]`, or `[R=...]` performs no URL substitution
    // (e.g. setting environment variables `[E=...,L]` or early-exiting rule processing).
    if target == "-" && deny_code.is_none() && redirect_code.is_none() {
        return None;
    }

    let (kind, status_code) = if let Some(dc) = deny_code {
        (RoutingRuleKind::Deny, Some(dc))
    } else if let Some(rc) = redirect_code {
        (RoutingRuleKind::Redirect, Some(rc))
    } else {
        (RoutingRuleKind::Passthrough, None)
    };

    let (negated_pattern, raw_pat) = match pattern.strip_prefix('!') {
        Some(rest) => (true, rest.to_string()),
        None => (false, pattern.to_string()),
    };

    let first_negated = uri_conds
        .iter()
        .find(|(_, neg, _)| *neg)
        .map(|(p, _, ci)| (p.clone(), *ci));
    let (excluded_uri_pattern, excluded_uri_case_insensitive) = match first_negated {
        Some((p, ci)) => (Some(p), ci),
        None => (None, false),
    };
    let uri_conditions: Vec<UriCondition> = uri_conds
        .into_iter()
        .map(|(pat, negated, ci)| UriCondition {
            pattern: pat,
            negated,
            case_insensitive: ci,
            compiled_rx: None,
        })
        .collect();

    Some(
        RoutingRule {
            source: source.to_string(),
            vhost: vhost.and_then(|v| v.server_name.clone()),
            vhost_aliases: vhost.map(|v| v.server_aliases.clone()).unwrap_or_default(),
            port: vhost.and_then(|v| v.port),
            kind,
            status_code,
            pattern: raw_pat,
            target: if target == "-" {
                String::new()
            } else {
                target.to_string()
            },
            case_insensitive,
            host_only_condition: host_only,
            excluded_uri_pattern,
            excluded_uri_case_insensitive,
            uri_conditions,
            negated_pattern,
            location_prefix: None,
            directory_context: None,
            conditional_front_controller,
            is_mod_rewrite: true,
            is_sinkhole: false,
            is_regex: true,
            vhost_ssl: false,
            from_unnamed_vhost: false,
            compiled_rx: None,
        }
        .compile_patterns(),
    )
}

fn build_redirect_directive(
    source: &str,
    vhost: Option<&VHostBuilder>,
    args: &[String],
    is_regex: bool,
    forced_status: Option<u16>,
) -> Option<RoutingRule> {
    if args.is_empty() {
        return None;
    }

    let (status, rest) = if let Some(fs_code) = forced_status {
        (fs_code, args)
    } else {
        let (status_opt, r) = parse_redirect_status(args);
        (status_opt.unwrap_or(302), r)
    };

    if (400..600).contains(&status) {
        let pat = rest.first().map(String::as_str).unwrap_or("/");
        return Some(
            RoutingRule {
                source: source.to_string(),
                vhost: vhost.and_then(|v| v.server_name.clone()),
                vhost_aliases: vhost.map(|v| v.server_aliases.clone()).unwrap_or_default(),
                port: vhost.and_then(|v| v.port),
                kind: RoutingRuleKind::Deny,
                status_code: Some(status),
                pattern: pat.to_string(),
                target: String::new(),
                case_insensitive: false,
                host_only_condition: false,
                excluded_uri_pattern: None,
                excluded_uri_case_insensitive: false,
                uri_conditions: Vec::new(),
                negated_pattern: false,
                location_prefix: None,
                directory_context: None,
                conditional_front_controller: false,
                is_mod_rewrite: false,
                is_sinkhole: false,
                is_regex,
                vhost_ssl: false,
                from_unnamed_vhost: false,
                compiled_rx: None,
            }
            .compile_patterns(),
        );
    }

    if rest.len() >= 2 {
        return Some(
            RoutingRule {
                source: source.to_string(),
                vhost: vhost.and_then(|v| v.server_name.clone()),
                vhost_aliases: vhost.map(|v| v.server_aliases.clone()).unwrap_or_default(),
                port: vhost.and_then(|v| v.port),
                kind: RoutingRuleKind::Redirect,
                status_code: Some(status),
                pattern: rest[0].clone(),
                target: rest[1].clone(),
                case_insensitive: false,
                host_only_condition: false,
                excluded_uri_pattern: None,
                excluded_uri_case_insensitive: false,
                uri_conditions: Vec::new(),
                negated_pattern: false,
                location_prefix: None,
                directory_context: None,
                conditional_front_controller: false,
                is_mod_rewrite: false,
                is_sinkhole: false,
                is_regex,
                vhost_ssl: false,
                from_unnamed_vhost: false,
                compiled_rx: None,
            }
            .compile_patterns(),
        );
    }

    None
}

fn parse_redirect_status(args: &[String]) -> (Option<u16>, &[String]) {
    let first = &args[0];
    let tail = &args[1..];
    if let Ok(code) = first.parse::<u16>() {
        return (Some(code), tail);
    }
    match first.to_ascii_lowercase().as_str() {
        "permanent" => (Some(301), tail),
        "temp" => (Some(302), tail),
        "seeother" => (Some(303), tail),
        "gone" => (Some(410), tail),
        _ => (None, args),
    }
}

fn audit_httpd_posture(cfg: &HttpdConfig) -> Vec<ConfigFinding> {
    let mut findings = Vec::new();

    if cfg
        .server_tokens
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("prod"))
        && cfg.server_signature_off
    {
        findings.push(ConfigFinding {
            severity: "ok",
            scope: "global".to_string(),
            message: "ServerTokens Prod and ServerSignature Off hide Apache version banners"
                .to_string(),
        });
    } else {
        findings.push(ConfigFinding {
            severity: "warn",
            scope: "global".to_string(),
            message: "Consider setting 'ServerTokens Prod' and 'ServerSignature Off'".to_string(),
        });
    }

    if cfg.dotfiles_blocked {
        findings.push(ConfigFinding {
            severity: "ok",
            scope: "global".to_string(),
            message: "Hidden dotfiles/directories (e.g. .git, .env) are denied by server config"
                .to_string(),
        });
    } else {
        findings.push(ConfigFinding {
            severity: "warn",
            scope: "global".to_string(),
            message:
                "No global <FilesMatch \"^\\.\"> / <DirectoryMatch> deny rule detected for dotfiles"
                    .to_string(),
        });
    }

    if cfg.deflate_enabled && cfg.cache_control_configured {
        findings.push(ConfigFinding {
            severity: "ok",
            scope: "global".to_string(),
            message: "Response compression (DEFLATE/Brotli) and Cache-Control policies are enabled"
                .to_string(),
        });
    } else {
        if !cfg.deflate_enabled {
            findings.push(ConfigFinding {
                severity: "info",
                scope: "global".to_string(),
                message:
                    "Response compression (mod_deflate / mod_brotli) not detected in httpd config"
                        .to_string(),
            });
        }
        if !cfg.cache_control_configured {
            findings.push(ConfigFinding {
                severity: "info",
                scope: "global".to_string(),
                message: "Explicit Cache-Control / Expires directives not detected in httpd config"
                    .to_string(),
            });
        }
    }

    for vh in &cfg.vhosts {
        if vh.is_sinkhole {
            continue;
        }
        let label = format!(
            "{} ({})",
            vh.server_name.as_deref().unwrap_or("(unnamed)"),
            vh.listen
        );

        if vh.port == Some(80) && !vh.ssl && !vh.redirects_to_https {
            findings.push(ConfigFinding {
                severity: "warn",
                scope: label,
                message: "Port 80 VirtualHost does not redirect plain HTTP traffic to HTTPS"
                    .to_string(),
            });
            continue;
        }

        if vh.ssl {
            if !vh.security_headers.hsts {
                findings.push(ConfigFinding {
                    severity: "warn",
                    scope: label.clone(),
                    message: "Missing Strict-Transport-Security (HSTS) header on SSL VirtualHost"
                        .to_string(),
                });
            }
            if !vh.is_pure_redirect {
                let mut missing = Vec::new();
                if !vh.security_headers.csp {
                    missing.push("Content-Security-Policy");
                }
                if !vh.security_headers.x_content_type_options {
                    missing.push("X-Content-Type-Options");
                }
                if !vh.security_headers.x_frame_options {
                    missing.push("X-Frame-Options");
                }
                if !vh.security_headers.referrer_policy {
                    missing.push("Referrer-Policy");
                }
                if missing.is_empty() && vh.security_headers.hsts {
                    findings.push(ConfigFinding {
                        severity: "ok",
                        scope: label,
                        message: "Full security header suite (HSTS, CSP, nosniff, frame & referrer policies) active"
                            .to_string(),
                    });
                } else if !missing.is_empty() {
                    findings.push(ConfigFinding {
                        severity: "warn",
                        scope: label,
                        message: format!("Missing security headers: {}", missing.join(", ")),
                    });
                }
            }
        }
    }

    findings
}

fn expand_conf_glob(base_dir: &Path, server_root: Option<&str>, pattern: &str) -> Vec<PathBuf> {
    let unquoted = unquote(pattern.trim());
    if unquoted.is_empty() {
        return Vec::new();
    }
    let pat_path = Path::new(&unquoted);
    let full = if pat_path.is_absolute() {
        if pat_path.exists() {
            pat_path.to_path_buf()
        } else {
            let mut remapped = pat_path.to_path_buf();
            for prefix in [
                server_root.unwrap_or("/etc/httpd"),
                "/etc/httpd",
                "/etc/apache2",
            ] {
                let p = Path::new(prefix.trim());
                if !p.as_os_str().is_empty()
                    && let Ok(rel) = pat_path.strip_prefix(p)
                {
                    let candidate = base_dir.join(rel);
                    let cand_str = candidate.to_string_lossy();
                    let static_prefix = cand_str
                        .split(['*', '?'])
                        .next()
                        .unwrap_or(&cand_str)
                        .trim_end_matches('/');
                    if candidate.exists()
                        || (!static_prefix.is_empty() && Path::new(static_prefix).exists())
                    {
                        remapped = candidate;
                        break;
                    }
                }
            }
            remapped
        }
    } else {
        base_dir.join(pat_path)
    };

    let full_str = full.to_string_lossy();
    if !full_str.contains('*') && !full_str.contains('?') {
        if full.is_file() {
            return vec![full];
        } else if full.is_dir() {
            let mut dir_files = Vec::new();
            let mut visited_dirs = HashSet::new();
            collect_all_files_in_dir(&full, 0, &mut visited_dirs, &mut dir_files);
            dir_files.sort();
            return dir_files;
        } else {
            return Vec::new();
        }
    }

    // Support single-segment and multi-segment globs (e.g. `conf.d/*.conf` and `sites-enabled/*/*.conf`)
    let mut root_anchor = PathBuf::new();
    let mut rem_segments: Vec<String> = Vec::new();
    let mut saw_glob = false;
    for comp in full.components() {
        let s = comp.as_os_str().to_string_lossy();
        if !saw_glob && !s.contains('*') && !s.contains('?') {
            root_anchor.push(comp.as_os_str());
        } else {
            saw_glob = true;
            rem_segments.push(s.into_owned());
        }
    }
    if root_anchor.as_os_str().is_empty() {
        root_anchor = PathBuf::from(".");
    }
    let mut matches = Vec::new();
    expand_glob_segments(&root_anchor, &rem_segments, &mut matches);
    matches.sort();
    matches
}

fn collect_all_files_in_dir(
    dir: &Path,
    depth: usize,
    visited_dirs: &mut HashSet<DirId>,
    out: &mut Vec<PathBuf>,
) {
    if depth > 8 {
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
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        if name.starts_with('.') {
            continue;
        }
        if p.is_dir() {
            collect_all_files_in_dir(&p, depth + 1, visited_dirs, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn expand_glob_segments(cur_dir: &Path, segments: &[String], out: &mut Vec<PathBuf>) {
    let Some((first, rest)) = segments.split_first() else {
        if cur_dir.is_file() {
            out.push(cur_dir.to_path_buf());
        }
        return;
    };
    if !first.contains('*') && !first.contains('?') {
        let next = cur_dir.join(first);
        if rest.is_empty() {
            if next.is_file() {
                out.push(next);
            } else if next.is_dir() {
                let mut visited_dirs = HashSet::new();
                collect_all_files_in_dir(&next, 0, &mut visited_dirs, out);
            }
        } else if next.is_dir() {
            expand_glob_segments(&next, rest, out);
        }
        return;
    }
    let Ok(rd) = fs::read_dir(cur_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        if fname.starts_with('.') && !first.starts_with('.') {
            continue;
        }
        if !wildcard_match(first, &fname) {
            continue;
        }
        if rest.is_empty() {
            if path.is_file() {
                out.push(path);
            }
        } else if path.is_dir() {
            expand_glob_segments(&path, rest, out);
        }
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn join_continued_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut acc = String::new();
    let mut start_line = 1usize;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw.trim_end();
        if acc.is_empty() {
            start_line = line_no;
        }
        if trimmed_end.trim_start().starts_with('#') {
            if !acc.is_empty() {
                out.push((start_line, std::mem::take(&mut acc)));
            }
            continue;
        }
        if let Some(without_bs) = trimmed_end.strip_suffix('\\') {
            acc.push_str(without_bs);
            acc.push(' ');
        } else {
            acc.push_str(trimmed_end);
            out.push((start_line, std::mem::take(&mut acc)));
        }
    }
    if !acc.is_empty() {
        out.push((start_line, acc));
    }
    out
}

fn strip_apache_line_comment(line: &str) -> &str {
    // In Apache httpd configuration files (`ap_cfg_getline`), `#` starts a comment ONLY when
    // it is the first non-whitespace character on the line; mid-line `#` characters (such as URL
    // anchors in `RewriteRule ^/old$ /new#section [R=301,NE,L]`) are literal argument text.
    if line.trim_start().starts_with('#') {
        ""
    } else {
        line
    }
}

fn tokenize_apache_directive(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut chars = line.chars().peekable();
    let mut in_quotes: Option<char> = None;

    while let Some(ch) = chars.next() {
        if let Some(q) = in_quotes {
            if ch == '\\' {
                if let Some(&next) = chars.peek() {
                    if next == q || next == '\\' {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push('\\');
                    }
                } else {
                    cur.push('\\');
                }
            } else if ch == q {
                in_quotes = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = Some(ch);
            has_token = true;
        } else if ch.is_whitespace() {
            if has_token {
                tokens.push(std::mem::take(&mut cur));
                has_token = false;
            }
        } else {
            cur.push(ch);
            has_token = true;
        }
    }
    if has_token {
        tokens.push(cur);
    }
    tokens
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn extract_port_from_listen(spec: &str) -> Option<u16> {
    let first_addr = spec.split_whitespace().next()?;
    if let Some(rest) = first_addr.strip_prefix('[') {
        let (_, tail) = rest.split_once(']')?;
        return tail.strip_prefix(':')?.parse::<u16>().ok();
    }
    let port_str = first_addr.rsplit_once(':')?.1;
    port_str.parse::<u16>().ok()
}

fn normalize_vhost_name(raw: &str) -> String {
    let trimmed = unquote(raw);
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed)
        .trim();
    let without_path = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host = if let Some(rest) = without_path.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h).unwrap_or(without_path)
    } else if let Some((h, p)) = without_path.rsplit_once(':')
        && !h.contains(':')
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        h
    } else {
        without_path
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn basename_of(raw_path: &str) -> String {
    Path::new(raw_path)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| raw_path.to_string())
}

fn prefix_path_matches(prefix: &str, url_path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if !url_path.starts_with(prefix) {
        return false;
    }
    prefix.ends_with('/')
        || url_path.len() == prefix.len()
        || url_path.as_bytes().get(prefix.len()) == Some(&b'/')
}

type CaptureSlots = [Option<(usize, usize)>; 10];

fn expand_prefix_target(pattern: &str, target: &str, url_path: &str) -> String {
    let pat_trimmed = pattern.trim_end_matches('/');
    let rest = if pat_trimmed.is_empty() {
        url_path
    } else {
        url_path.strip_prefix(pat_trimmed).unwrap_or("")
    };
    if rest.is_empty() {
        return target.to_string();
    }
    if target.ends_with('/') {
        format!("{}{}", target, rest.trim_start_matches('/'))
    } else if rest.starts_with('/') {
        format!("{}{}", target, rest)
    } else {
        target.to_string()
    }
}

fn expand_regex_target(
    target: &str,
    url_path: &str,
    matched_chars: &[char],
    caps: &CaptureSlots,
) -> String {
    let mut out = String::with_capacity(target.len() + url_path.len());
    let bytes = target.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"%{REQUEST_URI}") {
            out.push_str(url_path);
            i += 14;
        } else if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let slot = (bytes[i + 1] - b'0') as usize;
            if let Some((start, end)) = caps[slot] {
                for &ch in &matched_chars[start..end] {
                    out.push(ch);
                }
            }
            i += 2;
        } else {
            let ch = target[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Bounded recursive-descent regex engine with capture groups ($0..$9), {n,m},
// lazy quantifiers, word boundaries, and shorthand character classes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum RxNode {
    Alt(Vec<RxNode>),
    Seq(Vec<RxPiece>),
}

#[derive(Debug, Clone)]
struct RxPiece {
    atom: RxAtom,
    min: usize,
    max: usize,
    greedy: bool,
}

#[derive(Debug, Clone)]
enum ClassItem {
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
    PosixAlpha,
    PosixAlnum,
    PosixXdigit,
    PosixLower,
    PosixUpper,
    PosixAscii,
}

#[derive(Debug, Clone)]
enum RxAtom {
    AnchorStart,
    AnchorEnd,
    WordBoundary(bool),
    SetCaseInsensitive(bool),
    Lookahead {
        positive: bool,
        inner: Box<RxNode>,
    },
    Any,
    Lit(char),
    Digit(bool),
    Word(bool),
    Space(bool),
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
    Group {
        capture_idx: Option<usize>,
        ci_override: Option<bool>,
        inner: Box<RxNode>,
    },
}

enum RxOutcome {
    Matched(Box<(Vec<char>, CaptureSlots)>),
    NoMatch,
    StepLimitExceeded,
}

fn eval_rx_for_rule(
    ast: &RxNode,
    url_path: &str,
    dir_match_subpath: Option<&str>,
    case_insensitive: bool,
) -> RxOutcome {
    if let Some(sub) = dir_match_subpath {
        // Inside `<Directory>`, Apache passes the directory-relative path without a leading `/`
        match eval_rx_single(ast, sub, case_insensitive) {
            m @ RxOutcome::Matched(_) => return m,
            RxOutcome::StepLimitExceeded => return RxOutcome::StepLimitExceeded,
            RxOutcome::NoMatch => {}
        }
    }
    eval_rx_single(ast, url_path, case_insensitive)
}

fn parse_rx(pattern: &str) -> Option<RxNode> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut pos = 0;
    let mut next_cap = 1usize;
    let node = parse_rx_alt(&chars, &mut pos, &mut next_cap, false)?;
    if pos == chars.len() { Some(node) } else { None }
}

fn parse_rx_alt(
    chars: &[char],
    pos: &mut usize,
    next_cap: &mut usize,
    in_group: bool,
) -> Option<RxNode> {
    let mut branches = vec![parse_rx_seq(chars, pos, next_cap, in_group)?];
    while *pos < chars.len() && chars[*pos] == '|' {
        *pos += 1;
        branches.push(parse_rx_seq(chars, pos, next_cap, in_group)?);
    }
    if branches.len() == 1 {
        Some(branches.pop().unwrap())
    } else {
        Some(RxNode::Alt(branches))
    }
}

fn parse_rx_seq(
    chars: &[char],
    pos: &mut usize,
    next_cap: &mut usize,
    in_group: bool,
) -> Option<RxNode> {
    let mut pieces = Vec::new();
    while *pos < chars.len() {
        let c = chars[*pos];
        if c == '|' || (in_group && c == ')') {
            break;
        }
        let atom = match c {
            '^' => {
                *pos += 1;
                RxAtom::AnchorStart
            }
            '$' => {
                *pos += 1;
                RxAtom::AnchorEnd
            }
            '.' => {
                *pos += 1;
                RxAtom::Any
            }
            '\\' => {
                *pos += 1;
                let esc = *chars.get(*pos)?;
                *pos += 1;
                match esc {
                    'd' => RxAtom::Digit(true),
                    'D' => RxAtom::Digit(false),
                    'w' => RxAtom::Word(true),
                    'W' => RxAtom::Word(false),
                    's' => RxAtom::Space(true),
                    'S' => RxAtom::Space(false),
                    'b' => RxAtom::WordBoundary(true),
                    'B' => RxAtom::WordBoundary(false),
                    'A' => RxAtom::AnchorStart,
                    'z' | 'Z' => RxAtom::AnchorEnd,
                    't' => RxAtom::Lit('\t'),
                    'n' => RxAtom::Lit('\n'),
                    'r' => RxAtom::Lit('\r'),
                    'x' => {
                        let h1 = *chars.get(*pos)?;
                        let h2 = *chars.get(*pos + 1)?;
                        let hex_val = u8::from_str_radix(&format!("{}{}", h1, h2), 16).ok()?;
                        *pos += 2;
                        RxAtom::Lit(hex_val as char)
                    }
                    other => RxAtom::Lit(other),
                }
            }
            '[' => parse_rx_class(chars, pos)?,
            '(' => {
                *pos += 1;
                if chars.get(*pos) == Some(&'?') {
                    *pos += 1;
                    match chars.get(*pos).copied() {
                        Some(':') => {
                            *pos += 1;
                            let inner = parse_rx_alt(chars, pos, next_cap, true)?;
                            if chars.get(*pos) != Some(&')') {
                                return None;
                            }
                            *pos += 1;
                            RxAtom::Group {
                                capture_idx: None,
                                ci_override: None,
                                inner: Box::new(inner),
                            }
                        }
                        Some('=') | Some('!') => {
                            let positive = chars[*pos] == '=';
                            *pos += 1;
                            let inner = parse_rx_alt(chars, pos, next_cap, true)?;
                            if chars.get(*pos) != Some(&')') {
                                return None;
                            }
                            *pos += 1;
                            RxAtom::Lookahead {
                                positive,
                                inner: Box::new(inner),
                            }
                        }
                        Some('P') if chars.get(*pos + 1) == Some(&'<') => {
                            *pos += 2;
                            while *pos < chars.len() && chars[*pos] != '>' {
                                *pos += 1;
                            }
                            if chars.get(*pos) != Some(&'>') {
                                return None;
                            }
                            *pos += 1;
                            let cap = alloc_capture_slot(next_cap);
                            let inner = parse_rx_alt(chars, pos, next_cap, true)?;
                            if chars.get(*pos) != Some(&')') {
                                return None;
                            }
                            *pos += 1;
                            RxAtom::Group {
                                capture_idx: cap,
                                ci_override: None,
                                inner: Box::new(inner),
                            }
                        }
                        Some('<') if !matches!(chars.get(*pos + 1), Some('=' | '!')) => {
                            *pos += 1;
                            while *pos < chars.len() && chars[*pos] != '>' {
                                *pos += 1;
                            }
                            if chars.get(*pos) != Some(&'>') {
                                return None;
                            }
                            *pos += 1;
                            let cap = alloc_capture_slot(next_cap);
                            let inner = parse_rx_alt(chars, pos, next_cap, true)?;
                            if chars.get(*pos) != Some(&')') {
                                return None;
                            }
                            *pos += 1;
                            RxAtom::Group {
                                capture_idx: cap,
                                ci_override: None,
                                inner: Box::new(inner),
                            }
                        }
                        Some('i') | Some('-') => {
                            let mut ci_val: Option<bool> = None;
                            let mut neg = false;
                            while let Some(&fc) = chars.get(*pos) {
                                match fc {
                                    '-' => {
                                        neg = true;
                                        *pos += 1;
                                    }
                                    'i' => {
                                        ci_val = Some(!neg);
                                        *pos += 1;
                                    }
                                    'm' | 's' | 'x' | 'U' => {
                                        *pos += 1;
                                    }
                                    ':' | ')' => break,
                                    _ => return None,
                                }
                            }
                            match chars.get(*pos).copied() {
                                Some(')') => {
                                    *pos += 1;
                                    RxAtom::SetCaseInsensitive(ci_val.unwrap_or(true))
                                }
                                Some(':') => {
                                    *pos += 1;
                                    let inner = parse_rx_alt(chars, pos, next_cap, true)?;
                                    if chars.get(*pos) != Some(&')') {
                                        return None;
                                    }
                                    *pos += 1;
                                    RxAtom::Group {
                                        capture_idx: None,
                                        ci_override: ci_val,
                                        inner: Box::new(inner),
                                    }
                                }
                                _ => return None,
                            }
                        }
                        _ => return None,
                    }
                } else {
                    let cap = alloc_capture_slot(next_cap);
                    let inner = parse_rx_alt(chars, pos, next_cap, true)?;
                    if chars.get(*pos) != Some(&')') {
                        return None;
                    }
                    *pos += 1;
                    RxAtom::Group {
                        capture_idx: cap,
                        ci_override: None,
                        inner: Box::new(inner),
                    }
                }
            }
            ')' => return None,
            other => {
                *pos += 1;
                RxAtom::Lit(other)
            }
        };

        let mut had_quantifier = false;
        let (min, max) = if *pos < chars.len() {
            match chars[*pos] {
                '?' => {
                    *pos += 1;
                    had_quantifier = true;
                    (0, 1)
                }
                '*' => {
                    *pos += 1;
                    had_quantifier = true;
                    (0, usize::MAX)
                }
                '+' => {
                    *pos += 1;
                    had_quantifier = true;
                    (1, usize::MAX)
                }
                '{' => {
                    if let Some((qmin, qmax, next_pos)) = parse_brace_quantifier(chars, *pos) {
                        *pos = next_pos;
                        had_quantifier = true;
                        (qmin, qmax)
                    } else {
                        (1, 1)
                    }
                }
                _ => (1, 1),
            }
        } else {
            (1, 1)
        };

        let greedy = if had_quantifier && chars.get(*pos) == Some(&'?') {
            *pos += 1;
            false
        } else {
            true
        };

        pieces.push(RxPiece {
            atom,
            min,
            max,
            greedy,
        });
    }
    Some(RxNode::Seq(pieces))
}

fn parse_brace_quantifier(chars: &[char], start: usize) -> Option<(usize, usize, usize)> {
    let mut i = start + 1;
    let mut min_str = String::new();
    while i < chars.len() && chars[i].is_ascii_digit() {
        min_str.push(chars[i]);
        i += 1;
    }
    if min_str.is_empty() {
        return None;
    }
    let min_val: usize = min_str.parse().ok()?;
    if chars.get(i) == Some(&'}') {
        return Some((min_val, min_val, i + 1));
    }
    if chars.get(i) != Some(&',') {
        return None;
    }
    i += 1;
    if chars.get(i) == Some(&'}') {
        return Some((min_val, usize::MAX, i + 1));
    }
    let mut max_str = String::new();
    while i < chars.len() && chars[i].is_ascii_digit() {
        max_str.push(chars[i]);
        i += 1;
    }
    if max_str.is_empty() || chars.get(i) != Some(&'}') {
        return None;
    }
    let max_val: usize = max_str.parse().ok()?;
    if max_val < min_val {
        return None;
    }
    Some((min_val, max_val, i + 1))
}

fn alloc_capture_slot(next_cap: &mut usize) -> Option<usize> {
    if *next_cap <= 9 {
        let id = *next_cap;
        *next_cap += 1;
        Some(id)
    } else {
        None
    }
}

fn parse_posix_class(chars: &[char], pos: &mut usize) -> Option<ClassItem> {
    if chars.get(*pos) != Some(&'[') || chars.get(*pos + 1) != Some(&':') {
        return None;
    }
    let mut end = *pos + 2;
    while end + 1 < chars.len() && !(chars[end] == ':' && chars[end + 1] == ']') {
        end += 1;
    }
    if end + 1 >= chars.len() {
        return None;
    }
    let name: String = chars[*pos + 2..end].iter().collect();
    let item = match name.as_str() {
        "alpha" => ClassItem::PosixAlpha,
        "alnum" => ClassItem::PosixAlnum,
        "digit" => ClassItem::Digit(true),
        "xdigit" => ClassItem::PosixXdigit,
        "space" | "blank" => ClassItem::Space(true),
        "lower" => ClassItem::PosixLower,
        "upper" => ClassItem::PosixUpper,
        "word" => ClassItem::Word(true),
        "ascii" => ClassItem::PosixAscii,
        _ => return None,
    };
    *pos = end + 2;
    Some(item)
}

fn parse_rx_class(chars: &[char], pos: &mut usize) -> Option<RxAtom> {
    *pos += 1; // skip '['
    let negated = if chars.get(*pos) == Some(&'^') {
        *pos += 1;
        true
    } else {
        false
    };
    let mut items = Vec::new();
    if chars.get(*pos) == Some(&']') {
        items.push(ClassItem::Range(']', ']'));
        *pos += 1;
    }
    while *pos < chars.len() && chars[*pos] != ']' {
        if let Some(posix_item) = parse_posix_class(chars, pos) {
            items.push(posix_item);
            continue;
        }
        if chars[*pos] == '\\' {
            *pos += 1;
            let esc = *chars.get(*pos)?;
            *pos += 1;
            let resolved_char = match esc {
                'd' => {
                    items.push(ClassItem::Digit(true));
                    continue;
                }
                'D' => {
                    items.push(ClassItem::Digit(false));
                    continue;
                }
                'w' => {
                    items.push(ClassItem::Word(true));
                    continue;
                }
                'W' => {
                    items.push(ClassItem::Word(false));
                    continue;
                }
                's' => {
                    items.push(ClassItem::Space(true));
                    continue;
                }
                'S' => {
                    items.push(ClassItem::Space(false));
                    continue;
                }
                't' => '\t',
                'n' => '\n',
                'r' => '\r',
                'x' => {
                    let h1 = *chars.get(*pos)?;
                    let h2 = *chars.get(*pos + 1)?;
                    let hv = u8::from_str_radix(&format!("{}{}", h1, h2), 16).ok()?;
                    *pos += 2;
                    hv as char
                }
                other => other,
            };
            if chars.get(*pos) == Some(&'-') && chars.get(*pos + 1).is_some_and(|&n| n != ']') {
                *pos += 1;
                let end = if chars.get(*pos) == Some(&'\\') {
                    *pos += 1;
                    let e = *chars.get(*pos)?;
                    *pos += 1;
                    e
                } else {
                    let e = *chars.get(*pos)?;
                    *pos += 1;
                    e
                };
                items.push(ClassItem::Range(resolved_char, end));
            } else {
                items.push(ClassItem::Range(resolved_char, resolved_char));
            }
            continue;
        }
        let start = chars[*pos];
        *pos += 1;
        if chars.get(*pos) == Some(&'-') && chars.get(*pos + 1).is_some_and(|&n| n != ']') {
            *pos += 1;
            let end = if chars.get(*pos) == Some(&'\\') {
                *pos += 1;
                let e = *chars.get(*pos)?;
                *pos += 1;
                e
            } else {
                let e = *chars.get(*pos)?;
                *pos += 1;
                e
            };
            items.push(ClassItem::Range(start, end));
        } else {
            items.push(ClassItem::Range(start, start));
        }
    }
    if chars.get(*pos) != Some(&']') {
        return None;
    }
    *pos += 1;
    Some(RxAtom::Class { negated, items })
}

fn eval_rx_single(ast: &RxNode, text: &str, ci: bool) -> RxOutcome {
    let input: Vec<char> = text.chars().collect();
    let anchored_start = starts_with_anchor(ast);
    let mut steps = 0usize;

    if anchored_start {
        let init_caps: CaptureSlots = [None; 10];
        if let Some((end, mut caps)) = match_node_first(ast, &input, 0, ci, init_caps, &mut steps) {
            caps[0] = Some((0, end));
            return RxOutcome::Matched(Box::new((input, caps)));
        }
        if steps > MAX_REGEX_STEPS {
            RxOutcome::StepLimitExceeded
        } else {
            RxOutcome::NoMatch
        }
    } else {
        for start in 0..=input.len() {
            let init_caps: CaptureSlots = [None; 10];
            if let Some((end, mut caps)) =
                match_node_first(ast, &input, start, ci, init_caps, &mut steps)
            {
                caps[0] = Some((start, end));
                return RxOutcome::Matched(Box::new((input, caps)));
            }
            if steps > MAX_REGEX_STEPS {
                return RxOutcome::StepLimitExceeded;
            }
        }
        RxOutcome::NoMatch
    }
}

fn starts_with_anchor(node: &RxNode) -> bool {
    match node {
        RxNode::Seq(pieces) => {
            for p in pieces {
                if matches!(p.atom, RxAtom::SetCaseInsensitive(_)) {
                    continue;
                }
                return matches!(p.atom, RxAtom::AnchorStart) && p.min >= 1;
            }
            false
        }
        RxNode::Alt(branches) => branches.iter().all(starts_with_anchor),
    }
}

fn match_node_first(
    node: &RxNode,
    input: &[char],
    idx: usize,
    ci: bool,
    caps: CaptureSlots,
    steps: &mut usize,
) -> Option<(usize, CaptureSlots)> {
    match_node_all(node, input, idx, ci, caps, steps)
        .into_iter()
        .next()
}

fn match_node_all(
    node: &RxNode,
    input: &[char],
    idx: usize,
    ci: bool,
    caps: CaptureSlots,
    steps: &mut usize,
) -> Vec<(usize, CaptureSlots)> {
    *steps += 1;
    if *steps > MAX_REGEX_STEPS {
        return Vec::new();
    }
    match node {
        RxNode::Alt(branches) => {
            let mut out = Vec::new();
            for b in branches {
                out.extend(match_node_all(b, input, idx, ci, caps, steps));
                if *steps > MAX_REGEX_STEPS {
                    break;
                }
            }
            out
        }
        RxNode::Seq(pieces) => match_seq_all(pieces, input, idx, ci, caps, steps),
    }
}

fn match_seq_all(
    pieces: &[RxPiece],
    input: &[char],
    idx: usize,
    ci: bool,
    caps: CaptureSlots,
    steps: &mut usize,
) -> Vec<(usize, CaptureSlots)> {
    let Some((first, rest)) = pieces.split_first() else {
        return vec![(idx, caps)];
    };
    if let RxAtom::SetCaseInsensitive(new_ci) = first.atom {
        return match_seq_all(rest, input, idx, new_ci, caps, steps);
    }
    *steps += 1;
    if *steps > MAX_REGEX_STEPS {
        return Vec::new();
    }

    let mut reached_at_count: Vec<Vec<(usize, CaptureSlots)>> = vec![vec![(idx, caps)]];
    let max_reps = first
        .max
        .min(input.len().saturating_sub(idx) + first.min.max(1));

    for rep_idx in 0..max_reps {
        let prev = reached_at_count.last().unwrap();
        let mut next_states: Vec<(usize, CaptureSlots)> = Vec::new();
        // Allow zero-width transitions while building up toward `first.min` (e.g. `([a-z]*){2}`),
        // then stop expanding redundant empty repetitions once `rep_idx >= first.min` so `(a*)*` stays bounded.
        let allow_empty_step = rep_idx < first.min || first.max == 1;
        for &(pos, prev_caps) in prev {
            for (end, next_caps) in match_atom_all(&first.atom, input, pos, ci, prev_caps, steps) {
                if (end != pos || allow_empty_step)
                    && !next_states
                        .iter()
                        .any(|(ep, ec)| *ep == end && *ec == next_caps)
                {
                    next_states.push((end, next_caps));
                }
            }
            if *steps > MAX_REGEX_STEPS {
                break;
            }
        }
        if next_states.is_empty() || *steps > MAX_REGEX_STEPS {
            break;
        }
        reached_at_count.push(next_states);
    }

    let mut results = Vec::new();
    if first.min >= reached_at_count.len() {
        return results;
    }

    let counts: Vec<usize> = if first.greedy {
        (first.min..reached_at_count.len()).rev().collect()
    } else {
        (first.min..reached_at_count.len()).collect()
    };

    for count in counts {
        for &(pos, state_caps) in &reached_at_count[count] {
            for res in match_seq_all(rest, input, pos, ci, state_caps, steps) {
                if !results.iter().any(|(ep, ec)| *ep == res.0 && *ec == res.1) {
                    results.push(res);
                }
                // Fast exit when matching top-level rest empty
                if rest.is_empty() && results.len() >= 8 {
                    break;
                }
            }
            if *steps > MAX_REGEX_STEPS {
                return results;
            }
        }
    }
    results
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn class_item_matches(item: &ClassItem, actual: char, ci: bool) -> bool {
    match *item {
        ClassItem::Range(lo, hi) => {
            if ci {
                let a = actual.to_ascii_lowercase();
                a >= lo.to_ascii_lowercase() && a <= hi.to_ascii_lowercase()
            } else {
                actual >= lo && actual <= hi
            }
        }
        ClassItem::Digit(pos) => actual.is_ascii_digit() == pos,
        ClassItem::Word(pos) => is_word_char(actual) == pos,
        ClassItem::Space(pos) => actual.is_whitespace() == pos,
        ClassItem::PosixAlpha => actual.is_ascii_alphabetic(),
        ClassItem::PosixAlnum => actual.is_ascii_alphanumeric(),
        ClassItem::PosixXdigit => actual.is_ascii_hexdigit(),
        ClassItem::PosixLower => {
            if ci {
                actual.is_ascii_alphabetic()
            } else {
                actual.is_ascii_lowercase()
            }
        }
        ClassItem::PosixUpper => {
            if ci {
                actual.is_ascii_alphabetic()
            } else {
                actual.is_ascii_uppercase()
            }
        }
        ClassItem::PosixAscii => actual.is_ascii(),
    }
}

fn match_atom_all(
    atom: &RxAtom,
    input: &[char],
    idx: usize,
    ci: bool,
    caps: CaptureSlots,
    steps: &mut usize,
) -> Vec<(usize, CaptureSlots)> {
    match atom {
        RxAtom::AnchorStart => {
            if idx == 0 {
                vec![(0, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::AnchorEnd => {
            if idx == input.len() {
                vec![(idx, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::WordBoundary(positive) => {
            let before = idx > 0 && is_word_char(input[idx - 1]);
            let after = idx < input.len() && is_word_char(input[idx]);
            let is_boundary = before != after;
            if is_boundary == *positive {
                vec![(idx, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::SetCaseInsensitive(_) => vec![(idx, caps)],
        RxAtom::Lookahead { positive, inner } => {
            let sub_match = match_node_first(inner, input, idx, ci, caps, steps);
            if *steps > MAX_REGEX_STEPS {
                return Vec::new();
            }
            if *positive {
                match sub_match {
                    Some((_, sub_caps)) => vec![(idx, sub_caps)],
                    None => Vec::new(),
                }
            } else if sub_match.is_none() {
                vec![(idx, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::Any => {
            if idx < input.len() {
                vec![(idx + 1, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::Lit(expected) => {
            if let Some(&actual) = input.get(idx) {
                let eq = if ci {
                    actual.eq_ignore_ascii_case(expected)
                } else {
                    actual == *expected
                };
                if eq {
                    return vec![(idx + 1, caps)];
                }
            }
            Vec::new()
        }
        RxAtom::Digit(positive) => {
            if input
                .get(idx)
                .is_some_and(|c| c.is_ascii_digit() == *positive)
            {
                vec![(idx + 1, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::Word(positive) => {
            if input
                .get(idx)
                .is_some_and(|c| is_word_char(*c) == *positive)
            {
                vec![(idx + 1, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::Space(positive) => {
            if input
                .get(idx)
                .is_some_and(|c| c.is_whitespace() == *positive)
            {
                vec![(idx + 1, caps)]
            } else {
                Vec::new()
            }
        }
        RxAtom::Class { negated, items } => {
            if let Some(&actual) = input.get(idx) {
                let matched = items.iter().any(|it| class_item_matches(it, actual, ci));
                if matched ^ *negated {
                    return vec![(idx + 1, caps)];
                }
            }
            Vec::new()
        }
        RxAtom::Group {
            capture_idx,
            ci_override,
            inner,
        } => {
            let group_ci = ci_override.unwrap_or(ci);
            let mut out = match_node_all(inner, input, idx, group_ci, caps, steps);
            if let Some(slot) = *capture_idx {
                for (end, sub_caps) in &mut out {
                    sub_caps[slot] = Some((idx, *end));
                }
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_httpd_conf_includes_vhosts_rewrites_and_security_headers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf_dir = dir.path().join("conf");
        let conf_d = dir.path().join("conf.d");
        let bak_dir = conf_d.join("bak");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::create_dir_all(&bak_dir).unwrap();

        fs::write(
            conf_dir.join("httpd.conf"),
            r#"
ServerRoot "/etc/httpd"
DocumentRoot "/var/www/html"
DirectoryIndex index.html
LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined
ServerTokens Prod
ServerSignature Off
IncludeOptional conf.d/*.conf
"#,
        )
        .unwrap();

        // Stale backup inside conf.d/bak/ must NOT be loaded by `IncludeOptional conf.d/*.conf`
        fs::write(
            bak_dir.join("stale.conf"),
            "<VirtualHost *:80>\nServerName stale.example\n</VirtualHost>\n",
        )
        .unwrap();

        fs::write(
            conf_d.join("00-default.conf"),
            r#"
<VirtualHost *:80>
    ServerName null.localdomain
    Redirect 403 /
    CustomLog logs/blocked_ip_access_log combined
</VirtualHost>
"#,
        )
        .unwrap();

        fs::write(
            conf_d.join("site.conf"),
            r#"
<DirectoryMatch "^/var/www/html/(?:.*/)?\.(?!well-known(?:/|$))">
    Require all denied
</DirectoryMatch>
<IfModule mod_deflate.c>
    AddOutputFilterByType DEFLATE text/html text/css application/javascript
</IfModule>
<FilesMatch "\.(?:png|css|js)$">
    Header set Cache-Control "public, max-age=604800"
</FilesMatch>

<VirtualHost *:80>
    ServerName example.org
    ServerAlias www.example.org
    CustomLog /var/log/httpd/example.org_access.log combined
    RewriteEngine On
    RewriteRule ^ https://example.org%{REQUEST_URI} [R=301,L]
</VirtualHost>

<VirtualHost *:443>
    ServerName example.org
    ServerAlias www.example.org
    SSLEngine on
    CustomLog /var/log/httpd/example.org-ssl_access.log combined
    Header always set Strict-Transport-Security "max-age=63072000"
    Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'self'"
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"

    RewriteEngine On
    RewriteCond %{HTTP_HOST} ^www\.example\.org$ [NC]
    RewriteRule ^ https://example.org%{REQUEST_URI} [R=301,L]

    RewriteRule ^/security\.txt$ https://example.org/.well-known/security.txt [R=301,L]
    RewriteCond %{REQUEST_URI} !^/downloads/SHA256SUMS\.txt$
    RewriteRule ^/(?:downloads/)?sha256sums\.txt$ https://example.org/downloads/SHA256SUMS.txt [NC,R=301,L]
    RewriteRule ^/(?:favicon|apple-touch-icon(?:-precomposed)?)\.png$ /assets/images/apple-touch-icon.png [PT,L]
</VirtualHost>
"#,
        )
        .unwrap();

        let httpd = HttpdConfig::load(dir.path()).expect("httpd config should load");
        assert_eq!(httpd.files_loaded.len(), 3);
        assert!(httpd.dotfiles_blocked);
        assert!(httpd.deflate_enabled);
        assert!(httpd.cache_control_configured);
        assert_eq!(httpd.vhosts.len(), 3);

        let hosts = httpd.all_site_hosts();
        assert!(hosts.contains("example.org"));
        assert!(hosts.contains("www.example.org"));
        assert!(!hosts.contains("stale.example"));
        assert!(!hosts.contains("null.localdomain"));

        assert_eq!(
            httpd.match_log_source("blocked_ip_access_log-20261122"),
            Some((None, true))
        );
        assert_eq!(
            httpd.match_log_source("example.org-ssl_access.log-20261122"),
            Some((Some("example.org"), false))
        );

        assert!(matches!(
            httpd.resolve_url_rule(Some("example.org"), "/security.txt"),
            Some(RuleResolution::Redirect { status: 301, .. })
        ));
        assert!(matches!(
            httpd.resolve_url_rule(Some("example.org"), "/downloads/sha256sums.txt"),
            Some(RuleResolution::Redirect { status: 301, .. })
        ));
        // Exact uppercase `/downloads/SHA256SUMS.txt` is excluded by `RewriteCond !^/downloads/SHA256SUMS\.txt$`
        assert!(
            httpd
                .resolve_url_rule(Some("example.org"), "/downloads/SHA256SUMS.txt")
                .is_none()
        );
        assert_eq!(
            httpd.resolve_url_rule(Some("example.org"), "/favicon.png"),
            Some(RuleResolution::Passthrough {
                internal_path: "/assets/images/apple-touch-icon.png".to_string(),
                source: "conf.d/site.conf:37".to_string(),
            })
        );

        assert!(
            httpd
                .findings
                .iter()
                .all(|f| f.severity != "warn" && f.severity != "err")
        );
    }

    #[test]
    fn stock_htfiles_rule_does_not_claim_dotfiles_blocked_and_global_headers_inherit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf_dir = dir.path().join("conf");
        let conf_d = dir.path().join("conf.d");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::create_dir_all(&conf_d).unwrap();

        fs::write(
            conf_dir.join("httpd.conf"),
            r#"
ServerRoot "/etc/httpd"
DocumentRoot "/var/www/html"
<Files ".ht*">
    Require all denied
</Files>
<FilesMatch "\.(?:bak|sql)$">
    Require all denied
</FilesMatch>
IncludeOptional conf.d/*.conf
"#,
        )
        .unwrap();

        fs::write(
            conf_d.join("10-site.conf"),
            r#"
<VirtualHost *:443>
    ServerName example.org
    SSLEngine on
</VirtualHost>
"#,
        )
        .unwrap();

        // Narrow sub-path / file-pattern Header directives must NOT grant site-wide security badges,
        // while Cache-Control inside <FilesMatch> MUST still count toward cache_control_configured.
        fs::write(
            conf_d.join("20-subpath-app.conf"),
            r#"
<Location "/internal-app/">
    Header always set Permissions-Policy "geolocation=()"
</Location>
<FilesMatch "\.pdf$">
    Header set Cache-Control "public, max-age=86400"
</FilesMatch>
"#,
        )
        .unwrap();

        // Included alphabetically AFTER 10-site.conf — global site-wide headers must still inherit into vhosts
        fs::write(
            conf_d.join("99-security.conf"),
            r#"
Header always set Strict-Transport-Security "max-age=63072000"
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none'"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "no-referrer"
"#,
        )
        .unwrap();

        let httpd = HttpdConfig::load(dir.path()).expect("httpd config should load");
        assert!(
            !httpd.dotfiles_blocked,
            "stock <Files \".ht*\"> must not set dotfiles_blocked = true"
        );
        assert!(httpd.cache_control_configured);
        assert_eq!(httpd.vhosts.len(), 1);
        let sh = &httpd.vhosts[0].security_headers;
        assert!(
            sh.hsts
                && sh.csp
                && sh.x_content_type_options
                && sh.x_frame_options
                && sh.referrer_policy
        );
        assert!(
            !sh.permissions_policy,
            "sub-path <Location> header must not grant site-wide security header badge"
        );
    }

    #[test]
    fn nested_containers_and_directory_blocks_before_document_root_scope_correctly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf_dir = dir.path().join("conf");
        fs::create_dir_all(&conf_dir).unwrap();

        fs::write(
            conf_dir.join("httpd.conf"),
            r#"
ServerRoot "/etc/httpd"

# Root filesystem lockdown must never claim DocumentRoot has -Indexes
<Directory />
    Options -Indexes
    Require all denied
</Directory>

# Global <Directory> declared BEFORE DocumentRoot — must still match once DocumentRoot is parsed
<Directory "/srv/www/main">
    Options -Indexes
    Require method GET HEAD OPTIONS
    Header always set X-Content-Type-Options "nosniff"
</Directory>

# Unrelated directory outside any DocumentRoot — must NOT leak into vhosts
<Directory "/usr/share/unrelated-webapp">
    Header always set Permissions-Policy "camera=()"
    Require method POST
</Directory>

# Nested <Location "/"> inside narrow <Location "/internal/"> must NOT pop the outer narrow scope,
# and nested <Files> inside <DirectoryMatch> must NOT clear the outer dotfile guard.
<Location "/internal/">
    <Location "/">
        Header always set Referrer-Policy "unsafe-url"
    </Location>
    Header always set Permissions-Policy "geolocation=()"
</Location>

<DirectoryMatch "^/srv/www/(?:.*/)?\.(?!well-known(?:/|$))">
    <Files "*.bak">
        Header set X-Robots-Tag "noindex"
    </Files>
    Require all denied
</DirectoryMatch>

DocumentRoot "/srv/www/main"

<VirtualHost *:443>
    ServerName main.example
    SSLEngine on
</VirtualHost>

<VirtualHost *:443>
    ServerName custom.example
    SSLEngine on
    # VHost <Directory> declared BEFORE VHost DocumentRoot
    <Directory "/srv/www/custom">
        Header always set X-Frame-Options "DENY"
    </Directory>
    DocumentRoot "/srv/www/custom"
</VirtualHost>
"#,
        )
        .unwrap();

        let httpd = HttpdConfig::load(dir.path()).expect("httpd config should load");
        assert!(httpd.dotfiles_blocked);
        assert!(httpd.indexes_disabled);
        assert_eq!(httpd.allowed_methods, vec!["GET", "HEAD", "OPTIONS"]);
        assert_eq!(httpd.vhosts.len(), 2);

        let main_vh = &httpd.vhosts[0];
        assert_eq!(main_vh.server_name.as_deref(), Some("main.example"));
        assert!(main_vh.security_headers.x_content_type_options);
        assert!(!main_vh.security_headers.x_frame_options);
        assert!(!main_vh.security_headers.permissions_policy);
        assert!(!main_vh.security_headers.referrer_policy);

        let custom_vh = &httpd.vhosts[1];
        assert_eq!(custom_vh.server_name.as_deref(), Some("custom.example"));
        assert!(custom_vh.security_headers.x_frame_options);
        // Global `<Directory "/srv/www/main">` does not cover `/srv/www/custom`
        assert!(!custom_vh.security_headers.x_content_type_options);
        assert!(!custom_vh.security_headers.permissions_policy);
        assert!(!custom_vh.security_headers.referrer_policy);
    }

    #[test]
    fn repeated_includes_inside_vhosts_preserve_context_and_captures_expand_properly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf_dir = dir.path().join("conf");
        let inc_dir = dir.path().join("snippets");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::create_dir_all(&inc_dir).unwrap();

        fs::write(
            inc_dir.join("ssl-headers.inc"),
            "SSLEngine on\nHeader always set Strict-Transport-Security \"max-age=63072000\"\n",
        )
        .unwrap();

        fs::write(
            conf_dir.join("httpd.conf"),
            r#"
DocumentRoot "/var/www/html"
<VirtualHost *:443>
    Include snippets/ssl-headers.inc
    RewriteEngine On
    RewriteRule ^/blog/([\d]{4})/(.*)$ /archive/$1/$2 [R=301,L]
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ /index.php [L]
    ServerName alpha.example
    ServerAlias www.alpha.example
</VirtualHost>
<VirtualHost *:443>
    ServerName beta.example
    Include snippets/ssl-headers.inc
</VirtualHost>
"#,
        )
        .unwrap();

        // Also test loading by passing `conf/httpd.conf` directly as a file path
        let httpd = HttpdConfig::load(&conf_dir.join("httpd.conf")).expect("load single conf");
        assert_eq!(httpd.vhosts.len(), 2);
        assert!(httpd.vhosts[0].ssl && httpd.vhosts[0].security_headers.hsts);
        assert!(httpd.vhosts[1].ssl && httpd.vhosts[1].security_headers.hsts);

        // Rule declared BEFORE ServerName inside alpha.example still binds to alpha.example + www.alpha.example
        assert_eq!(
            httpd.resolve_url_rule(Some("www.alpha.example"), "/blog/2026/hello-world"),
            Some(RuleResolution::Redirect {
                status: 301,
                target: "/archive/2026/hello-world".to_string(),
                source: "conf/httpd.conf:6".to_string(),
            })
        );
        // Conditional `!-f` front controller must NOT claim every missing link is resolved
        assert_eq!(
            httpd.resolve_url_rule(Some("alpha.example"), "/nonexistent.png"),
            None
        );
        // alpha's blog rule does not leak onto beta.example
        assert_eq!(
            httpd.resolve_url_rule(Some("beta.example"), "/blog/2026/hello-world"),
            None
        );
    }

    #[test]
    fn catchall_https_upgrades_dash_substitutions_scoped_containers_and_regex_lookahead_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf_dir = dir.path().join("conf");
        fs::create_dir_all(&conf_dir).unwrap();

        fs::write(
            conf_dir.join("httpd.conf"),
            r#"
Define SITE_ROOT /srv/www/app
DocumentRoot "${SITE_ROOT}"

<VirtualHost *:80>
    ServerName app.example
    ServerAlias *.app.example
    RewriteEngine On
    RewriteRule .* https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</VirtualHost>

<VirtualHost *:443>
    ServerName app.example
    ServerAlias *.app.example
    SSLEngine on
    RewriteEngine On

    # No-substitution dash rule must NOT pretend `/health` maps to a disk file literally named `-`
    RewriteRule ^/health$ - [E=NO_LOG:1,L]

    # `[R=410]` is an explicit 410 Gone status, not a 3xx redirect
    RewriteRule ^/retired$ - [R=410,L]

    # Conditional `<If>` and `<Files>` rules must NOT act as unconditional URL routes
    <If "%{HTTP:X-Canary} == '1'">
        RewriteRule ^/canary-only$ /canary.html [PT,L]
    </If>

    # Multiple stacked negated URI conditions + inline `(?i)` + negative lookahead `(?!...)` + query stripping
    RewriteCond %{REQUEST_URI} !^/legacy/keep-a$
    RewriteCond %{REQUEST_URI} !^/legacy/keep-b$
    RewriteRule (?i)^/legacy/(?!secret)(?<slug>[[:alnum:]_-]+)$ /modern/$1.html?from=legacy#top [PT,L]

    # `<Location>` prefix scopes rules strictly under `/sub/`
    <Location "/sub/">
        RedirectPermanent /sub/old https://app.example/sub/new#section
    </Location>

    Alias /icons/ /usr/share/httpd/icons/
</VirtualHost>
"#,
        )
        .unwrap();

        let httpd = HttpdConfig::load(&conf_dir.join("httpd.conf")).expect("load httpd");
        // Port 80 `RewriteRule .* https://...` detected as HTTP->HTTPS catch-all (no warning!)
        assert!(httpd.vhosts[0].redirects_to_https);
        // Port 80 catch-all must NOT claim random missing URLs are handled by rule
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/missing-404.png"),
            None
        );
        // Wildcard ServerAlias `*.app.example` resolves DocumentRoot and rules
        assert_eq!(
            httpd.document_root_for_vhost(Some("sub.app.example")),
            Some("/srv/www/app")
        );
        // Dash no-substitution skipped
        assert_eq!(httpd.resolve_url_rule(Some("app.example"), "/health"), None);
        // `[R=410]` resolves as Deny(410)
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/retired"),
            Some(RuleResolution::Deny {
                status: 410,
                source: "conf/httpd.conf:22".to_string(),
            })
        );
        // Conditional `<If>` rule ignored for unconditional resolution
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/canary-only"),
            None
        );
        // Both stacked negated conditions work
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/legacy/keep-a"),
            None
        );
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/legacy/keep-b"),
            None
        );
        // Negative lookahead blocks `/legacy/secret-doc`
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/legacy/secret-doc"),
            None
        );
        // Inline `(?i)`, named group, POSIX `[:alnum:]`, and `?query#frag` stripping on Passthrough
        assert_eq!(
            httpd.resolve_url_rule(Some("sub.app.example"), "/LEGACY/guide_1"),
            Some(RuleResolution::Passthrough {
                internal_path: "/modern/guide_1.html".to_string(),
                source: "conf/httpd.conf:32".to_string(),
            })
        );
        // Mid-line `#section` in RedirectPermanent preserved (not stripped as comment!)
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/sub/old"),
            Some(RuleResolution::Redirect {
                status: 301,
                target: "https://app.example/sub/new#section".to_string(),
                source: "conf/httpd.conf:36".to_string(),
            })
        );
        // Alias resolves as `RuleResolution::Alias` (filesystem path, not DocumentRoot web path)
        assert_eq!(
            httpd.resolve_url_rule(Some("app.example"), "/icons/folder.gif"),
            Some(RuleResolution::Alias {
                fs_path: "/usr/share/httpd/icons/folder.gif".to_string(),
                source: "conf/httpd.conf:39".to_string(),
            })
        );
    }

    #[test]
    fn loads_debian_ubuntu_apache2_conf_envvars_and_sites_enabled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let apache2_dir = dir.path().join("apache2");
        fs::create_dir_all(apache2_dir.join("conf-enabled")).unwrap();
        fs::create_dir_all(apache2_dir.join("sites-enabled")).unwrap();

        fs::write(
            apache2_dir.join("envvars"),
            "\
unset HOME\n\
if [ \"${APACHE_CONFDIR##/etc/apache2-}\" != \"${APACHE_CONFDIR}\" ] ; then\n\
    SUFFIX=\"-${APACHE_CONFDIR##/etc/apache2-}\"\n\
else\n\
    SUFFIX=\n\
fi\n\
export APACHE_RUN_USER=www-data\n\
export APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n",
        )
        .unwrap();

        fs::write(
            apache2_dir.join("apache2.conf"),
            "\
IncludeOptional conf-enabled/*.conf\n\
IncludeOptional sites-enabled/*.conf\n",
        )
        .unwrap();

        fs::write(
            apache2_dir.join("conf-enabled/security.conf"),
            "ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n",
        )
        .unwrap();

        fs::write(
            apache2_dir.join("sites-enabled/000-site-ssl.conf"),
            "\
<VirtualHost *:443>\n\
    ServerName docs.example.org\n\
    DocumentRoot /var/www/docs\n\
    SSLEngine on\n\
    ErrorLog ${APACHE_LOG_DIR}/docs_error.log\n\
    CustomLog ${APACHE_LOG_DIR}/docs_access.log combined\n\
</VirtualHost>\n",
        )
        .unwrap();

        let httpd = HttpdConfig::load(&apache2_dir).expect("Debian apache2 layout should load");
        assert_eq!(httpd.server_tokens.as_deref(), Some("Prod"));
        assert!(httpd.server_signature_off);
        assert!(httpd.trace_off);
        assert_eq!(httpd.vhosts.len(), 1);
        assert_eq!(
            httpd.vhosts[0].server_name.as_deref(),
            Some("docs.example.org")
        );
        assert_eq!(
            httpd.vhosts[0].document_root.as_deref(),
            Some("/var/www/docs")
        );
        assert_eq!(
            httpd.vhosts[0].access_log.as_deref(),
            Some("docs_access.log")
        );
        let log_dirs = httpd.configured_log_dirs();
        assert_eq!(log_dirs, vec![PathBuf::from("/var/log/apache2")]);
    }

    #[test]
    fn certbot_server_name_redirect_tilde_containers_and_per_vhost_dotfiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf_dir = dir.path().join("conf");
        let conf_d = dir.path().join("conf.d");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::create_dir_all(&conf_d).unwrap();

        fs::write(
            dir.path().join("envvars"),
            "export APACHE_LOG_DIR=${CUSTOM_LOG_DIR:-/var/log/fallback}\n",
        )
        .unwrap();
        fs::write(
            conf_dir.join("httpd.conf"),
            "IncludeOptional conf.d/*.conf\n",
        )
        .unwrap();
        // Hidden dotfile conf must be ignored by `conf.d/*.conf`
        fs::write(
            conf_d.join(".hidden.conf"),
            "<VirtualHost *:80>\nServerName hidden.example\n</VirtualHost>\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("sites.conf"),
            r#"
<IfDefine NOT_SET>
    <Files ~ "^\.">
        Require all denied
    </Files>
</IfDefine>

<VirtualHost *:80>
    ServerName certbot.example
    RewriteEngine On
    RewriteCond %{SERVER_NAME} =www.certbot.example [OR]
    RewriteCond %{SERVER_NAME} =certbot.example
    RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]
</VirtualHost>

<VirtualHost *:443>
    ServerName guarded.example
    DocumentRoot /srv/www/guarded
    SSLEngine on
    <Files ~ "^\.(git|env)">
        Require all denied
    </Files>
    <Directory "/srv/www/guarded">
        RewriteEngine Off
        RewriteRule ^/never-active$ /elsewhere [R=301,L]
    </Directory>
    RewriteRule ^/secret\.json$ - [F]
</VirtualHost>

<VirtualHost *:443>
    ServerName unguarded.example
    DocumentRoot /srv/www/unguarded
    SSLEngine on
</VirtualHost>
"#,
        )
        .unwrap();

        let httpd = HttpdConfig::load(dir.path()).expect("load");
        assert!(httpd.all_site_hosts().contains("certbot.example"));
        assert!(!httpd.all_site_hosts().contains("hidden.example"));
        // Inactive <IfDefine NOT_SET> and file-extension `RewriteRule ^/secret\.json$ - [F]` must NOT set global dotfiles_blocked
        assert!(!httpd.dotfiles_blocked);

        let certbot_80 = httpd
            .vhosts
            .iter()
            .find(|v| v.server_name.as_deref() == Some("certbot.example"))
            .unwrap();
        assert!(certbot_80.is_pure_redirect);
        assert!(certbot_80.redirects_to_https);
        // Host-conditioned Certbot rule must not match normal path resolution
        assert!(
            httpd
                .resolve_url_rule(Some("certbot.example"), "/missing.html")
                .is_none()
        );

        assert_eq!(
            httpd.protection_for_document_root(Path::new("/srv/www/guarded")),
            (true, true)
        );
        assert_eq!(
            httpd.protection_for_document_root(Path::new("/srv/www/unguarded")),
            (false, false)
        );
        // Container-scoped RewriteEngine Off must not leak into outer vhost
        assert!(
            httpd
                .resolve_url_rule(Some("guarded.example"), "/never-active")
                .is_none()
        );
    }
}
