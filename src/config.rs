use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::parser::normalize_ignore_path;

/// Default optional configuration file path.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/webstats/config";

/// Primary Apache configuration directory on RHEL / Rocky / Alma / Fedora (`/etc/httpd`).
pub const DEFAULT_HTTPD_DIR_PATH: &str = "/etc/httpd";

/// Fallback Apache configuration directory on Debian / Ubuntu (`/etc/apache2`).
pub const DEBIAN_APACHE2_DIR_PATH: &str = "/etc/apache2";

/// Fallback Apache log directory on RHEL / Rocky / Alma / Fedora (`/var/log/httpd`).
pub const DEFAULT_LOG_DIR_PATH: &str = "/var/log/httpd";

/// Fallback Apache log directory on Debian / Ubuntu (`/var/log/apache2`).
pub const DEBIAN_APACHE2_LOG_DIR_PATH: &str = "/var/log/apache2";

/// Fallback website `DocumentRoot` when neither `httpd` config nor an explicit override specifies one.
pub const DEFAULT_WEB_ROOT_PATH: &str = "/var/www/html";

/// Default server-side state file for UI-toggled "Won't Fix" ignored paths.
pub const DEFAULT_STATE_FILE_PATH: &str = "/var/lib/webstats/ignored_paths";

/// Upper bound on `top_n` breakdown rows to keep report payloads bounded.
pub const MAX_TOP_N: usize = 500;

/// Runtime configuration for the webstats server.
///
/// Configuration is resolved in increasing order of precedence:
/// 1. Built-in defaults (`Config::default()`)
/// 2. Optional `key=value` configuration file (`/etc/webstats/config`, or custom path via
///    `WEBSTATS_CONFIG` / `--config <PATH>`)
/// 3. Environment variables (`WEBSTATS_LOG_DIR`, `WEBSTATS_BIND`, `WEBSTATS_ALLOWED_HOSTS`,
///    `WEBSTATS_REFRESH_SECS`, `WEBSTATS_TOP_N`, `WEBSTATS_INCLUDE_PATTERN`, `WEBSTATS_ALL_FILES`)
/// 4. Command-line flags (`--log-dir`, `--bind`, `--allowed-hosts`, `--refresh-secs`, `--top-n`,
///    `--include-pattern`, `--all-files`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Optional explicit override for the Apache/httpd log directory.
    /// When `None` (default), discovered from `CustomLog`/`ErrorLog` in `httpd_dir` (fallback: `/var/log/httpd`).
    pub log_dir: Option<PathBuf>,
    /// Directory containing Apache/httpd configuration files (default: /etc/httpd).
    pub httpd_dir: PathBuf,
    /// Optional explicit override for the website `DocumentRoot` directory.
    /// When `None` (default), discovered from `DocumentRoot` in `httpd_dir` (fallback: `/var/www/html`).
    pub web_root: Option<PathBuf>,
    /// Optional explicit directory (or `.mmdb` file path) containing MaxMind/DB-IP/IPinfo `.mmdb` databases.
    /// When `None` (default), auto-discovers `.mmdb` files from `/var/lib/GeoIP`, `/usr/share/GeoIP`,
    /// `/var/lib/webstats`, `/etc/webstats`, or `./geoip`.
    pub geoip_dir: Option<PathBuf>,
    /// Persistent file storing UI-toggled "Won't Fix" ignored URL paths
    /// (default: /var/lib/webstats/ignored_paths).
    pub state_file: PathBuf,
    /// Static "Won't Fix" ignored URL paths configured via file, env, or CLI.
    pub ignore_paths: Vec<String>,
    /// Additional HTTP `Host` header names permitted alongside `localhost`, `bind_addr`,
    /// and VirtualHost `ServerName`/`ServerAlias` domains discovered from `httpd_dir`.
    pub allowed_hosts: Vec<String>,
    /// Socket address to bind the HTTP server to (default: 127.0.0.1:8080).
    pub bind_addr: SocketAddr,
    /// Background log rescan interval in seconds (default: 60).
    pub refresh_secs: u64,
    /// Maximum rows returned for each "top N" breakdown table (default: 25, max: 500).
    pub top_n: usize,
    /// Case-insensitive filename substring filter (default: "access").
    /// Set to "" (or `all_files = true` / `--all-files`) to attempt parsing every file in log_dir.
    pub include_pattern: String,
    /// Path of the active configuration file (`--config` > `WEBSTATS_CONFIG` > `/etc/webstats/config`)
    /// updated when UI-managed settings (such as `github_stats`) are toggled.
    pub config_file: PathBuf,
    /// Opt-in hourly polling of public GitHub Releases API download counts (`false` by default so
    /// `webstats` initiates zero outbound network connections unless opted in).
    pub github_stats: bool,
    /// When `Some("cli")` or `Some("env")`, `github_stats` is locked by a higher-precedence
    /// command-line flag or environment variable override rather than the config file.
    pub github_stats_override_source: Option<&'static str>,
    /// Optional explicit GitHub repositories (`owner/repo`) to poll in addition to any
    /// `/releases/...` repositories auto-discovered from `DocumentRoot` HTML links.
    pub github_repos: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_dir: None,
            httpd_dir: PathBuf::from(DEFAULT_HTTPD_DIR_PATH),
            web_root: None,
            geoip_dir: None,
            state_file: PathBuf::from(DEFAULT_STATE_FILE_PATH),
            ignore_paths: Vec::new(),
            allowed_hosts: Vec::new(),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            refresh_secs: 60,
            top_n: 25,
            include_pattern: "access".to_string(),
            config_file: PathBuf::from(DEFAULT_CONFIG_PATH),
            github_stats: false,
            github_stats_override_source: None,
            github_repos: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
struct ConfigOverrides {
    log_dir: Option<PathBuf>,
    httpd_dir: Option<PathBuf>,
    web_root: Option<PathBuf>,
    geoip_dir: Option<PathBuf>,
    state_file: Option<PathBuf>,
    ignore_paths: Option<Vec<String>>,
    allowed_hosts: Option<Vec<String>>,
    bind_addr: Option<SocketAddr>,
    refresh_secs: Option<u64>,
    top_n: Option<usize>,
    include_pattern: Option<String>,
    all_files: Option<bool>,
    github_stats: Option<bool>,
    github_repos: Option<Vec<String>>,
}

impl ConfigOverrides {
    fn apply_to(&self, cfg: &mut Config) {
        if let Some(ref dir) = self.log_dir {
            cfg.log_dir = Some(dir.clone());
        }
        if let Some(ref dir) = self.httpd_dir {
            cfg.httpd_dir = dir.clone();
        }
        if let Some(ref dir) = self.web_root {
            cfg.web_root = Some(dir.clone());
        }
        if let Some(ref dir) = self.geoip_dir {
            cfg.geoip_dir = Some(dir.clone());
        }
        if let Some(ref sf) = self.state_file {
            cfg.state_file = sf.clone();
        }
        if let Some(ref paths) = self.ignore_paths {
            cfg.ignore_paths = paths.clone();
        }
        if let Some(ref hosts) = self.allowed_hosts {
            cfg.allowed_hosts = hosts.clone();
        }
        if let Some(addr) = self.bind_addr {
            cfg.bind_addr = addr;
        }
        if let Some(secs) = self.refresh_secs {
            cfg.refresh_secs = secs;
        }
        if let Some(n) = self.top_n {
            cfg.top_n = n;
        }
        match self.all_files {
            Some(true) => cfg.include_pattern.clear(),
            Some(false) => {
                if let Some(ref pat) = self.include_pattern {
                    cfg.include_pattern = pat.clone();
                } else if cfg.include_pattern.is_empty() {
                    cfg.include_pattern = Config::default().include_pattern;
                }
            }
            None => {
                if let Some(ref pat) = self.include_pattern {
                    cfg.include_pattern = pat.clone();
                }
            }
        }
        if let Some(gh) = self.github_stats {
            cfg.github_stats = gh;
        }
        if let Some(ref repos) = self.github_repos {
            cfg.github_repos = repos.clone();
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParseOutcome {
    Config(Box<Config>),
    Help,
    Version,
}

enum CliParseOutcome {
    Overrides {
        config_path: Option<PathBuf>,
        overrides: Box<ConfigOverrides>,
    },
    Help,
    Version,
}

impl Config {
    pub fn from_env_and_args() -> Result<Self, String> {
        match Self::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            |path| fs::read_to_string(path),
            |key| env::var(key).ok(),
            env::args().skip(1),
        )? {
            ParseOutcome::Config(cfg) => Ok(*cfg),
            ParseOutcome::Help => {
                print_help();
                std::process::exit(0);
            }
            ParseOutcome::Version => {
                println!("webstats {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
        }
    }

    fn parse_from_sources<R, F, I, S>(
        default_config_path: &Path,
        read_file: R,
        env_lookup: F,
        args: I,
    ) -> Result<ParseOutcome, String>
    where
        R: Fn(&Path) -> io::Result<String>,
        F: Fn(&str) -> Option<String>,
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        // 1. Parse CLI arguments first so `-h/--help`, `-V/--version`, and `--config <PATH>`
        //    are respected immediately while preserving precedence when applying overrides below.
        let (cli_config_path, cli_overrides) = match parse_cli_args(args)? {
            CliParseOutcome::Help => return Ok(ParseOutcome::Help),
            CliParseOutcome::Version => return Ok(ParseOutcome::Version),
            CliParseOutcome::Overrides {
                config_path,
                overrides,
            } => (config_path, *overrides),
        };

        // 2. Resolve configuration file path (`--config` > `WEBSTATS_CONFIG` > `/etc/webstats/config`).
        //    The default `/etc/webstats/config` path is optional if missing; an explicitly supplied
        //    `--config` or `WEBSTATS_CONFIG` path must exist.
        let (config_path, explicit_config_path) = if let Some(path) = cli_config_path {
            (path, true)
        } else if let Some(val) = env_lookup("WEBSTATS_CONFIG")
            && !val.trim().is_empty()
        {
            (PathBuf::from(val.trim()), true)
        } else {
            (default_config_path.to_path_buf(), false)
        };

        let file_overrides = match read_file(&config_path) {
            Ok(contents) => parse_config_file(&contents, &config_path)?,
            Err(err) if !explicit_config_path && err.kind() == io::ErrorKind::NotFound => {
                ConfigOverrides::default()
            }
            Err(err) => {
                return Err(format!(
                    "Failed to read config file '{}': {}",
                    config_path.display(),
                    err
                ));
            }
        };

        // 3. Parse environment variable overrides.
        let env_overrides = parse_env_overrides(&env_lookup)?;

        // 4. Merge layers in strict precedence order:
        //    defaults < config file < environment variables < CLI flags
        let mut cfg = Self {
            config_file: config_path,
            ..Self::default()
        };
        file_overrides.apply_to(&mut cfg);
        env_overrides.apply_to(&mut cfg);
        cli_overrides.apply_to(&mut cfg);
        cfg.github_stats_override_source = if cli_overrides.github_stats.is_some() {
            Some("cli")
        } else if env_overrides.github_stats.is_some() {
            Some("env")
        } else {
            None
        };

        if cfg.refresh_secs == 0 || cfg.refresh_secs > 86_400 {
            return Err("refresh_secs must be between 1 and 86400".to_string());
        }
        if cfg.top_n == 0 || cfg.top_n > MAX_TOP_N {
            return Err(format!("top_n must be between 1 and {}", MAX_TOP_N));
        }

        Ok(ParseOutcome::Config(Box::new(cfg)))
    }
}

fn parse_cli_args<I, S>(args: I) -> Result<CliParseOutcome, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut config_path: Option<PathBuf> = None;
    let mut overrides = ConfigOverrides::default();
    let mut iter = args.into_iter();

    while let Some(arg_item) = iter.next() {
        match arg_item.as_ref() {
            "-h" | "--help" => return Ok(CliParseOutcome::Help),
            "-V" | "--version" => return Ok(CliParseOutcome::Version),
            "--config" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--config requires a file path".to_string())?;
                let s = val.as_ref().trim();
                if s.is_empty() {
                    return Err("--config path cannot be empty".to_string());
                }
                config_path = Some(PathBuf::from(s));
            }
            "--log-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--log-dir requires a path value".to_string())?;
                let s = val.as_ref().trim();
                if s.is_empty() {
                    return Err("--log-dir cannot be empty".to_string());
                }
                overrides.log_dir = Some(PathBuf::from(s));
            }
            "--httpd-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--httpd-dir requires a path value".to_string())?;
                let s = val.as_ref().trim();
                if s.is_empty() {
                    return Err("--httpd-dir cannot be empty".to_string());
                }
                overrides.httpd_dir = Some(PathBuf::from(s));
            }
            "--web-root" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--web-root requires a path value".to_string())?;
                let s = val.as_ref().trim();
                if s.is_empty() {
                    return Err("--web-root cannot be empty".to_string());
                }
                overrides.web_root = Some(PathBuf::from(s));
            }
            "--geoip-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--geoip-dir requires a path value".to_string())?;
                let s = val.as_ref().trim();
                if s.is_empty() {
                    return Err("--geoip-dir cannot be empty".to_string());
                }
                overrides.geoip_dir = Some(PathBuf::from(s));
            }
            "--state-file" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--state-file requires a file path".to_string())?;
                let s = val.as_ref().trim();
                if s.is_empty() {
                    return Err("--state-file cannot be empty".to_string());
                }
                overrides.state_file = Some(PathBuf::from(s));
            }
            "--ignore-paths" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--ignore-paths requires a comma-separated list".to_string())?;
                overrides.ignore_paths = Some(
                    parse_ignore_paths_csv(val.as_ref())
                        .map_err(|e| format!("Invalid --ignore-paths: {}", e))?,
                );
            }
            "--ignore-path" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--ignore-path requires a URL path".to_string())?;
                let norm = normalize_ignore_path(val.as_ref())
                    .ok_or_else(|| format!("Invalid --ignore-path '{}'", val.as_ref()))?;
                let list = overrides.ignore_paths.get_or_insert_with(Vec::new);
                if !list.contains(&norm) {
                    list.push(norm);
                    list.sort();
                }
            }
            "--allowed-hosts" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--allowed-hosts requires a comma-separated list".to_string())?;
                overrides.allowed_hosts = Some(
                    parse_allowed_hosts_csv(val.as_ref())
                        .map_err(|e| format!("Invalid --allowed-hosts: {}", e))?,
                );
            }
            "--allowed-host" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--allowed-host requires a hostname or IP".to_string())?;
                let norm = normalize_allowed_host(val.as_ref())
                    .ok_or_else(|| format!("Invalid --allowed-host '{}'", val.as_ref()))?;
                let list = overrides.allowed_hosts.get_or_insert_with(Vec::new);
                if !list.contains(&norm) {
                    list.push(norm);
                    list.sort();
                }
            }
            "--bind" => {
                let val = iter.next().ok_or_else(|| {
                    "--bind requires an address (e.g. 127.0.0.1:8080)".to_string()
                })?;
                let s = val.as_ref().trim();
                overrides.bind_addr = Some(
                    s.parse()
                        .map_err(|e| format!("Invalid --bind '{}': {}", s, e))?,
                );
            }
            "--refresh-secs" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--refresh-secs requires an integer".to_string())?;
                let s = val.as_ref();
                overrides.refresh_secs = Some(
                    s.parse()
                        .map_err(|e| format!("Invalid --refresh-secs '{}': {}", s, e))?,
                );
            }
            "--top-n" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--top-n requires an integer".to_string())?;
                let s = val.as_ref();
                overrides.top_n = Some(
                    s.parse()
                        .map_err(|e| format!("Invalid --top-n '{}': {}", s, e))?,
                );
            }
            "--include-pattern" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--include-pattern requires a string".to_string())?;
                overrides.include_pattern = Some(val.as_ref().to_string());
                overrides.all_files = None;
            }
            "--all-files" => {
                overrides.include_pattern = None;
                overrides.all_files = Some(true);
            }
            "--github-stats" => {
                overrides.github_stats = Some(true);
            }
            "--no-github-stats" => {
                overrides.github_stats = Some(false);
            }
            "--github-repos" => {
                let val = iter.next().ok_or_else(|| {
                    "--github-repos requires a comma-separated owner/repo list".to_string()
                })?;
                overrides.github_repos = Some(
                    parse_github_repos_csv(val.as_ref())
                        .map_err(|e| format!("Invalid --github-repos: {}", e))?,
                );
            }
            "--github-repo" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--github-repo requires an owner/repo slug".to_string())?;
                let norm = normalize_github_repo_slug(val.as_ref())
                    .ok_or_else(|| format!("Invalid --github-repo '{}'", val.as_ref()))?;
                let list = overrides.github_repos.get_or_insert_with(Vec::new);
                if !list.contains(&norm) {
                    list.push(norm);
                    list.sort();
                }
            }
            other => {
                return Err(format!(
                    "Unknown argument '{}'. Use --help for usage.",
                    other
                ));
            }
        }
    }

    Ok(CliParseOutcome::Overrides {
        config_path,
        overrides: Box::new(overrides),
    })
}

fn parse_env_overrides<F>(env_lookup: &F) -> Result<ConfigOverrides, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut overrides = ConfigOverrides::default();

    if let Some(val) = env_lookup("WEBSTATS_LOG_DIR")
        && !val.trim().is_empty()
    {
        overrides.log_dir = Some(PathBuf::from(val.trim()));
    }
    if let Some(val) = env_lookup("WEBSTATS_HTTPD_DIR")
        && !val.trim().is_empty()
    {
        overrides.httpd_dir = Some(PathBuf::from(val.trim()));
    }
    if let Some(val) = env_lookup("WEBSTATS_WEB_ROOT")
        && !val.trim().is_empty()
    {
        overrides.web_root = Some(PathBuf::from(val.trim()));
    }
    if let Some(val) = env_lookup("WEBSTATS_GEOIP_DIR")
        && !val.trim().is_empty()
    {
        overrides.geoip_dir = Some(PathBuf::from(val.trim()));
    }
    if let Some(val) = env_lookup("WEBSTATS_STATE_FILE")
        && !val.trim().is_empty()
    {
        overrides.state_file = Some(PathBuf::from(val.trim()));
    }
    if let Some(val) = env_lookup("WEBSTATS_IGNORE_PATHS")
        && !val.trim().is_empty()
    {
        overrides.ignore_paths = Some(
            parse_ignore_paths_csv(&val)
                .map_err(|e| format!("Invalid WEBSTATS_IGNORE_PATHS: {}", e))?,
        );
    }
    if let Some(val) = env_lookup("WEBSTATS_ALLOWED_HOSTS")
        && !val.trim().is_empty()
    {
        overrides.allowed_hosts = Some(
            parse_allowed_hosts_csv(&val)
                .map_err(|e| format!("Invalid WEBSTATS_ALLOWED_HOSTS: {}", e))?,
        );
    }
    if let Some(val) = env_lookup("WEBSTATS_BIND")
        && !val.trim().is_empty()
    {
        overrides.bind_addr = Some(
            val.trim()
                .parse()
                .map_err(|e| format!("Invalid WEBSTATS_BIND '{}': {}", val, e))?,
        );
    }
    if let Some(val) = env_lookup("WEBSTATS_REFRESH_SECS")
        && !val.trim().is_empty()
    {
        overrides.refresh_secs = Some(
            val.trim()
                .parse()
                .map_err(|e| format!("Invalid WEBSTATS_REFRESH_SECS '{}': {}", val, e))?,
        );
    }
    if let Some(val) = env_lookup("WEBSTATS_TOP_N")
        && !val.trim().is_empty()
    {
        overrides.top_n = Some(
            val.trim()
                .parse()
                .map_err(|e| format!("Invalid WEBSTATS_TOP_N '{}': {}", val, e))?,
        );
    }
    if let Some(val) = env_lookup("WEBSTATS_INCLUDE_PATTERN")
        && !val.trim().is_empty()
    {
        overrides.include_pattern = Some(val.trim().to_string());
    }
    if let Some(val) = env_lookup("WEBSTATS_ALL_FILES")
        && !val.trim().is_empty()
    {
        let enabled = parse_bool(&val)
            .ok_or_else(|| format!("Invalid WEBSTATS_ALL_FILES '{}': expected true/false", val))?;
        overrides.all_files = Some(enabled);
        if enabled || overrides.include_pattern.as_deref() == Some("") {
            overrides.include_pattern = None;
        }
    }
    if let Some(val) = env_lookup("WEBSTATS_GITHUB_STATS")
        && !val.trim().is_empty()
    {
        let enabled = parse_bool(&val).ok_or_else(|| {
            format!(
                "Invalid WEBSTATS_GITHUB_STATS '{}': expected true/false",
                val
            )
        })?;
        overrides.github_stats = Some(enabled);
    }
    if let Some(val) = env_lookup("WEBSTATS_GITHUB_REPOS")
        && !val.trim().is_empty()
    {
        overrides.github_repos = Some(
            parse_github_repos_csv(&val)
                .map_err(|e| format!("Invalid WEBSTATS_GITHUB_REPOS: {}", e))?,
        );
    }

    Ok(overrides)
}

/// Parses a standard `key = value` configuration file (such as `/etc/webstats/config`).
///
/// Blank lines and lines starting with `#` or `;` are ignored. Values may be unquoted
/// (with optional trailing ` # comment`) or wrapped in `'single'` or `"double"` quotes.
fn parse_config_file(contents: &str, source_path: &Path) -> Result<ConfigOverrides, String> {
    let mut overrides = ConfigOverrides::default();
    let clean_contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);

    for (idx, raw_line) in clean_contents.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(format!(
                "{}:{}: expected 'key = value' syntax",
                source_path.display(),
                line_no
            ));
        };

        let key = raw_key.trim().to_ascii_lowercase().replace('-', "_");
        if key.is_empty() {
            return Err(format!(
                "{}:{}: missing key name before '='",
                source_path.display(),
                line_no
            ));
        }

        let val = parse_config_value(raw_val, source_path, line_no)?;

        match key.as_str() {
            "log_dir" => {
                if val.is_empty() {
                    return Err(format!(
                        "{}:{}: 'log_dir' cannot be empty",
                        source_path.display(),
                        line_no
                    ));
                }
                overrides.log_dir = Some(PathBuf::from(val));
            }
            "httpd_dir" => {
                if val.is_empty() {
                    return Err(format!(
                        "{}:{}: 'httpd_dir' cannot be empty",
                        source_path.display(),
                        line_no
                    ));
                }
                overrides.httpd_dir = Some(PathBuf::from(val));
            }
            "web_root" | "document_root" => {
                if val.is_empty() {
                    return Err(format!(
                        "{}:{}: 'web_root' cannot be empty",
                        source_path.display(),
                        line_no
                    ));
                }
                overrides.web_root = Some(PathBuf::from(val));
            }
            "geoip_dir" => {
                if val.is_empty() {
                    return Err(format!(
                        "{}:{}: 'geoip_dir' cannot be empty",
                        source_path.display(),
                        line_no
                    ));
                }
                overrides.geoip_dir = Some(PathBuf::from(val));
            }
            "state_file" => {
                if val.is_empty() {
                    return Err(format!(
                        "{}:{}: 'state_file' cannot be empty",
                        source_path.display(),
                        line_no
                    ));
                }
                overrides.state_file = Some(PathBuf::from(val));
            }
            "ignore_paths" => {
                let parsed = parse_ignore_paths_csv(&val).map_err(|e| {
                    format!(
                        "{}:{}: invalid ignore_paths: {}",
                        source_path.display(),
                        line_no,
                        e
                    )
                })?;
                overrides.ignore_paths = Some(parsed);
            }
            "allowed_hosts" => {
                let parsed = parse_allowed_hosts_csv(&val).map_err(|e| {
                    format!(
                        "{}:{}: invalid allowed_hosts: {}",
                        source_path.display(),
                        line_no,
                        e
                    )
                })?;
                overrides.allowed_hosts = Some(parsed);
            }
            "bind" | "bind_addr" => {
                let addr: SocketAddr = val.parse().map_err(|e| {
                    format!(
                        "{}:{}: invalid bind address '{}': {}",
                        source_path.display(),
                        line_no,
                        val,
                        e
                    )
                })?;
                overrides.bind_addr = Some(addr);
            }
            "refresh_secs" => {
                let secs: u64 = val.parse().map_err(|e| {
                    format!(
                        "{}:{}: invalid refresh_secs '{}': {}",
                        source_path.display(),
                        line_no,
                        val,
                        e
                    )
                })?;
                overrides.refresh_secs = Some(secs);
            }
            "top_n" => {
                let n: usize = val.parse().map_err(|e| {
                    format!(
                        "{}:{}: invalid top_n '{}': {}",
                        source_path.display(),
                        line_no,
                        val,
                        e
                    )
                })?;
                overrides.top_n = Some(n);
            }
            "include_pattern" => {
                overrides.include_pattern = Some(val);
                overrides.all_files = None;
            }
            "all_files" => {
                let enabled = parse_bool(&val).ok_or_else(|| {
                    format!(
                        "{}:{}: invalid boolean for 'all_files': '{}' (expected true or false)",
                        source_path.display(),
                        line_no,
                        val
                    )
                })?;
                overrides.all_files = Some(enabled);
                if enabled || overrides.include_pattern.as_deref() == Some("") {
                    overrides.include_pattern = None;
                }
            }
            "github_stats" => {
                let enabled = parse_bool(&val).ok_or_else(|| {
                    format!(
                        "{}:{}: invalid boolean for 'github_stats': '{}' (expected true or false)",
                        source_path.display(),
                        line_no,
                        val
                    )
                })?;
                overrides.github_stats = Some(enabled);
            }
            "github_repos" => {
                let parsed = parse_github_repos_csv(&val).map_err(|e| {
                    format!(
                        "{}:{}: invalid github_repos: {}",
                        source_path.display(),
                        line_no,
                        e
                    )
                })?;
                overrides.github_repos = Some(parsed);
            }
            _ => {
                return Err(format!(
                    "{}:{}: unknown configuration key '{}'",
                    source_path.display(),
                    line_no,
                    raw_key.trim()
                ));
            }
        }
    }

    Ok(overrides)
}

fn parse_config_value(raw_val: &str, source_path: &Path, line_no: usize) -> Result<String, String> {
    let v = raw_val.trim_start();
    if let Some(after_quote) = v.strip_prefix('"') {
        let mut out = String::with_capacity(after_quote.len());
        let mut chars = after_quote.chars();
        let mut closed = false;

        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some(escaped @ ('"' | '\\')) => out.push(escaped),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err(format!(
                            "{}:{}: unterminated escape in quoted value",
                            source_path.display(),
                            line_no
                        ));
                    }
                },
                '"' => {
                    closed = true;
                    break;
                }
                other => out.push(other),
            }
        }

        if !closed {
            return Err(format!(
                "{}:{}: unterminated double-quoted value",
                source_path.display(),
                line_no
            ));
        }

        let remainder = chars.as_str().trim();
        if !remainder.is_empty() && !remainder.starts_with('#') {
            return Err(format!(
                "{}:{}: unexpected trailing characters '{}' after quoted value",
                source_path.display(),
                line_no,
                remainder
            ));
        }
        return Ok(out);
    }

    if let Some(after_quote) = v.strip_prefix('\'') {
        let Some((inner, remainder_raw)) = after_quote.split_once('\'') else {
            return Err(format!(
                "{}:{}: unterminated single-quoted value",
                source_path.display(),
                line_no
            ));
        };
        let remainder = remainder_raw.trim();
        if !remainder.is_empty() && !remainder.starts_with('#') {
            return Err(format!(
                "{}:{}: unexpected trailing characters '{}' after quoted value",
                source_path.display(),
                line_no,
                remainder
            ));
        }
        return Ok(inner.to_string());
    }

    // Unquoted value: strip optional inline `#` comment when `#` is at start or preceded by whitespace
    let without_comment = if v.starts_with('#') {
        ""
    } else {
        let bytes = v.as_bytes();
        let mut cut = v.len();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
                cut = i;
                break;
            }
        }
        &v[..cut]
    };

    Ok(without_comment.trim().to_string())
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn print_help() {
    println!(
        "\
webstats {version}
Single-purpose HTTP server that parses Apache/httpd logs and serves an internal traffic dashboard.

USAGE:
    webstats [OPTIONS]

OPTIONS:
    --config <PATH>             Path to key=value config file [default: /etc/webstats/config (optional)]
    --httpd-dir <PATH>          Directory containing Apache config [default: /etc/httpd, fallback /etc/apache2]
    --log-dir <PATH>            Override Apache log directory [default: from Apache config, else /var/log/httpd or /var/log/apache2]
    --web-root <PATH>           Override website DocumentRoot [default: from httpd config, else /var/www/html]
    --geoip-dir <PATH>          Directory (or .mmdb file) for GeoIP/ASN DBs [default: auto-discover /var/lib/GeoIP]
    --state-file <PATH>         File storing UI Won't Fix paths [default: /var/lib/webstats/ignored_paths]
    --ignore-path <URL_PATH>    Mark URL path as Won't Fix (repeatable)
    --ignore-paths <CSV>        Comma-separated URL paths marked Won't Fix
    --allowed-host <HOST>       Additional permitted HTTP Host header value (repeatable)
    --allowed-hosts <CSV>       Comma-separated permitted HTTP Host header values
    --bind <IP:PORT>            Address to bind HTTP server [default: 127.0.0.1:8080]
    --refresh-secs <SECS>       Rescan interval in seconds [default: 60]
    --top-n <N>                 Max entries per breakdown table [default: 25, max: 500]
    --include-pattern <SUBSTR>  Only parse filenames containing substring [default: access]
    --all-files                 Attempt to parse all files in --log-dir
    --github-stats              Enable hourly outbound GitHub Releases download polling
    --no-github-stats           Disable outbound GitHub Releases download polling [default]
    --github-repo <OWNER/REPO>  Additional GitHub repository to poll (repeatable)
    --github-repos <CSV>        Comma-separated owner/repo list for GitHub Releases polling
    -h, --help                  Print this help message
    -V, --version               Print version

CONFIGURATION FILE (/etc/webstats/config):
    Optional key=value file supporting: log_dir, httpd_dir, web_root, geoip_dir, state_file,
    ignore_paths, allowed_hosts, bind, refresh_secs, top_n, include_pattern, all_files,
    github_stats, github_repos.

ENVIRONMENT VARIABLES:
    WEBSTATS_CONFIG, WEBSTATS_LOG_DIR, WEBSTATS_HTTPD_DIR, WEBSTATS_WEB_ROOT,
    WEBSTATS_GEOIP_DIR, WEBSTATS_STATE_FILE, WEBSTATS_IGNORE_PATHS, WEBSTATS_ALLOWED_HOSTS,
    WEBSTATS_BIND, WEBSTATS_REFRESH_SECS, WEBSTATS_TOP_N, WEBSTATS_INCLUDE_PATTERN,
    WEBSTATS_ALL_FILES, WEBSTATS_GITHUB_STATS, WEBSTATS_GITHUB_REPOS

PRECEDENCE (lowest to highest):
    defaults < config file < environment variables < command-line options",
        version = env!("CARGO_PKG_VERSION")
    );
}

fn parse_ignore_paths_csv(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_ignore_path(trimmed)
            .ok_or_else(|| format!("invalid URL path '{}'", trimmed))?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out.sort();
    Ok(out)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

pub fn normalize_allowed_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host_only = if let Some(bracketed) = trimmed.strip_prefix('[') {
        let (ipv6, rest) = bracketed.split_once(']')?;
        if !rest.is_empty() {
            let port = rest.strip_prefix(':')?;
            if !is_valid_port(port) {
                return None;
            }
        }
        let parsed: Ipv6Addr = ipv6.parse().ok()?;
        format!("[{}]", parsed)
    } else if trimmed.matches(':').count() > 1 {
        // Unbracketed IPv6 literal
        let parsed: Ipv6Addr = trimmed.parse().ok()?;
        format!("[{}]", parsed)
    } else {
        let h = match trimmed.split_once(':') {
            Some((host, port)) => {
                if !is_valid_port(port) {
                    return None;
                }
                host
            }
            None => trimmed,
        };
        if let Ok(ipv4) = h.parse::<Ipv4Addr>() {
            return Some(ipv4.to_string());
        }
        let h = h.strip_suffix('.').unwrap_or(h);
        let (wildcard, domain) = if let Some(rest) = h.strip_prefix("*.") {
            if !rest.contains('.') {
                return None;
            }
            (true, rest)
        } else {
            (false, h)
        };
        if domain.is_empty()
            || domain.split('.').any(|lbl| lbl.is_empty())
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return None;
        }
        if wildcard {
            format!("*.{}", domain.to_ascii_lowercase())
        } else {
            domain.to_ascii_lowercase()
        }
    };
    Some(host_only)
}

fn parse_allowed_hosts_csv(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_allowed_host(trimmed)
            .ok_or_else(|| format!("invalid hostname or IP '{}'", trimmed))?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out.sort();
    Ok(out)
}

/// Validates and normalizes a GitHub repository identifier (`owner/repo` or
/// `https://github.com/owner/repo`) to lowercase `"owner/repo"`.
pub fn normalize_github_repo_slug(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let lower_prefix = s.to_ascii_lowercase();
    if lower_prefix.starts_with("https://github.com/") {
        s = &s["https://github.com/".len()..];
    } else if lower_prefix.starts_with("http://github.com/") {
        s = &s["http://github.com/".len()..];
    } else if lower_prefix.starts_with("github.com/") {
        s = &s["github.com/".len()..];
    }
    s = s.split(['?', '#']).next().unwrap_or(s).trim_matches('/');
    let mut parts = s.split('/');
    let owner = parts.next()?.trim();
    let repo_raw = parts.next()?.trim();
    if parts.next().is_some() {
        return None;
    }
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    if !is_valid_github_owner(owner) || !is_valid_github_repo_name(repo) {
        return None;
    }
    Some(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    ))
}

pub fn is_valid_github_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 39
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn is_valid_github_repo_name(repo: &str) -> bool {
    !repo.is_empty()
        && repo.len() <= 100
        && repo != "."
        && repo != ".."
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn parse_github_repos_csv(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_github_repo_slug(trimmed).ok_or_else(|| {
            format!(
                "invalid GitHub repository '{}' (expected owner/repo)",
                trimmed
            )
        })?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out.sort();
    Ok(out)
}

/// Updates (or inserts) `github_stats = true|false` inside `contents` while preserving all
/// existing comments, blank lines, inline comments, and unrelated configuration keys.
pub fn rewrite_config_github_stats(contents: &str, enabled: bool) -> String {
    let bool_str = if enabled { "true" } else { "false" };
    let clean = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    if clean.trim().is_empty() {
        return format!(
            "# /etc/webstats/config — webstats configuration file\n\
             # Opt-in outbound hourly polling of public GitHub Releases download counts\n\
             github_stats = {}\n",
            bool_str
        );
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut replaced = false;

    for raw_line in clean.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && let Some((raw_key, raw_val)) = trimmed.split_once('=')
        {
            let norm_key = raw_key.trim().to_ascii_lowercase().replace('-', "_");
            if norm_key == "github_stats" {
                let inline_comment = extract_inline_comment_suffix(raw_val);
                if !replaced {
                    let indent_len = line.len() - line.trim_start().len();
                    let indent = &line[..indent_len];
                    out_lines.push(format!(
                        "{}github_stats = {}{}",
                        indent, bool_str, inline_comment
                    ));
                    replaced = true;
                }
                continue;
            }
        }
        out_lines.push(line.to_string());
    }

    if !replaced {
        if let Some(last) = out_lines.last()
            && !last.trim().is_empty()
        {
            out_lines.push(String::new());
        }
        out_lines.push(
            "# Opt-in outbound hourly polling of public GitHub Releases download counts"
                .to_string(),
        );
        out_lines.push(format!("github_stats = {}", bool_str));
    }

    let mut joined = out_lines.join("\n");
    joined.push('\n');
    joined
}

fn extract_inline_comment_suffix(raw_val: &str) -> &str {
    let v = raw_val.trim_start();
    if let Some(after_q) = v.strip_prefix('"') {
        let mut chars = after_q.char_indices();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '"' {
                let rem = &after_q[idx + 1..];
                return if rem.trim_start().starts_with('#') {
                    rem.trim_end()
                } else {
                    ""
                };
            }
        }
        return "";
    }
    if let Some(after_q) = v.strip_prefix('\'') {
        if let Some((_, rem)) = after_q.split_once('\'')
            && rem.trim_start().starts_with('#')
        {
            return rem.trim_end();
        }
        return "";
    }
    if v.starts_with('#') {
        let offset = raw_val.len() - v.len();
        return raw_val[offset..].trim_end();
    }
    let bytes = v.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            // Include the preceding whitespace separator so spacing before `#` is preserved
            let mut ws_start = i;
            while ws_start > 0 && bytes[ws_start - 1].is_ascii_whitespace() {
                ws_start -= 1;
            }
            return v[ws_start..].trim_end();
        }
    }
    ""
}

/// Atomically persists `github_stats = true|false` into `config_path` (creating the file if
/// absent and preserving existing permissions, comments, and other keys).
pub fn persist_github_stats_config(
    config_path: &Path,
    enabled: bool,
    allow_local_fallback: bool,
) -> Result<PathBuf, String> {
    match write_config_github_stats_atomic(config_path, enabled) {
        Ok(()) => Ok(config_path.to_path_buf()),
        Err(err)
            if allow_local_fallback
                && matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied
                        | io::ErrorKind::ReadOnlyFilesystem
                        | io::ErrorKind::NotFound
                ) =>
        {
            let fallback = PathBuf::from(".webstats-config");
            write_config_github_stats_atomic(&fallback, enabled).map_err(|e| {
                format!(
                    "failed to update '{}' ({}) or fallback '{}': {}",
                    config_path.display(),
                    err,
                    fallback.display(),
                    e
                )
            })?;
            Ok(fallback)
        }
        Err(err) => Err(format!(
            "failed to update config file '{}': {}",
            config_path.display(),
            err
        )),
    }
}

fn write_config_github_stats_atomic(path: &Path, enabled: bool) -> io::Result<()> {
    let (existing_text, existing_perms) = match fs::read_to_string(path) {
        Ok(text) => {
            let perms = fs::metadata(path).ok().map(|m| m.permissions());
            (text, perms)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => (String::new(), None),
        Err(err) => return Err(err),
    };

    // Validate before writing if existing text was non-empty so we never corrupt an unparseable file
    if !existing_text.trim().is_empty() {
        parse_config_file(&existing_text, path)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    }

    let updated_body = rewrite_config_github_stats(&existing_text, enabled);
    parse_config_file(&updated_body, path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp_path = path.with_file_name(format!(".{}.{}.tmp", base_name, std::process::id()));
    {
        let mut file = fs::File::create(&tmp_path)?;
        if let Some(perms) = existing_perms {
            let _ = file.set_permissions(perms);
        }
        if let Err(err) = file
            .write_all(updated_body.as_bytes())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn missing_file(_path: &Path) -> io::Result<String> {
        Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
    }

    #[test]
    fn bundled_deploy_config_template_parses_to_defaults() {
        let sample = include_str!("../deploy/config");
        let outcome = Config::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            |_| Ok(sample.to_string()),
            |_| None,
            Vec::<&str>::new(),
        )
        .expect("deploy/config template must be valid");

        assert_eq!(outcome, ParseOutcome::Config(Box::default()));
    }

    #[test]
    fn missing_default_config_file_is_optional_and_uses_defaults() {
        let outcome = Config::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            missing_file,
            |_| None,
            Vec::<&str>::new(),
        )
        .expect("missing /etc/webstats/config should succeed");

        assert_eq!(outcome, ParseOutcome::Config(Box::default()));
    }

    #[test]
    fn config_file_overrides_all_defaults_with_comments_and_quotes() {
        let conf_text = "\
            # Sample /etc/webstats/config\n\
            ; Semicolon comment\n\
            log_dir = \"/srv/httpd/logs\" # inline comment\n\
            httpd_dir = /srv/httpd/etc\n\
            web_root = /srv/www/public\n\
            geoip_dir = /srv/geoip\n\
            state_file = /var/lib/webstats/custom_ignored\n\
            ignore_paths = \"/site.webmanifest, manifest.json\" # normalized\n\
            bind = 127.0.0.1:9090   # listener\n\
            refresh_secs = 45\n\
            top_n = 40\n\
            include_pattern = 'ssl_access'\n\
        ";

        let outcome = Config::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            |_| Ok(conf_text.to_string()),
            |_| None,
            Vec::<&str>::new(),
        )
        .expect("config file should parse");

        let ParseOutcome::Config(cfg) = outcome else {
            panic!("expected Config outcome");
        };
        assert_eq!(cfg.log_dir, Some(PathBuf::from("/srv/httpd/logs")));
        assert_eq!(cfg.httpd_dir, PathBuf::from("/srv/httpd/etc"));
        assert_eq!(cfg.web_root, Some(PathBuf::from("/srv/www/public")));
        assert_eq!(cfg.geoip_dir, Some(PathBuf::from("/srv/geoip")));
        assert_eq!(
            cfg.state_file,
            PathBuf::from("/var/lib/webstats/custom_ignored")
        );
        assert_eq!(
            cfg.ignore_paths,
            vec![
                "/manifest.json".to_string(),
                "/site.webmanifest".to_string()
            ]
        );
        assert_eq!(cfg.bind_addr, "127.0.0.1:9090".parse().unwrap());
        assert_eq!(cfg.refresh_secs, 45);
        assert_eq!(cfg.top_n, 40);
        assert_eq!(cfg.include_pattern, "ssl_access");
    }

    #[test]
    fn enforces_full_precedence_defaults_then_file_then_env_then_cli() {
        // File overrides all 5 defaults
        let conf_text = "\
            log_dir = /from/file\n\
            bind = 127.0.0.1:8100\n\
            refresh_secs = 180\n\
            top_n = 30\n\
            all_files = true\n\
        ";

        // Env overrides bind, refresh_secs, top_n, and include_pattern (leaving log_dir from file)
        let env_map = HashMap::from([
            ("WEBSTATS_BIND", "127.0.0.1:9000".to_string()),
            ("WEBSTATS_REFRESH_SECS", "120".to_string()),
            ("WEBSTATS_TOP_N", "10".to_string()),
            ("WEBSTATS_INCLUDE_PATTERN", "httpd".to_string()),
        ]);

        // CLI overrides top_n and all_files (leaving log_dir from file, bind & refresh_secs from env)
        let outcome = Config::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            |_| Ok(conf_text.to_string()),
            |k| env_map.get(k).cloned(),
            ["--top-n", "50", "--all-files"],
        )
        .expect("layered config should parse");

        let ParseOutcome::Config(cfg) = outcome else {
            panic!("expected Config outcome");
        };
        assert_eq!(cfg.log_dir, Some(PathBuf::from("/from/file")));
        assert_eq!(cfg.bind_addr, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(cfg.refresh_secs, 120);
        assert_eq!(cfg.top_n, 50);
        assert_eq!(cfg.include_pattern, "");
    }

    #[test]
    fn loads_real_config_file_from_disk_and_errors_on_missing_explicit_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config");
        fs::write(
            &cfg_path,
            "log_dir = /var/log/custom\nrefresh_secs = 15\ntop_n = 12\n",
        )
        .unwrap();

        let outcome = Config::parse_from_sources(
            &cfg_path,
            |p| fs::read_to_string(p),
            |_| None,
            Vec::<&str>::new(),
        )
        .expect("disk config should parse");

        let ParseOutcome::Config(cfg) = outcome else {
            panic!("expected Config");
        };
        assert_eq!(cfg.log_dir, Some(PathBuf::from("/var/log/custom")));
        assert_eq!(cfg.refresh_secs, 15);
        assert_eq!(cfg.top_n, 12);

        // Explicit `--config` pointing to a missing file must report an error
        let missing_explicit = dir.path().join("does_not_exist.conf");
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                |p| fs::read_to_string(p),
                |_| None,
                ["--config", missing_explicit.to_str().unwrap()],
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_config_file_syntax_zero_intervals_and_unknown_flags() {
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                |_| Ok("not_a_key_value_line\n".to_string()),
                |_| None,
                Vec::<&str>::new(),
            )
            .is_err()
        );
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                |_| Ok("unknown_option = 123\n".to_string()),
                |_| None,
                Vec::<&str>::new(),
            )
            .is_err()
        );
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                |_| Ok("include_pattern = \"unterminated\n".to_string()),
                |_| None,
                Vec::<&str>::new(),
            )
            .is_err()
        );
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                missing_file,
                |_| None,
                ["--refresh-secs", "0"],
            )
            .is_err()
        );
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                missing_file,
                |_| None,
                ["--top-n", "0"],
            )
            .is_err()
        );
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                missing_file,
                |_| None,
                ["--top-n", "501"],
            )
            .is_err()
        );

        let env_trim = HashMap::from([
            ("WEBSTATS_LOG_DIR", "  /var/log/trimmed\n".to_string()),
            ("WEBSTATS_INCLUDE_PATTERN", "   ".to_string()),
            (
                "WEBSTATS_ALLOWED_HOSTS",
                "web01.example.org, 10.0.0.1:8080".to_string(),
            ),
        ]);
        let ParseOutcome::Config(trimmed_cfg) = Config::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            missing_file,
            |k| env_trim.get(k).cloned(),
            Vec::<&str>::new(),
        )
        .expect("trimmed env should parse") else {
            panic!("expected Config");
        };
        assert_eq!(trimmed_cfg.log_dir, Some(PathBuf::from("/var/log/trimmed")));
        assert_eq!(trimmed_cfg.include_pattern, "access");
        assert_eq!(
            trimmed_cfg.allowed_hosts,
            vec!["10.0.0.1".to_string(), "web01.example.org".to_string()]
        );
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                missing_file,
                |_| None,
                ["--bind", "not-an-addr"],
            )
            .is_err()
        );
        assert!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                missing_file,
                |_| None,
                ["--bogus"],
            )
            .is_err()
        );
        assert_eq!(
            Config::parse_from_sources(
                Path::new(DEFAULT_CONFIG_PATH),
                missing_file,
                |_| None,
                ["--help"],
            )
            .unwrap(),
            ParseOutcome::Help
        );
    }

    #[test]
    fn normalizes_hosts_strictly_and_handles_all_files_false_layers() {
        assert_eq!(
            normalize_allowed_host("Example.COM.:8443"),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_allowed_host("[2001:0DB8::1]:8443"),
            Some("[2001:db8::1]".to_string())
        );
        assert_eq!(
            normalize_allowed_host("2001:db8:0:0::1"),
            Some("[2001:db8::1]".to_string())
        );
        assert_eq!(normalize_allowed_host("[::1::2]:8080"), None);
        assert_eq!(normalize_allowed_host("example.com:0"), None);
        assert_eq!(normalize_allowed_host("example.com:65536"), None);
        assert_eq!(normalize_allowed_host("bad..example.com"), None);
        assert_eq!(normalize_allowed_host(".example.com"), None);

        // Config `all_files = true` can be cleared back to default by `WEBSTATS_ALL_FILES=false`
        let env_false = HashMap::from([("WEBSTATS_ALL_FILES", "false".to_string())]);
        let ParseOutcome::Config(reverted) = Config::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            |_| Ok("all_files = true\n".to_string()),
            |k| env_false.get(k).cloned(),
            Vec::<&str>::new(),
        )
        .unwrap() else {
            panic!("expected Config");
        };
        assert_eq!(reverted.include_pattern, "access");

        // Config `include_pattern = "custom"` + `all_files = false` keeps "custom"
        let ParseOutcome::Config(kept) = Config::parse_from_sources(
            Path::new(DEFAULT_CONFIG_PATH),
            |_| Ok("include_pattern = \"custom\"\nall_files = false\n".to_string()),
            |_| None,
            Vec::<&str>::new(),
        )
        .unwrap() else {
            panic!("expected Config");
        };
        assert_eq!(kept.include_pattern, "custom");
    }

    #[test]
    fn github_stats_config_rewrite_preserves_comments_and_roundtrips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config");
        let initial = "\
            # Main config\n\
            httpd_dir = /etc/httpd\n\
            bind = 127.0.0.1:8080 # loopback\n\
            github_stats = false   # keep offline by default\n\
            github_repos = \"Shoemael/GameShim, https://github.com/shoemael/webstats.git\"\n\
        ";
        fs::write(&cfg_path, initial).unwrap();

        persist_github_stats_config(&cfg_path, true, false).expect("enable github_stats");
        let after_enable = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_enable.contains("# Main config"));
        assert!(after_enable.contains("bind = 127.0.0.1:8080 # loopback"));
        assert!(after_enable.contains("github_stats = true   # keep offline by default"));

        let ParseOutcome::Config(parsed) = Config::parse_from_sources(
            &cfg_path,
            |p| fs::read_to_string(p),
            |_| None,
            Vec::<&str>::new(),
        )
        .unwrap() else {
            panic!("expected Config");
        };
        assert!(parsed.github_stats);
        assert_eq!(parsed.github_stats_override_source, None);
        assert_eq!(
            parsed.github_repos,
            vec![
                "shoemael/gameshim".to_string(),
                "shoemael/webstats".to_string()
            ]
        );

        // Toggle back off
        persist_github_stats_config(&cfg_path, false, false).expect("disable github_stats");
        let after_disable = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_disable.contains("github_stats = false   # keep offline by default"));

        // Creating a brand-new config file when none existed
        let fresh_path = dir.path().join("sub/new_config");
        persist_github_stats_config(&fresh_path, true, false).expect("create fresh config");
        let ParseOutcome::Config(fresh_cfg) = Config::parse_from_sources(
            &fresh_path,
            |p| fs::read_to_string(p),
            |_| None,
            Vec::<&str>::new(),
        )
        .unwrap() else {
            panic!("expected Config");
        };
        assert!(fresh_cfg.github_stats);

        // CLI / env override source tracking
        let ParseOutcome::Config(cli_locked) = Config::parse_from_sources(
            &fresh_path,
            |p| fs::read_to_string(p),
            |_| None,
            ["--no-github-stats"],
        )
        .unwrap() else {
            panic!("expected Config");
        };
        assert!(!cli_locked.github_stats);
        assert_eq!(cli_locked.github_stats_override_source, Some("cli"));
    }
}
