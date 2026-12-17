use std::collections::HashSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use serde::Serialize;

use crate::scanner::{FileId, file_identity};

/// Maximum `.mmdb` file size loaded into memory (256 MB) to keep daemon RSS bounded.
const MAX_MMDB_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum trailing window searched for the MMDB v2 metadata marker (`MaxMind-DB-spec` allows up to 128 KB).
const METADATA_SEARCH_WINDOW: usize = 131_072;

/// Magic marker immediately preceding the metadata map at the end of every MMDB v2 file.
const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// Maximum pointer/container recursion depth when decoding MMDB data records.
const MAX_DECODE_DEPTH: usize = 32;

/// If a `City` DB is older than a `Country` DB by more than 180 days, prefer the fresher
/// `Country` DB (prevents a frozen OS-packaged `GeoLite2-City.mmdb` from eclipsing fresh
/// `dbip-country-lite.mmdb` updates).
const STALE_CITY_EPOCH_GAP_SECS: u64 = 180 * 86_400;

/// Standard Linux/local directories searched automatically when `--geoip-dir` is not explicitly set.
pub const DEFAULT_GEOIP_SEARCH_DIRS: &[&str] = &[
    "/var/lib/GeoIP",
    "/usr/share/GeoIP",
    "/var/lib/webstats",
    "/etc/webstats",
    "geoip",
];

/// Enriched geographic and Autonomous System (ASN) intelligence for a single IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IpGeoInfo {
    /// Two-letter ISO-3166-1 country code (e.g. `"US"`, `"DE"`) or `"LAN"` for RFC1918/loopback IPs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    /// Human-readable English country name (e.g. `"United States"`, `"Local / Private Network"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    /// Optional city name when a City-level `.mmdb` database is installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Autonomous System Number (e.g. `15169` for `AS15169`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// Autonomous System organization name (e.g. `"GOOGLE"`, `"Comcast Cable Communications, LLC"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
    /// `"isp"`, `"cloud"`, `"cdn"`, `"lan"`, or `"unknown"`.
    pub network_type: &'static str,
}

impl IpGeoInfo {
    pub fn unknown() -> Self {
        Self {
            network_type: "unknown",
            ..Self::default()
        }
    }

    pub fn lan() -> Self {
        Self {
            country_code: Some("LAN".to_string()),
            country_name: Some("Local / Private Network".to_string()),
            city: None,
            asn: None,
            as_org: Some("Local Network".to_string()),
            network_type: "lan",
        }
    }

    /// Compact display badge label such as `"US · AS15169 GOOGLE"` or `"LAN"`.
    pub fn short_label(&self) -> Option<String> {
        let cc = self.country_code.as_deref();
        let asn_part = match (self.asn, self.as_org.as_deref()) {
            (Some(n), Some(org)) if !org.is_empty() => Some(format!("AS{} {}", n, org)),
            (Some(n), _) => Some(format!("AS{}", n)),
            (None, Some(org)) if !org.is_empty() && cc != Some("LAN") => Some(org.to_string()),
            _ => None,
        };
        match (cc, asn_part) {
            (Some(c), Some(a)) => Some(format!("{} · {}", c, a)),
            (Some(c), None) => Some(c.to_string()),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
}

/// Metadata describing a loaded `.mmdb` database file.
#[derive(Debug, Clone, Serialize)]
pub struct LoadedGeoDbInfo {
    pub file_name: String,
    pub path: String,
    pub database_type: String,
    pub ip_version: u16,
    pub record_size: u16,
    pub node_count: u32,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_epoch: Option<u64>,
}

/// Loaded collection of `.mmdb` readers (e.g. Country/City + ASN, or a single combined database).
#[derive(Default)]
pub struct GeoIpDb {
    readers: Vec<MmdbReader>,
    pub databases: Vec<LoadedGeoDbInfo>,
    pub has_country_db: bool,
    pub has_asn_db: bool,
}

impl std::fmt::Debug for GeoIpDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoIpDb")
            .field("databases", &self.databases)
            .field("has_country_db", &self.has_country_db)
            .field("has_asn_db", &self.has_asn_db)
            .finish()
    }
}

impl GeoIpDb {
    pub fn is_loaded(&self) -> bool {
        !self.readers.is_empty()
    }

    /// Looks up geographic and ASN metadata for an IP string, classifying RFC1918/loopback
    /// addresses automatically even when no `.mmdb` files are present.
    pub fn lookup_str(&self, ip_str: &str) -> IpGeoInfo {
        let Ok(raw_ip) = ip_str.trim().parse::<IpAddr>() else {
            return IpGeoInfo::unknown();
        };
        self.lookup(raw_ip)
    }

    pub fn lookup(&self, raw_ip: IpAddr) -> IpGeoInfo {
        let ip = normalize_ip(raw_ip);
        if is_private_or_local_ip(ip) {
            return IpGeoInfo::lan();
        }
        if self.readers.is_empty() {
            return IpGeoInfo::unknown();
        }

        let mut out = IpGeoInfo::unknown();
        for reader in &self.readers {
            if let Some(rec) = reader.lookup_raw(ip) {
                if out.country_code.is_none() && rec.country_code.is_some() {
                    out.country_code = rec.country_code;
                }
                if out.country_name.is_none() && rec.country_name.is_some() {
                    out.country_name = rec.country_name;
                }
                if out.city.is_none() && rec.city.is_some() {
                    out.city = rec.city;
                }
                if out.asn.is_none() && rec.asn.is_some() {
                    out.asn = rec.asn;
                }
                if out.as_org.is_none() && rec.as_org.is_some() {
                    out.as_org = rec.as_org;
                }
            }
        }

        if let Some(ref cc) = out.country_code {
            let upper = cc.trim().to_ascii_uppercase();
            if out.country_name.is_none()
                && let Some(mapped) = iso_country_name(&upper)
            {
                out.country_name = Some(mapped.to_string());
            }
            out.country_code = Some(upper);
        }

        out.network_type = classify_network_type(out.asn, out.as_org.as_deref());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MmdbFileStamp {
    path: PathBuf,
    file_id: FileId,
    size_bytes: u64,
    modified: Option<SystemTime>,
}

/// Stateful `.mmdb` loader that caches parsed search trees across 60-second log scans and
/// hot-reloads automatically whenever `geoipupdate` or `update-geoip.sh` refreshes files on disk.
#[derive(Default)]
pub struct GeoIpScanner {
    last_stamps: Vec<MmdbFileStamp>,
    cached: Option<Arc<GeoIpDb>>,
}

impl GeoIpScanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scan(&mut self, explicit_path: Option<&Path>) -> Option<Arc<GeoIpDb>> {
        let candidates = discover_mmdb_files(explicit_path);
        if candidates.is_empty() {
            self.last_stamps.clear();
            self.cached = None;
            return None;
        }

        let mut stamps = Vec::with_capacity(candidates.len());
        for path in &candidates {
            if let Ok(meta) = fs::metadata(path)
                && meta.is_file()
                && meta.len() > 32
                && meta.len() <= MAX_MMDB_FILE_BYTES
            {
                stamps.push(MmdbFileStamp {
                    path: path.clone(),
                    file_id: file_identity(&meta),
                    size_bytes: meta.len(),
                    modified: meta.modified().ok(),
                });
            }
        }

        if stamps.is_empty() {
            self.last_stamps.clear();
            self.cached = None;
            return None;
        }

        if let Some(ref existing) = self.cached
            && stamps == self.last_stamps
        {
            return Some(Arc::clone(existing));
        }

        // Release the previous GeoIpDb before loading replacement buffers so RSS peak stays low.
        self.cached = None;
        let loaded = load_best_mmdb_set(&stamps);
        if !loaded.is_loaded() {
            self.last_stamps.clear();
            self.cached = None;
            return None;
        }

        let shared = Arc::new(loaded);
        self.last_stamps = stamps;
        self.cached = Some(Arc::clone(&shared));
        Some(shared)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DbRole {
    City,
    Country,
    Asn,
    Combined,
    Unsupported,
}

fn classify_db_role(db_type: &str, file_name: &str) -> DbRole {
    let lt = db_type.to_ascii_lowercase();
    let lf = file_name.to_ascii_lowercase();
    let has_asn =
        lt.contains("asn") || lf.contains("asn") || lt.contains("isp") || lf.contains("isp");
    let has_city = lt.contains("city") || lf.contains("city");
    let has_country = lt.contains("country") || lf.contains("country");
    let is_aux_only = !has_asn
        && !has_city
        && !has_country
        && ["anonymous", "connection-type", "connection_type", "domain"]
            .iter()
            .any(|kw| lt.contains(kw) || lf.contains(kw));

    if is_aux_only {
        DbRole::Unsupported
    } else if has_asn && (has_country || has_city) {
        DbRole::Combined
    } else if has_asn {
        DbRole::Asn
    } else if has_city {
        DbRole::City
    } else if has_country {
        DbRole::Country
    } else {
        DbRole::Combined
    }
}

fn discover_mmdb_files(explicit_path: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let mut add_from_dir = |dir: &Path| {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("mmdb"))
                    && p.is_file()
            })
            .collect();
        entries.sort();
        for p in entries {
            let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if seen.insert(canon) {
                out.push(p);
            }
        }
    };

    if let Some(exp) = explicit_path {
        if exp.is_file() {
            out.push(exp.to_path_buf());
        } else if exp.is_dir() {
            add_from_dir(exp);
        }
        return out;
    }

    for raw_dir in DEFAULT_GEOIP_SEARCH_DIRS {
        let p = Path::new(raw_dir);
        if p.is_dir() {
            add_from_dir(p);
        }
    }
    out
}

fn should_replace_geo_db(
    cand_role: DbRole,
    cand_epoch: u64,
    cand_mtime: Option<SystemTime>,
    cur_role: DbRole,
    cur_epoch: u64,
    cur_mtime: Option<SystemTime>,
) -> bool {
    if cand_role != cur_role && cand_epoch > 0 && cur_epoch > 0 {
        return match (cand_role, cur_role) {
            (DbRole::Country, DbRole::City) => {
                cand_epoch > cur_epoch.saturating_add(STALE_CITY_EPOCH_GAP_SECS)
            }
            (DbRole::City, DbRole::Country) => {
                cur_epoch <= cand_epoch.saturating_add(STALE_CITY_EPOCH_GAP_SECS)
            }
            _ => false,
        };
    }
    let role_rank = |r: DbRole| if r == DbRole::City { 2u8 } else { 1u8 };
    (role_rank(cand_role), cand_epoch, cand_mtime) > (role_rank(cur_role), cur_epoch, cur_mtime)
}

fn inspect_mmdb_footer(file: &mut fs::File, file_len: u64) -> Result<ParsedMetadata, String> {
    if file_len < (METADATA_MARKER.len() + 18) as u64 {
        return Err("file too small to be a valid MMDB database".to_string());
    }
    if file_len > MAX_MMDB_FILE_BYTES {
        return Err("MMDB file exceeds maximum supported size".to_string());
    }
    let tail_start = file_len.saturating_sub(METADATA_SEARCH_WINDOW as u64);
    let window_len = (file_len - tail_start) as usize;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("seek failed: {}", e))?;
    let mut tail_buf = Vec::with_capacity(window_len);
    file.by_ref()
        .take((window_len as u64) + 1)
        .read_to_end(&mut tail_buf)
        .map_err(|e| format!("read failed: {}", e))?;
    if tail_buf.len() != window_len {
        return Err("truncated MMDB footer read".to_string());
    }

    let marker_rel = find_last_subslice(&tail_buf, METADATA_MARKER)
        .ok_or_else(|| "MMDB metadata marker not found".to_string())?;
    let marker_pos = tail_start + (marker_rel as u64);
    let meta = decode_metadata_map(&tail_buf[marker_rel + METADATA_MARKER.len()..])?;
    validate_parsed_metadata(&meta, marker_pos)?;
    Ok(meta)
}

fn validate_parsed_metadata(
    meta: &ParsedMetadata,
    marker_pos: u64,
) -> Result<(usize, usize, usize), String> {
    if meta.major_version != 2 {
        return Err(format!(
            "unsupported MMDB binary_format_major_version {} (expected 2)",
            meta.major_version
        ));
    }
    if !matches!(meta.record_size, 24 | 28 | 32) {
        return Err(format!("unsupported MMDB record_size {}", meta.record_size));
    }
    if !matches!(meta.ip_version, 4 | 6) {
        return Err(format!("unsupported MMDB ip_version {}", meta.ip_version));
    }
    if meta.node_count == 0 {
        return Err("invalid MMDB node_count 0".to_string());
    }
    let node_byte_size = (meta.record_size as usize * 2) / 8;
    let tree_byte_size_u64 = (meta.node_count as u64)
        .checked_mul(node_byte_size as u64)
        .ok_or_else(|| "MMDB tree byte size overflow".to_string())?;
    let data_section_start_u64 = tree_byte_size_u64
        .checked_add(16)
        .ok_or_else(|| "MMDB data section offset overflow".to_string())?;
    if data_section_start_u64 > marker_pos {
        return Err("corrupt MMDB: search tree extends past metadata marker".to_string());
    }
    let tree_byte_size = usize::try_from(tree_byte_size_u64)
        .map_err(|_| "MMDB tree byte size overflow".to_string())?;
    let data_section_start = usize::try_from(data_section_start_u64)
        .map_err(|_| "MMDB data section offset overflow".to_string())?;
    Ok((node_byte_size, tree_byte_size, data_section_start))
}

fn load_full_mmdb(st: &MmdbFileStamp, file_name: String) -> Option<(MmdbReader, LoadedGeoDbInfo)> {
    let file = fs::File::open(&st.path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_MMDB_FILE_BYTES {
        return None;
    }
    let size_bytes = meta.len();
    let mut bytes = Vec::with_capacity(size_bytes as usize);
    if file
        .take(MAX_MMDB_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_MMDB_FILE_BYTES
    {
        return None;
    }
    let reader = match MmdbReader::from_bytes(bytes) {
        Ok(r) => r,
        Err(err) => {
            eprintln!(
                "GeoIP warning: skipped invalid or unsupported MMDB file '{}': {}",
                st.path.display(),
                err
            );
            return None;
        }
    };
    let info = LoadedGeoDbInfo {
        file_name,
        path: st.path.to_string_lossy().into_owned(),
        database_type: reader.database_type.clone(),
        ip_version: reader.ip_version,
        record_size: reader.record_size,
        node_count: reader.node_count,
        size_bytes,
        build_epoch: reader.build_epoch,
    };
    Some((reader, info))
}

fn load_best_mmdb_set(stamps: &[MmdbFileStamp]) -> GeoIpDb {
    let mut geo_cands: Vec<(DbRole, u64, Option<SystemTime>, &MmdbFileStamp, String)> = Vec::new();
    let mut asn_cands: Vec<(u64, Option<SystemTime>, &MmdbFileStamp, String)> = Vec::new();
    let mut combined_cands: Vec<(u64, &MmdbFileStamp, String)> = Vec::new();

    // Pass 1: inspect only each candidate's trailing <= 128 KB metadata footer before committing
    // heap memory to loading the full search tree(s).
    for st in stamps {
        let Ok(mut file) = fs::File::open(&st.path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_MMDB_FILE_BYTES {
            continue;
        }
        let parsed = match inspect_mmdb_footer(&mut file, meta.len()) {
            Ok(m) => m,
            Err(_) => {
                eprintln!(
                    "GeoIP warning: skipped invalid or unsupported MMDB file '{}'",
                    st.path.display()
                );
                continue;
            }
        };
        let file_name = st
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| st.path.to_string_lossy().into_owned());
        let role = classify_db_role(&parsed.database_type, &file_name);
        let epoch = parsed.build_epoch.unwrap_or(0);

        match role {
            DbRole::City | DbRole::Country => {
                geo_cands.push((role, epoch, st.modified, st, file_name));
            }
            DbRole::Asn => {
                asn_cands.push((epoch, st.modified, st, file_name));
            }
            DbRole::Combined => {
                combined_cands.push((epoch, st, file_name));
            }
            DbRole::Unsupported => continue,
        }
    }

    // Pass 2: read full `.mmdb` search trees ONLY for the winning database(s).
    let mut db = GeoIpDb::default();
    while !geo_cands.is_empty() {
        let mut best_idx = 0usize;
        for idx in 1..geo_cands.len() {
            let cand = &geo_cands[idx];
            let cur = &geo_cands[best_idx];
            if should_replace_geo_db(cand.0, cand.1, cand.2, cur.0, cur.1, cur.2) {
                best_idx = idx;
            }
        }
        let (_, _, _, st, file_name) = geo_cands.swap_remove(best_idx);
        if let Some((reader, info)) = load_full_mmdb(st, file_name) {
            db.has_country_db = true;
            db.readers.push(reader);
            db.databases.push(info);
            break;
        }
    }

    asn_cands.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
    if let Some((reader, info)) = asn_cands
        .into_iter()
        .find_map(|(_, _, st, fname)| load_full_mmdb(st, fname))
    {
        db.has_asn_db = true;
        db.readers.push(reader);
        db.databases.push(info);
    }

    combined_cands.sort_by_key(|b| std::cmp::Reverse(b.0));
    for (reader, info) in combined_cands
        .into_iter()
        .filter_map(|(_, st, fname)| load_full_mmdb(st, fname))
        .take(2)
    {
        db.has_country_db = true;
        db.has_asn_db = true;
        db.readers.push(reader);
        db.databases.push(info);
    }
    db
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

/// Categorizes an Autonomous System into `"cloud"` (VPS/datacenter/hosting), `"cdn"` (edge proxy/CDN),
/// `"isp"` (residential, mobile, enterprise, or university network), or `"unknown"`.
pub fn classify_network_type(asn: Option<u32>, as_org: Option<&str>) -> &'static str {
    if asn.is_none() && as_org.is_none() {
        return "unknown";
    }

    if let Some(n) = asn {
        // Major CDN / edge reverse proxies
        if matches!(
            n,
            13335 | 209242 | 54113 | 16625 | 20940 | 15133 | 19551 | 30148 | 60068
        ) {
            // Note: AS60068 (Datacamp/CDN77) is heavily used for VPS scanner hosting; check org below,
            // while Cloudflare/Fastly/Akamai/Edgecast/Incapsula/Sucuri are edge CDNs.
            if n != 60068 {
                return "cdn";
            }
        }

        // Major public cloud, VPS, and dedicated server hosting ASNs
        if matches!(
            n,
            14061  // DigitalOcean
            | 16509 | 14618 | 8987 | 38895 // Amazon AWS
            | 15169 | 396982 // Google / GCP
            | 8075 | 8068 // Microsoft Azure
            | 24940 | 213230 // Hetzner
            | 16276 | 35540 // OVHcloud
            | 63949 // Linode / Akamai Connected Cloud
            | 20473 // Vultr / The Constant Company (Choopa)
            | 31898 // Oracle Cloud
            | 45102 | 37963 // Alibaba Cloud
            | 132203 | 45090 // Tencent Cloud
            | 51167 | 40021 // Contabo
            | 9009 // M247
            | 60068 // Datacamp Limited
            | 12876 // Scaleway
            | 212238 // Datacamp / CDNext
            | 47583 // Hostinger
            | 26496 // GoDaddy
            | 46606 // Unified Layer
            | 36352 // ColoCrossing
            | 53667 // FranTech / BuyVM
            | 20454 | 62567 // DigitalOcean / ServerMania
            | 398101 // GoDaddy / Google Cloud
            | 136907 // Huawei Cloud
            | 394711 // Limenet
            | 214996 | 197540 // netcup GmbH
            | 8560 // IONOS SE
            | 24961 // myLoc managed IT AG
            | 49505 // Selectel
            | 396356 // Latitude.sh / Maxihost
            | 62240 // Clouvider
            | 51852 // Private Layer
            | 206092 // IP-Projects
            | 211252 // Delis LLC
        ) {
            return "cloud";
        }
    }

    if let Some(org) = as_org {
        let lower = org.to_ascii_lowercase();
        if lower.contains("cloudflare")
            || lower.contains("fastly")
            || lower.contains("akamai technologies")
            || lower.contains("incapsula")
            || lower.contains("cloudfront")
        {
            return "cdn";
        }
        if [
            "amazon",
            "aws",
            "digitalocean",
            "google-cloud",
            "google llc",
            "google cloud",
            "hetzner",
            "ovh",
            "linode",
            "vultr",
            "choopa",
            "contabo",
            "alibaba",
            "alicloud",
            "tencent",
            "oracle",
            "microsoft",
            "azure",
            "scaleway",
            "hostinger",
            "datacamp",
            "m247",
            "colocrossing",
            "leaseweb",
            "kamatera",
            "ionos",
            "1&1",
            "upcloud",
            "cherry servers",
            "netcup",
            "myloc",
            "clouvider",
            "latitude.sh",
            "selectel",
            "stark industries",
            "aeza",
            "timeweb",
            "psychz",
            "quadranet",
            "velia.net",
            "worldstream",
            "datapacket",
            "zenlayer",
            "vps",
            "hosting",
            "datacenter",
            "data center",
            "cloud",
            "server",
            "dedicat",
            "colocation",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
        {
            return "cloud";
        }
    }

    "isp"
}

#[derive(Default)]
struct RawLookupFields {
    country_code: Option<String>,
    country_name: Option<String>,
    city: Option<String>,
    asn: Option<u32>,
    as_org: Option<String>,
}

/// Pure-Rust reader for MaxMind DB (`.mmdb`) v2.0 binary databases.
pub struct MmdbReader {
    data: Vec<u8>,
    pub database_type: String,
    pub ip_version: u16,
    pub record_size: u16,
    pub node_count: u32,
    pub build_epoch: Option<u64>,
    node_byte_size: usize,
    tree_byte_size: usize,
    data_section_start: usize,
    data_section_end: usize,
    ipv4_start_node: u32,
}

impl MmdbReader {
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < METADATA_MARKER.len() + 18 {
            return Err("file too small to be a valid MMDB database".to_string());
        }

        let search_start = data.len().saturating_sub(METADATA_SEARCH_WINDOW);
        let marker_rel = find_last_subslice(&data[search_start..], METADATA_MARKER)
            .ok_or_else(|| "MMDB metadata marker not found".to_string())?;
        let marker_pos = search_start + marker_rel;
        let meta_start = marker_pos + METADATA_MARKER.len();
        let meta_slice = &data[meta_start..];

        let meta = decode_metadata_map(meta_slice)?;
        let (node_byte_size, tree_byte_size, data_section_start) =
            validate_parsed_metadata(&meta, marker_pos as u64)?;

        let mut reader = Self {
            data,
            database_type: meta.database_type,
            ip_version: meta.ip_version,
            record_size: meta.record_size,
            node_count: meta.node_count,
            build_epoch: meta.build_epoch,
            node_byte_size,
            tree_byte_size,
            data_section_start,
            data_section_end: marker_pos,
            ipv4_start_node: 0,
        };

        if reader.ip_version == 6 {
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= reader.node_count {
                    break;
                }
                match reader.read_node_record(node, 0) {
                    Some(next) => node = next,
                    None => {
                        node = reader.node_count;
                        break;
                    }
                }
            }
            reader.ipv4_start_node = node;
        }

        Ok(reader)
    }

    fn read_node_record(&self, node: u32, bit: u8) -> Option<u32> {
        let base = (node as usize).checked_mul(self.node_byte_size)?;
        let tree = &self.data[..self.tree_byte_size];
        match self.record_size {
            24 => {
                let s = tree.get(base..base + 6)?;
                if bit == 0 {
                    Some(((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32))
                } else {
                    Some(((s[3] as u32) << 16) | ((s[4] as u32) << 8) | (s[5] as u32))
                }
            }
            28 => {
                let s = tree.get(base..base + 7)?;
                if bit == 0 {
                    Some(
                        (((s[3] as u32) & 0xf0) << 20)
                            | ((s[0] as u32) << 16)
                            | ((s[1] as u32) << 8)
                            | (s[2] as u32),
                    )
                } else {
                    Some(
                        (((s[3] as u32) & 0x0f) << 24)
                            | ((s[4] as u32) << 16)
                            | ((s[5] as u32) << 8)
                            | (s[6] as u32),
                    )
                }
            }
            32 => {
                let s = tree.get(base..base + 8)?;
                if bit == 0 {
                    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
                } else {
                    Some(u32::from_be_bytes([s[4], s[5], s[6], s[7]]))
                }
            }
            _ => None,
        }
    }

    fn lookup_raw(&self, ip: IpAddr) -> Option<RawLookupFields> {
        let record = match normalize_ip(ip) {
            IpAddr::V4(v4) => self.walk_v4(v4)?,
            IpAddr::V6(v6) => {
                if self.ip_version == 4 {
                    return None;
                }
                self.walk_v6(v6)?
            }
        };

        if record <= self.node_count {
            return None;
        }
        let rel = (record - self.node_count) as usize;
        if rel < 16 {
            return None;
        }
        let data_offset = rel - 16;
        let data_section = &self.data[self.data_section_start..self.data_section_end];
        if data_offset >= data_section.len() {
            return None;
        }

        decode_record_fields(data_section, data_offset)
    }

    fn walk_v4(&self, v4: Ipv4Addr) -> Option<u32> {
        let octets = v4.octets();
        let mut node = if self.ip_version == 6 {
            self.ipv4_start_node
        } else {
            0
        };
        for byte in octets {
            for shift in (0..8).rev() {
                if node >= self.node_count {
                    return Some(node);
                }
                let bit = (byte >> shift) & 1;
                node = self.read_node_record(node, bit)?;
            }
        }
        Some(node)
    }

    fn walk_v6(&self, v6: Ipv6Addr) -> Option<u32> {
        let octets = v6.octets();
        let mut node = 0u32;
        for byte in octets {
            for shift in (0..8).rev() {
                if node >= self.node_count {
                    return Some(node);
                }
                let bit = (byte >> shift) & 1;
                node = self.read_node_record(node, bit)?;
            }
        }
        Some(node)
    }
}

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    for i in (0..=haystack.len() - needle.len()).rev() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
enum ValueHeader {
    Pointer(usize),
    Utf8String(usize),
    Double,
    Bytes(usize),
    Uint16(usize),
    Uint32(usize),
    Map(usize),
    Int32(usize),
    Uint64(usize),
    Uint128(usize),
    Array(usize),
    CacheContainer(usize),
    EndMarker,
    Boolean,
    Float,
}

fn read_value_header(buf: &[u8], pos: usize) -> Option<(ValueHeader, usize)> {
    let ctrl = *buf.get(pos)?;
    let mut cursor = pos + 1;
    let top3 = ctrl >> 5;

    if top3 == 1 {
        // Pointer type
        let ptr_size = (ctrl >> 3) & 0x03;
        let low3 = (ctrl & 0x07) as usize;
        let target = match ptr_size {
            0 => {
                let b0 = *buf.get(cursor)? as usize;
                cursor += 1;
                (low3 << 8) | b0
            }
            1 => {
                let s = buf.get(cursor..cursor + 2)?;
                cursor += 2;
                ((low3 << 16) | ((s[0] as usize) << 8) | (s[1] as usize)) + 2048
            }
            2 => {
                let s = buf.get(cursor..cursor + 3)?;
                cursor += 3;
                ((low3 << 24) | ((s[0] as usize) << 16) | ((s[1] as usize) << 8) | (s[2] as usize))
                    + 526_336
            }
            _ => {
                let s = buf.get(cursor..cursor + 4)?;
                cursor += 4;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize
            }
        };
        return Some((ValueHeader::Pointer(target), cursor));
    }

    let type_num = if top3 == 0 {
        let ext = *buf.get(cursor)?;
        cursor += 1;
        ext.saturating_add(7)
    } else {
        top3
    };

    let low5 = (ctrl & 0x1f) as usize;
    let size = if low5 < 29 {
        low5
    } else if low5 == 29 {
        let b0 = *buf.get(cursor)? as usize;
        cursor += 1;
        29 + b0
    } else if low5 == 30 {
        let s = buf.get(cursor..cursor + 2)?;
        cursor += 2;
        285 + (((s[0] as usize) << 8) | (s[1] as usize))
    } else {
        let s = buf.get(cursor..cursor + 3)?;
        cursor += 3;
        65_821 + (((s[0] as usize) << 16) | ((s[1] as usize) << 8) | (s[2] as usize))
    };

    let hdr = match type_num {
        2 => ValueHeader::Utf8String(size),
        3 => ValueHeader::Double,
        4 => ValueHeader::Bytes(size),
        5 if size <= 2 => ValueHeader::Uint16(size),
        6 if size <= 4 => ValueHeader::Uint32(size),
        7 => ValueHeader::Map(size),
        8 if size <= 4 => ValueHeader::Int32(size),
        9 if size <= 8 => ValueHeader::Uint64(size),
        10 if size <= 16 => ValueHeader::Uint128(size),
        11 => ValueHeader::Array(size),
        12 => ValueHeader::CacheContainer(size),
        13 => ValueHeader::EndMarker,
        14 => ValueHeader::Boolean,
        15 => ValueHeader::Float,
        _ => return None,
    };

    Some((hdr, cursor))
}

/// Resolves up to 8 chained pointers to obtain `(resolved_non_pointer_header, resolved_payload_pos)`
/// while also returning `caller_after_header_pos` if the immediate token was a pointer.
fn deref_header(buf: &[u8], pos: usize) -> Option<(ValueHeader, usize, Option<usize>)> {
    let (first_hdr, first_after) = read_value_header(buf, pos)?;
    let ValueHeader::Pointer(mut target) = first_hdr else {
        return Some((first_hdr, first_after, None));
    };

    for _ in 0..8 {
        let (hdr, after) = read_value_header(buf, target)?;
        match hdr {
            ValueHeader::Pointer(next_target) => target = next_target,
            other => return Some((other, after, Some(first_after))),
        }
    }
    None
}

/// Advances past one complete MMDB value starting at `pos` without allocating heap memory.
fn skip_value(buf: &[u8], pos: usize, depth: usize) -> Option<usize> {
    if depth > MAX_DECODE_DEPTH {
        return None;
    }
    let (hdr, after) = read_value_header(buf, pos)?;
    match hdr {
        ValueHeader::Pointer(_) | ValueHeader::EndMarker | ValueHeader::Boolean => Some(after),
        ValueHeader::Double => (after + 8 <= buf.len()).then_some(after + 8),
        ValueHeader::Float => (after + 4 <= buf.len()).then_some(after + 4),
        ValueHeader::Utf8String(n)
        | ValueHeader::Bytes(n)
        | ValueHeader::Uint16(n)
        | ValueHeader::Uint32(n)
        | ValueHeader::Int32(n)
        | ValueHeader::Uint64(n)
        | ValueHeader::Uint128(n) => after.checked_add(n).filter(|&end| end <= buf.len()),
        ValueHeader::Map(pairs) => {
            let mut cur = after;
            for _ in 0..pairs {
                cur = skip_value(buf, cur, depth + 1)?;
                cur = skip_value(buf, cur, depth + 1)?;
            }
            Some(cur)
        }
        ValueHeader::Array(items) | ValueHeader::CacheContainer(items) => {
            let mut cur = after;
            for _ in 0..items {
                cur = skip_value(buf, cur, depth + 1)?;
            }
            Some(cur)
        }
    }
}

fn read_str_at(buf: &[u8], pos: usize) -> Option<(&str, usize)> {
    let (hdr, payload_pos, ptr_next) = deref_header(buf, pos)?;
    let ValueHeader::Utf8String(len) = hdr else {
        return None;
    };
    let end = payload_pos.checked_add(len)?;
    let slice = buf.get(payload_pos..end)?;
    let s = std::str::from_utf8(slice).ok()?;
    Some((s, ptr_next.unwrap_or(end)))
}

fn read_u64_at(buf: &[u8], pos: usize) -> Option<(u64, usize)> {
    let (hdr, payload_pos, ptr_next) = deref_header(buf, pos)?;
    let (len, is_signed) = match hdr {
        ValueHeader::Uint16(n) | ValueHeader::Uint32(n) | ValueHeader::Uint64(n) => (n, false),
        ValueHeader::Int32(n) => (n, true),
        _ => return None,
    };
    let end = payload_pos.checked_add(len)?;
    let slice = buf.get(payload_pos..end)?;
    if is_signed && len > 0 && slice.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | (b as u64);
    }
    Some((val, ptr_next.unwrap_or(end)))
}

#[derive(Default)]
struct ParsedMetadata {
    major_version: u16,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    database_type: String,
    build_epoch: Option<u64>,
}

fn decode_metadata_map(meta_buf: &[u8]) -> Result<ParsedMetadata, String> {
    let (hdr, mut cur, _) = deref_header(meta_buf, 0)
        .ok_or_else(|| "failed to decode MMDB metadata header".to_string())?;
    let ValueHeader::Map(pairs) = hdr else {
        return Err("MMDB metadata root is not a map".to_string());
    };

    let mut out = ParsedMetadata::default();
    for _ in 0..pairs {
        let (key, after_key) = read_str_at(meta_buf, cur)
            .ok_or_else(|| "invalid key in MMDB metadata map".to_string())?;
        cur = after_key;
        match key {
            "binary_format_major_version" => {
                let (v, next) = read_u64_at(meta_buf, cur)
                    .ok_or_else(|| "invalid binary_format_major_version".to_string())?;
                out.major_version =
                    u16::try_from(v).map_err(|_| "major_version overflow".to_string())?;
                cur = next;
            }
            "node_count" => {
                let (v, next) =
                    read_u64_at(meta_buf, cur).ok_or_else(|| "invalid node_count".to_string())?;
                out.node_count = u32::try_from(v).map_err(|_| "node_count overflow".to_string())?;
                cur = next;
            }
            "record_size" => {
                let (v, next) =
                    read_u64_at(meta_buf, cur).ok_or_else(|| "invalid record_size".to_string())?;
                out.record_size =
                    u16::try_from(v).map_err(|_| "record_size overflow".to_string())?;
                cur = next;
            }
            "ip_version" => {
                let (v, next) =
                    read_u64_at(meta_buf, cur).ok_or_else(|| "invalid ip_version".to_string())?;
                out.ip_version = u16::try_from(v).map_err(|_| "ip_version overflow".to_string())?;
                cur = next;
            }
            "database_type" => {
                let (s, next) = read_str_at(meta_buf, cur)
                    .ok_or_else(|| "invalid database_type".to_string())?;
                out.database_type = s.to_string();
                cur = next;
            }
            "build_epoch" => {
                if let Some((v, next)) = read_u64_at(meta_buf, cur) {
                    out.build_epoch = Some(v);
                    cur = next;
                } else {
                    cur = skip_value(meta_buf, cur, 0)
                        .ok_or_else(|| "corrupt metadata build_epoch".to_string())?;
                }
            }
            _ => {
                cur = skip_value(meta_buf, cur, 0)
                    .ok_or_else(|| "corrupt field in MMDB metadata".to_string())?;
            }
        }
    }

    Ok(out)
}

fn decode_record_fields(buf: &[u8], offset: usize) -> Option<RawLookupFields> {
    let (hdr, mut cur, _) = deref_header(buf, offset)?;
    let ValueHeader::Map(pairs) = hdr else {
        return None;
    };

    let mut out = RawLookupFields::default();
    let mut fallback_cc: Option<String> = None;
    let mut fallback_cname: Option<String> = None;

    for _ in 0..pairs {
        let (key, after_key) = read_str_at(buf, cur)?;
        cur = after_key;

        match key {
            "country" => {
                let (vhdr, vpos, ptr_next) = deref_header(buf, cur)?;
                match vhdr {
                    ValueHeader::Map(sub_pairs) => {
                        let (cc, cname, sub_end) = decode_place_submap(buf, vpos, sub_pairs)?;
                        if cc.is_some() {
                            out.country_code = cc;
                        }
                        if cname.is_some() {
                            out.country_name = cname;
                        }
                        cur = ptr_next.unwrap_or(sub_end);
                    }
                    ValueHeader::Utf8String(len) => {
                        let end = vpos.checked_add(len)?;
                        let s = std::str::from_utf8(buf.get(vpos..end)?).ok()?.trim();
                        if s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()) {
                            out.country_code = Some(s.to_ascii_uppercase());
                        } else if !s.is_empty() {
                            out.country_name = Some(s.to_string());
                        }
                        cur = ptr_next.unwrap_or(end);
                    }
                    _ => cur = skip_value(buf, cur, 1)?,
                }
            }
            "registered_country" | "represented_country" => {
                let (vhdr, vpos, ptr_next) = deref_header(buf, cur)?;
                if let ValueHeader::Map(sub_pairs) = vhdr {
                    let (cc, cname, sub_end) = decode_place_submap(buf, vpos, sub_pairs)?;
                    if fallback_cc.is_none() && cc.is_some() {
                        fallback_cc = cc;
                    }
                    if fallback_cname.is_none() && cname.is_some() {
                        fallback_cname = cname;
                    }
                    cur = ptr_next.unwrap_or(sub_end);
                } else {
                    cur = skip_value(buf, cur, 1)?;
                }
            }
            "country_code" | "iso_code" => {
                if let Some((s, next)) = read_str_at(buf, cur) {
                    let t = s.trim();
                    if !t.is_empty() {
                        out.country_code = Some(t.to_ascii_uppercase());
                    }
                    cur = next;
                } else {
                    cur = skip_value(buf, cur, 1)?;
                }
            }
            "country_name" => {
                if let Some((s, next)) = read_str_at(buf, cur) {
                    let t = s.trim();
                    if !t.is_empty() {
                        out.country_name = Some(t.to_string());
                    }
                    cur = next;
                } else {
                    cur = skip_value(buf, cur, 1)?;
                }
            }
            "city" => {
                let (vhdr, vpos, ptr_next) = deref_header(buf, cur)?;
                match vhdr {
                    ValueHeader::Map(sub_pairs) => {
                        let (_, cname, sub_end) = decode_place_submap(buf, vpos, sub_pairs)?;
                        if cname.is_some() {
                            out.city = cname;
                        }
                        cur = ptr_next.unwrap_or(sub_end);
                    }
                    ValueHeader::Utf8String(len) => {
                        let end = vpos.checked_add(len)?;
                        let s = std::str::from_utf8(buf.get(vpos..end)?).ok()?.trim();
                        if !s.is_empty() {
                            out.city = Some(s.to_string());
                        }
                        cur = ptr_next.unwrap_or(end);
                    }
                    _ => cur = skip_value(buf, cur, 1)?,
                }
            }
            "autonomous_system_number" => {
                if let Some((v, next)) = read_u64_at(buf, cur) {
                    if let Ok(n) = u32::try_from(v)
                        && n > 0
                    {
                        out.asn = Some(n);
                    }
                    cur = next;
                } else {
                    cur = skip_value(buf, cur, 1)?;
                }
            }
            "autonomous_system_organization" => {
                if let Some((s, next)) = read_str_at(buf, cur) {
                    let t = s.trim();
                    if !t.is_empty() {
                        out.as_org = Some(t.to_string());
                    }
                    cur = next;
                } else {
                    cur = skip_value(buf, cur, 1)?;
                }
            }
            "asn" => {
                let (vhdr, vpos, ptr_next) = deref_header(buf, cur)?;
                match vhdr {
                    ValueHeader::Uint16(_) | ValueHeader::Uint32(_) | ValueHeader::Uint64(_) => {
                        let (v, next) = read_u64_at(buf, cur)?;
                        if let Ok(n) = u32::try_from(v)
                            && n > 0
                        {
                            out.asn = Some(n);
                        }
                        cur = next;
                    }
                    ValueHeader::Utf8String(len) => {
                        let end = vpos.checked_add(len)?;
                        let raw = std::str::from_utf8(buf.get(vpos..end)?).ok()?.trim();
                        let digits = raw
                            .strip_prefix("AS")
                            .or_else(|| raw.strip_prefix("as"))
                            .unwrap_or(raw);
                        if let Ok(n) = digits.trim().parse::<u32>()
                            && n > 0
                        {
                            out.asn = Some(n);
                        }
                        cur = ptr_next.unwrap_or(end);
                    }
                    _ => cur = skip_value(buf, cur, 1)?,
                }
            }
            "as_name" | "as_org" | "org" | "isp" => {
                if let Some((s, next)) = read_str_at(buf, cur) {
                    let t = s.trim();
                    if !t.is_empty() && out.as_org.is_none() {
                        // Strip leading `"AS12345 "` prefix if bundled in `org` string
                        let cleaned = strip_leading_as_number(t);
                        out.as_org = Some(cleaned.to_string());
                    }
                    cur = next;
                } else {
                    cur = skip_value(buf, cur, 1)?;
                }
            }
            _ => {
                cur = skip_value(buf, cur, 1)?;
            }
        }
    }

    if out.country_code.is_none() {
        out.country_code = fallback_cc;
    }
    if out.country_name.is_none() {
        out.country_name = fallback_cname;
    }

    Some(out)
}

fn strip_leading_as_number(s: &str) -> &str {
    if let Some(after_as) = s.strip_prefix("AS").or_else(|| s.strip_prefix("as"))
        && let Some((num_part, rest)) = after_as.split_once(char::is_whitespace)
        && !num_part.is_empty()
        && num_part.bytes().all(|b| b.is_ascii_digit())
    {
        let trimmed = rest.trim();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    s
}

/// Decodes a GeoLite2 / DB-IP `{ iso_code: "US", names: { en: "United States" } }` submap.
fn decode_place_submap(
    buf: &[u8],
    mut cur: usize,
    pairs: usize,
) -> Option<(Option<String>, Option<String>, usize)> {
    let mut iso: Option<String> = None;
    let mut name_en: Option<String> = None;

    for _ in 0..pairs {
        let (k, after_k) = read_str_at(buf, cur)?;
        cur = after_k;
        match k {
            "iso_code" => {
                if let Some((s, next)) = read_str_at(buf, cur) {
                    let t = s.trim();
                    if !t.is_empty() {
                        iso = Some(t.to_ascii_uppercase());
                    }
                    cur = next;
                } else {
                    cur = skip_value(buf, cur, 2)?;
                }
            }
            "names" => {
                let (nhdr, mut ncur, ptr_next) = deref_header(buf, cur)?;
                if let ValueHeader::Map(npairs) = nhdr {
                    for _ in 0..npairs {
                        let (lang, after_lang) = read_str_at(buf, ncur)?;
                        ncur = after_lang;
                        if lang == "en" {
                            if let Some((en_str, next_en)) = read_str_at(buf, ncur) {
                                let t = en_str.trim();
                                if !t.is_empty() {
                                    name_en = Some(t.to_string());
                                }
                                ncur = next_en;
                            } else {
                                ncur = skip_value(buf, ncur, 3)?;
                            }
                        } else {
                            ncur = skip_value(buf, ncur, 3)?;
                        }
                    }
                    cur = ptr_next.unwrap_or(ncur);
                } else {
                    cur = skip_value(buf, cur, 2)?;
                }
            }
            _ => {
                cur = skip_value(buf, cur, 2)?;
            }
        }
    }

    Some((iso, name_en, cur))
}

/// Built-in ISO-3166-1 alpha-2 country code lookup table so compact `.mmdb` databases that only
/// store 2-letter `country_code` / `iso_code` fields still display full English country names.
pub fn iso_country_name(code: &str) -> Option<&'static str> {
    Some(match code {
        "AD" => "Andorra",
        "AE" => "United Arab Emirates",
        "AF" => "Afghanistan",
        "AL" => "Albania",
        "AM" => "Armenia",
        "AO" => "Angola",
        "AR" => "Argentina",
        "AT" => "Austria",
        "AU" => "Australia",
        "AZ" => "Azerbaijan",
        "BA" => "Bosnia and Herzegovina",
        "BD" => "Bangladesh",
        "BE" => "Belgium",
        "BG" => "Bulgaria",
        "BH" => "Bahrain",
        "BO" => "Bolivia",
        "BR" => "Brazil",
        "BS" => "Bahamas",
        "BY" => "Belarus",
        "BZ" => "Belize",
        "CA" => "Canada",
        "CD" => "DR Congo",
        "CH" => "Switzerland",
        "CL" => "Chile",
        "CM" => "Cameroon",
        "CN" => "China",
        "CO" => "Colombia",
        "CR" => "Costa Rica",
        "CU" => "Cuba",
        "CY" => "Cyprus",
        "CZ" => "Czechia",
        "DE" => "Germany",
        "DK" => "Denmark",
        "DO" => "Dominican Republic",
        "DZ" => "Algeria",
        "EC" => "Ecuador",
        "EE" => "Estonia",
        "EG" => "Egypt",
        "ES" => "Spain",
        "ET" => "Ethiopia",
        "EU" => "European Union",
        "FI" => "Finland",
        "FR" => "France",
        "GB" | "UK" => "United Kingdom",
        "GE" => "Georgia",
        "GH" => "Ghana",
        "GR" => "Greece",
        "GT" => "Guatemala",
        "HK" => "Hong Kong",
        "HN" => "Honduras",
        "HR" => "Croatia",
        "HU" => "Hungary",
        "ID" => "Indonesia",
        "IE" => "Ireland",
        "IL" => "Israel",
        "IN" => "India",
        "IQ" => "Iraq",
        "IR" => "Iran",
        "IS" => "Iceland",
        "IT" => "Italy",
        "JM" => "Jamaica",
        "JO" => "Jordan",
        "JP" => "Japan",
        "KE" => "Kenya",
        "KG" => "Kyrgyzstan",
        "KH" => "Cambodia",
        "KR" => "South Korea",
        "KW" => "Kuwait",
        "KZ" => "Kazakhstan",
        "LA" => "Laos",
        "LB" => "Lebanon",
        "LI" => "Liechtenstein",
        "LK" => "Sri Lanka",
        "LT" => "Lithuania",
        "LU" => "Luxembourg",
        "LV" => "Latvia",
        "LY" => "Libya",
        "MA" => "Morocco",
        "MC" => "Monaco",
        "MD" => "Moldova",
        "ME" => "Montenegro",
        "MK" => "North Macedonia",
        "MM" => "Myanmar",
        "MN" => "Mongolia",
        "MO" => "Macao",
        "MT" => "Malta",
        "MU" => "Mauritius",
        "MX" => "Mexico",
        "MY" => "Malaysia",
        "MZ" => "Mozambique",
        "NG" => "Nigeria",
        "NI" => "Nicaragua",
        "NL" => "Netherlands",
        "NO" => "Norway",
        "NP" => "Nepal",
        "NZ" => "New Zealand",
        "OM" => "Oman",
        "PA" => "Panama",
        "PE" => "Peru",
        "PH" => "Philippines",
        "PK" => "Pakistan",
        "PL" => "Poland",
        "PR" => "Puerto Rico",
        "PS" => "Palestine",
        "PT" => "Portugal",
        "PY" => "Paraguay",
        "QA" => "Qatar",
        "RO" => "Romania",
        "RS" => "Serbia",
        "RU" => "Russia",
        "RW" => "Rwanda",
        "SA" => "Saudi Arabia",
        "SC" => "Seychelles",
        "SD" => "Sudan",
        "SE" => "Sweden",
        "SG" => "Singapore",
        "SI" => "Slovenia",
        "SK" => "Slovakia",
        "SN" => "Senegal",
        "SY" => "Syria",
        "TH" => "Thailand",
        "TJ" => "Tajikistan",
        "TM" => "Turkmenistan",
        "TN" => "Tunisia",
        "TR" => "Türkiye",
        "TT" => "Trinidad and Tobago",
        "TW" => "Taiwan",
        "TZ" => "Tanzania",
        "UA" => "Ukraine",
        "UG" => "Uganda",
        "US" => "United States",
        "UY" => "Uruguay",
        "UZ" => "Uzbekistan",
        "VE" => "Venezuela",
        "VN" => "Vietnam",
        "ZA" => "South Africa",
        "ZM" => "Zambia",
        "ZW" => "Zimbabwe",
        _ => return None,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn encode_mmdb_str(out: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        let len = bytes.len();
        if len < 29 {
            out.push((2u8 << 5) | (len as u8));
        } else if len < 285 {
            out.push((2u8 << 5) | 29);
            out.push((len - 29) as u8);
        } else {
            panic!("test string too long");
        }
        out.extend_from_slice(bytes);
    }

    fn encode_mmdb_u32(out: &mut Vec<u8>, val: u32) {
        let be = val.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(4);
        let slice = &be[first_nz..];
        out.push((6u8 << 5) | (slice.len() as u8));
        out.extend_from_slice(slice);
    }

    fn encode_mmdb_u16(out: &mut Vec<u8>, val: u16) {
        let be = val.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(2);
        let slice = &be[first_nz..];
        out.push((5u8 << 5) | (slice.len() as u8));
        out.extend_from_slice(slice);
    }

    fn encode_mmdb_u64(out: &mut Vec<u8>, val: u64) {
        let be = val.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(8);
        let slice = &be[first_nz..];
        // Extended type 9 (`ext_byte = 9 - 7 = 2`)
        out.push(slice.len() as u8);
        out.push(2);
        out.extend_from_slice(slice);
    }

    fn encode_mmdb_map_header(out: &mut Vec<u8>, pairs: usize) {
        assert!(pairs < 29);
        out.push((7u8 << 5) | (pairs as u8));
    }

    fn encode_mmdb_ptr(out: &mut Vec<u8>, offset: usize) {
        if offset < 2048 {
            out.push((1u8 << 5) | (((offset >> 8) as u8) & 0x07));
            out.push((offset & 0xff) as u8);
        } else {
            let adj = offset - 2048;
            out.push((1u8 << 5) | (1u8 << 3) | (((adj >> 16) as u8) & 0x07));
            out.push(((adj >> 8) & 0xff) as u8);
            out.push((adj & 0xff) as u8);
        }
    }

    /// Builds a real binary MMDB v2.0 Country database (28-bit records, IPv6 tree with IPv4
    /// mapped at `::0.0.0.0/96`) mapping:
    /// - `203.0.113.0/24` (`0xcb` = bit0=1) -> US ("United States", city "Atlanta")
    /// - `80.94.95.0/24`  (`0x50` = bit0=0, bit1=1) -> NL ("Netherlands", via data-section pointer!)
    /// - `2001:db8::/32`  (IPv6 first bit = 0, bit1 = 0, bit2 = 1) -> DE ("Germany")
    pub(crate) fn build_synthetic_country_mmdb() -> Vec<u8> {
        // Build data section first so we know exact record offsets:
        let mut data_sec = Vec::new();

        // String pool at offset 0: "iso_code"
        let ptr_iso_key = data_sec.len();
        encode_mmdb_str(&mut data_sec, "iso_code");
        let ptr_names_key = data_sec.len();
        encode_mmdb_str(&mut data_sec, "names");

        // Record A (US + Atlanta):
        let rec_us_off = data_sec.len();
        encode_mmdb_map_header(&mut data_sec, 2);
        encode_mmdb_str(&mut data_sec, "country");
        encode_mmdb_map_header(&mut data_sec, 2);
        encode_mmdb_ptr(&mut data_sec, ptr_iso_key);
        encode_mmdb_str(&mut data_sec, "US");
        encode_mmdb_ptr(&mut data_sec, ptr_names_key);
        encode_mmdb_map_header(&mut data_sec, 1);
        encode_mmdb_str(&mut data_sec, "en");
        encode_mmdb_str(&mut data_sec, "United States");
        encode_mmdb_str(&mut data_sec, "city");
        encode_mmdb_map_header(&mut data_sec, 1);
        encode_mmdb_ptr(&mut data_sec, ptr_names_key);
        encode_mmdb_map_header(&mut data_sec, 1);
        encode_mmdb_str(&mut data_sec, "en");
        encode_mmdb_str(&mut data_sec, "Atlanta");

        // Record B (NL, iso_code only -> exercises ISO-3166 English name table fallback!):
        let rec_nl_off = data_sec.len();
        encode_mmdb_map_header(&mut data_sec, 1);
        encode_mmdb_str(&mut data_sec, "country");
        encode_mmdb_map_header(&mut data_sec, 1);
        encode_mmdb_ptr(&mut data_sec, ptr_iso_key);
        encode_mmdb_str(&mut data_sec, "NL");

        // Record C (DE, flat IPinfo-style `country_code` schema):
        let rec_de_off = data_sec.len();
        encode_mmdb_map_header(&mut data_sec, 1);
        encode_mmdb_str(&mut data_sec, "country_code");
        encode_mmdb_str(&mut data_sec, "DE");

        // Construct 28-bit IPv6 search tree:
        // Nodes 0..95: bit 0 -> i+1; for node 0->bit 0 = 1, node 1->bit 0 = 2, node 2->bit 1 (001...) = DE!
        // Node 96 is the IPv4 root (`::0.0.0.0/96`):
        // - Node 96: bit 1 (`>= 128.0.0.0`, e.g. `203.0.113.x`) -> US; bit 0 -> Node 97
        // - Node 97: bit 1 (`64..127`, e.g. `80.94.95.x`) -> NL; bit 0 -> not_found (`node_count`)
        let node_count: u32 = 98;
        let not_found = node_count;
        let data_rec = |off: usize| -> u32 { node_count + 16 + (off as u32) };

        let mut nodes = vec![(not_found, not_found); node_count as usize];
        for (i, slot) in nodes.iter_mut().enumerate().take(96) {
            slot.0 = (i + 1) as u32;
        }
        // `2001:db8::1` starts with `0x20` = `0010_0000` -> node 0 (0) -> node 1 (0) -> node 2 (1)
        nodes[2].1 = data_rec(rec_de_off);
        nodes[96].0 = 97;
        nodes[96].1 = data_rec(rec_us_off);
        nodes[97].1 = data_rec(rec_nl_off);

        let mut buf = Vec::new();
        for (left, right) in nodes {
            // 28-bit node packing (7 bytes)
            buf.push(((left >> 16) & 0xff) as u8);
            buf.push(((left >> 8) & 0xff) as u8);
            buf.push((left & 0xff) as u8);
            let mid = ((((left >> 24) & 0x0f) as u8) << 4) | (((right >> 24) & 0x0f) as u8);
            buf.push(mid);
            buf.push(((right >> 16) & 0xff) as u8);
            buf.push(((right >> 8) & 0xff) as u8);
            buf.push((right & 0xff) as u8);
        }

        // 16-byte null separator
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&data_sec);

        // Metadata marker + metadata map
        buf.extend_from_slice(METADATA_MARKER);
        encode_mmdb_map_header(&mut buf, 6);
        encode_mmdb_str(&mut buf, "binary_format_major_version");
        encode_mmdb_u16(&mut buf, 2);
        encode_mmdb_str(&mut buf, "node_count");
        encode_mmdb_u32(&mut buf, node_count);
        encode_mmdb_str(&mut buf, "record_size");
        encode_mmdb_u16(&mut buf, 28);
        encode_mmdb_str(&mut buf, "ip_version");
        encode_mmdb_u16(&mut buf, 6);
        encode_mmdb_str(&mut buf, "database_type");
        encode_mmdb_str(&mut buf, "GeoLite2-City");
        encode_mmdb_str(&mut buf, "build_epoch");
        encode_mmdb_u64(&mut buf, 1_797_000_000);

        buf
    }

    /// Builds a synthetic 24-bit IPv4 ASN MMDB mapping:
    /// - `>= 128.0.0.0` (e.g. `203.0.113.x`) -> `AS7922` `"Comcast Cable Communications, LLC"` (ISP)
    /// - `64..127.x.x.x` (e.g. `80.94.95.x`) -> `AS14061` `"DIGITALOCEAN-ASN"` (Cloud)
    /// - `< 64.0.0.0` (e.g. `1.1.1.1`) -> IPinfo-style `"AS13335"` `"Cloudflare, Inc."` (CDN)
    pub(crate) fn build_synthetic_asn_mmdb() -> Vec<u8> {
        let mut data_sec = Vec::new();

        let rec_isp = data_sec.len();
        encode_mmdb_map_header(&mut data_sec, 2);
        encode_mmdb_str(&mut data_sec, "autonomous_system_number");
        encode_mmdb_u32(&mut data_sec, 7922);
        encode_mmdb_str(&mut data_sec, "autonomous_system_organization");
        encode_mmdb_str(&mut data_sec, "Comcast Cable Communications, LLC");

        let rec_cloud = data_sec.len();
        encode_mmdb_map_header(&mut data_sec, 2);
        encode_mmdb_str(&mut data_sec, "autonomous_system_number");
        encode_mmdb_u32(&mut data_sec, 14061);
        encode_mmdb_str(&mut data_sec, "autonomous_system_organization");
        encode_mmdb_str(&mut data_sec, "DIGITALOCEAN-ASN");

        let rec_cdn = data_sec.len();
        encode_mmdb_map_header(&mut data_sec, 2);
        encode_mmdb_str(&mut data_sec, "asn");
        encode_mmdb_str(&mut data_sec, "AS13335");
        encode_mmdb_str(&mut data_sec, "as_name");
        encode_mmdb_str(&mut data_sec, "Cloudflare, Inc.");

        let node_count: u32 = 2;
        let data_rec = |off: usize| -> u32 { node_count + 16 + (off as u32) };
        let nodes = [
            (1u32, data_rec(rec_isp)),
            (data_rec(rec_cdn), data_rec(rec_cloud)),
        ];

        let mut buf = Vec::new();
        for (left, right) in nodes {
            // 24-bit node packing (6 bytes)
            buf.push(((left >> 16) & 0xff) as u8);
            buf.push(((left >> 8) & 0xff) as u8);
            buf.push((left & 0xff) as u8);
            buf.push(((right >> 16) & 0xff) as u8);
            buf.push(((right >> 8) & 0xff) as u8);
            buf.push((right & 0xff) as u8);
        }
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&data_sec);

        buf.extend_from_slice(METADATA_MARKER);
        encode_mmdb_map_header(&mut buf, 5);
        encode_mmdb_str(&mut buf, "binary_format_major_version");
        encode_mmdb_u16(&mut buf, 2);
        encode_mmdb_str(&mut buf, "node_count");
        encode_mmdb_u32(&mut buf, node_count);
        encode_mmdb_str(&mut buf, "record_size");
        encode_mmdb_u16(&mut buf, 24);
        encode_mmdb_str(&mut buf, "ip_version");
        encode_mmdb_u16(&mut buf, 4);
        encode_mmdb_str(&mut buf, "database_type");
        encode_mmdb_str(&mut buf, "GeoLite2-ASN");

        buf
    }

    #[test]
    fn parses_mmdb_v2_24bit_and_28bit_trees_pointers_ipv6_and_classifies_networks() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join("GeoLite2-City.mmdb"),
            build_synthetic_country_mmdb(),
        )
        .unwrap();
        fs::write(
            dir.path().join("GeoLite2-ASN.mmdb"),
            build_synthetic_asn_mmdb(),
        )
        .unwrap();
        // Corrupt file alongside valid ones must be skipped gracefully without breaking scan
        fs::write(
            dir.path().join("corrupt.mmdb"),
            b"not-a-valid-mmdb-file-0123456789abcdef",
        )
        .unwrap();

        let mut scanner = GeoIpScanner::new();
        let db = scanner.scan(Some(dir.path())).expect("GeoIpDb should load");
        assert!(db.has_country_db);
        assert!(db.has_asn_db);
        assert_eq!(db.databases.len(), 2);

        // Second scan reuses cached Arc without re-reading disk
        let db2 = scanner.scan(Some(dir.path())).expect("cached GeoIpDb");
        assert!(Arc::ptr_eq(&db, &db2));

        // 1. ISP IPv4 (`203.0.113.10`) + IPv4-mapped IPv6 (`::ffff:203.0.113.10`)
        let us = db.lookup_str("203.0.113.10");
        assert_eq!(us.country_code.as_deref(), Some("US"));
        assert_eq!(us.country_name.as_deref(), Some("United States"));
        assert_eq!(us.city.as_deref(), Some("Atlanta"));
        assert_eq!(us.asn, Some(7922));
        assert_eq!(
            us.as_org.as_deref(),
            Some("Comcast Cable Communications, LLC")
        );
        assert_eq!(us.network_type, "isp");
        assert_eq!(db.lookup_str("::ffff:203.0.113.10"), us);

        // 2. Cloud/VPS scanner IPv4 (`80.94.95.211`) -> NL + DigitalOcean (`cloud`)
        let nl = db.lookup_str("80.94.95.211");
        assert_eq!(nl.country_code.as_deref(), Some("NL"));
        assert_eq!(nl.country_name.as_deref(), Some("Netherlands"));
        assert_eq!(nl.asn, Some(14061));
        assert_eq!(nl.network_type, "cloud");

        // 3. CDN IPv4 (`1.1.1.1`) -> string `"AS13335"` parsed + `"cdn"`
        let cdn = db.lookup_str("1.1.1.1");
        assert_eq!(cdn.asn, Some(13335));
        assert_eq!(cdn.as_org.as_deref(), Some("Cloudflare, Inc."));
        assert_eq!(cdn.network_type, "cdn");

        // 4. Native IPv6 (`2001:db8::1`) -> DE ("Germany")
        let de = db.lookup_str("2001:db8::1");
        assert_eq!(de.country_code.as_deref(), Some("DE"));
        assert_eq!(de.country_name.as_deref(), Some("Germany"));

        // 5. Private LAN IP (`10.0.0.22`) -> LAN without hitting external GeoIP
        let lan = db.lookup_str("10.0.0.22");
        assert_eq!(lan.country_code.as_deref(), Some("LAN"));
        assert_eq!(lan.network_type, "lan");
    }

    #[test]
    fn rejects_negative_int32_u16_overflow_and_skips_unsupported_mmdb_roles() {
        // Int32 with payload 0xff_ff_ff_ff (-1) must be rejected by read_u64_at (ctrl type 8 = Int32, size 4)
        let neg_int32 = [0x04, 0x01, 0xff, 0xff, 0xff, 0xff];
        let _ = neg_int32; // Extended type: (0<<5)|4? Actually ctrl byte: type 0 (extended) + size 4, next byte 1 (= type 8 Int32)
        let neg_ext = [0x04, 0x01, 0xff, 0xff, 0xff, 0xff];
        assert!(read_u64_at(&neg_ext, 0).is_none());

        // `ip_version` > u16::MAX must return an overflow error instead of wrapping via `as u16`
        let mut overflow_meta = Vec::new();
        encode_mmdb_map_header(&mut overflow_meta, 1);
        encode_mmdb_str(&mut overflow_meta, "ip_version");
        encode_mmdb_u32(&mut overflow_meta, 0x1_0006);
        assert!(decode_metadata_map(&overflow_meta).is_err());

        // Auxiliary MMDB databases must be skipped as DbRole::Unsupported
        assert_eq!(
            classify_db_role("GeoIP2-Anonymous-IP", "GeoIP2-Anonymous-IP.mmdb"),
            DbRole::Unsupported
        );
        assert_eq!(
            classify_db_role("GeoIP2-Domain", "GeoIP2-Domain.mmdb"),
            DbRole::Unsupported
        );
        assert_eq!(
            classify_db_role("GeoIP2-ISP", "GeoIP2-ISP.mmdb"),
            DbRole::Asn
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let mut anon_meta = Vec::new();
        anon_meta.extend_from_slice(&[0u8; 22]); // empty tree (node_count=1 @ 24-bit = 6 bytes + 16 null separator)
        anon_meta.extend_from_slice(METADATA_MARKER);
        encode_mmdb_map_header(&mut anon_meta, 5);
        encode_mmdb_str(&mut anon_meta, "binary_format_major_version");
        encode_mmdb_u16(&mut anon_meta, 2);
        encode_mmdb_str(&mut anon_meta, "node_count");
        encode_mmdb_u32(&mut anon_meta, 1);
        encode_mmdb_str(&mut anon_meta, "record_size");
        encode_mmdb_u16(&mut anon_meta, 24);
        encode_mmdb_str(&mut anon_meta, "ip_version");
        encode_mmdb_u16(&mut anon_meta, 4);
        encode_mmdb_str(&mut anon_meta, "database_type");
        encode_mmdb_str(&mut anon_meta, "GeoIP2-Anonymous-IP");
        fs::write(dir.path().join("GeoIP2-Anonymous-IP.mmdb"), anon_meta).unwrap();

        let mut scanner = GeoIpScanner::new();
        assert!(scanner.scan(Some(dir.path())).is_none());
    }

    #[test]
    fn prefers_fresh_country_db_over_stale_city_db_and_classifies_netcup_cloud() {
        assert_eq!(
            classify_network_type(Some(214996), Some("netcup GmbH")),
            "cloud"
        );
        assert_eq!(classify_network_type(None, Some("netcup GmbH")), "cloud");

        let epoch_2019 = 1_576_540_800u64; // 2019-12-17
        let epoch_2026_11 = 1_793_491_200u64; // 2026-11-01
        let epoch_2026_12 = 1_796_083_200u64; // 2026-12-01

        // Recent Country DB must replace a 7-year-stale City DB regardless of evaluation order
        assert!(should_replace_geo_db(
            DbRole::Country,
            epoch_2026_12,
            None,
            DbRole::City,
            epoch_2019,
            None,
        ));
        assert!(!should_replace_geo_db(
            DbRole::City,
            epoch_2019,
            None,
            DbRole::Country,
            epoch_2026_12,
            None,
        ));

        // Fresh City DB (within 180 days of Country DB) still takes precedence over Country
        assert!(should_replace_geo_db(
            DbRole::City,
            epoch_2026_11,
            None,
            DbRole::Country,
            epoch_2026_12,
            None,
        ));
        assert!(!should_replace_geo_db(
            DbRole::Country,
            epoch_2026_12,
            None,
            DbRole::City,
            epoch_2026_11,
            None,
        ));

        // End-to-end two-pass footer pre-check: 2026 DBIP-Country-Lite replaces 2019 GeoLite2-City
        let rewrite_footer = |base: &[u8], db_type: &str, build_epoch: u64| -> Vec<u8> {
            let marker_idx = find_last_subslice(base, METADATA_MARKER).unwrap();
            let mut out = base[..marker_idx].to_vec();
            out.extend_from_slice(METADATA_MARKER);
            encode_mmdb_map_header(&mut out, 6);
            encode_mmdb_str(&mut out, "binary_format_major_version");
            encode_mmdb_u16(&mut out, 2);
            encode_mmdb_str(&mut out, "node_count");
            encode_mmdb_u32(&mut out, 98);
            encode_mmdb_str(&mut out, "record_size");
            encode_mmdb_u16(&mut out, 28);
            encode_mmdb_str(&mut out, "ip_version");
            encode_mmdb_u16(&mut out, 6);
            encode_mmdb_str(&mut out, "database_type");
            encode_mmdb_str(&mut out, db_type);
            encode_mmdb_str(&mut out, "build_epoch");
            encode_mmdb_u64(&mut out, build_epoch);
            out
        };

        let base_mmdb = build_synthetic_country_mmdb();
        let stale_city = rewrite_footer(&base_mmdb, "GeoLite2-City", epoch_2019);
        let fresh_country = rewrite_footer(&base_mmdb, "DBIP-Country-Lite", epoch_2026_12);

        let dir = tempfile::tempdir().expect("tempdir");
        let stale_path = dir.path().join("GeoLite2-City.mmdb");
        let fresh_path = dir.path().join("dbip-country-lite.mmdb");
        fs::write(&stale_path, &stale_city).unwrap();
        fs::write(&fresh_path, &fresh_country).unwrap();

        let mut f_stale = fs::File::open(&stale_path).unwrap();
        let stale_len = f_stale.metadata().unwrap().len();
        let meta_stale = inspect_mmdb_footer(&mut f_stale, stale_len).unwrap();
        assert_eq!(meta_stale.database_type, "GeoLite2-City");
        assert_eq!(meta_stale.build_epoch, Some(epoch_2019));

        let mut scanner = GeoIpScanner::new();
        let db = scanner.scan(Some(dir.path())).expect("scan");
        assert_eq!(db.databases.len(), 1);
        assert_eq!(db.databases[0].file_name, "dbip-country-lite.mmdb");
        assert_eq!(
            db.lookup_str("203.0.113.10").country_code.as_deref(),
            Some("US")
        );
    }
}
