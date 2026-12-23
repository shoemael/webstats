# webstats

A small, single-binary Rust server that watches Apache (`httpd` or `apache2`) logs on Linux and serves a self-contained traffic and site-health dashboard.

Built by [Digital Graffiti](https://digitalgraffiti.org/) for our own Apache server. For screenshots, package links, and a side-by-side comparison with GoAccess, AWStats, and JS analytics tools, see the [webstats product page](https://digitalgraffiti.org/webstats.html).

## Why this exists

Most log analyzers only see log lines. On a public Apache server, that means your reports fill up with `/.env` and `/wp-admin` probes, raw-IP sinkhole traffic, and 404s from weeks ago that you already fixed. Meanwhile, JS analytics tags require cookies or third-party scripts and still miss broken assets, direct `curl` downloads, and Apache `ErrorLog` failures.

`webstats` runs directly on the server with read-only access to three things: your access and error logs (plain and rotated `.gz`), your Apache configuration (`/etc/httpd` or `/etc/apache2`), and your `DocumentRoot` directories. By cross-referencing all three, it can tell the difference between a scanner sweep and an actual broken link, move already-fixed 404s out of your active issue list, and track traffic without adding cookies or tracking JavaScript to your pages.

## What it does

- **Single static binary, low memory footprint.** The dashboard UI (`assets/index.html`) is compiled directly into the binary with no database and no external CDN assets. Scanner and sinkhole noise is folded into compact summaries in RAM while raw unfiltered logs and per-IP timelines stream from disk on demand.
- **Separates real errors from background noise.** Filters raw-IP sinkholes, exploit probes, and malformed requests out of default views. Historical 404s that now exist on disk, match an active `Redirect`/`RewriteRule`, or 5xx endpoints that later returned 200 are moved to a collapsible `Resolved` list so open issues stay actionable.
- **Audits your Apache config and `DocumentRoot`.** Parses `httpd.conf` / `apache2.conf` and `Include` globs to map virtual hosts, per-vhost `DocumentRoot`s, redirect/rewrite rules, security headers, and dotfile rules. Checks internal HTML and CSS links with `file:line` references, compares `sitemap*.xml` against on-disk HTML pages, tracks `/.well-known/security.txt` expiration, and checks release downloads against `SHA256SUMS.txt` (separating completed transfers from partial range requests and `HEAD` checks).
- **Correlates Apache `ErrorLog` events.** Parses Apache 2.4 error logs alongside access logs and `httpd` rules so clicking an `AHxxxxx` code shows what triggered it (for example, distinguishing a blocked `POST` under `Require method` from a legitimate `GET` getting a 403).
- **Cookie-free traffic and crawler stats.** Estimates human pageviews, 30-minute sessions, returning visitors, bounce rate, landing/exit pages, page-to-download conversions, referral channels, `?utm_*`/`?ref=`/`?via=` tags, device/browser splits, and search/AI crawler activity.
- **Per-IP activity inspector.** Click any IP to stream a combined timeline of its `access_log` requests and `ErrorLog` entries, observed User-Agents, behavioral classification, and GeoIP/ASN details.
- **Optional offline GeoIP and ASN lookup.** Includes a built-in pure-Rust `.mmdb` reader (no C libraries or external GeoIP crates) supporting free DB-IP Lite, MaxMind GeoLite2, and IPinfo Lite databases with automatic hot-reloading.
- **Opt-in GitHub Releases download tracking.** Auto-discovers `github.com/<owner>/<repo>/releases/...` links in your `DocumentRoot` HTML. Off by default (zero outbound network calls); enabling it from the dashboard disclaimer dialog or `/etc/webstats/config` (`github_stats = true`) polls `api.github.com` hourly over pure-Rust TLS with `ETag` caching, tracks `24h`/`7d`/`30d` download deltas, and flags missing linked release assets.

## Try it locally

The repo includes a small synthetic log file under `sample_logs/` so you can try the dashboard without root access or live server logs:

```bash
cargo run -- --log-dir ./sample_logs --bind 127.0.0.1:8080
```

If you have local copies of your Apache config and website root, pass them too:

```bash
cargo run -- --log-dir ./logs --httpd-dir ../httpd --web-root ../website --bind 127.0.0.1:8080
```

Then open `http://127.0.0.1:8080/`.

## Installing on Linux

Prebuilt `x86_64` and `aarch64` `.rpm`, `.deb`, and static `.tar.gz` archives are published on [GitHub Releases](https://github.com/shoemael/webstats/releases) and linked from [digitalgraffiti.org/webstats.html](https://digitalgraffiti.org/webstats.html#downloads).

To build packages yourself (`.cargo/config.toml` uses Rust's bundled `rust-lld` to link static musl binaries with no `glibc` version coupling):

### RHEL / Rocky / Alma / Fedora (`.rpm`)

```bash
./deploy/build-rpm.sh
sudo dnf install -y ./target/x86_64-unknown-linux-musl/rpm/webstats-0.8.0-1.x86_64.rpm
sudo systemctl enable --now webstats
```

### Debian / Ubuntu (`.deb`)

```bash
./deploy/build-deb.sh
sudo apt install -y ./target/x86_64-unknown-linux-musl/debian/webstats_0.8.0-1_amd64.deb
sudo systemctl enable --now webstats
```

Both packages create an unprivileged `webstats` user, install the hardened `systemd` unit and `/etc/webstats/config` (preserved on upgrade), and configure read-only POSIX ACLs plus a `systemd-tmpfiles` rule so `/var/log/httpd` or `/var/log/apache2` stays readable after distro updates.

### Accessing the dashboard

By default `webstats` listens on `127.0.0.1:8080`. You can expose it internally in either of two ways:

- **Behind Apache (recommended):** A sample reverse-proxy snippet is installed at `/usr/share/doc/webstats/httpd-webstats.conf`. On Debian/Ubuntu, enable `mod_proxy_http` once (`sudo a2enmod proxy proxy_http`); on SELinux-enforcing hosts (RHEL/Rocky/Alma/Fedora), allow Apache loopback proxying once:
  ```bash
  sudo setsebool -P httpd_can_network_connect 1
  ```
  If you run a `00-default.conf` raw-IP 403 sinkhole, put the `<Location "/webstats/">` block inside your named `:443` `<VirtualHost>` restricted to your internal subnets (`Require ip 10.0.0.0/8 192.168.0.0/16 ...`).
- **Directly on a LAN interface:** Set `bind = <LAN_IP>:8080` in `/etc/webstats/config` and run `sudo systemctl restart webstats`.

### Optional offline GeoIP / ASN databases

No license key is required if you use DB-IP Lite:

```bash
sudo /usr/share/doc/webstats/update-geoip.sh
# Or include city-level lookups:
sudo /usr/share/doc/webstats/update-geoip.sh --city
```

The script downloads the current monthly DB-IP Lite `.mmdb` files into `/var/lib/GeoIP/` and tells the running daemon to reload them. MaxMind `GeoLite2-Country.mmdb` / `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` files in `/var/lib/GeoIP` or `/usr/share/GeoIP` work automatically too.

## Configuration

Settings load in order of increasing precedence: built-in defaults, `/etc/webstats/config` (override path with `WEBSTATS_CONFIG` or `--config`), environment variables, and CLI flags.

| Config Key | Environment Variable | CLI Flag | Default |
| --- | --- | --- | --- |
| `httpd_dir` | `WEBSTATS_HTTPD_DIR` | `--httpd-dir <PATH>` | `/etc/httpd` (falls back to `/etc/apache2`) |
| `log_dir` | `WEBSTATS_LOG_DIR` | `--log-dir <PATH>` | From Apache config, or `/var/log/httpd` / `/var/log/apache2` |
| `web_root` | `WEBSTATS_WEB_ROOT` | `--web-root <PATH>` | From `httpd_dir`, or `/var/www/html` |
| `geoip_dir` | `WEBSTATS_GEOIP_DIR` | `--geoip-dir <PATH>` | Searches `/var/lib/GeoIP`, `/usr/share/GeoIP`, `/var/lib/webstats`, `/etc/webstats`, `./geoip` |
| `state_file` | `WEBSTATS_STATE_FILE` | `--state-file <PATH>` | `/var/lib/webstats/ignored_paths` |
| `ignore_paths` | `WEBSTATS_IGNORE_PATHS` | `--ignore-paths <CSV>` / `--ignore-path <PATH>` | *(empty)* |
| `allowed_hosts` | `WEBSTATS_ALLOWED_HOSTS` | `--allowed-hosts <CSV>` / `--allowed-host <HOST>` | Loopback/private IPs + Apache `ServerName`/`ServerAlias` hosts |
| `bind` | `WEBSTATS_BIND` | `--bind <IP:PORT>` | `127.0.0.1:8080` |
| `refresh_secs` | `WEBSTATS_REFRESH_SECS` | `--refresh-secs <SECS>` | `60` (`1..=86400`) |
| `top_n` | `WEBSTATS_TOP_N` | `--top-n <N>` | `25` (`1..=500`) |
| `include_pattern` | `WEBSTATS_INCLUDE_PATTERN` | `--include-pattern <SUBSTR>` | `access` (`*error*` logs are always scanned) |
| `all_files` | `WEBSTATS_ALL_FILES` | `--all-files` | `false` |
| `github_stats` | `WEBSTATS_GITHUB_STATS` | `--github-stats` / `--no-github-stats` | `false` (opt-in hourly `api.github.com` polling) |
| `github_repos` | `WEBSTATS_GITHUB_REPOS` | `--github-repos <CSV>` / `--github-repo <SLUG>` | *(empty; auto-discovers `DocumentRoot` release links)* |

## HTTP API

- `GET /` : Embedded HTML dashboard (strict hashed-script CSP, `ETag`/`304`, gzip).
- `GET /favicon.svg`, `GET /favicon.ico` : Embedded dashboard icons.
- `GET /api/stats?range=all&exclude_noise=true&exclude_bots=false&vhost=` : Full report JSON (`range`: `24h`, `7d`, `30d`, `all`; supports `If-None-Match` and gzip).
- `GET /api/ip?ip=<ADDR>&range=all&vhost=&limit=300` : Per-IP profile, GeoIP/ASN lookup, User-Agents, and merged `access_log` + `error_log` timeline.
- `POST /api/ignore` : Persist or clear a "Won't Fix" path (`{"path":"/site.webmanifest","ignored":true}`). Browser calls require `X-Requested-With: webstats`.
- `POST /api/github/config` : Opt in or out of hourly GitHub Releases polling and persist `github_stats` in `/etc/webstats/config` (`{"enabled":true}`). Browser calls require `X-Requested-With: webstats`.
- `POST /api/github/sync` : Trigger a conditional (`If-None-Match`) GitHub Releases refresh when `github_stats` is enabled (`60s` cooldown).
- `POST /api/refresh` : Trigger an immediate rescan (headerless `curl -X POST` works locally; browser calls require `X-Requested-With: webstats`).
- `GET /api/health` : Scan status and live process RSS, CPU, and cache stats.

## Built by Digital Graffiti

`webstats` is maintained by [Digital Graffiti LLC](https://digitalgraffiti.org/), an independent studio writing local-first software in Rust without accounts, vendor cloud servers, or tracking.

See the full [webstats overview and comparison](https://digitalgraffiti.org/webstats.html#comparison) or browse our other apps at [digitalgraffiti.org](https://digitalgraffiti.org/).

## License

Released under the [MIT License](LICENSE). Optional GeoIP/ASN databases fetched by `deploy/update-geoip.sh` are provided by [DB-IP Lite](https://db-ip.com) under CC BY 4.0.
