use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Datelike, Duration, Local, Timelike, Utc};
use serde::Serialize;

use crate::httpd::HttpdConfig;
use crate::parser::LogEntry;
use crate::scanner::FOLDED_FLAG_IS_BOT;
use crate::stats::{
    CachedDisposition, SiteContext, Snapshot, normalize_host, parse_http_url,
    resolve_request_disk_asset,
};
use crate::webroot::WebRootAudit;

const SESSION_TIMEOUT_MINS: i64 = 30;
const ENGAGED_MIN_SECS: i64 = 10;

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsReport {
    pub human_visitors: u64,
    pub returning_visitors: u64,
    pub human_sessions: u64,
    pub engaged_sessions: u64,
    pub human_pageviews: u64,
    pub pages_per_session: f64,
    pub bounce_rate_pct: f64,
    pub avg_session_duration_secs: u64,
    pub avg_engaged_duration_secs: u64,
    pub converting_sessions: u64,
    pub completed_human_downloads: u64,
    pub conversion_rate_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period_comparison: Option<PeriodComparison>,
    pub channels: Vec<ChannelStat>,
    pub external_referers: Vec<ExternalRefererStat>,
    pub campaigns: Vec<CampaignStat>,
    pub top_pages: Vec<PageAnalyticsStat>,
    pub visitor_countries: Vec<VisitorCountryStat>,
    pub devices: Vec<TechShareStat>,
    pub operating_systems: Vec<TechShareStat>,
    pub browsers: Vec<TechShareStat>,
    pub crawlers: CrawlerSummary,
    pub heatmap: ActivityHeatmap,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeriodComparison {
    pub window_label: &'static str,
    pub partial_prior_window: bool,
    pub prev_visitors: u64,
    pub visitors_delta_pct: Option<f64>,
    pub prev_sessions: u64,
    pub sessions_delta_pct: Option<f64>,
    pub prev_pageviews: u64,
    pub pageviews_delta_pct: Option<f64>,
    pub prev_downloads: u64,
    pub downloads_delta_pct: Option<f64>,
    pub prev_conversion_rate_pct: f64,
    pub conversion_rate_delta_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChannelStat {
    pub channel: &'static str,
    pub sessions: u64,
    pub share_pct: f64,
    pub pageviews: u64,
    pub bounce_rate_pct: f64,
    pub conversions: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalRefererStat {
    pub domain: String,
    pub channel: &'static str,
    pub sessions: u64,
    pub pageviews: u64,
    pub conversions: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CampaignStat {
    pub campaign: String,
    pub sessions: u64,
    pub pageviews: u64,
    pub conversions: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PageAnalyticsStat {
    pub page: String,
    pub pageviews: u64,
    pub unique_visitors: u64,
    pub entries: u64,
    pub exits: u64,
    pub bounce_rate_pct: f64,
    pub conversions: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VisitorCountryStat {
    pub country_code: String,
    pub country_name: String,
    pub visitors: u64,
    pub sessions: u64,
    pub share_pct: f64,
    pub pageviews: u64,
    pub conversions: u64,
    pub downloads: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TechShareStat {
    pub name: &'static str,
    pub sessions: u64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawlerSummary {
    pub total_bot_hits: u64,
    pub robots_txt_hits: u64,
    pub llms_txt_hits: u64,
    pub categories: Vec<CrawlerCategoryStat>,
    pub top_crawlers: Vec<CrawlerFamilyStat>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawlerCategoryStat {
    pub category: &'static str,
    pub hits: u64,
    pub share_pct: f64,
    pub unique_ips: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawlerFamilyStat {
    pub family: &'static str,
    pub category: &'static str,
    pub hits: u64,
    pub unique_ips: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivityHeatmap {
    pub timezone: String,
    pub metric: &'static str,
    pub max_cell: u64,
    pub peak_label: Option<String>,
    /// 7 rows (`0` = Mon .. `6` = Sun) × 24 hours (`0` .. `23`).
    pub grid: [[u64; 24]; 7],
}

#[derive(Debug, Clone, Copy)]
struct UaProfile {
    device: &'static str,
    os: &'static str,
    browser: &'static str,
}

struct HumanEvent<'a> {
    entry: &'a LogEntry,
    effective_vh: Option<&'a str>,
    page_route: Option<String>,
    is_completed_download: bool,
    partial_206_download: Option<(&'a str, u64)>,
}

struct SessionSummary<'a> {
    ip: &'a str,
    ua: &'a str,
    duration_secs: u64,
    pages: Vec<String>,
    page_timestamps: Vec<DateTime<Utc>>,
    downloads: u64,
    entry_referer_domain: Option<String>,
    entry_channel: &'static str,
    entry_campaign: Option<&'a str>,
    first_ts: DateTime<Utc>,
}

struct WindowCoreMetrics {
    visitors: u64,
    sessions: u64,
    pageviews: u64,
    downloads: u64,
    conversion_rate_pct: f64,
}

type Partial206Info<'a> = (&'a str, u64, u64);
type PriorEventTuple<'a> = (
    DateTime<Utc>,
    Option<String>,
    bool,
    Option<Partial206Info<'a>>,
);

pub fn build_analytics_report(
    snap: &Snapshot,
    anchor: DateTime<Utc>,
    normalized_range: &str,
    cutoff: Option<DateTime<Utc>>,
    vhost_filter: Option<&str>,
    top_n: usize,
) -> AnalyticsReport {
    let explicit_vh = vhost_filter.filter(|v| !v.is_empty());
    let multi_vhost_mode = explicit_vh.is_none() && snap.available_vhosts.len() > 1;
    let ctx = &snap.site_context;
    let httpd = snap.httpd.as_ref();
    let max_reasonable_ts = anchor + Duration::hours(24);

    // Pre-index download disk sizes across primary and extra DocumentRoots by `(web_root, web_path)`
    let mut download_sizes_by_root: HashMap<&str, HashMap<&str, u64>> = HashMap::new();
    if let Some(ref wr) = snap.webroot {
        download_sizes_by_root.insert(
            wr.web_root.as_str(),
            wr.downloads
                .iter()
                .map(|d| (d.web_path.as_str(), d.size_bytes))
                .collect(),
        );
    }
    for wr in snap.extra_webroots.values() {
        download_sizes_by_root.insert(
            wr.web_root.as_str(),
            wr.downloads
                .iter()
                .map(|d| (d.web_path.as_str(), d.size_bytes))
                .collect(),
        );
    }

    let prior_window: Option<(DateTime<Utc>, DateTime<Utc>, &'static str)> = match normalized_range
    {
        "24h" => {
            let pe = anchor - Duration::hours(24);
            Some((pe - Duration::hours(24), pe, "vs prior 24h"))
        }
        "7d" => {
            let pe = anchor - Duration::days(7);
            Some((pe - Duration::days(7), pe, "vs prior 7d"))
        }
        "30d" => {
            let pe = anchor - Duration::days(30);
            Some((pe - Duration::days(30), pe, "vs prior 30d"))
        }
        _ => None,
    };

    let mut earliest_global_ts: Option<DateTime<Utc>> =
        snap.earliest_non_sinkhole_timestamp(explicit_vh);
    let mut human_events_by_actor: HashMap<(&str, &str), Vec<HumanEvent<'_>>> = HashMap::new();
    let mut prior_events_by_actor: HashMap<(&str, &str), Vec<PriorEventTuple<'_>>> = HashMap::new();
    let mut historical_actors_before_cutoff: HashSet<(&str, &str)> = HashSet::new();
    let mut human_pageview_timestamps: Vec<DateTime<Utc>> = Vec::new();
    let mut human_session_timestamps: Vec<DateTime<Utc>> = Vec::new();

    // Crawler accumulators (collected across active window & vhost even if `exclude_bots` is on)
    let mut total_bot_hits = 0u64;
    let mut robots_txt_hits = 0u64;
    let mut llms_txt_hits = 0u64;
    let mut crawler_cat_map: HashMap<&'static str, (u64, HashSet<&str>)> = HashMap::new();
    let mut crawler_fam_map: HashMap<(&'static str, &'static str), (u64, u64, HashSet<&str>)> =
        HashMap::new();

    for ((chunk, inferred_vh), disp_slice) in snap
        .chunks
        .iter()
        .zip(snap.chunk_inferred_vhosts.iter())
        .zip(snap.chunk_dispositions.iter())
    {
        if chunk.is_sinkhole {
            continue;
        }
        for (entry, disp) in chunk.entries.iter().zip(disp_slice.iter()) {
            if entry.timestamp > max_reasonable_ts {
                continue;
            }
            let effective_vh = snap.entry_vhost(entry, inferred_vh.as_deref());
            if let Some(target_vh) = explicit_vh
                && effective_vh != Some(target_vh)
            {
                continue;
            }
            if earliest_global_ts.is_none_or(|cur| entry.timestamp < cur) {
                earliest_global_ts = Some(entry.timestamp);
            }

            let is_scanner_noise = matches!(disp, CachedDisposition::ScannerNoise { .. });
            let is_automated = entry.is_bot
                || ctx.scanner_ips.contains(entry.ip.as_ref())
                || ctx.automated_ips.contains(entry.ip.as_ref());
            let entry_wr = snap.webroot_for_vhost(effective_vh);
            let entry_dl_sizes =
                entry_wr.and_then(|wr| download_sizes_by_root.get(wr.web_root.as_str()));

            if let Some(c) = cutoff
                && entry.timestamp < c
            {
                if !is_automated && !is_scanner_noise && (200..400).contains(&entry.status) {
                    let ua_str = entry.user_agent.as_deref().unwrap_or("");
                    historical_actors_before_cutoff.insert((entry.ip.as_ref(), ua_str));

                    if let Some((prev_start, prev_end, _)) = prior_window
                        && entry.timestamp >= prev_start
                        && entry.timestamp < prev_end
                    {
                        let (is_dl, partial_206) = classify_download_event(
                            entry,
                            effective_vh,
                            entry_wr,
                            httpd,
                            entry_dl_sizes,
                        );
                        let route = if is_dl || partial_206.is_some() {
                            None
                        } else {
                            classify_pageview_route(
                                entry,
                                effective_vh,
                                multi_vhost_mode,
                                entry_wr,
                                httpd,
                            )
                        };
                        prior_events_by_actor
                            .entry((entry.ip.as_ref(), ua_str))
                            .or_default()
                            .push((
                                entry.timestamp,
                                route,
                                is_dl,
                                partial_206.map(|(ak, ds)| (ak, ds, entry.bytes)),
                            ));
                    }
                }
                continue;
            }

            if is_automated {
                // Exclude raw malformed fuzzing / exploit probes from legitimate crawler breakdown
                if matches!(entry.method, "(empty)" | "(malformed)" | "(other)")
                    || entry.has_probe_query
                    || (is_scanner_noise && ctx.scanner_ips.contains(entry.ip.as_ref()))
                {
                    continue;
                }
                let path_lower = entry.path.to_ascii_lowercase();
                if path_lower == "/robots.txt" {
                    robots_txt_hits += 1;
                } else if path_lower == "/llms.txt"
                    || path_lower == "/llms-full.txt"
                    || path_lower.starts_with("/llms-")
                {
                    llms_txt_hits += 1;
                }

                let (category, family) =
                    classify_crawler(entry.user_agent.as_deref().unwrap_or(""));
                total_bot_hits += 1;
                let cat_acc = crawler_cat_map
                    .entry(category)
                    .or_insert_with(|| (0, HashSet::new()));
                cat_acc.0 += 1;
                cat_acc.1.insert(entry.ip.as_ref());

                let fam_acc = crawler_fam_map
                    .entry((family, category))
                    .or_insert_with(|| (0, 0, HashSet::new()));
                fam_acc.0 += 1;
                fam_acc.1 += entry.bytes;
                fam_acc.2.insert(entry.ip.as_ref());
                continue;
            }

            // Human clean traffic (`200..400`)
            if is_scanner_noise || !(200..400).contains(&entry.status) {
                continue;
            }

            let (is_completed_download, partial_206_download) =
                classify_download_event(entry, effective_vh, entry_wr, httpd, entry_dl_sizes);
            let page_route = if is_completed_download || partial_206_download.is_some() {
                None
            } else {
                classify_pageview_route(entry, effective_vh, multi_vhost_mode, entry_wr, httpd)
            };

            let ua_str = entry.user_agent.as_deref().unwrap_or("");
            human_events_by_actor
                .entry((entry.ip.as_ref(), ua_str))
                .or_default()
                .push(HumanEvent {
                    entry,
                    effective_vh,
                    page_route,
                    is_completed_download,
                    partial_206_download,
                });
        }
    }

    for (folded, inferred_vh) in snap
        .folded_noise
        .iter()
        .zip(snap.chunk_inferred_vhosts.iter())
    {
        if folded.is_sinkhole || folded.hits.is_empty() {
            continue;
        }
        if let Some(c) = cutoff
            && folded
                .max_ts_secs
                .is_some_and(|max_s| max_s < c.timestamp())
        {
            continue;
        }
        for (hit_idx, hit) in folded.hits.iter().enumerate() {
            if hit.crawler_tag == 0 {
                continue;
            }
            let Some(ts) = DateTime::from_timestamp(hit.ts_secs, 0) else {
                continue;
            };
            if ts > max_reasonable_ts || cutoff.is_some_and(|c| ts < c) {
                continue;
            }
            let effective_vh = if hit.vhost_idx == 0 {
                inferred_vh.as_deref()
            } else {
                folded
                    .vhosts
                    .get((hit.vhost_idx - 1) as usize)
                    .map(|v| v.as_ref())
            };
            if let Some(target_vh) = explicit_vh
                && effective_vh != Some(target_vh)
            {
                continue;
            }
            let ip = folded.ips[hit.ip_idx as usize].as_ref();
            let is_bot_hit = (hit.flags & FOLDED_FLAG_IS_BOT) != 0;
            let is_automated = is_bot_hit || ctx.automated_ips.contains(ip);
            if is_automated
                && !ctx.scanner_ips.contains(ip)
                && let Some((category, family)) = crawler_pair_from_tag(hit.crawler_tag)
            {
                total_bot_hits += 1;
                let cat_acc = crawler_cat_map
                    .entry(category)
                    .or_insert_with(|| (0, HashSet::new()));
                cat_acc.0 += 1;
                cat_acc.1.insert(ip);

                let fam_acc = crawler_fam_map
                    .entry((family, category))
                    .or_insert_with(|| (0, 0, HashSet::new()));
                fam_acc.0 += 1;
                fam_acc.1 += folded.hit_bytes(hit_idx, hit);
                fam_acc.2.insert(ip);
            }
        }
    }

    // Reconstruct 30-minute sessions per (IP, User-Agent)
    let mut sessions: Vec<SessionSummary<'_>> = Vec::new();
    let mut distinct_human_ips: HashSet<&str> = HashSet::new();
    let mut sessions_per_actor: HashMap<(&str, &str), u64> = HashMap::new();

    for ((ip, ua), mut events) in human_events_by_actor {
        events.sort_by_key(|ev| ev.entry.timestamp);

        let mut slice_start = 0;
        for i in 1..=events.len() {
            let split = i == events.len()
                || (events[i].entry.timestamp - events[i - 1].entry.timestamp)
                    > Duration::minutes(SESSION_TIMEOUT_MINS);
            if split {
                let sess_events = &events[slice_start..i];
                if let Some(sess) = summarize_session(ip, ua, sess_events, explicit_vh, ctx, httpd)
                {
                    distinct_human_ips.insert(ip);
                    *sessions_per_actor.entry((ip, ua)).or_insert(0) += 1;
                    human_pageview_timestamps.extend_from_slice(&sess.page_timestamps);
                    human_session_timestamps.push(sess.first_ts);
                    sessions.push(sess);
                }
                slice_start = i;
            }
        }
    }

    let human_visitors = distinct_human_ips.len() as u64;
    let returning_visitors = sessions_per_actor
        .iter()
        .filter(|&(actor, &cnt)| cnt >= 2 || historical_actors_before_cutoff.contains(actor))
        .map(|(&(ip, _), _)| ip)
        .collect::<HashSet<&str>>()
        .len() as u64;
    let human_sessions = sessions.len() as u64;

    let mut engaged_sessions = 0u64;
    let mut human_pageviews = 0u64;
    let mut pageview_sessions = 0u64;
    let mut bounced_sessions = 0u64;
    let mut total_duration_secs = 0u64;
    let mut total_engaged_duration_secs = 0u64;
    let mut converting_sessions = 0u64;
    let mut completed_human_downloads = 0u64;

    #[derive(Default)]
    struct ChannelAccum {
        sessions: u64,
        pageviews: u64,
        pv_sessions: u64,
        bounces: u64,
        conversions: u64,
    }
    #[derive(Default)]
    struct RefAccum {
        channel_counts: HashMap<&'static str, u64>,
        sessions: u64,
        pageviews: u64,
        conversions: u64,
    }
    #[derive(Default)]
    struct CampAccum {
        sessions: u64,
        pageviews: u64,
        conversions: u64,
    }
    #[derive(Default)]
    struct PageAccum<'p> {
        pageviews: u64,
        visitors: HashSet<&'p str>,
        entries: u64,
        entry_bounces: u64,
        exits: u64,
        conversions: u64,
    }
    #[derive(Default)]
    struct CountrySessionAccum<'c> {
        country_name: String,
        visitors: HashSet<&'c str>,
        sessions: u64,
        pageviews: u64,
        conversions: u64,
        downloads: u64,
    }

    let mut channel_map: HashMap<&'static str, ChannelAccum> = HashMap::new();
    let mut ext_ref_map: HashMap<String, RefAccum> = HashMap::new();
    let mut campaign_map: HashMap<&str, CampAccum> = HashMap::new();
    let mut page_map: HashMap<String, PageAccum<'_>> = HashMap::new();
    let mut country_map: HashMap<String, CountrySessionAccum<'_>> = HashMap::new();

    let mut ua_cache: HashMap<&str, UaProfile> = HashMap::new();
    let mut device_counts: HashMap<&'static str, u64> = HashMap::new();
    let mut os_counts: HashMap<&'static str, u64> = HashMap::new();
    let mut browser_counts: HashMap<&'static str, u64> = HashMap::new();

    for sess in &sessions {
        let pv_count = sess.pages.len() as u64;
        let has_conversion = sess.downloads > 0;
        let is_bounce = pv_count == 1 && !has_conversion;
        let is_engaged =
            pv_count >= 2 || has_conversion || sess.duration_secs >= ENGAGED_MIN_SECS as u64;

        human_pageviews += pv_count;
        completed_human_downloads += sess.downloads;
        total_duration_secs += sess.duration_secs;

        if pv_count > 0 {
            pageview_sessions += 1;
            if is_bounce {
                bounced_sessions += 1;
            }
        }
        if is_engaged {
            engaged_sessions += 1;
            total_engaged_duration_secs += sess.duration_secs;
        }
        if has_conversion {
            converting_sessions += 1;
        }

        // Channel attribution
        let ch = channel_map.entry(sess.entry_channel).or_default();
        ch.sessions += 1;
        ch.pageviews += pv_count;
        if pv_count > 0 {
            ch.pv_sessions += 1;
            if is_bounce {
                ch.bounces += 1;
            }
        }
        if has_conversion {
            ch.conversions += 1;
        }

        // External referrer domain
        if let Some(ref dom) = sess.entry_referer_domain {
            let r = ext_ref_map.entry(dom.clone()).or_default();
            *r.channel_counts.entry(sess.entry_channel).or_insert(0) += 1;
            r.sessions += 1;
            r.pageviews += pv_count;
            if has_conversion {
                r.conversions += 1;
            }
        }

        // Zero-cookie campaign tags
        if let Some(camp) = sess.entry_campaign {
            let c = campaign_map.entry(camp).or_default();
            c.sessions += 1;
            c.pageviews += pv_count;
            if has_conversion {
                c.conversions += 1;
            }
        }

        // Per-page metrics (pageviews, unique visitors, entry/exit, bounce, conversion assist)
        let mut distinct_session_pages: HashSet<&str> = HashSet::new();
        for p in &sess.pages {
            if let Some(pa) = page_map.get_mut(p.as_str()) {
                pa.pageviews += 1;
                pa.visitors.insert(sess.ip);
            } else {
                let mut pa = PageAccum {
                    pageviews: 1,
                    ..PageAccum::default()
                };
                pa.visitors.insert(sess.ip);
                page_map.insert(p.clone(), pa);
            }
            distinct_session_pages.insert(p.as_str());
        }
        if let Some(first_page) = sess.pages.first()
            && let Some(pa) = page_map.get_mut(first_page)
        {
            pa.entries += 1;
            if is_bounce {
                pa.entry_bounces += 1;
            }
        }
        if let Some(last_page) = sess.pages.last()
            && let Some(pa) = page_map.get_mut(last_page)
        {
            pa.exits += 1;
        }
        if has_conversion {
            for p in distinct_session_pages {
                if let Some(pa) = page_map.get_mut(p) {
                    pa.conversions += 1;
                }
            }
        }

        // Audience tech weighted by human sessions
        let profile = *ua_cache
            .entry(sess.ua)
            .or_insert_with(|| classify_ua(sess.ua));
        *device_counts.entry(profile.device).or_insert(0) += 1;
        *os_counts.entry(profile.os).or_insert(0) += 1;
        *browser_counts.entry(profile.browser).or_insert(0) += 1;

        // Visitor geography weighted by human sessions & distinct visitor IPs
        if let Some(geo) = snap.lookup_ip_geo(sess.ip)
            && let Some(ref cc) = geo.country_code
        {
            let cname = geo.country_name.as_deref().unwrap_or(cc.as_str());
            let vc = country_map
                .entry(cc.clone())
                .or_insert_with(|| CountrySessionAccum {
                    country_name: cname.to_string(),
                    ..CountrySessionAccum::default()
                });
            vc.visitors.insert(sess.ip);
            vc.sessions += 1;
            vc.pageviews += pv_count;
            if has_conversion {
                vc.conversions += 1;
            }
            vc.downloads += sess.downloads;
        }
    }

    let pages_per_session = if pageview_sessions > 0 {
        round1(human_pageviews as f64 / pageview_sessions as f64)
    } else {
        0.0
    };
    let bounce_rate_pct = if pageview_sessions > 0 {
        round1((bounced_sessions as f64 / pageview_sessions as f64) * 100.0)
    } else {
        0.0
    };
    let avg_session_duration_secs = total_duration_secs.checked_div(human_sessions).unwrap_or(0);
    let avg_engaged_duration_secs = total_engaged_duration_secs
        .checked_div(engaged_sessions)
        .unwrap_or(0);
    let conversion_rate_pct = if human_sessions > 0 {
        round1((converting_sessions as f64 / human_sessions as f64) * 100.0)
    } else {
        0.0
    };

    let mut channels: Vec<ChannelStat> = channel_map
        .into_iter()
        .map(|(channel, acc)| ChannelStat {
            channel,
            sessions: acc.sessions,
            share_pct: pct_of(acc.sessions, human_sessions),
            pageviews: acc.pageviews,
            bounce_rate_pct: if acc.pv_sessions > 0 {
                round1((acc.bounces as f64 / acc.pv_sessions as f64) * 100.0)
            } else {
                0.0
            },
            conversions: acc.conversions,
        })
        .collect();
    channels.sort_by(|a, b| {
        b.sessions
            .cmp(&a.sessions)
            .then_with(|| a.channel.cmp(b.channel))
    });

    let mut external_referers: Vec<ExternalRefererStat> = ext_ref_map
        .into_iter()
        .map(|(domain, acc)| {
            let channel = acc
                .channel_counts
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(ch, _)| ch)
                .unwrap_or("External Referral");
            ExternalRefererStat {
                domain,
                channel,
                sessions: acc.sessions,
                pageviews: acc.pageviews,
                conversions: acc.conversions,
            }
        })
        .collect();
    external_referers.sort_by(|a, b| {
        b.sessions
            .cmp(&a.sessions)
            .then_with(|| b.conversions.cmp(&a.conversions))
            .then_with(|| a.domain.cmp(&b.domain))
    });
    external_referers.truncate(top_n);

    let mut campaigns: Vec<CampaignStat> = campaign_map
        .into_iter()
        .map(|(camp, acc)| CampaignStat {
            campaign: camp.to_string(),
            sessions: acc.sessions,
            pageviews: acc.pageviews,
            conversions: acc.conversions,
        })
        .collect();
    campaigns.sort_by(|a, b| {
        b.sessions
            .cmp(&a.sessions)
            .then_with(|| b.conversions.cmp(&a.conversions))
            .then_with(|| a.campaign.cmp(&b.campaign))
    });
    campaigns.truncate(top_n);

    let mut top_pages: Vec<PageAnalyticsStat> = page_map
        .into_iter()
        .map(|(page, acc)| PageAnalyticsStat {
            page,
            pageviews: acc.pageviews,
            unique_visitors: acc.visitors.len() as u64,
            entries: acc.entries,
            exits: acc.exits,
            bounce_rate_pct: if acc.entries > 0 {
                round1((acc.entry_bounces as f64 / acc.entries as f64) * 100.0)
            } else {
                0.0
            },
            conversions: acc.conversions,
        })
        .collect();
    top_pages.sort_by(|a, b| {
        b.pageviews
            .cmp(&a.pageviews)
            .then_with(|| b.entries.cmp(&a.entries))
            .then_with(|| a.page.cmp(&b.page))
    });
    top_pages.truncate(top_n);

    let mut visitor_countries: Vec<VisitorCountryStat> = country_map
        .into_iter()
        .map(|(country_code, acc)| VisitorCountryStat {
            country_code,
            country_name: acc.country_name,
            visitors: acc.visitors.len() as u64,
            sessions: acc.sessions,
            share_pct: pct_of(acc.sessions, human_sessions),
            pageviews: acc.pageviews,
            conversions: acc.conversions,
            downloads: acc.downloads,
        })
        .collect();
    visitor_countries.sort_by(|a, b| {
        b.sessions
            .cmp(&a.sessions)
            .then_with(|| b.visitors.cmp(&a.visitors))
            .then_with(|| a.country_code.cmp(&b.country_code))
    });
    visitor_countries.truncate(top_n);

    let devices = finalize_tech_vec(device_counts, human_sessions);
    let operating_systems = finalize_tech_vec(os_counts, human_sessions);
    let browsers = finalize_tech_vec(browser_counts, human_sessions);

    // Finalize crawler intelligence
    let mut crawler_categories: Vec<CrawlerCategoryStat> = crawler_cat_map
        .into_iter()
        .map(|(category, (hits, ips))| CrawlerCategoryStat {
            category,
            hits,
            share_pct: pct_of(hits, total_bot_hits),
            unique_ips: ips.len() as u64,
        })
        .collect();
    crawler_categories.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.category.cmp(b.category)));

    let mut top_crawlers: Vec<CrawlerFamilyStat> = crawler_fam_map
        .into_iter()
        .map(
            |((family, category), (hits, bytes, ips))| CrawlerFamilyStat {
                family,
                category,
                hits,
                unique_ips: ips.len() as u64,
                bytes,
            },
        )
        .collect();
    top_crawlers.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.family.cmp(b.family)));
    top_crawlers.truncate(top_n.min(12));

    let crawlers = CrawlerSummary {
        total_bot_hits,
        robots_txt_hits,
        llms_txt_hits,
        categories: crawler_categories,
        top_crawlers,
    };

    // 7x24 heatmap in local server time
    let heatmap = if !human_pageview_timestamps.is_empty() {
        build_heatmap(&human_pageview_timestamps, "pageviews")
    } else {
        build_heatmap(&human_session_timestamps, "sessions")
    };

    // Period-over-period comparison (`24h`, `7d`, `30d`) from single-pass prior events
    let period_comparison = finalize_period_comparison(
        prior_window,
        earliest_global_ts,
        prior_events_by_actor,
        WindowCoreMetrics {
            visitors: human_visitors,
            sessions: human_sessions,
            pageviews: human_pageviews,
            downloads: completed_human_downloads,
            conversion_rate_pct,
        },
    );

    AnalyticsReport {
        human_visitors,
        returning_visitors,
        human_sessions,
        engaged_sessions,
        human_pageviews,
        pages_per_session,
        bounce_rate_pct,
        avg_session_duration_secs,
        avg_engaged_duration_secs,
        converting_sessions,
        completed_human_downloads,
        conversion_rate_pct,
        period_comparison,
        channels,
        external_referers,
        campaigns,
        top_pages,
        visitor_countries,
        devices,
        operating_systems,
        browsers,
        crawlers,
        heatmap,
    }
}

fn summarize_session<'a>(
    ip: &'a str,
    ua: &'a str,
    events: &[HumanEvent<'a>],
    explicit_vh: Option<&str>,
    ctx: &SiteContext,
    httpd: Option<&HttpdConfig>,
) -> Option<SessionSummary<'a>> {
    if events.is_empty() {
        return None;
    }

    let mut pages: Vec<String> = Vec::new();
    let mut page_timestamps: Vec<DateTime<Utc>> = Vec::new();
    let mut last_page_ts: Option<DateTime<Utc>> = None;
    let mut downloads = 0u64;
    let mut partial_206_by_asset: HashMap<&'a str, (u64, u64)> = HashMap::new();
    let mut external_ref: Option<(String, &'static str)> = None;
    let mut sister_ref: Option<String> = None;
    let mut entry_campaign: Option<&'a str> = None;
    let mut saw_own_page = false;

    for ev in events {
        if entry_campaign.is_none()
            && let Some(ref camp) = ev.entry.campaign
        {
            entry_campaign = Some(camp.as_ref());
        }

        // Capture landing referrer prior to internal page-to-page navigation
        if external_ref.is_none()
            && !saw_own_page
            && let Some(ref raw_ref) = ev.entry.referer
            && let Some((raw_host, _)) = parse_http_url(raw_ref)
        {
            let ref_host = normalize_host(raw_host);
            if !ref_host.is_empty() {
                let known_dest_vh = ev.effective_vh.or(explicit_vh);
                let is_own_site_host = ctx.site_hosts.contains(&ref_host)
                    || httpd.is_some_and(|h| h.matches_site_host(&ref_host));

                // When `known_dest_vh` is `None` (standard untagged `access_log` without `%v`),
                // a referrer matching `site_hosts` is same-site internal navigation, NOT a `"Sister Site"`.
                let same_as_target_vh = match known_dest_vh {
                    Some(vh) => hosts_same_root(&ref_host, &normalize_host(vh)),
                    None => is_own_site_host,
                };

                if !same_as_target_vh {
                    if is_own_site_host {
                        if sister_ref.is_none() {
                            sister_ref = Some(strip_www(&ref_host).to_string());
                        }
                    } else {
                        let clean_dom = strip_www(&ref_host).to_string();
                        let ch = classify_referer_channel(&clean_dom, entry_campaign);
                        external_ref = Some((clean_dom, ch));
                    }
                }
            }
        }

        if let Some(ref route) = ev.page_route {
            saw_own_page = true;
            // Collapse sub-2-second duplicate reloads of the exact same page within a burst
            let is_instant_dup = pages.last().is_some_and(|prev| prev == route)
                && last_page_ts
                    .is_some_and(|prev_ts| (ev.entry.timestamp - prev_ts).num_seconds() < 2);
            if !is_instant_dup {
                pages.push(route.clone());
                page_timestamps.push(ev.entry.timestamp);
                last_page_ts = Some(ev.entry.timestamp);
            }
        }
        if ev.is_completed_download {
            downloads += 1;
        } else if let Some((asset_key, disk_size)) = ev.partial_206_download {
            let entry_acc = partial_206_by_asset
                .entry(asset_key)
                .or_insert((0, disk_size));
            entry_acc.0 = entry_acc.0.saturating_add(ev.entry.bytes);
        }
    }

    for (_, (bytes_sum, disk_size)) in partial_206_by_asset {
        let min_full = disk_size.saturating_mul(95) / 100;
        if disk_size > 0 && bytes_sum >= min_full {
            downloads += (bytes_sum / disk_size.max(1)).clamp(1, 4);
        }
    }

    // Only count sessions that actually viewed a page or completed a download
    // (ignores isolated favicon/subresource revalidations with no parent pageview).
    if pages.is_empty() && downloads == 0 {
        return None;
    }

    let first_ts = events.first().unwrap().entry.timestamp;
    let last_ts = events.last().unwrap().entry.timestamp;
    let duration_secs = (last_ts - first_ts).num_seconds().max(0) as u64;

    let (entry_referer_domain, entry_channel) = if let Some((dom, ch)) = external_ref {
        (Some(dom), ch)
    } else if let Some(sis_dom) = sister_ref {
        (Some(sis_dom), "Sister Site")
    } else if let Some(camp) = entry_campaign {
        (None, classify_campaign_only_channel(camp))
    } else {
        (None, "Direct")
    };

    Some(SessionSummary {
        ip,
        ua,
        duration_secs,
        pages,
        page_timestamps,
        downloads,
        entry_referer_domain,
        entry_channel,
        entry_campaign,
        first_ts,
    })
}

fn finalize_period_comparison<'a>(
    prior_window: Option<(DateTime<Utc>, DateTime<Utc>, &'static str)>,
    earliest_global_ts: Option<DateTime<Utc>>,
    actor_events: HashMap<(&str, &str), Vec<PriorEventTuple<'a>>>,
    current: WindowCoreMetrics,
) -> Option<PeriodComparison> {
    let (prev_start, prev_end, window_label) = prior_window?;
    let earliest = earliest_global_ts?;
    if earliest >= prev_end {
        return None;
    }
    let partial_prior_window = earliest > prev_start;

    let mut prev_ips: HashSet<&str> = HashSet::new();
    let mut prev_sessions = 0u64;
    let mut prev_converting_sessions = 0u64;
    let mut prev_pageviews = 0u64;
    let mut prev_downloads = 0u64;

    for ((ip, _), mut evs) in actor_events {
        evs.sort_by_key(|e| e.0);
        let mut slice_start = 0;
        for i in 1..=evs.len() {
            let split = i == evs.len()
                || (evs[i].0 - evs[i - 1].0) > Duration::minutes(SESSION_TIMEOUT_MINS);
            if split {
                let mut sess_pv = 0u64;
                let mut sess_dl = 0u64;
                let mut partial_206: HashMap<&'a str, (u64, u64)> = HashMap::new();
                let mut last_route: Option<(&str, DateTime<Utc>)> = None;
                for (ts, route, is_dl, p206) in &evs[slice_start..i] {
                    if let Some(r) = route {
                        let dup = last_route.is_some_and(|(prev_r, prev_ts)| {
                            prev_r == r.as_str() && (*ts - prev_ts).num_seconds() < 2
                        });
                        if !dup {
                            sess_pv += 1;
                            last_route = Some((r.as_str(), *ts));
                        }
                    }
                    if *is_dl {
                        sess_dl += 1;
                    } else if let Some((asset_key, disk_size, chunk_bytes)) = *p206 {
                        let entry_acc = partial_206.entry(asset_key).or_insert((0, disk_size));
                        entry_acc.0 = entry_acc.0.saturating_add(chunk_bytes);
                    }
                }
                for (_, (bytes_sum, disk_size)) in partial_206 {
                    let min_full = disk_size.saturating_mul(95) / 100;
                    if disk_size > 0 && bytes_sum >= min_full {
                        sess_dl += (bytes_sum / disk_size.max(1)).clamp(1, 4);
                    }
                }
                if sess_pv > 0 || sess_dl > 0 {
                    prev_ips.insert(ip);
                    prev_sessions += 1;
                    prev_pageviews += sess_pv;
                    prev_downloads += sess_dl;
                    if sess_dl > 0 {
                        prev_converting_sessions += 1;
                    }
                }
                slice_start = i;
            }
        }
    }

    let prev_visitors = prev_ips.len() as u64;
    let prev_conversion_rate_pct = if prev_sessions > 0 {
        round1((prev_converting_sessions as f64 / prev_sessions as f64) * 100.0)
    } else {
        0.0
    };
    let conversion_rate_delta_pct = if prev_conversion_rate_pct == 0.0 {
        if current.conversion_rate_pct == 0.0 {
            Some(0.0)
        } else {
            None
        }
    } else {
        Some(round1(
            ((current.conversion_rate_pct - prev_conversion_rate_pct) / prev_conversion_rate_pct)
                * 100.0,
        ))
    };

    Some(PeriodComparison {
        window_label,
        partial_prior_window,
        prev_visitors,
        visitors_delta_pct: delta_pct(current.visitors, prev_visitors),
        prev_sessions,
        sessions_delta_pct: delta_pct(current.sessions, prev_sessions),
        prev_pageviews,
        pageviews_delta_pct: delta_pct(current.pageviews, prev_pageviews),
        prev_downloads,
        downloads_delta_pct: delta_pct(current.downloads, prev_downloads),
        prev_conversion_rate_pct,
        conversion_rate_delta_pct,
    })
}

fn classify_download_event<'a>(
    entry: &LogEntry,
    effective_vh: Option<&str>,
    webroot: Option<&'a WebRootAudit>,
    httpd: Option<&HttpdConfig>,
    download_sizes: Option<&HashMap<&str, u64>>,
) -> (bool, Option<(&'a str, u64)>) {
    if !entry.method.eq_ignore_ascii_case("GET") || !matches!(entry.status, 200 | 206) {
        return (false, None);
    }

    if let Some(wr) = webroot {
        if let Some(asset_path) = resolve_request_disk_asset(&entry.path, effective_vh, wr, httpd)
            && let Some(dl_map) = download_sizes
            && let Some(&disk_size) = dl_map.get(asset_path)
        {
            if entry.status == 206 {
                return if disk_size > 0 {
                    (false, Some((asset_path, disk_size)))
                } else {
                    (false, None)
                };
            }
            let min_full = if disk_size > 0 {
                disk_size.saturating_mul(95) / 100
            } else {
                0
            };
            return (disk_size == 0 || entry.bytes >= min_full, None);
        }
        return (false, None);
    }

    if entry.status == 200 {
        let lower = entry.path.to_ascii_lowercase();
        return (entry.bytes >= 1024 && has_archive_extension(&lower), None);
    }
    (false, None)
}

fn canonicalize_page_path(raw_path: &str) -> &str {
    if raw_path.eq_ignore_ascii_case("/index.html") || raw_path.eq_ignore_ascii_case("/index.htm") {
        return "/";
    }
    let len = raw_path.len();
    if len > 11 && raw_path[len - 11..].eq_ignore_ascii_case("/index.html") {
        return &raw_path[..len - 10];
    }
    if len > 10 && raw_path[len - 10..].eq_ignore_ascii_case("/index.htm") {
        return &raw_path[..len - 9];
    }
    raw_path
}

fn classify_pageview_route(
    entry: &LogEntry,
    effective_vh: Option<&str>,
    multi_vhost_mode: bool,
    webroot: Option<&WebRootAudit>,
    httpd: Option<&HttpdConfig>,
) -> Option<String> {
    if !entry.method.eq_ignore_ascii_case("GET") || !matches!(entry.status, 200 | 304) {
        return None;
    }

    let path = entry.path.as_ref();
    if !path.starts_with('/') {
        return None;
    }
    let lower = path.to_ascii_lowercase();
    if is_non_page_discovery_path(&lower) {
        return None;
    }

    let is_html_page = if let Some(wr) = webroot {
        if let Some(asset_key) = resolve_request_disk_asset(path, effective_vh, wr, httpd)
            && let Some(asset) = wr.assets.get(asset_key)
        {
            asset.is_html
        } else {
            path == "/"
                || path.ends_with('/')
                || std::path::Path::new(path).extension().is_some_and(|e| {
                    e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm")
                })
        }
    } else {
        !has_static_asset_or_archive_extension(&lower)
    };

    if !is_html_page {
        return None;
    }

    let mut canon_path = canonicalize_page_path(path).to_string();
    // Normalize `/docs` -> `/docs/` when `/docs` resolves to a DirectoryIndex on disk
    if !canon_path.ends_with('/')
        && let Some(wr) = webroot
        && !wr.assets.contains_key(canon_path.as_str())
        && wr.dir_index_map.contains_key(canon_path.as_str())
    {
        canon_path.push('/');
    }

    if multi_vhost_mode && let Some(vh) = effective_vh {
        let norm = normalize_host(vh);
        let host = strip_www(&norm);
        if !host.is_empty() {
            return Some(format!("{}{}", host, canon_path));
        }
    }
    Some(canon_path)
}

fn is_non_page_discovery_path(lower: &str) -> bool {
    let ext = std::path::Path::new(lower).extension();
    lower == "/robots.txt"
        || lower == "/ads.txt"
        || lower == "/app-ads.txt"
        || lower == "/security.txt"
        || lower == "/manifest.json"
        || lower == "/site.webmanifest"
        || lower == "/browserconfig.xml"
        || lower == "/humans.txt"
        || lower.starts_with("/.well-known/")
        || (lower.starts_with("/sitemap") && ext.is_some_and(|e| e.eq_ignore_ascii_case("xml")))
        || (lower.starts_with("/llms") && ext.is_some_and(|e| e.eq_ignore_ascii_case("txt")))
        || lower.ends_with("sha256sums.txt")
}

fn has_archive_extension(lower: &str) -> bool {
    [
        ".tar.gz",
        ".tgz",
        ".tar.xz",
        ".tar.zst",
        ".tar.bz2",
        ".zip",
        ".7z",
        ".dmg",
        ".pkg",
        ".msi",
        ".exe",
        ".deb",
        ".rpm",
        ".appimage",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn has_static_asset_or_archive_extension(lower: &str) -> bool {
    if has_archive_extension(lower) {
        return true;
    }
    [
        ".css", ".js", ".mjs", ".cjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif",
        ".svg", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".json", ".xml", ".txt",
        ".pdf", ".mp4", ".webm", ".mp3", ".ogg", ".wav", ".wasm",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn strip_www(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

fn hosts_same_root(a: &str, b: &str) -> bool {
    strip_www(a).eq_ignore_ascii_case(strip_www(b))
}

fn domain_matches(host: &str, candidates: &[&str]) -> bool {
    candidates.iter().any(|cand| {
        host == *cand
            || (host.len() > cand.len()
                && host.ends_with(cand)
                && host.as_bytes()[host.len() - cand.len() - 1] == b'.')
    })
}

fn is_paid_or_email_campaign(campaign: &str) -> bool {
    let lower = campaign.to_ascii_lowercase();
    lower.contains("email")
        || lower.contains("newsletter")
        || lower.contains("/ cpc")
        || lower.contains("/ ppc")
        || lower.contains("/ paid")
        || lower.contains("/ display")
        || lower.contains("/ ads")
        || lower.starts_with("cpc")
        || lower.starts_with("ppc")
}

fn is_google_search_host(domain: &str) -> bool {
    let host = strip_www(domain);
    // Reject non-search Google subdomains (`mail.google.com`, `docs.google.com`, `drive.google.com`, etc.)
    let Some(rest) = host
        .strip_prefix("google.")
        .or_else(|| host.strip_prefix("search.google."))
    else {
        return false;
    };
    if matches!(rest, "com" | "cat") {
        return true;
    }
    // 2-letter ccTLDs (`google.de`, `google.fr`, `google.ca`, `google.jp`, ...)
    if rest.len() == 2 && rest.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    // Second-level ccTLDs (`google.co.uk`, `google.co.jp`, `google.com.au`, `google.com.br`, ...)
    if let Some(cc) = rest
        .strip_prefix("co.")
        .or_else(|| rest.strip_prefix("com."))
    {
        return cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_lowercase());
    }
    false
}

fn is_yahoo_search_host(domain: &str) -> bool {
    let host = strip_www(domain);
    host == "yahoo.com" || domain_matches(host, &["search.yahoo.com"])
}

fn classify_referer_channel(domain: &str, campaign: Option<&str>) -> &'static str {
    if let Some(camp) = campaign
        && is_paid_or_email_campaign(camp)
    {
        return "Campaign / Tagged";
    }

    // Check AI Assistants BEFORE search engines so `gemini.google.com` is never swallowed by Google search!
    if domain_matches(
        domain,
        &[
            "chatgpt.com",
            "openai.com",
            "perplexity.ai",
            "claude.ai",
            "anthropic.com",
            "gemini.google.com",
            "copilot.microsoft.com",
            "you.com",
            "phind.com",
            "mistral.ai",
            "grok.com",
            "poe.com",
        ],
    ) {
        return "AI Assistants";
    }

    // Exclude webmail, news, finance & workspace subdomains from Organic Search
    if !domain.starts_with("mail.")
        && (is_google_search_host(domain)
            || is_yahoo_search_host(domain)
            || domain_matches(
                domain,
                &[
                    "bing.com",
                    "duckduckgo.com",
                    "search.brave.com",
                    "kagi.com",
                    "ecosia.org",
                    "yandex.com",
                    "yandex.ru",
                    "baidu.com",
                    "startpage.com",
                    "qwant.com",
                    "seznam.cz",
                ],
            ))
    {
        return "Organic Search";
    }

    if domain_matches(
        domain,
        &[
            "github.com",
            "gitlab.com",
            "codeberg.org",
            "bitbucket.org",
            "news.ycombinator.com",
            "lobste.rs",
            "stackoverflow.com",
            "stackexchange.com",
            "serverfault.com",
            "superuser.com",
            "askubuntu.com",
            "slashdot.org",
            "dev.to",
            "hashnode.com",
            "crates.io",
            "docs.rs",
            "lib.rs",
            "pypi.org",
            "npmjs.com",
            "producthunt.com",
            "alternativeto.net",
            "sourceforge.net",
        ],
    ) {
        return "Developer & Tech";
    }

    if domain_matches(
        domain,
        &[
            "reddit.com",
            "redd.it",
            "t.co",
            "x.com",
            "twitter.com",
            "linkedin.com",
            "lnkd.in",
            "bsky.app",
            "facebook.com",
            "fb.com",
            "instagram.com",
            "threads.net",
            "youtube.com",
            "youtu.be",
            "tiktok.com",
            "pinterest.com",
            "discord.com",
            "t.me",
            "mastodon.social",
            "fosstodon.org",
            "infosec.exchange",
            "hachyderm.io",
        ],
    ) {
        return "Social";
    }

    "External Referral"
}

fn classify_campaign_only_channel(campaign: &str) -> &'static str {
    if is_paid_or_email_campaign(campaign) {
        return "Campaign / Tagged";
    }
    let lower = campaign.to_ascii_lowercase();
    if lower.contains("chatgpt")
        || lower.contains("perplexity")
        || lower.contains("claude")
        || lower.contains("gemini")
    {
        "AI Assistants"
    } else if lower.contains("google") || lower.contains("bing") || lower.contains("organic") {
        "Organic Search"
    } else if lower.contains("github") || lower.contains("hackernews") || lower.starts_with("hn") {
        "Developer & Tech"
    } else if lower.contains("reddit")
        || lower.contains("twitter")
        || lower.contains("linkedin")
        || lower.contains("social")
    {
        "Social"
    } else {
        "Campaign / Tagged"
    }
}

fn classify_ua(ua: &str) -> UaProfile {
    if ua.is_empty() {
        return UaProfile {
            device: "Other",
            os: "Other",
            browser: "Other",
        };
    }
    let lower = ua.to_ascii_lowercase();

    let is_cli = [
        "curl/",
        "wget/",
        "winget",
        "homebrew",
        "libcurl",
        "python-",
        "go-http-client",
        "powershell",
        "rust-reqwest",
    ]
    .iter()
    .any(|m| lower.contains(m));

    let os = if lower.contains("iphone") || lower.contains("ipad") || lower.contains("ipod") {
        "iOS"
    } else if lower.contains("android") {
        "Android"
    } else if lower.contains("cros ") || lower.contains("; cros") || lower.contains("(cros") {
        // Require word boundary so `Microsoft Office` / `Microsoft Outlook` never match `mi-cros-oft`!
        "ChromeOS"
    } else if lower.contains("windows")
        || lower.contains("win64")
        || lower.contains("win32")
        || lower.contains("microsoft office")
        || lower.contains("ms-office")
    {
        "Windows"
    } else if lower.contains("macintosh") || lower.contains("mac os x") {
        "macOS"
    } else if lower.contains("freebsd") || lower.contains("openbsd") || lower.contains("netbsd") {
        "BSD"
    } else if lower.contains("linux") || lower.contains("ubuntu") || lower.contains("fedora") {
        "Linux"
    } else {
        "Other"
    };

    let device = if is_cli {
        "CLI / App"
    } else if lower.contains("ipad")
        || lower.contains("tablet")
        || (lower.contains("android") && !lower.contains("mobile"))
    {
        "Tablet"
    } else if lower.contains("mobi")
        || lower.contains("iphone")
        || lower.contains("ipod")
        || lower.contains("android")
    {
        "Mobile"
    } else {
        "Desktop"
    };

    let browser = if is_cli {
        "CLI"
    } else if lower.contains("edg/") || lower.contains("edgios/") || lower.contains("edga/") {
        "Edge"
    } else if lower.contains("opr/") || lower.contains("opera") {
        "Opera"
    } else if lower.contains("brave") {
        "Brave"
    } else if lower.contains("vivaldi") {
        "Vivaldi"
    } else if lower.contains("samsungbrowser/") {
        "Samsung Internet"
    } else if lower.contains("firefox/") || lower.contains("fxios/") {
        "Firefox"
    } else if lower.contains("crios/")
        || (lower.contains("chrome/") && !lower.contains("chromium/"))
    {
        "Chrome"
    } else if lower.contains("chromium/") {
        "Chromium"
    } else if lower.contains("safari/")
        && (lower.contains("version/") || os == "iOS" || os == "macOS")
    {
        "Safari"
    } else {
        "Other"
    };

    UaProfile {
        device,
        os,
        browser,
    }
}

const CRAWLER_RULES: &[(&str, &str, &str)] = &[
    // 1. AI & LLM Crawlers
    ("oai-searchbot", "AI & LLM Crawlers", "OAI-SearchBot"),
    ("chatgpt-user", "AI & LLM Crawlers", "ChatGPT-User"),
    ("gptbot", "AI & LLM Crawlers", "GPTBot"),
    ("claudebot", "AI & LLM Crawlers", "ClaudeBot"),
    ("claude-web", "AI & LLM Crawlers", "Claude-Web"),
    ("anthropic-ai", "AI & LLM Crawlers", "Anthropic-AI"),
    ("perplexitybot", "AI & LLM Crawlers", "PerplexityBot"),
    ("perplexity-user", "AI & LLM Crawlers", "Perplexity"),
    ("google-extended", "AI & LLM Crawlers", "Google-Extended"),
    (
        "applebot-extended",
        "AI & LLM Crawlers",
        "Applebot-Extended",
    ),
    (
        "meta-externalagent",
        "AI & LLM Crawlers",
        "Meta-ExternalAgent",
    ),
    ("bytespider", "AI & LLM Crawlers", "Bytespider"),
    ("ccbot", "AI & LLM Crawlers", "CommonCrawl (CCBot)"),
    ("amazonbot", "AI & LLM Crawlers", "Amazonbot"),
    ("cohere-ai", "AI & LLM Crawlers", "Cohere-AI"),
    ("diffbot", "AI & LLM Crawlers", "Diffbot"),
    ("youbot", "AI & LLM Crawlers", "YouBot"),
    ("duckassistbot", "AI & LLM Crawlers", "DuckAssistBot"),
    // 2. Search Engine Indexers
    ("googlebot", "Search Engines", "Googlebot"),
    ("googleother", "Search Engines", "GoogleOther"),
    ("adsbot-google", "Search Engines", "AdsBot-Google"),
    ("bingbot", "Search Engines", "Bingbot"),
    ("adidxbot", "Search Engines", "Bing Ads"),
    ("applebot", "Search Engines", "Applebot"),
    ("duckduckbot", "Search Engines", "DuckDuckBot"),
    ("yandex", "Search Engines", "YandexBot"),
    ("baiduspider", "Search Engines", "Baiduspider"),
    ("slurp", "Search Engines", "Yahoo! Slurp"),
    ("qwantify", "Search Engines", "Qwantbot"),
    ("seznambot", "Search Engines", "SeznamBot"),
    ("sogou", "Search Engines", "Sogou"),
    ("mojeekbot", "Search Engines", "MojeekBot"),
    // 3. Social & Link Preview Unfurlers
    ("twitterbot", "Social & Previews", "Twitterbot / X"),
    ("slackbot", "Social & Previews", "Slackbot"),
    ("discordbot", "Social & Previews", "Discordbot"),
    ("telegrambot", "Social & Previews", "TelegramBot"),
    ("whatsapp", "Social & Previews", "WhatsApp"),
    ("linkedinbot", "Social & Previews", "LinkedInBot"),
    (
        "facebookexternalhit",
        "Social & Previews",
        "Facebook Preview",
    ),
    ("facebookcatalog", "Social & Previews", "Facebook"),
    ("mastodon", "Social & Previews", "Mastodon"),
    ("bluesky", "Social & Previews", "Bluesky"),
    ("redditbot", "Social & Previews", "Redditbot"),
    ("pinterest", "Social & Previews", "Pinterestbot"),
    // 4. SEO Suites & Web Archives
    ("ia_archiver", "SEO & Archives", "Internet Archive"),
    ("archive.org_bot", "SEO & Archives", "Internet Archive"),
    ("ahrefsbot", "SEO & Archives", "AhrefsBot"),
    ("semrushbot", "SEO & Archives", "SemrushBot"),
    ("mj12bot", "SEO & Archives", "Majestic (MJ12bot)"),
    ("dotbot", "SEO & Archives", "Moz DotBot"),
    ("petalbot", "SEO & Archives", "PetalBot"),
    ("dataforseobot", "SEO & Archives", "DataForSeoBot"),
    ("blexbot", "SEO & Archives", "BLEXBot"),
    ("serpstatbot", "SEO & Archives", "SerpstatBot"),
    // 5. Monitoring & CLI HTTP Clients
    ("uptimerobot", "Monitoring & CLI", "UptimeRobot"),
    ("pingdom", "Monitoring & CLI", "Pingdom"),
    ("statuscake", "Monitoring & CLI", "StatusCake"),
    ("better uptime", "Monitoring & CLI", "Better Uptime"),
    ("prometheus", "Monitoring & CLI", "Prometheus"),
    ("curl/", "Monitoring & CLI", "curl"),
    ("wget/", "Monitoring & CLI", "Wget"),
    ("python-requests", "Monitoring & CLI", "python-requests"),
    ("python-httpx", "Monitoring & CLI", "python-httpx"),
    ("aiohttp", "Monitoring & CLI", "Python aiohttp"),
    ("go-http-client", "Monitoring & CLI", "Go-http-client"),
    ("axios/", "Monitoring & CLI", "axios"),
    ("node-fetch", "Monitoring & CLI", "node-fetch"),
    ("undici", "Monitoring & CLI", "Node undici"),
    ("okhttp", "Monitoring & CLI", "OkHttp"),
    ("java/", "Monitoring & CLI", "Java HTTP"),
];

const CRAWLER_TAG_EMPTY: u8 = (CRAWLER_RULES.len() + 1) as u8;
const CRAWLER_TAG_OTHER: u8 = (CRAWLER_RULES.len() + 2) as u8;

fn classify_crawler_with_tag(ua: &str) -> (u8, &'static str, &'static str) {
    let lower = ua.to_ascii_lowercase();
    if lower.is_empty() {
        return (CRAWLER_TAG_EMPTY, "Other Bots", "Empty / Unidentified");
    }
    for (idx, &(needle, category, family)) in CRAWLER_RULES.iter().enumerate() {
        if lower.contains(needle) {
            return ((idx + 1) as u8, category, family);
        }
    }
    (CRAWLER_TAG_OTHER, "Other Bots", "Other Automated")
}

pub(crate) fn crawler_tag_for_ua(ua: Option<&str>) -> u8 {
    classify_crawler_with_tag(ua.unwrap_or("")).0
}

pub(crate) fn crawler_pair_from_tag(tag: u8) -> Option<(&'static str, &'static str)> {
    if tag == 0 {
        return None;
    }
    if tag == CRAWLER_TAG_EMPTY {
        return Some(("Other Bots", "Empty / Unidentified"));
    }
    if tag == CRAWLER_TAG_OTHER {
        return Some(("Other Bots", "Other Automated"));
    }
    CRAWLER_RULES
        .get(tag as usize - 1)
        .map(|&(_, category, family)| (category, family))
}

fn classify_crawler(ua: &str) -> (&'static str, &'static str) {
    let (_, category, family) = classify_crawler_with_tag(ua);
    (category, family)
}

fn finalize_tech_vec(counts: HashMap<&'static str, u64>, denom: u64) -> Vec<TechShareStat> {
    let mut rows: Vec<TechShareStat> = counts
        .into_iter()
        .map(|(name, sessions)| TechShareStat {
            name,
            sessions,
            share_pct: pct_of(sessions, denom),
        })
        .collect();
    rows.sort_by(|a, b| b.sessions.cmp(&a.sessions).then_with(|| a.name.cmp(b.name)));
    rows
}

fn build_heatmap(timestamps: &[DateTime<Utc>], metric: &'static str) -> ActivityHeatmap {
    let mut grid = [[0u64; 24]; 7];
    for ts in timestamps {
        let local = ts.with_timezone(&Local);
        let day_idx = local.weekday().num_days_from_monday() as usize;
        let hour_idx = local.hour() as usize;
        grid[day_idx][hour_idx] += 1;
    }

    let mut max_cell = 0u64;
    let mut peak_pos: Option<(usize, usize)> = None;
    for (d, row) in grid.iter().enumerate() {
        for (h, &val) in row.iter().enumerate() {
            if val > max_cell {
                max_cell = val;
                peak_pos = Some((d, h));
            }
        }
    }

    const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let peak_label =
        peak_pos.map(|(d, h)| format!("{} {:02}:00 ({} {})", DAY_NAMES[d], h, max_cell, metric));

    let offset = Local::now().offset().to_string();
    let timezone = if offset == "Z" {
        "UTC".to_string()
    } else {
        format!("UTC{}", offset)
    };

    ActivityHeatmap {
        timezone,
        metric,
        max_cell,
        peak_label,
        grid,
    }
}

fn round1(val: f64) -> f64 {
    (val * 10.0).round() / 10.0
}

fn pct_of(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        round1((part as f64 / total as f64) * 100.0)
    }
}

fn delta_pct(curr: u64, prev: u64) -> Option<f64> {
    if prev == 0 {
        if curr == 0 { Some(0.0) } else { None }
    } else {
        let raw = ((curr as f64 - prev as f64) / prev as f64) * 100.0;
        Some(round1(raw))
    }
}

#[cfg(test)]
mod tests {
    use crate::httpd::HttpdConfig;
    use crate::scanner::LogScanner;
    use crate::stats::{ReportFilter, Snapshot};
    use crate::webroot::WebRootScanner;

    #[test]
    fn reconstructs_sessions_funnels_channels_tech_crawlers_and_period_deltas() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let httpd_dir = dir.path().join("httpd");
        let web_root = dir.path().join("www");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(httpd_dir.join("conf")).unwrap();
        std::fs::create_dir_all(web_root.join("css")).unwrap();
        std::fs::create_dir_all(web_root.join("downloads")).unwrap();

        std::fs::write(
            httpd_dir.join("conf/httpd.conf"),
            r#"
DocumentRoot "/var/www/html"
<VirtualHost *:443>
    ServerName example.org
    SSLEngine on
    CustomLog logs/example.org-ssl_access.log combined
</VirtualHost>
<VirtualHost *:443>
    ServerName app.example.org
    SSLEngine on
    CustomLog logs/app.example.org-ssl_access.log combined
    RewriteEngine On
    RewriteRule ^/$ /app.html [PT,L]
</VirtualHost>
"#,
        )
        .unwrap();

        std::fs::write(web_root.join("index.html"), "<html>main</html>").unwrap();
        std::fs::write(web_root.join("app.html"), "<html>app</html>").unwrap();
        std::fs::write(web_root.join("guide.html"), "<html>guide</html>").unwrap();
        std::fs::write(web_root.join("css/app.css"), "body{}").unwrap();
        std::fs::write(web_root.join("llms.txt"), "# ExampleApp").unwrap();
        let archive = vec![b'A'; 2000];
        std::fs::write(web_root.join("downloads/app-1.0.tar.gz"), &archive).unwrap();

        std::fs::write(
            log_dir.join("app.example.org-ssl_access.log"),
            concat!(
                // Prior 7d window (Dec 05): 1 session, 1 pageview (bounce) from Google Search on iPhone Safari
                r#"203.0.113.10 - - [05/Dec/2026:14:00:00 +0000] "GET / HTTP/2.0" 200 512 "https://www.google.com/" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1""#, "\n",
                r#"203.0.113.10 - - [05/Dec/2026:14:00:01 +0000] "GET /css/app.css HTTP/2.0" 200 64 "https://app.example.org/" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1""#, "\n",
                // Current 7d window (Dec 14):
                // Visitor 1 (203.0.113.10) returns on iPhone -> Session A (10:00, from Perplexity AI, bounces)
                // and Session B 45 minutes later (>30m timeout -> new session, from GitHub + ?ref=readme, reads / -> /guide.html -> downloads!)
                r#"203.0.113.10 - - [14/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 512 "https://www.perplexity.ai/search" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1""#, "\n",
                r#"203.0.113.10 - - [14/Dec/2026:10:46:00 +0000] "GET /?ref=readme HTTP/2.0" 200 512 "https://github.com/example/app" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1""#, "\n",
                r#"203.0.113.10 - - [14/Dec/2026:10:47:00 +0000] "GET /guide.html HTTP/2.0" 200 512 "https://app.example.org/" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1""#, "\n",
                r#"203.0.113.10 - - [14/Dec/2026:10:48:00 +0000] "GET /downloads/app-1.0.tar.gz HTTP/2.0" 200 2000 "https://app.example.org/guide.html" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1""#, "\n",
                // Visitor 2 (203.0.113.20) on Linux Firefox referred from sister site example.org
                r#"203.0.113.20 - - [15/Dec/2026:15:00:00 +0000] "GET / HTTP/2.0" 200 512 "https://example.org/" "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0""#, "\n",
                r#"203.0.113.20 - - [15/Dec/2026:15:00:01 +0000] "GET /css/app.css HTTP/2.0" 200 64 "https://app.example.org/" "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0""#, "\n",
                // AI & Search crawlers hitting /robots.txt and /llms.txt
                r#"198.51.100.77 - - [15/Dec/2026:15:10:00 +0000] "GET /llms.txt HTTP/2.0" 200 128 "-" "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)""#, "\n",
                r#"198.51.100.78 - - [15/Dec/2026:15:11:00 +0000] "GET /robots.txt HTTP/2.0" 200 64 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)""#, "\n",
            ),
        )
        .unwrap();

        let httpd = HttpdConfig::load(&httpd_dir);
        let mut wr_scanner = WebRootScanner::new();
        let webroot = wr_scanner.scan(&web_root, httpd.as_ref());
        let mut log_scanner = LogScanner::new();
        let scan = log_scanner.scan(&log_dir, "access");

        let snap = Snapshot::from_system_scan(
            log_dir.to_string_lossy().into_owned(),
            scan,
            Vec::new(),
            httpd,
            webroot,
        );

        let report = snap.build_report(
            &ReportFilter {
                range: "7d".to_string(),
                exclude_bots: true,
                exclude_noise: true,
                vhost: Some("app.example.org".to_string()),
            },
            25,
        );
        let an = &report.analytics;

        // 2 human visitors in last 7d (203.0.113.10 had 2 sessions -> 1 returning visitor), 3 total sessions
        assert_eq!(an.human_visitors, 2);
        assert_eq!(an.returning_visitors, 1);
        assert_eq!(an.human_sessions, 3);
        assert_eq!(an.engaged_sessions, 1);
        // CSS subresource (/css/app.css) and archive download are excluded from HTML pageviews -> 4 HTML pageviews
        assert_eq!(an.human_pageviews, 4);
        assert_eq!(an.converting_sessions, 1);
        assert_eq!(an.completed_human_downloads, 1);
        // 2 of 3 sessions bounced (Session A & Visitor 2), Session B converted (2 pages + 1 download, 120s)
        assert_eq!(an.bounce_rate_pct, 66.7);
        assert_eq!(an.avg_engaged_duration_secs, 120);

        // Period comparison against Dec 05 prior 7d (1 visitor, 1 session, 1 pageview, 0 downloads)
        let pc = an.period_comparison.as_ref().expect("period comparison");
        assert_eq!(pc.window_label, "vs prior 7d");
        assert_eq!(pc.prev_sessions, 1);
        assert_eq!(pc.sessions_delta_pct, Some(200.0));
        assert_eq!(pc.prev_pageviews, 1);
        assert_eq!(pc.pageviews_delta_pct, Some(300.0));

        // Channels: AI Assistants (perplexity.ai), Developer & Tech (github.com), Sister Site (example.org)
        assert!(
            an.channels
                .iter()
                .any(|c| c.channel == "AI Assistants" && c.sessions == 1)
        );
        assert!(
            an.channels
                .iter()
                .any(|c| c.channel == "Developer & Tech" && c.sessions == 1 && c.conversions == 1)
        );
        assert!(
            an.channels
                .iter()
                .any(|c| c.channel == "Sister Site" && c.sessions == 1)
        );
        assert!(
            !an.external_referers
                .iter()
                .any(|r| r.domain == "app.example.org")
        );
        assert_eq!(an.campaigns[0].campaign, "ref: readme");
        assert_eq!(an.campaigns[0].conversions, 1);

        // Top pages: `/` (3 pageviews, 3 entries, 1 conversion assist) and `/guide.html` (1 pageview, 1 exit, 1 conversion assist)
        let root_p = an.top_pages.iter().find(|p| p.page == "/").unwrap();
        assert_eq!(root_p.pageviews, 3);
        assert_eq!(root_p.entries, 3);
        assert_eq!(root_p.conversions, 1);
        let guide_p = an
            .top_pages
            .iter()
            .find(|p| p.page == "/guide.html")
            .unwrap();
        assert_eq!(guide_p.pageviews, 1);
        assert_eq!(guide_p.exits, 1);
        assert_eq!(guide_p.conversions, 1);

        // Tech breakdown: 2 iOS/Mobile/Safari sessions, 1 Linux/Desktop/Firefox session
        assert!(
            an.devices
                .iter()
                .any(|d| d.name == "Mobile" && d.sessions == 2)
        );
        assert!(
            an.devices
                .iter()
                .any(|d| d.name == "Desktop" && d.sessions == 1)
        );
        assert!(
            an.operating_systems
                .iter()
                .any(|o| o.name == "iOS" && o.sessions == 2)
        );
        assert!(
            an.browsers
                .iter()
                .any(|b| b.name == "Firefox" && b.sessions == 1)
        );

        // Crawlers still reported even when `exclude_bots: true` is active!
        assert_eq!(an.crawlers.total_bot_hits, 2);
        assert_eq!(an.crawlers.llms_txt_hits, 1);
        assert_eq!(an.crawlers.robots_txt_hits, 1);
        assert!(
            an.crawlers
                .top_crawlers
                .iter()
                .any(|f| f.family == "ClaudeBot" && f.category == "AI & LLM Crawlers")
        );

        // Regression checks for channel & OS disambiguation
        assert_eq!(
            super::classify_referer_channel("gemini.google.com", None),
            "AI Assistants"
        );
        assert_eq!(
            super::classify_referer_channel("mail.google.com", None),
            "External Referral"
        );
        assert_eq!(
            super::classify_referer_channel("google.com", Some("google / cpc (spring)")),
            "Campaign / Tagged"
        );
        assert_eq!(
            super::classify_campaign_only_channel("google / cpc (spring)"),
            "Campaign / Tagged"
        );
        assert_eq!(super::classify_ua("Microsoft Office/16.0").os, "Windows");
        assert_eq!(
            super::classify_ua("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) Chrome/120.0").os,
            "ChromeOS"
        );
        // Google ccTLD tightening & Yahoo news/finance disambiguation
        assert_eq!(
            super::classify_referer_channel("google.co.uk", None),
            "Organic Search"
        );
        assert_eq!(
            super::classify_referer_channel("google.evil.com", None),
            "External Referral"
        );
        assert_eq!(
            super::classify_referer_channel("news.yahoo.com", None),
            "External Referral"
        );
        assert_eq!(
            super::classify_referer_channel("search.yahoo.com", None),
            "Organic Search"
        );
        assert_eq!(super::canonicalize_page_path("/Docs/INDEX.HTML"), "/Docs/");
        assert_eq!(super::canonicalize_page_path("/sub/Index.Htm"), "/sub/");

        // Deterministic majority channel attribution for mixed campaign vs referral sessions on same domain
        let dir2 = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir2.path().join("app.example.org-ssl_access.log"),
            concat!(
                "203.0.113.10 - - [13/Dec/2026:10:00:00 +0000] \"GET /?utm_source=x HTTP/1.1\" 200 1024 \"https://news.example.com/1\" \"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0\"\n",
                "203.0.113.11 - - [13/Dec/2026:10:00:10 +0000] \"GET / HTTP/1.1\" 200 1024 \"https://news.example.com/2\" \"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0\"\n",
                "203.0.113.12 - - [13/Dec/2026:10:00:20 +0000] \"GET / HTTP/1.1\" 200 1024 \"https://news.example.com/3\" \"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0\"\n",
            ),
        )
        .unwrap();
        let mut ls2 = LogScanner::new();
        let scan2 = ls2.scan(dir2.path(), "access");
        let snap2 = Snapshot::from_system_scan(
            dir2.path().to_string_lossy().into_owned(),
            scan2,
            Vec::new(),
            snap.httpd.clone(),
            snap.webroot.clone(),
        );
        let rep2 = snap2.build_report(
            &ReportFilter {
                range: "all".to_string(),
                exclude_bots: true,
                exclude_noise: true,
                vhost: None,
            },
            10,
        );
        let dom = rep2
            .analytics
            .external_referers
            .iter()
            .find(|r| r.domain == "news.example.com")
            .unwrap();
        assert_eq!(dom.channel, "External Referral");
    }
}
