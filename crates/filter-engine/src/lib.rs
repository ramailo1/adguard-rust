pub mod safebrowsing;

use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::Engine;
use core_types::{looks_like_tracker, FilterDecision, LogBlockType};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use tracing::info;

/// Built-in starter rules so filtering works offline immediately before remote lists download.
pub const DEFAULT_STARTER_RULES: &str = r#"! AdGuard Rust Built-in Starter Rules
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||adservice.google.com^
||pagead2.googlesyndication.com^
||amazon-adsystem.com^
||taboola.com^
||outbrain.com^
||criteo.com^
||pubmatic.com^
||rubiconproject.com^
||openx.net^
||adnxs.com^
||scorecardresearch.com^
||quantserve.com^
||google-analytics.com^
||googletagmanager.com^
||hotjar.com^
||clarity.ms^
||mixpanel.com^
||amplitude.com^
||segment.io^
||ads.twitter.com^
||ads.tiktok.com^
||events.data.microsoft.com^
||telemetry.microsoft.com^
||vortex.data.microsoft.com^
||settings-win.data.microsoft.com^
||ads.yahoo.com^
||adroll.com^
||media.net^
||mgid.com^
||popads.net^
||propellerads.com^
"#;

/// Built-in sample phishing/malware domains for Browsing Security demo checks.
const DEFAULT_THREAT_DOMAINS: &[&str] = &[
    "malware.testing.google.test",
    "phishing.example.test",
    "testsafebrowsing.appspot.com",
];

/// Common URL tracking query parameters stripped when `strip_url_params` is enabled.
const TRACKING_QUERY_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "yclid",
    "msclkid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
];

#[derive(Debug, Clone)]
struct DnsRuleMeta {
    rule: String,
    filter_name: String,
    is_tracker: bool,
}

struct EngineState {
    adblock: Engine,
    dns_blocked_domains: HashMap<String, DnsRuleMeta>,
    dns_allowed_domains: HashSet<String>,
    website_allowlist: HashSet<String>,
    parental_allowlist: HashSet<String>,
    parental_blocklist: HashSet<String>,
    threat_domains: HashSet<String>,
    total_rules: usize,
}

/// High-performance AdGuard/EasyList/uBO-compatible filtering engine backed by Brave's `adblock-rust`.
pub struct FilterEngine {
    state: RwLock<EngineState>,
    safebrowsing: safebrowsing::SafeBrowsingLookup,
}

impl FilterEngine {
    pub fn new(lists: &[(&str, &str)], user_rules: &[String]) -> Self {
        Self::new_extended(lists, user_rules, &[], &[], &[], &[])
    }

    pub fn new_extended(
        lists: &[(&str, &str)],
        user_rules: &[String],
        website_allowlist: &[String],
        dns_allowlist: &[String],
        parental_allowlist: &[String],
        parental_blocklist: &[String],
    ) -> Self {
        let state = Self::build_state(
            lists,
            user_rules,
            website_allowlist,
            dns_allowlist,
            parental_allowlist,
            parental_blocklist,
        );
        Self {
            state: RwLock::new(state),
            safebrowsing: safebrowsing::SafeBrowsingLookup::new(),
        }
    }

    pub fn with_defaults(user_rules: &[String]) -> Self {
        Self::new(&[("Built-in Starter Rules", DEFAULT_STARTER_RULES)], user_rules)
    }

    pub fn reload(&self, lists: &[(&str, &str)], user_rules: &[String]) -> usize {
        self.reload_extended(lists, user_rules, &[], &[], &[], &[])
    }

    pub fn reload_extended(
        &self,
        lists: &[(&str, &str)],
        user_rules: &[String],
        website_allowlist: &[String],
        dns_allowlist: &[String],
        parental_allowlist: &[String],
        parental_blocklist: &[String],
    ) -> usize {
        let new_state = Self::build_state(
            lists,
            user_rules,
            website_allowlist,
            dns_allowlist,
            parental_allowlist,
            parental_blocklist,
        );
        let count = new_state.total_rules;
        *self.state.write() = new_state;
        info!("FilterEngine reloaded with {} rules", count);
        count
    }

    pub fn rule_count(&self) -> usize {
        self.state.read().total_rules
    }

    /// Parses a hostlist or plain domain list into the local Browsing Security threat database.
    pub fn load_threat_domains(&self, raw_hostlist: &str) -> usize {
        let mut added = 0usize;
        let mut guard = self.state.write();
        for line in raw_hostlist.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('!') || t.starts_with('[') {
                continue;
            }
            let domain = if let Some((_, rest)) = t.split_once(char::is_whitespace) {
                rest.trim()
            } else {
                t
            };
            let clean = normalize_domain(domain);
            if !clean.is_empty() && clean.contains('.') && guard.threat_domains.insert(clean) {
                added += 1;
            }
        }
        added
    }

    /// Checks Browsing Security threat list for a domain (local cache + live SHA-256 hash-prefix API).
    pub async fn check_browsing_security_live(&self, domain: &str) -> FilterDecision {
        let local = self.check_browsing_security(domain);
        if matches!(local, FilterDecision::Blocked { .. }) {
            return local;
        }
        let d = normalize_domain(domain);
        if d.is_empty() || !d.contains('.') || d.parse::<std::net::IpAddr>().is_ok() {
            return FilterDecision::Allowed;
        }
        if self.safebrowsing.is_threat(&d).await {
            self.state.write().threat_domains.insert(d.clone());
            return FilterDecision::Blocked {
                rule: format!("||{}^$safebrowsing", d),
                filter_name: "AdGuard Browsing Security (Live)".to_string(),
                is_tracker: false,
                block_type: LogBlockType::Safebrowsing,
            };
        }
        FilterDecision::Allowed
    }

    /// Checks Browsing Security threat list for a domain.
    pub fn check_browsing_security(&self, domain: &str) -> FilterDecision {
        let d = normalize_domain(domain);
        let guard = self.state.read();
        for suffix in domain_suffixes(&d) {
            if guard.threat_domains.contains(suffix) {
                return FilterDecision::Blocked {
                    rule: format!("||{}^$safebrowsing", suffix),
                    filter_name: "AdGuard Browsing Security".to_string(),
                    is_tracker: false,
                    block_type: LogBlockType::Safebrowsing,
                };
            }
        }
        FilterDecision::Allowed
    }

    /// Checks Parental Control domain lists and optional `.exe` download blocking.
    pub fn check_parental_control(
        &self,
        domain: &str,
        url: &str,
        block_exe_downloads: bool,
    ) -> FilterDecision {
        let d = normalize_domain(domain);
        let guard = self.state.read();

        for suffix in domain_suffixes(&d) {
            if guard.parental_allowlist.contains(suffix) {
                return FilterDecision::Allowed;
            }
        }

        if block_exe_downloads {
            let lower = url.to_ascii_lowercase();
            let path_part = lower.split('?').next().unwrap_or(&lower);
            if path_part.ends_with(".exe") || path_part.ends_with(".msi") {
                return FilterDecision::Blocked {
                    rule: "$parental,exe-download".to_string(),
                    filter_name: "Parental Control".to_string(),
                    is_tracker: false,
                    block_type: LogBlockType::ParentalControl,
                };
            }
        }

        for suffix in domain_suffixes(&d) {
            if guard.parental_blocklist.contains(suffix) {
                return FilterDecision::Blocked {
                    rule: format!("||{}^$parental", suffix),
                    filter_name: "Parental Control".to_string(),
                    is_tracker: false,
                    block_type: LogBlockType::ParentalControl,
                };
            }
        }

        FilterDecision::Allowed
    }

    /// Checks a full HTTP/HTTPS request URL against website allowlist and network filter rules.
    pub fn check_url(&self, url: &str, source_url: &str, request_type: &str) -> FilterDecision {
        let host = extract_host(url).unwrap_or_default();
        let src_host = extract_host(source_url).unwrap_or_default();

        {
            let guard = self.state.read();
            for h in [host.as_str(), src_host.as_str()] {
                if !h.is_empty() && domain_suffixes(h).iter().any(|s| guard.website_allowlist.contains(*s)) {
                    return FilterDecision::Allowed;
                }
            }
        }

        let req = match Request::new(url, source_url, request_type) {
            Ok(r) => r,
            Err(_) => return FilterDecision::Allowed,
        };

        let guard = self.state.read();
        let result = guard.adblock.check_network_request(&req);
        if result.matched && result.exception.is_none() {
            let rule = result
                .filter
                .clone()
                .unwrap_or_else(|| "Matched network rule".to_string());
            let is_tracker = looks_like_tracker(&rule, &host);
            FilterDecision::Blocked {
                rule,
                filter_name: "AdGuard Filters".to_string(),
                is_tracker,
                block_type: if is_tracker {
                    LogBlockType::StealthMode
                } else {
                    LogBlockType::UrlFilter
                },
            }
        } else {
            FilterDecision::Allowed
        }
    }

    /// Checks a domain (and its parent domain suffixes) against DNS blocklists & `||domain^` rules.
    pub fn check_domain_dns(&self, domain: &str) -> FilterDecision {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() || normalized == "localhost" {
            return FilterDecision::Allowed;
        }

        let guard = self.state.read();

        for candidate in domain_suffixes(&normalized) {
            if guard.dns_allowed_domains.contains(candidate)
                || guard.website_allowlist.contains(candidate)
            {
                return FilterDecision::Allowed;
            }
        }

        for candidate in domain_suffixes(&normalized) {
            if let Some(meta) = guard.dns_blocked_domains.get(candidate) {
                return FilterDecision::Blocked {
                    rule: meta.rule.clone(),
                    filter_name: meta.filter_name.clone(),
                    is_tracker: meta.is_tracker,
                    block_type: if meta.is_tracker {
                        LogBlockType::StealthMode
                    } else {
                        LogBlockType::UrlFilter
                    },
                };
            }
        }

        let synthetic_url = format!("https://{}/", normalized);
        if let Ok(req) = Request::new(&synthetic_url, &synthetic_url, "document") {
            let result = guard.adblock.check_network_request(&req);
            if result.matched && result.exception.is_none() {
                let rule = result
                    .filter
                    .clone()
                    .unwrap_or_else(|| format!("||{}^", normalized));
                let is_tracker = looks_like_tracker(&rule, &normalized);
                return FilterDecision::Blocked {
                    rule,
                    filter_name: "AdGuard DNS / Network Rules".to_string(),
                    is_tracker,
                    block_type: if is_tracker {
                        LogBlockType::StealthMode
                    } else {
                        LogBlockType::UrlFilter
                    },
                };
            }
        }

        FilterDecision::Allowed
    }

    /// Builds an injectable CSS payload for element hiding on the given URL.
    pub fn cosmetic_css_for_url(&self, url: &str) -> String {
        let guard = self.state.read();
        let resources = guard.adblock.url_cosmetic_resources(url);
        if resources.hide_selectors.is_empty() {
            return String::new();
        }
        let mut selectors: Vec<&str> = resources.hide_selectors.iter().map(|s| s.as_str()).collect();
        selectors.sort_unstable();
        format!("{} {{ display: none !important; }}", selectors.join(", "))
    }

    /// Strips known tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.) from a URL.
    pub fn strip_tracking_params(raw_url: &str) -> (String, bool) {
        let Ok(mut parsed) = url::Url::parse(raw_url) else {
            return (raw_url.to_string(), false);
        };
        if parsed.query().is_none() {
            return (raw_url.to_string(), false);
        }

        let mut kept = Vec::new();
        let mut removed = false;
        for (k, v) in parsed.query_pairs() {
            let lk = k.to_ascii_lowercase();
            if TRACKING_QUERY_PARAMS.contains(&lk.as_str()) {
                removed = true;
            } else {
                kept.push((k.into_owned(), v.into_owned()));
            }
        }
        if !removed {
            return (raw_url.to_string(), false);
        }
        if kept.is_empty() {
            parsed.set_query(None);
        } else {
            let mut ser = parsed.query_pairs_mut();
            ser.clear();
            for (k, v) in kept {
                ser.append_pair(&k, &v);
            }
        }
        (parsed.to_string(), true)
    }

    fn build_state(
        lists: &[(&str, &str)],
        user_rules: &[String],
        website_allowlist: &[String],
        dns_allowlist: &[String],
        parental_allowlist: &[String],
        parental_blocklist: &[String],
    ) -> EngineState {
        let mut filter_set = FilterSet::new(true);
        let mut dns_blocked_domains: HashMap<String, DnsRuleMeta> = HashMap::new();
        let mut dns_allowed_domains: HashSet<String> = dns_allowlist
            .iter()
            .map(|d| normalize_domain(d))
            .filter(|d| !d.is_empty())
            .collect();
        let mut total_rules = 0usize;
        let opts = ParseOptions::default();

        let effective_lists: Vec<(&str, &str)> = if lists.is_empty() {
            vec![("Built-in Starter Rules", DEFAULT_STARTER_RULES)]
        } else {
            lists.to_vec()
        };

        for (name, raw) in effective_lists {
            let mut lines = Vec::new();
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('[') {
                    continue;
                }
                total_rules += 1;
                lines.push(trimmed.to_string());
                index_dns_rule(trimmed, name, &mut dns_blocked_domains, &mut dns_allowed_domains);
            }
            if !lines.is_empty() {
                filter_set.add_filters(&lines, opts);
            }
        }

        let mut user_lines = Vec::new();
        for rule in user_rules {
            let trimmed = rule.trim();
            if trimmed.is_empty() || trimmed.starts_with('!') {
                continue;
            }
            total_rules += 1;
            user_lines.push(trimmed.to_string());
            index_dns_rule(trimmed, "User Rules", &mut dns_blocked_domains, &mut dns_allowed_domains);
        }
        if !user_lines.is_empty() {
            filter_set.add_filters(&user_lines, opts);
        }

        let adblock = Engine::from_filter_set(filter_set, true);
        EngineState {
            adblock,
            dns_blocked_domains,
            dns_allowed_domains,
            website_allowlist: website_allowlist.iter().map(|d| normalize_domain(d)).collect(),
            parental_allowlist: parental_allowlist.iter().map(|d| normalize_domain(d)).collect(),
            parental_blocklist: parental_blocklist.iter().map(|d| normalize_domain(d)).collect(),
            threat_domains: DEFAULT_THREAT_DOMAINS.iter().map(|s| s.to_string()).collect(),
            total_rules,
        }
    }
}

fn index_dns_rule(
    rule: &str,
    filter_name: &str,
    blocked: &mut HashMap<String, DnsRuleMeta>,
    allowed: &mut HashSet<String>,
) {
    if let Some(rest) = rule.strip_prefix("@@||") {
        if let Some(domain) = parse_pure_domain_rule(rest) {
            allowed.insert(domain);
        }
        return;
    }

    if let Some(rest) = rule.strip_prefix("||") {
        let base = rest.split('$').next().unwrap_or(rest);
        if let Some(domain) = parse_pure_domain_rule(base) {
            let is_tracker = looks_like_tracker(filter_name, &domain);
            blocked.entry(domain).or_insert_with(|| DnsRuleMeta {
                rule: rule.to_string(),
                filter_name: filter_name.to_string(),
                is_tracker,
            });
        }
        return;
    }

    if rule.starts_with("0.0.0.0 ") || rule.starts_with("127.0.0.1 ") {
        if let Some(domain) = rule.split_whitespace().nth(1) {
            let d = normalize_domain(domain);
            if is_valid_domain(&d) && d != "localhost" {
                let is_tracker = looks_like_tracker(filter_name, &d);
                blocked.entry(d).or_insert_with(|| DnsRuleMeta {
                    rule: rule.to_string(),
                    filter_name: filter_name.to_string(),
                    is_tracker,
                });
            }
        }
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_pure_domain_rule(rest: &str) -> Option<String> {
    let trimmed = rest.trim_end_matches('^').trim_end_matches('.').to_ascii_lowercase();
    if trimmed.contains('/')
        || trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('$')
        || trimmed.contains('^')
    {
        return None;
    }
    if is_valid_domain(&trimmed) {
        Some(trimmed)
    } else {
        None
    }
}

fn is_valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.contains('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !s.starts_with('.')
        && !s.starts_with('-')
}

fn domain_suffixes(domain: &str) -> Vec<&str> {
    let mut out = vec![domain];
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        let next = &rest[pos + 1..];
        if next.contains('.') {
            out.push(next);
            rest = next;
        } else {
            break;
        }
    }
    out
}

fn extract_host(raw_url: &str) -> Option<String> {
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ad_url_and_allows_exception() {
        let engine = FilterEngine::new(
            &[("Test List", "||doubleclick.net^\n||example.com^\n@@||example.com^\n")],
            &[],
        );

        let blocked = engine.check_url(
            "https://stats.doubleclick.net/pixel.js",
            "https://news.ycombinator.com/",
            "script",
        );
        assert!(matches!(blocked, FilterDecision::Blocked { .. }));

        let allowed = engine.check_url(
            "https://example.com/page",
            "https://example.com/",
            "document",
        );
        assert_eq!(allowed, FilterDecision::Allowed);
    }

    #[test]
    fn dns_blocks_exact_and_subdomains() {
        let engine = FilterEngine::new(
            &[(
                "Test DNS",
                "||doubleclick.net^\n0.0.0.0 tracker.test.org\n@@||safe.doubleclick.net^\n",
            )],
            &[],
        );

        assert!(matches!(
            engine.check_domain_dns("ads.doubleclick.net"),
            FilterDecision::Blocked { .. }
        ));
        assert!(matches!(
            engine.check_domain_dns("tracker.test.org"),
            FilterDecision::Blocked { .. }
        ));
        assert_eq!(engine.check_domain_dns("safe.doubleclick.net"), FilterDecision::Allowed);
        assert_eq!(engine.check_domain_dns("rust-lang.org"), FilterDecision::Allowed);
    }

    #[test]
    fn strips_url_tracking_params() {
        let (cleaned, changed) = FilterEngine::strip_tracking_params(
            "https://example.com/article?id=42&utm_source=twitter&fbclid=abc123",
        );
        assert!(changed);
        assert_eq!(cleaned, "https://example.com/article?id=42");
    }

    #[test]
    fn browsing_security_and_parental_control_work() {
        let engine = FilterEngine::new_extended(
            &[],
            &[],
            &[],
            &[],
            &["allowed-kids.test".into()],
            &["adult.test".into()],
        );
        assert!(matches!(
            engine.check_browsing_security("phishing.example.test"),
            FilterDecision::Blocked {
                block_type: LogBlockType::Safebrowsing,
                ..
            }
        ));
        assert!(matches!(
            engine.check_parental_control("adult.test", "https://adult.test/", false),
            FilterDecision::Blocked {
                block_type: LogBlockType::ParentalControl,
                ..
            }
        ));
        assert!(matches!(
            engine.check_parental_control("dl.example.com", "https://dl.example.com/setup.exe", true),
            FilterDecision::Blocked {
                block_type: LogBlockType::ParentalControl,
                ..
            }
        ));
    }

    #[test]
    fn extracts_cosmetic_css_rules() {
        let engine = FilterEngine::new(
            &[("Cosmetic List", "example.com##.ad-banner\nexample.com###top-ad\n")],
            &[],
        );

        let css = engine.cosmetic_css_for_url("https://example.com/article");
        assert!(css.contains(".ad-banner"));
        assert!(css.contains("#top-ad"));
        assert!(css.contains("display: none !important"));
    }
}
