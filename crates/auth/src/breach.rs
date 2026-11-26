//! Breached-password check against the Have I Been Pwned range API (k-anonymity).
//!
//! The password is hashed with SHA-1 in process. Only the first five hex characters of the hash
//! are sent (`GET {base}/range/{prefix}`); the response lists every known suffix with that
//! prefix and the comparison happens here. Neither the password, the hash nor the prefix is
//! logged or put in an error value.
//!
//! The request carries `Add-Padding: true`, so padding entries (count 0) are in the body and
//! are ignored. Results are cached per prefix for 24 hours in a bounded in-memory map.
//!
//! The check is advisory infrastructure: any failure surfaces as a [`BreachError`] and the
//! caller decides what to do (the API fails open).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};
use treato_common::BreachCheckMode;

/// Production endpoint of the HIBP range API.
pub const HIBP_BASE_URL: &str = "https://api.pwnedpasswords.com";
/// Hard limit on one range request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a prefix result is served from memory.
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Most prefixes held in memory; the oldest insertion is evicted first.
pub const CACHE_CAPACITY: usize = 10_000;
/// Env var that overrides the mode of the sign-in-experience row (`enforce|warn|off`).
pub const MODE_ENV: &str = "PASSWORD_BREACH_CHECK_MODE";

/// A range body larger than this is not HIBP; refuse it instead of parsing.
const MAX_BODY_BYTES: usize = 1024 * 1024;
const PREFIX_LEN: usize = 5;
/// SHA-1 is 40 hex characters; 35 remain after the prefix.
const SUFFIX_LEN: usize = 35;

/// Outcome of a successful lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreachResult {
    /// The password is not in the corpus.
    Clean,
    /// The password appears in the corpus this many times.
    Breached(u64),
}

/// Why a lookup failed. Carries no data from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BreachError {
    #[error("breach check timed out")]
    Timeout,
    #[error("breach check network error")]
    Network,
    #[error("breach check upstream returned a non-success status")]
    Status,
    #[error("breach check response could not be parsed")]
    Parse,
}

impl BreachError {
    /// Stable label safe to log.
    pub fn class(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Network => "network",
            Self::Status => "status",
            Self::Parse => "parse",
        }
    }
}

/// Suffix of a SHA-1 hash, 35 hex characters packed into 18 bytes (last nibble in the high half).
type Suffix = [u8; 18];

/// One cached range: suffixes with a non-zero count, sorted for binary search.
type Range = Vec<(Suffix, u32)>;

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn pack_suffix(hex: &str) -> Option<Suffix> {
    let bytes = hex.as_bytes();
    if bytes.len() != SUFFIX_LEN {
        return None;
    }
    let mut out = [0u8; 18];
    for (i, b) in bytes.iter().enumerate() {
        let v = hex_val(*b)?;
        if i % 2 == 0 {
            out[i / 2] = v << 4;
        } else {
            out[i / 2] |= v;
        }
    }
    Some(out)
}

/// Split the SHA-1 of `password` into the 5-character prefix (sent) and the 35-character
/// suffix (kept), both upper-case hex.
fn split_hash(password: &str) -> (String, String) {
    let digest = Sha1::digest(password.as_bytes());
    let hex = hex::encode_upper(digest);
    let (prefix, suffix) = hex.split_at(PREFIX_LEN);
    (prefix.to_string(), suffix.to_string())
}

/// Parse a range body of `SUFFIX:COUNT` lines. Padding entries (count 0) are dropped.
fn parse_range(body: &str) -> Result<Range, BreachError> {
    let mut out: Range = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (suffix, count) = line.split_once(':').ok_or(BreachError::Parse)?;
        let suffix = pack_suffix(suffix.trim()).ok_or(BreachError::Parse)?;
        let count: u64 = count.trim().parse().map_err(|_| BreachError::Parse)?;
        if count == 0 {
            continue;
        }
        out.push((suffix, u32::try_from(count).unwrap_or(u32::MAX)));
    }
    out.sort_unstable_by_key(|(s, _)| *s);
    Ok(out)
}

fn lookup(range: &Range, suffix: &str) -> BreachResult {
    let Some(suffix) = pack_suffix(suffix) else {
        return BreachResult::Clean;
    };
    match range.binary_search_by_key(&suffix, |(s, _)| *s) {
        Ok(i) => BreachResult::Breached(u64::from(range[i].1)),
        Err(_) => BreachResult::Clean,
    }
}

/// Bounded prefix cache: a `HashMap` plus insertion order. When full, the oldest insertion is
/// evicted. Entries older than `ttl` count as absent.
struct PrefixCache {
    capacity: usize,
    ttl: Duration,
    entries: HashMap<String, (Instant, std::sync::Arc<Range>)>,
    order: VecDeque<String>,
}

impl PrefixCache {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity,
            ttl,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, prefix: &str) -> Option<std::sync::Arc<Range>> {
        let (stored_at, range) = self.entries.get(prefix)?;
        if stored_at.elapsed() < self.ttl {
            return Some(std::sync::Arc::clone(range));
        }
        self.entries.remove(prefix);
        self.order.retain(|p| p != prefix);
        None
    }

    fn insert(&mut self, prefix: String, range: std::sync::Arc<Range>) {
        if self.capacity == 0 {
            return;
        }
        if let Some(slot) = self.entries.get_mut(&prefix) {
            *slot = (Instant::now(), range);
            return;
        }
        while self.entries.len() >= self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.entries.remove(&oldest);
                }
                None => break,
            }
        }
        self.order.push_back(prefix.clone());
        self.entries.insert(prefix, (Instant::now(), range));
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// HIBP range client with an in-memory prefix cache. Cheap to share behind an `Arc`.
pub struct BreachChecker {
    client: reqwest::Client,
    base_url: String,
    cache: Mutex<PrefixCache>,
    mode_override: Option<BreachCheckMode>,
}

impl std::fmt::Debug for BreachChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachChecker")
            .field("base_url", &self.base_url)
            .field("mode_override", &self.mode_override)
            .finish()
    }
}

fn build_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("treato-auth")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

impl BreachChecker {
    /// Checker for the production HIBP endpoint.
    pub fn new() -> Self {
        Self::with_base_url(HIBP_BASE_URL)
    }

    /// Checker that calls `{base_url}/range/{prefix}`. Tests point this at a local stub.
    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        Self {
            client: build_client(REQUEST_TIMEOUT),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            cache: Mutex::new(PrefixCache::new(CACHE_CAPACITY, CACHE_TTL)),
            mode_override: None,
        }
    }

    /// Production checker whose mode override comes from `PASSWORD_BREACH_CHECK_MODE`.
    /// An unset or unknown value leaves the mode to the stored password policy.
    pub fn from_env() -> Self {
        let mut checker = Self::new();
        checker.mode_override = std::env::var(MODE_ENV)
            .ok()
            .and_then(|v| BreachCheckMode::parse(&v));
        checker
    }

    /// Checker that never makes a request: every password is allowed without a lookup.
    pub fn off() -> Self {
        Self::new().with_mode_override(BreachCheckMode::Off)
    }

    /// Force a mode regardless of the stored password policy.
    pub fn with_mode_override(mut self, mode: BreachCheckMode) -> Self {
        self.mode_override = Some(mode);
        self
    }

    /// Replace the per-request timeout (default 3 s).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.client = build_client(timeout);
        self
    }

    /// Replace the cache bound and lifetime (defaults 10,000 prefixes, 24 h).
    pub fn with_cache(mut self, capacity: usize, ttl: Duration) -> Self {
        self.cache = Mutex::new(PrefixCache::new(capacity, ttl));
        self
    }

    /// The mode forced by the environment or the constructor, if any.
    pub fn mode_override(&self) -> Option<BreachCheckMode> {
        self.mode_override
    }

    /// Number of prefixes currently cached.
    pub fn cached_prefixes(&self) -> usize {
        self.lock_cache().len()
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, PrefixCache> {
        // A poisoned lock only means another thread panicked mid-insert; the map is still usable.
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `password` appears in a known breach.
    ///
    /// Only the 5-character SHA-1 prefix leaves the process.
    pub async fn is_breached(&self, password: &str) -> Result<BreachResult, BreachError> {
        let (prefix, suffix) = split_hash(password);

        let cached = self.lock_cache().get(&prefix);
        let range = match cached {
            Some(range) => range,
            None => {
                let range = std::sync::Arc::new(self.fetch_range(&prefix).await?);
                self.lock_cache()
                    .insert(prefix, std::sync::Arc::clone(&range));
                range
            }
        };
        Ok(lookup(&range, &suffix))
    }

    async fn fetch_range(&self, prefix: &str) -> Result<Range, BreachError> {
        let url = format!("{}/range/{}", self.base_url, prefix);
        let response = self
            .client
            .get(url)
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(classify)?;
        if !response.status().is_success() {
            return Err(BreachError::Status);
        }
        let body = response.bytes().await.map_err(classify)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(BreachError::Parse);
        }
        let text = std::str::from_utf8(&body).map_err(|_| BreachError::Parse)?;
        parse_range(text)
    }
}

impl Default for BreachChecker {
    fn default() -> Self {
        Self::new()
    }
}

/// Map a reqwest error to its class without keeping the error (its text contains the URL,
/// which contains the prefix).
fn classify(e: reqwest::Error) -> BreachError {
    if e.is_timeout() {
        BreachError::Timeout
    } else {
        BreachError::Network
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HIBP's documented example: SHA-1("password") = 5BAA6 + 1E4C9B93F3F0682250B6CF8331B7EE68FD8.
    const PASSWORD_SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    const BODY: &str = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\
        00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n\
        1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n\
        011053FD0102E94D6AE2F8B83D76FAF94F6:1\r\n\
        FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";

    #[test]
    fn sha1_prefix_and_suffix_match_the_documented_example() {
        let (prefix, suffix) = split_hash("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, PASSWORD_SUFFIX);
    }

    #[test]
    fn parses_suffix_count_lines_and_finds_the_suffix() {
        let range = parse_range(BODY).unwrap();
        assert_eq!(
            lookup(&range, PASSWORD_SUFFIX),
            BreachResult::Breached(9_545_824)
        );
        assert_eq!(
            lookup(&range, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"),
            BreachResult::Breached(2)
        );
    }

    #[test]
    fn padding_entries_with_count_zero_are_clean() {
        let range = parse_range(BODY).unwrap();
        assert_eq!(
            lookup(&range, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            BreachResult::Clean
        );
        assert_eq!(
            lookup(&range, "ABCDEF0123456789ABCDEF0123456789ABC"),
            BreachResult::Clean
        );
    }

    #[test]
    fn suffix_match_is_case_insensitive() {
        let range = parse_range(&BODY.to_lowercase()).unwrap();
        assert_eq!(
            lookup(&range, PASSWORD_SUFFIX),
            BreachResult::Breached(9_545_824)
        );
    }

    #[test]
    fn malformed_bodies_are_parse_errors() {
        assert_eq!(parse_range("not a range line"), Err(BreachError::Parse));
        assert_eq!(parse_range("ABC:1"), Err(BreachError::Parse));
        assert_eq!(
            parse_range("1E4C9B93F3F0682250B6CF8331B7EE68FD8:many"),
            Err(BreachError::Parse)
        );
        assert!(parse_range("").unwrap().is_empty());
    }

    fn range_of(n: u32) -> std::sync::Arc<Range> {
        std::sync::Arc::new(vec![([0u8; 18], n)])
    }

    #[test]
    fn cache_is_bounded_and_evicts_the_oldest_insertion() {
        let mut cache = PrefixCache::new(3, CACHE_TTL);
        for (i, p) in ["AAAAA", "BBBBB", "CCCCC", "DDDDD"].into_iter().enumerate() {
            cache.insert(p.to_string(), range_of(i as u32));
        }
        assert_eq!(cache.len(), 3);
        assert!(cache.get("AAAAA").is_none());
        for p in ["BBBBB", "CCCCC", "DDDDD"] {
            assert!(cache.get(p).is_some());
        }
    }

    #[test]
    fn default_cache_bound_is_ten_thousand_prefixes() {
        let mut cache = PrefixCache::new(CACHE_CAPACITY, CACHE_TTL);
        for i in 0..(CACHE_CAPACITY + 50) {
            cache.insert(format!("{i:05X}"), range_of(1));
        }
        assert_eq!(cache.len(), CACHE_CAPACITY);
        assert_eq!(cache.order.len(), CACHE_CAPACITY);
    }

    #[test]
    fn reinserting_a_prefix_does_not_grow_the_cache() {
        let mut cache = PrefixCache::new(2, CACHE_TTL);
        cache.insert("AAAAA".into(), range_of(1));
        cache.insert("AAAAA".into(), range_of(2));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.order.len(), 1);
    }

    #[test]
    fn expired_entries_are_dropped() {
        let mut cache = PrefixCache::new(3, Duration::from_millis(0));
        cache.insert("AAAAA".into(), range_of(1));
        assert!(cache.get("AAAAA").is_none());
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.order.len(), 0);
    }

    #[tokio::test]
    async fn network_error_is_reported_not_panicked() {
        // Port 1 on loopback refuses the connection.
        let checker = BreachChecker::with_base_url("http://127.0.0.1:1");
        let err = checker.is_breached("password").await.unwrap_err();
        assert_eq!(err, BreachError::Network);
        assert_eq!(err.class(), "network");
        assert_eq!(checker.cached_prefixes(), 0);
    }

    #[test]
    fn error_text_never_carries_request_data() {
        for e in [
            BreachError::Timeout,
            BreachError::Network,
            BreachError::Status,
            BreachError::Parse,
        ] {
            let text = format!("{e} {e:?}");
            assert!(!text.contains("5BAA6"));
            assert!(!text.contains("http"));
        }
    }
}
