use lullaby_common::{RateLimitConfig, RateLimitEntry, RateLimitResult};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// In-memory rate limiter using sliding window algorithm
pub struct RateLimiter {
    config: RateLimitConfig,
    /// Map of key -> (count, window_start_timestamp)
    entries: Arc<RwLock<HashMap<String, RateLimitEntry>>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            entries: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Get current timestamp in seconds
    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// Build rate limit key from identifier and endpoint
    fn build_key(identifier: &str, endpoint: &str) -> String {
        format!("{}:{}", identifier, endpoint)
    }

    /// Get limit and window for an endpoint
    fn get_limit_for_endpoint(&self, endpoint: &str) -> (u32, u64) {
        // Check for exact match first
        if let Some(limit) = self.config.endpoints.get(endpoint) {
            return (limit.limit, limit.window_secs);
        }

        // Check for prefix match (e.g., /admin/* matches /admin/users)
        for (pattern, limit) in &self.config.endpoints {
            if pattern.ends_with('*') {
                let prefix = &pattern[..pattern.len() - 1];
                if endpoint.starts_with(prefix) {
                    return (limit.limit, limit.window_secs);
                }
            }
        }

        // Default limits
        (self.config.default_limit, self.config.default_window_secs)
    }

    /// Check if request is allowed and update counter
    pub fn check(&self, identifier: &str, endpoint: &str) -> RateLimitResult {
        if !self.config.enabled {
            return RateLimitResult::allowed(u32::MAX, u32::MAX, 0);
        }

        let key = Self::build_key(identifier, endpoint);
        let (limit, window_secs) = self.get_limit_for_endpoint(endpoint);
        let now = Self::now_secs();
        let window_start = now - (now % window_secs as i64);
        let reset_at = window_start + window_secs as i64;

        let mut entries = self.entries.write().unwrap();

        let entry = entries.entry(key).or_insert(RateLimitEntry {
            count: 0,
            window_start,
        });

        // Check if we're in a new window
        if entry.window_start < window_start {
            entry.count = 0;
            entry.window_start = window_start;
        }

        // Check if limit exceeded
        if entry.count >= limit {
            let retry_after = (reset_at - now) as u64;
            return RateLimitResult::denied(limit, reset_at, retry_after);
        }

        // Increment counter
        entry.count += 1;
        let remaining = limit.saturating_sub(entry.count);

        RateLimitResult::allowed(limit, remaining, reset_at)
    }

    /// Check without incrementing (for inspection)
    pub fn peek(&self, identifier: &str, endpoint: &str) -> RateLimitResult {
        if !self.config.enabled {
            return RateLimitResult::allowed(u32::MAX, u32::MAX, 0);
        }

        let key = Self::build_key(identifier, endpoint);
        let (limit, window_secs) = self.get_limit_for_endpoint(endpoint);
        let now = Self::now_secs();
        let window_start = now - (now % window_secs as i64);
        let reset_at = window_start + window_secs as i64;

        let entries = self.entries.read().unwrap();

        if let Some(entry) = entries.get(&key) {
            if entry.window_start >= window_start {
                let remaining = limit.saturating_sub(entry.count);
                if entry.count >= limit {
                    let retry_after = (reset_at - now) as u64;
                    return RateLimitResult::denied(limit, reset_at, retry_after);
                }
                return RateLimitResult::allowed(limit, remaining, reset_at);
            }
        }

        RateLimitResult::allowed(limit, limit, reset_at)
    }

    /// Reset rate limit for a specific key
    pub fn reset(&self, identifier: &str, endpoint: &str) {
        let key = Self::build_key(identifier, endpoint);
        let mut entries = self.entries.write().unwrap();
        entries.remove(&key);
    }

    /// Clean up expired entries (call periodically)
    pub fn cleanup(&self) {
        let now = Self::now_secs();
        let max_window = self.config.default_window_secs as i64;

        let mut entries = self.entries.write().unwrap();
        entries.retain(|_, entry| now - entry.window_start < max_window * 2);
    }

    /// Get current entry count (for monitoring)
    pub fn entry_count(&self) -> usize {
        self.entries.read().unwrap().len()
    }
}

/// Rate limiter with IP-based and user-based limits
pub struct CompositeRateLimiter {
    /// IP-based rate limiter (for unauthenticated requests)
    ip_limiter: RateLimiter,
    /// User-based rate limiter (for authenticated requests)
    user_limiter: RateLimiter,
}

impl CompositeRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            ip_limiter: RateLimiter::new(config.clone()),
            user_limiter: RateLimiter::new(config),
        }
    }

    /// Check rate limit for IP address
    pub fn check_ip(&self, ip: &str, endpoint: &str) -> RateLimitResult {
        self.ip_limiter.check(&format!("ip:{}", ip), endpoint)
    }

    /// Check rate limit for authenticated user
    pub fn check_user(&self, user_id: &str, endpoint: &str) -> RateLimitResult {
        self.user_limiter
            .check(&format!("user:{}", user_id), endpoint)
    }

    /// Check both IP and user limits, return the more restrictive
    pub fn check(&self, ip: &str, user_id: Option<&str>, endpoint: &str) -> RateLimitResult {
        let ip_result = self.check_ip(ip, endpoint);

        if let Some(uid) = user_id {
            let user_result = self.check_user(uid, endpoint);

            // Return the more restrictive result
            if !ip_result.allowed {
                return ip_result;
            }
            if !user_result.allowed {
                return user_result;
            }

            // Both allowed, return the one with fewer remaining
            if user_result.remaining < ip_result.remaining {
                return user_result;
            }
        }

        ip_result
    }

    /// Cleanup expired entries
    pub fn cleanup(&self) {
        self.ip_limiter.cleanup();
        self.user_limiter.cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rate_limiter_allows_within_limit() {
        let config = RateLimitConfig {
            enabled: true,
            default_limit: 5,
            default_window_secs: 60,
            endpoints: HashMap::new(),
        };
        let limiter = RateLimiter::new(config);

        for i in 0..5 {
            let result = limiter.check("test-ip", "/api/test");
            assert!(result.allowed, "Request {} should be allowed", i);
            assert_eq!(result.remaining, 4 - i);
        }
    }

    #[test]
    fn test_rate_limiter_denies_over_limit() {
        let config = RateLimitConfig {
            enabled: true,
            default_limit: 3,
            default_window_secs: 60,
            endpoints: HashMap::new(),
        };
        let limiter = RateLimiter::new(config);

        for _ in 0..3 {
            let result = limiter.check("test-ip", "/api/test");
            assert!(result.allowed);
        }

        let result = limiter.check("test-ip", "/api/test");
        assert!(!result.allowed);
        assert!(result.retry_after.is_some());
    }

    #[test]
    fn test_rate_limiter_disabled() {
        let config = RateLimitConfig {
            enabled: false,
            default_limit: 1,
            default_window_secs: 60,
            endpoints: HashMap::new(),
        };
        let limiter = RateLimiter::new(config);

        for _ in 0..100 {
            let result = limiter.check("test-ip", "/api/test");
            assert!(result.allowed);
        }
    }
}
