use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Rate limit configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RateLimitConfig {
    /// Enable rate limiting
    pub enabled: bool,
    /// Default requests per window
    pub default_limit: u32,
    /// Default window size in seconds
    pub default_window_secs: u64,
    /// Endpoint-specific limits
    pub endpoints: HashMap<String, EndpointLimit>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        let mut endpoints = HashMap::new();

        // Auth endpoints - stricter limits
        endpoints.insert(
            "/login".to_string(),
            EndpointLimit {
                limit: 5,
                window_secs: 60,
            },
        );
        endpoints.insert(
            "/register".to_string(),
            EndpointLimit {
                limit: 3,
                window_secs: 60,
            },
        );
        endpoints.insert(
            "/password/reset/request".to_string(),
            EndpointLimit {
                limit: 3,
                window_secs: 300,
            },
        );
        endpoints.insert(
            "/2fa/totp/verify".to_string(),
            EndpointLimit {
                limit: 5,
                window_secs: 60,
            },
        );

        // Token endpoints
        endpoints.insert(
            "/token".to_string(),
            EndpointLimit {
                limit: 30,
                window_secs: 60,
            },
        );
        endpoints.insert(
            "/refresh".to_string(),
            EndpointLimit {
                limit: 10,
                window_secs: 60,
            },
        );

        // General API - more lenient
        endpoints.insert(
            "/profile".to_string(),
            EndpointLimit {
                limit: 60,
                window_secs: 60,
            },
        );
        endpoints.insert(
            "/sessions".to_string(),
            EndpointLimit {
                limit: 30,
                window_secs: 60,
            },
        );

        Self {
            enabled: true,
            default_limit: 100,
            default_window_secs: 60,
            endpoints,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EndpointLimit {
    pub limit: u32,
    pub window_secs: u64,
}

/// Rate limit entry stored in cache
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitEntry {
    pub count: u32,
    pub window_start: i64,
}

/// Rate limit result
#[derive(Debug, Clone)]
pub struct RateLimitResult {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_at: i64,
    pub retry_after: Option<u64>,
}

impl RateLimitResult {
    pub fn allowed(limit: u32, remaining: u32, reset_at: i64) -> Self {
        Self {
            allowed: true,
            limit,
            remaining,
            reset_at,
            retry_after: None,
        }
    }

    pub fn denied(limit: u32, reset_at: i64, retry_after: u64) -> Self {
        Self {
            allowed: false,
            limit,
            remaining: 0,
            reset_at,
            retry_after: Some(retry_after),
        }
    }
}
