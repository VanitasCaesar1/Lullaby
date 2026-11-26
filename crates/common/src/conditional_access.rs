use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Conditional access policy — IP allowlisting and device-based MFA enforcement
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConditionalAccessPolicy {
    /// If true, only IPs in `allowed_ips` can log in (when list is non-empty)
    pub ip_allowlist_enabled: bool,
    /// Allowed IP addresses or CIDR ranges (e.g., "10.0.0.0/8", "203.0.113.5")
    pub allowed_ips: Vec<String>,
    /// If true, require MFA from IPs not in `trusted_ips`
    pub require_mfa_untrusted: bool,
    /// IPs that skip the MFA-from-unknown-device check
    pub trusted_ips: Vec<String>,
    /// Allowed countries (ISO 3166-1 alpha-2). Empty = all allowed.
    pub allowed_countries: Vec<String>,
}

impl ConditionalAccessPolicy {
    /// Check if an IP address is allowed to access the system
    pub fn is_ip_allowed(&self, ip: &str) -> bool {
        if !self.ip_allowlist_enabled || self.allowed_ips.is_empty() {
            return true;
        }

        let client_ip: IpAddr = match ip.parse() {
            Ok(ip) => ip,
            Err(_) => return false, // Can't parse = deny
        };

        for allowed in &self.allowed_ips {
            // Exact IP match
            if let Ok(allowed_ip) = allowed.parse::<IpAddr>() {
                if client_ip == allowed_ip {
                    return true;
                }
            }

            // CIDR match
            if let Some((network, prefix_len)) = parse_cidr(allowed) {
                if ip_in_cidr(client_ip, network, prefix_len) {
                    return true;
                }
            }
        }

        false
    }

    /// Check if MFA should be required for this IP
    pub fn should_require_mfa(&self, ip: &str) -> bool {
        if !self.require_mfa_untrusted {
            return false;
        }

        let client_ip: IpAddr = match ip.parse() {
            Ok(ip) => ip,
            Err(_) => return true, // Can't parse = require MFA
        };

        // If IP is in trusted list, no extra MFA needed
        for trusted in &self.trusted_ips {
            if let Ok(trusted_ip) = trusted.parse::<IpAddr>() {
                if client_ip == trusted_ip {
                    return false;
                }
            }
            if let Some((network, prefix_len)) = parse_cidr(trusted) {
                if ip_in_cidr(client_ip, network, prefix_len) {
                    return false;
                }
            }
        }

        true // Untrusted IP → require MFA
    }
}

/// Parse a CIDR string like "10.0.0.0/8" into (IpAddr, prefix_len)
fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        return None;
    }
    let ip: IpAddr = parts[0].parse().ok()?;
    let prefix: u8 = parts[1].parse().ok()?;
    Some((ip, prefix))
}

/// Check if an IP falls within a CIDR range
fn ip_in_cidr(ip: IpAddr, network: IpAddr, prefix_len: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix_len > 32 {
                return false;
            }
            let mask = if prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix_len)
            };
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if prefix_len > 128 {
                return false;
            }
            let ip_bits = u128::from(ip);
            let net_bits = u128::from(net);
            let mask = if prefix_len == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix_len)
            };
            (ip_bits & mask) == (net_bits & mask)
        }
        _ => false, // v4 vs v6 mismatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_ip_match() {
        let policy = ConditionalAccessPolicy {
            ip_allowlist_enabled: true,
            allowed_ips: vec!["203.0.113.5".to_string()],
            ..Default::default()
        };
        assert!(policy.is_ip_allowed("203.0.113.5"));
        assert!(!policy.is_ip_allowed("203.0.113.6"));
    }

    #[test]
    fn test_cidr_match() {
        let policy = ConditionalAccessPolicy {
            ip_allowlist_enabled: true,
            allowed_ips: vec!["10.0.0.0/8".to_string()],
            ..Default::default()
        };
        assert!(policy.is_ip_allowed("10.1.2.3"));
        assert!(policy.is_ip_allowed("10.255.255.255"));
        assert!(!policy.is_ip_allowed("11.0.0.1"));
    }

    #[test]
    fn test_disabled_allows_all() {
        let policy = ConditionalAccessPolicy {
            ip_allowlist_enabled: false,
            allowed_ips: vec!["10.0.0.0/8".to_string()],
            ..Default::default()
        };
        assert!(policy.is_ip_allowed("192.168.1.1"));
    }

    #[test]
    fn test_mfa_untrusted() {
        let policy = ConditionalAccessPolicy {
            require_mfa_untrusted: true,
            trusted_ips: vec!["192.168.0.0/16".to_string()],
            ..Default::default()
        };
        assert!(!policy.should_require_mfa("192.168.1.100")); // Trusted
        assert!(policy.should_require_mfa("8.8.8.8")); // Untrusted
    }
}
