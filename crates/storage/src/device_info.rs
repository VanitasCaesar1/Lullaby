//! User-Agent parsing for structured device metadata.
//!
//! Extracts OS, browser, and device type from the User-Agent header
//! to show human-readable session info like "Chrome on macOS" or "iPhone 15 Pro".

use serde::{Deserialize, Serialize};

/// Structured device information parsed from User-Agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Human-readable device name ("Chrome on macOS", "Safari on iPhone")
    pub device_name: String,
    /// Device category: "desktop", "mobile", "tablet", "bot", "unknown"
    pub device_type: String,
    /// Operating system ("macOS 14.1", "iOS 17.2", "Windows 11", "Android 14")
    pub os: String,
    /// Browser name ("Chrome 121", "Safari 17", "Firefox 122")
    pub browser: String,
}

/// Parse a User-Agent string into structured device info.
///
/// Handles three categories:
/// 1. Treato mobile apps (Expo/React Native) — custom UA format
/// 2. Standard browsers — parsed by woothee
/// 3. Unknown — graceful fallback
///
/// Also accepts optional X-Device-Name and X-Device-OS headers
/// for richer mobile app identification.
pub fn parse_user_agent(ua: &str) -> DeviceInfo {
    // ── 1. Treato mobile app detection ──
    // React Native/Expo sends UAs like:
    //   "Treato/1.0 (com.treato.app; build:42; iOS 18.0) Expo/54"
    //   "okhttp/4.12.0" (Android default)
    //   "Treato-Clinic/1.0 (com.treato.clinic; iOS 17.2)"
    // woothee can't parse these, so we handle them first.
    let ua_lower = ua.to_lowercase();

    // Expo Go names the bundle too ("Expo/54.0.0 (com.treato.app; iOS 18.0)"),
    // so it must be told apart before the bundle id match below.
    let is_expo_go = ua_lower.starts_with("expo/") || ua_lower.contains("exponent");

    if ua_lower.starts_with("treato/") || (ua_lower.contains("com.treato.app") && !is_expo_go) {
        let os = extract_os_from_ua(ua)
            .or_else(|| ios_from_darwin(&ua_lower))
            .unwrap_or_else(|| "Mobile".to_string());
        return DeviceInfo {
            device_name: format!("Treato Mobile · {}", os),
            device_type: "mobile".to_string(),
            os,
            browser: "Treato Mobile".to_string(),
        };
    }

    if ua_lower.starts_with("treato-clinic/") || ua_lower.contains("com.treato.clinic") {
        let os = extract_os_from_ua(ua).unwrap_or_else(|| "Mobile".to_string());
        return DeviceInfo {
            device_name: format!("Treato Clinic · {}", os),
            device_type: "mobile".to_string(),
            os,
            browser: "Treato Clinic".to_string(),
        };
    }

    // okhttp is Android's default HTTP client (used by React Native on Android)
    if ua_lower.starts_with("okhttp/") {
        return DeviceInfo {
            device_name: "Treato Mobile · Android".to_string(),
            device_type: "mobile".to_string(),
            os: "Android".to_string(),
            browser: "Treato Mobile".to_string(),
        };
    }

    // Expo Go sends its own UA during development
    if is_expo_go || ua_lower.contains("expo/") {
        let os = extract_os_from_ua(ua).unwrap_or_else(|| "Mobile".to_string());
        return DeviceInfo {
            device_name: format!("Treato (Dev) · {}", os),
            device_type: "mobile".to_string(),
            os,
            browser: "Expo Go".to_string(),
        };
    }

    // iOS native networking (React Native fetch, NSURLSession) sends
    // "<App>/<build> CFNetwork/<v> Darwin/<v>" with no browser or OS name.
    if ua_lower.contains("cfnetwork/") && ua_lower.contains("darwin/") {
        let app = ua.split('/').next().unwrap_or("").trim();
        let app = if app.is_empty() || app.eq_ignore_ascii_case("cfnetwork") {
            "App"
        } else {
            app
        };
        let os = ios_from_darwin(&ua_lower).unwrap_or_else(|| "iOS".to_string());
        return DeviceInfo {
            device_name: format!("{} · {}", app.replace(['-', '_'], " "), os),
            device_type: "mobile".to_string(),
            os,
            browser: app.to_string(),
        };
    }

    // ── 2. Standard browser detection via woothee ──
    let parser = woothee::parser::Parser::new();

    // Junk values woothee returns for unrecognized UAs — treat as unknown.
    // Covers: "UNKNOWN", "device", "Device", "DEVICE", empty, and partial junk
    // like "UNKNOWN UNKNOWN" (os + os_version both unknown).
    let is_junk = |s: &str| {
        let lower = s.to_lowercase().trim().to_string();
        lower.is_empty()
            || lower == "unknown"
            || lower == "device"
            || lower == "misc"
            || lower == "other"
            || lower == "unknown unknown"
            || lower == "device device"
    };

    match parser.parse(ua) {
        Some(result) if result.name != woothee::woothee::VALUE_UNKNOWN && !is_junk(result.name) => {
            let os = if result.os_version != woothee::woothee::VALUE_UNKNOWN {
                format!("{} {}", result.os, result.os_version)
            } else {
                result.os.to_string()
            };

            let browser = if result.version != woothee::woothee::VALUE_UNKNOWN {
                format!("{} {}", result.name, result.version)
            } else {
                result.name.to_string()
            };

            let device_type = match result.category {
                "smartphone" => "mobile",
                "mobilephone" => "mobile",
                "pc" => "desktop",
                "crawler" => "bot",
                "appliance" => "other",
                _ => "unknown",
            };

            // Guard against junk OS values producing "Chrome on device" etc.
            let os_display = if is_junk(&os) {
                "Unknown OS".to_string()
            } else {
                os.clone()
            };
            let browser_display = if is_junk(&browser) {
                "Unknown browser".to_string()
            } else {
                browser.clone()
            };

            let device_name = match device_type {
                "bot" => format!("Bot: {}", result.name),
                _ => format!("{} on {}", browser_display, os_display),
            };

            DeviceInfo {
                device_name,
                device_type: device_type.to_string(),
                os: if is_junk(&os) {
                    "Unknown".to_string()
                } else {
                    os
                },
                browser: if is_junk(&browser) {
                    "Unknown".to_string()
                } else {
                    browser
                },
            }
        }
        _ => DeviceInfo {
            device_name: "Unknown device".to_string(),
            device_type: "unknown".to_string(),
            os: "Unknown".to_string(),
            browser: "Unknown".to_string(),
        },
    }
}

/// iOS version from a "Darwin/<major>" token: Darwin 25 is iOS 26, Darwin 20
/// to 24 are iOS 14 to 18 (the majors move together).
fn ios_from_darwin(ua_lower: &str) -> Option<String> {
    let major = ua_lower
        .split("darwin/")
        .nth(1)?
        .split('.')
        .next()?
        .trim()
        .parse::<u32>()
        .ok()?;
    match major {
        d if d >= 25 => Some(format!("iOS {}", d + 1)),
        d if d >= 20 => Some(format!("iOS {}", d - 6)),
        _ => None,
    }
}

/// Build DeviceInfo from explicit headers (preferred for mobile apps).
/// Falls back to User-Agent parsing if headers are missing.
pub fn device_info_from_headers(
    ua: &str,
    device_name_header: Option<&str>,
    device_os_header: Option<&str>,
) -> DeviceInfo {
    // If explicit headers are provided, use them directly
    if let (Some(name), Some(os)) = (device_name_header, device_os_header) {
        let name = name.trim();
        let os = os.trim();
        // Reject junk values like "device", "unknown", empty strings
        let is_valid = |s: &str| {
            !s.is_empty()
                && s.to_lowercase() != "device"
                && s.to_lowercase() != "unknown"
                && s.to_lowercase() != "null"
        };
        if is_valid(name) && is_valid(os) {
            let device_type =
                if os.to_lowercase().contains("ios") || os.to_lowercase().contains("android") {
                    "mobile"
                } else {
                    "desktop"
                };
            return DeviceInfo {
                device_name: format!("{} · {}", name, os),
                device_type: device_type.to_string(),
                os: os.to_string(),
                browser: name.to_string(),
            };
        }
    }
    // Fall back to UA parsing
    parse_user_agent(ua)
}

/// Extract OS name from a Treato-style User-Agent string.
/// Looks for patterns like "iOS 18.0", "Android 14", etc.
fn extract_os_from_ua(ua: &str) -> Option<String> {
    // Match "iOS X.Y" or "iPhone OS X_Y"
    if let Some(pos) = ua.find("iOS ") {
        let rest = &ua[pos + 4..];
        let version: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if !version.is_empty() {
            return Some(format!("iOS {}", version));
        }
        return Some("iOS".to_string());
    }
    if ua.contains("iPhone") || ua.contains("iPad") {
        return Some("iOS".to_string());
    }
    // Match "Android X.Y"
    if let Some(pos) = ua.find("Android ") {
        let rest = &ua[pos + 8..];
        let version: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if !version.is_empty() {
            return Some(format!("Android {}", version));
        }
        return Some("Android".to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_chrome_macos() {
        let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36";
        let info = parse_user_agent(ua);
        assert_eq!(info.device_type, "desktop");
        assert!(info.browser.contains("Chrome"));
    }

    #[test]
    fn test_parse_safari_iphone() {
        let ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1";
        let info = parse_user_agent(ua);
        assert_eq!(info.device_type, "mobile");
        assert!(info.browser.contains("Safari"));
    }

    #[test]
    fn test_parse_treato_mobile_ios() {
        let ua = "Treato/1.0 (com.treato.app; build:42; iOS 18.0) Expo/54";
        let info = parse_user_agent(ua);
        assert_eq!(info.device_type, "mobile");
        assert_eq!(info.browser, "Treato Mobile");
        assert!(info.os.contains("iOS"));
        assert!(info.device_name.contains("Treato Mobile"));
    }

    #[test]
    fn test_parse_treato_clinic() {
        let ua = "Treato-Clinic/1.0 (com.treato.clinic; iOS 17.2)";
        let info = parse_user_agent(ua);
        assert_eq!(info.device_type, "mobile");
        assert_eq!(info.browser, "Treato Clinic");
        assert!(info.device_name.contains("Treato Clinic"));
    }

    #[test]
    fn test_parse_okhttp_android() {
        let ua = "okhttp/4.12.0";
        let info = parse_user_agent(ua);
        assert_eq!(info.device_type, "mobile");
        assert_eq!(info.os, "Android");
    }

    #[test]
    fn test_parse_expo_go() {
        let ua = "Expo/54.0.0 (com.treato.app; iOS 18.0)";
        let info = parse_user_agent(ua);
        assert_eq!(info.device_type, "mobile");
        assert!(info.device_name.contains("Dev"));
    }

    #[test]
    fn test_parse_ios_native_networking() {
        let info = parse_user_agent("TreatoDoctors/42 CFNetwork/3826.500.111 Darwin/25.0.0");
        assert_eq!(info.device_type, "mobile");
        assert_eq!(info.os, "iOS 26");
        assert_eq!(info.device_name, "TreatoDoctors · iOS 26");
        // A Treato app UA keeps its app name and gains the iOS version.
        let treato = parse_user_agent("Treato/1 CFNetwork/1568 Darwin/24.1.0");
        assert_eq!(treato.device_name, "Treato Mobile · iOS 18");
    }

    #[test]
    fn test_parse_empty() {
        let info = parse_user_agent("");
        assert_eq!(info.device_type, "unknown");
        assert_eq!(info.device_name, "Unknown device");
    }

    #[test]
    fn test_device_info_from_headers() {
        let info = device_info_from_headers("", Some("iPhone 15 Pro"), Some("iOS 18.0"));
        assert_eq!(info.device_type, "mobile");
        assert!(info.device_name.contains("iPhone 15 Pro"));
        assert!(info.device_name.contains("iOS 18.0"));
    }

    #[test]
    fn test_device_info_from_headers_fallback() {
        let ua = "Treato/1.0 (com.treato.app; iOS 18.0)";
        let info = device_info_from_headers(ua, None, None);
        assert_eq!(info.browser, "Treato Mobile");
    }

    #[test]
    fn test_junk_ua_does_not_produce_device_on_device() {
        // woothee may return "device" for unrecognized UAs — we must catch this
        let info = parse_user_agent("some-random-http-client/1.0");
        assert!(
            !info.device_name.to_lowercase().contains("device on device"),
            "device_name should not be 'device on device', got: {}",
            info.device_name
        );
    }

    #[test]
    fn test_no_junk_device_names() {
        // Various UAs that could produce junk device names
        let junk_uas = [
            "some-random-http-client/1.0",
            "curl/7.88.1",
            "PostmanRuntime/7.36.0",
            "python-requests/2.31.0",
            "",
            "Mozilla/5.0",
            "okhttp/4.12.0", // Android default (should be caught by Treato detection)
        ];

        for ua in junk_uas {
            let info = parse_user_agent(ua);
            let lower = info.device_name.to_lowercase();
            assert!(
                !lower.contains("device on device"),
                "UA '{}' produced junk device_name: {}",
                ua,
                info.device_name
            );
            assert!(
                !lower.contains("unknown on unknown"),
                "UA '{}' produced junk device_name: {}",
                ua,
                info.device_name
            );
        }
    }

    #[test]
    fn test_junk_header_values_fall_back_to_ua() {
        let ua = "Treato/1.0 (com.treato.app; iOS 18.0)";
        // "device" and "unknown" should be rejected as junk
        let info = device_info_from_headers(ua, Some("device"), Some("device"));
        assert_eq!(info.browser, "Treato Mobile");

        let info2 = device_info_from_headers(ua, Some("unknown"), Some("unknown"));
        assert_eq!(info2.browser, "Treato Mobile");

        let info3 = device_info_from_headers(ua, Some(""), Some("iOS 18"));
        assert_eq!(info3.browser, "Treato Mobile");
    }
}
