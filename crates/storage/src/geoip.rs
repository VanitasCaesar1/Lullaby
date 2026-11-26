//! GeoIP lookup using MaxMind GeoLite2 database.
//!
//! Resolves IP addresses to country/city for session metadata
//! and anomaly detection. Gracefully returns None when the database
//! is not available or the IP is not found.

use maxminddb::Reader;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// Geographic information resolved from an IP address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoInfo {
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
}

/// GeoIP resolver backed by MaxMind GeoLite2 database.
#[derive(Clone)]
pub struct GeoIpResolver {
    reader: Option<Arc<Reader<Vec<u8>>>>,
    /// Fixed answers by IP string, consulted before the database. Only [`Self::with_fixed`]
    /// sets it; `new` never does.
    fixed: Option<Arc<HashMap<String, GeoInfo>>>,
}

/// MaxMind GeoLite2 City record (subset of fields we need).
#[derive(Deserialize)]
struct GeoLite2City {
    country: Option<GeoCountry>,
    city: Option<GeoCity>,
}

#[derive(Deserialize)]
struct GeoCountry {
    names: Option<std::collections::BTreeMap<String, String>>,
    iso_code: Option<String>,
}

#[derive(Deserialize)]
struct GeoCity {
    names: Option<std::collections::BTreeMap<String, String>>,
}

impl GeoIpResolver {
    /// Load the GeoLite2 database from the given path.
    /// Returns a resolver that returns None for all lookups if the file is missing.
    pub fn new(db_path: &str) -> Self {
        // Also check GEOIP_DB_PATH env var
        let path = std::env::var("GEOIP_DB_PATH").unwrap_or_else(|_| db_path.to_string());

        match Reader::open_readfile(&path) {
            Ok(reader) => {
                tracing::info!(path = %path, "Loaded GeoIP database");
                Self {
                    reader: Some(Arc::new(reader)),
                    fixed: None,
                }
            }
            Err(e) => {
                tracing::info!(
                    "GeoIP database not available ({}): geographic data will be empty",
                    e
                );
                Self {
                    reader: None,
                    fixed: None,
                }
            }
        }
    }

    /// A resolver with no database that answers from `table` (IP string to `country_code`
    /// pairs) and returns `None` for every other address. For tests: the MaxMind reader cannot
    /// be built without a database file, and the repository ships none.
    pub fn with_fixed<'a>(table: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let fixed = table
            .into_iter()
            .map(|(ip, code)| {
                (
                    ip.to_string(),
                    GeoInfo {
                        country: Some(code.to_string()),
                        country_code: Some(code.to_string()),
                        city: None,
                    },
                )
            })
            .collect();
        Self {
            reader: None,
            fixed: Some(Arc::new(fixed)),
        }
    }

    /// Look up geographic info for an IP address.
    /// Returns None if the database is not loaded or the IP is not found.
    pub fn lookup(&self, ip_str: &str) -> Option<GeoInfo> {
        if let Some(fixed) = &self.fixed {
            return fixed.get(ip_str.split(',').next()?.trim()).cloned();
        }
        let reader = self.reader.as_ref()?;

        // Parse IP, handling IPv4-mapped IPv6 and proxied IPs
        let ip_clean = ip_str.split(',').next()?.trim();
        let ip: IpAddr = ip_clean.parse().ok()?;

        // Skip private/loopback IPs
        if ip.is_loopback() {
            return None;
        }

        // maxminddb 0.27: lookup returns a handle; decode yields None when the
        // address has no record.
        let record: GeoLite2City = reader.lookup(ip).ok()?.decode().ok()??;

        let country = record
            .country
            .as_ref()
            .and_then(|c| c.names.as_ref())
            .and_then(|n| n.get("en").cloned());

        let country_code = record.country.as_ref().and_then(|c| c.iso_code.clone());

        let city = record
            .city
            .as_ref()
            .and_then(|c| c.names.as_ref())
            .and_then(|n| n.get("en").cloned());

        Some(GeoInfo {
            country,
            country_code,
            city,
        })
    }
}
