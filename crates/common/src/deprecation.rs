//! Deprecated public names (`docs/designs/flows-and-contracts.md` §4.3): `contracts/deprecations.toml`
//! as the server reads it.
//!
//! The file is embedded in the binary. It has no entries until the first public name is
//! deprecated, so nothing here fires today. When it has one, the surfaces warn as the design says:
//! a response header for an HTTP operation, a log line and a counter for an authorize parameter,
//! a note when custom CSS is saved, a warning at boot for a config key or an environment variable
//! (`crates/api/src/deprecation.rs` has the request side).
//!
//! `contracts_tests` parses and validates the same file with [`parse`].

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chrono::NaiveDate;
use serde::Deserialize;

/// `contracts/deprecations.toml`, embedded.
const EMBEDDED: &str = include_str!("../../../contracts/deprecations.toml");

/// One entry of `deprecations.toml` (the fields of §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deprecation {
    /// A list's file name without `.txt` (`authorize-params`, `css`, `config`, ...), `openapi`
    /// (HTTP operations; the name is `METHOD /path`), `errors` or `webhooks`.
    pub surface: String,
    /// The name as the list writes it (`part:card-box`, `GET /old`, `telemetry.sign_in_counters`,
    /// `env:OLD_NAME`).
    pub name: String,
    /// What to use instead.
    pub replacement: String,
    pub deprecated_in: String,
    /// `YYYY-MM-DD`.
    pub deprecated_on: String,
    pub removed_in: String,
    pub reason: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    deprecation: Vec<Deprecation>,
}

/// The entries of a `deprecations.toml` text.
pub fn parse(text: &str) -> Result<Vec<Deprecation>, String> {
    toml::from_str::<File>(text)
        .map(|f| f.deprecation)
        .map_err(|e| e.to_string())
}

impl Deprecation {
    /// `deprecated_on` as a Unix time (midnight UTC), for the `Deprecation` header (RFC 9745).
    pub fn deprecated_at(&self) -> Option<i64> {
        NaiveDate::parse_from_str(&self.deprecated_on, "%Y-%m-%d")
            .ok()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|t| t.and_utc().timestamp())
    }

    /// One sentence for a log line or a console list.
    pub fn message(&self) -> String {
        format!(
            "{} {:?} is deprecated since {} and will be removed in {}: use {} ({})",
            self.surface,
            self.name,
            self.deprecated_in,
            self.removed_in,
            self.replacement,
            self.reason
        )
    }
}

/// The deprecated names, looked up by surface and name.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    entries: Vec<Deprecation>,
}

impl Registry {
    pub fn new(entries: Vec<Deprecation>) -> Self {
        Self { entries }
    }

    /// The entries of `contracts/deprecations.toml`. A file that does not parse is a build
    /// problem `contracts_tests` catches; at run time it is read as empty rather than refusing
    /// to boot.
    pub fn embedded() -> &'static Registry {
        static REGISTRY: OnceLock<Registry> = OnceLock::new();
        REGISTRY.get_or_init(|| match parse(EMBEDDED) {
            Ok(entries) => Registry::new(entries),
            Err(e) => {
                eprintln!(
                    "contracts/deprecations.toml does not parse ({e}); no deprecation warnings"
                );
                Registry::default()
            }
        })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn find(&self, surface: &str, name: &str) -> Option<&Deprecation> {
        self.entries
            .iter()
            .find(|d| d.surface == surface && d.name == name)
    }

    pub fn of_surface<'a>(&'a self, surface: &'a str) -> impl Iterator<Item = &'a Deprecation> {
        self.entries.iter().filter(move |d| d.surface == surface)
    }

    /// The deprecated names of the `config` surface that this deployment uses: a key present in
    /// `config_toml` (`section.key`), or the environment variable of a deprecated key or an
    /// `env:NAME` entry that `env` has set. Called once at boot.
    pub fn config_uses(
        &self,
        config_toml: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Vec<&Deprecation> {
        if self.of_surface("config").next().is_none() {
            return Vec::new();
        }
        let in_file = toml_keys(config_toml);
        let set_in_env = |name: &str| env(name).is_some_and(|v| !v.is_empty());
        self.of_surface("config")
            .filter(|d| match d.name.strip_prefix("env:") {
                Some(var) => set_in_env(var),
                None => {
                    in_file.contains(&d.name)
                        || crate::config_keys::CONFIG_KEYS
                            .iter()
                            .filter(|k| k.key == d.name)
                            .flat_map(|k| k.env_names())
                            .any(set_in_env)
                }
            })
            .collect()
    }

    /// [`Self::config_uses`] as one sentence each.
    pub fn config_warnings(
        &self,
        config_toml: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Vec<String> {
        self.config_uses(config_toml, env)
            .into_iter()
            .map(Deprecation::message)
            .collect()
    }
}

/// Every key of a TOML text as `section.key` (an array of tables as `name[].key`).
fn toml_keys(text: &str) -> BTreeSet<String> {
    fn walk(prefix: &str, table: &toml::Table, out: &mut BTreeSet<String>) {
        for (k, v) in table {
            let name = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            out.insert(name.clone());
            match v {
                toml::Value::Table(t) => walk(&name, t, out),
                toml::Value::Array(items) => {
                    for item in items {
                        if let toml::Value::Table(t) = item {
                            walk(&format!("{name}[]"), t, out);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = BTreeSet::new();
    if let Ok(table) = text.parse::<toml::Table>() {
        walk("", &table, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixture entry, since the real file has none.
    fn entry(surface: &str, name: &str) -> Deprecation {
        Deprecation {
            surface: surface.into(),
            name: name.into(),
            replacement: "the new one".into(),
            deprecated_in: "0.2.0".into(),
            deprecated_on: "2026-12-01".into(),
            removed_in: "0.3.0".into(),
            reason: "it was renamed".into(),
        }
    }

    #[test]
    fn the_embedded_file_parses() {
        parse(EMBEDDED).expect("contracts/deprecations.toml parses");
        let _ = Registry::embedded();
    }

    #[test]
    fn a_text_is_parsed_into_entries() {
        let text = r#"
[[deprecation]]
surface = "css"
name = "part:card-box"
replacement = "part:card"
deprecated_in = "0.2.0"
deprecated_on = "2026-12-01"
removed_in = "0.3.0"
reason = "merged"
"#;
        let entries = parse(text).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "part:card-box");
        assert!(parse("[[deprecation]]\nsurface = 1").is_err());
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn deprecated_on_is_a_unix_time() {
        assert_eq!(entry("css", "x").deprecated_at(), Some(1_796_083_200));
        let mut bad = entry("css", "x");
        bad.deprecated_on = "soon".into();
        assert_eq!(bad.deprecated_at(), None);
    }

    #[test]
    fn config_warnings_name_a_key_in_the_file_or_a_variable_that_is_set() {
        let registry = Registry::new(vec![
            entry("config", "telemetry.sign_in_counters"),
            entry("config", "env:OLD_NAME"),
            entry("css", "part:card-box"),
        ]);
        let none = |_: &str| None;
        assert!(registry
            .config_warnings("[server]\nhost = \"x\"", &none)
            .is_empty());
        let in_file = registry.config_warnings("[telemetry]\nsign_in_counters = false", &none);
        assert_eq!(in_file.len(), 1);
        assert!(in_file[0].contains("telemetry.sign_in_counters"));
        // The key's own environment variable counts as using it.
        let by_env = |k: &str| (k == "TELEMETRY_SIGN_IN_COUNTERS").then(|| "off".to_string());
        assert_eq!(registry.config_warnings("", &by_env).len(), 1);
        // An environment variable that is deprecated on its own.
        let old = |k: &str| (k == "OLD_NAME").then(|| "x".to_string());
        let w = registry.config_warnings("", &old);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("OLD_NAME") && w[0].contains("0.3.0"));
        // An empty value is not use.
        let blank = |k: &str| (k == "OLD_NAME").then(String::new);
        assert!(registry.config_warnings("", &blank).is_empty());
        // Nothing deprecated on the surface: nothing to say.
        assert!(Registry::default()
            .config_warnings("[telemetry]\nsign_in_counters = true", &none)
            .is_empty());
    }
}
