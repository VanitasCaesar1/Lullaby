//! SCIM 2.0 directory sync (enterprise SSO phase E, `docs/designs/enterprise-sso-scim-phase-e.md`).
//!
//! `scim_v2` gives the models and the RFC 7644 filter and PATCH-path grammar (E0); `types` holds
//! the tolerance layer for what Entra and Okta really send; `errors` is SCIM's own error body;
//! `middleware` authenticates a directory token and limits failed attempts; `discovery` answers
//! `ServiceProviderConfig`, `ResourceTypes` and `Schemas`. The routes live under
//! `/scim/v2/:directory_id`, class `RouteClass::Scim`, and answer a SCIM `404` unless
//! `SCIM_ENABLED` is true.
pub mod audit;
pub mod discovery;
pub mod errors;
pub mod filter_sql;
pub mod groups;
pub mod matching;
pub mod metrics;
pub mod middleware;
pub mod patch;
pub mod resource;
pub mod types;
pub mod users;

#[cfg(test)]
mod deactivation_tests;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod groups_tests;
#[cfg(test)]
mod middleware_tests;
#[cfg(test)]
mod spike_tests;
#[cfg(test)]
mod users_patch_tests;
#[cfg(test)]
mod users_tests;
#[cfg(test)]
mod users_write_tests;
#[cfg(test)]
mod worker_tests;
