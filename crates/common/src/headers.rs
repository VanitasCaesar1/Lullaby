//! The HTTP headers Lullaby reads or sets by contract (`contracts/headers.txt`,
//! `docs/designs/flows-and-contracts.md` §4.1). One constant per name, so the list the contract
//! registry checks and the code that sends or reads a header cannot drift apart. Names are
//! lowercase, as HTTP/2 writes them.

/// Internal: the resolved client address. Written by the server, never accepted from a caller.
pub const CLIENT_IP: &str = "x-lullaby-client-ip";
/// Internal: how the client address was derived. Never accepted from a caller.
pub const CLIENT_IP_SOURCE: &str = "x-lullaby-client-ip-source";
/// Request: the forwarder key a backend-for-frontend sends to be believed about its user's address.
pub const FORWARDER_KEY: &str = "x-lullaby-forwarder-key";
/// Request: the address a backend-for-frontend names as its user's, with the forwarder key.
pub const END_USER_IP: &str = "x-lullaby-end-user-ip";
/// Request: a step-up proof, minted by `POST /account/step-up`.
pub const STEP_UP: &str = "x-lullaby-step-up";
/// Webhook delivery: Standard Webhooks id (the delivery id).
pub const WEBHOOK_ID: &str = "webhook-id";
/// Webhook delivery: Standard Webhooks timestamp (Unix seconds).
pub const WEBHOOK_TIMESTAMP: &str = "webhook-timestamp";
/// Webhook delivery: Standard Webhooks signature (`v1,<base64 hmac>`).
pub const WEBHOOK_SIGNATURE: &str = "webhook-signature";
/// Webhook delivery, superseded by Standard Webhooks: `sha256=<hex hmac of the body>`.
pub const LEGACY_SIGNATURE: &str = "x-lullaby-signature";
/// Webhook delivery, superseded by the payload's `event`: the event name.
pub const LEGACY_EVENT: &str = "x-lullaby-event";
/// Webhook delivery, superseded by `webhook-id`: the delivery id.
pub const LEGACY_DELIVERY: &str = "x-lullaby-delivery";

/// Every header of the contract with its direction: `request` (a caller sends it to Lullaby),
/// `internal` (Lullaby sets it between its own layers and drops a caller's copy) or `webhook`
/// (Lullaby sends it with a delivery). Exported to `contracts/headers.txt`.
pub const HEADERS: &[(&str, &str)] = &[
    (CLIENT_IP, "direction=internal"),
    (CLIENT_IP_SOURCE, "direction=internal"),
    (FORWARDER_KEY, "direction=request"),
    (END_USER_IP, "direction=request"),
    (STEP_UP, "direction=request"),
    (WEBHOOK_ID, "direction=webhook"),
    (WEBHOOK_TIMESTAMP, "direction=webhook"),
    (WEBHOOK_SIGNATURE, "direction=webhook"),
    (LEGACY_SIGNATURE, "direction=webhook"),
    (LEGACY_EVENT, "direction=webhook"),
    (LEGACY_DELIVERY, "direction=webhook"),
];
