//! Who hears how each delivery went. The email and SMS services tell a [`DeliveryObserver`] the
//! outcome of every attempt (the console's status line); the observer never sees an address, a
//! code or a body, only the channel, the provider and, for a failure, its class and a fixed-form
//! reason.

use lullaby_common::messaging::{Channel, DeliveryFailure};

/// Told the outcome of every delivery attempt. Called on the request path: it must not block.
pub trait DeliveryObserver: Send + Sync {
    fn record(
        &self,
        channel: Channel,
        provider: &'static str,
        outcome: Result<(), &DeliveryFailure>,
    );
}
