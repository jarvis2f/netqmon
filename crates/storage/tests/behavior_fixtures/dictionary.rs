//! Synthetic dictionary values for the traffic behavior fixtures.
//!
//! Names are synthetic labels. They never describe a real product, vendor,
//! service or captured network observation. Use these identifiers so a replay
//! can resolve gateway, application and unknown attribution deterministically.
#![allow(dead_code)] // Consumed by replay tasks that land after this fixture set.

use netqmon_storage::engine::{ApplicationId, GatewayId};

/// Synthetic gateway names embedded in session identifiers.
pub const GATEWAY_MULTI: GatewayId = GatewayId(1);
pub const GATEWAY_SECONDARY: GatewayId = GatewayId(2);

pub const KNOWN_SYNC_APP: ApplicationId = ApplicationId(41);
pub const KNOWN_UPDATE_APP: ApplicationId = ApplicationId(42);
pub const KNOWN_CALL_APP: ApplicationId = ApplicationId(43);
pub const KNOWN_GAME_APP: ApplicationId = ApplicationId(44);
pub const KNOWN_WEB_APP: ApplicationId = ApplicationId(45);
pub const UNKNOWN_APP: ApplicationId = ApplicationId(0);

/// Resolved attribution used by the replay tests: id, label, unknown flag.
pub const APPLICATION_DICTIONARY: &[(ApplicationId, &str, bool)] = &[
    (UNKNOWN_APP, "unattributed", true),
    (KNOWN_SYNC_APP, "synthetic-bulk-upload", false),
    (KNOWN_UPDATE_APP, "synthetic-bulk-download", false),
    (KNOWN_CALL_APP, "synthetic-conference-call", false),
    (KNOWN_GAME_APP, "synthetic-realtime-game", false),
    (KNOWN_WEB_APP, "synthetic-web-browsing", false),
];

pub fn gateway_text(gateway_id: GatewayId) -> String {
    format!("fixture-gw-{}", gateway_id.0)
}

/// Returns the synthetic label for an application id, if present.
pub fn application_label(application_id: ApplicationId) -> Option<&'static str> {
    APPLICATION_DICTIONARY
        .iter()
        .find(|(id, _, _)| *id == application_id)
        .map(|(_, label, _)| *label)
}

/// Derives `is_unknown` authoritatively from `APPLICATION_DICTIONARY`.
pub fn is_unknown_application(application_id: ApplicationId) -> bool {
    APPLICATION_DICTIONARY
        .iter()
        .find(|(id, _, _)| *id == application_id)
        .map_or(true, |(_, _, is_unknown)| *is_unknown)
}
