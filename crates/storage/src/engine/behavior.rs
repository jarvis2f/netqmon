//! Optional, transient journal projection tap. No observer runs during a write.
use super::{
    Application, ApplicationId, ContributionKey, ContributionTally, DeviceId, DurabilityPipeline,
    FlowAttribution, FlowScope, FlowSessionKey, TrafficEngine,
};

/// The dimensions used by live Internet analysis. A missing side of a change
/// means that side is outside the Internet ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct InternetSlice {
    pub device_id: DeviceId,
    pub application_id: ApplicationId,
    pub is_unknown: bool,
}

/// One additive delta or a pair of correction legs for the same directed
/// lifetime. The caller supplies the gateway name when formatting session IDs.
#[derive(Clone, Copy, Debug)]
pub struct BehaviorChange {
    pub session: FlowSessionKey,
    pub minute_ms: i64,
    pub before: Option<InternetSlice>,
    pub after: Option<InternetSlice>,
    pub upload: u64,
    pub download: u64,
}

#[derive(Default)]
pub struct BehaviorChanges {
    pub events: Vec<BehaviorChange>,
    pub count: u64,
    pub latest_ms: i64,
    limit: usize,
}

impl BehaviorChanges {
    pub(super) fn record(
        &mut self,
        ingest: &DurabilityPipeline,
        session: FlowSessionKey,
        previous: Option<ContributionKey>,
        current: ContributionKey,
        tally: ContributionTally,
    ) {
        let internet = |key: ContributionKey| {
            (key.scope == FlowScope::Internet).then_some((key.device_id, key.application_id))
        };
        let before = previous.and_then(internet);
        let after = internet(current);
        if before == after || (tally.upload_bytes == 0 && tally.download_bytes == 0) {
            return;
        }
        self.count = self.count.saturating_add(1);
        self.latest_ms = self.latest_ms.max(current.minute_start_ms);
        if self.events.len() >= self.limit {
            return;
        }
        let resolve = |(device_id, application_id): (DeviceId, ApplicationId)| {
            ingest
                .resolve(Application, application_id.0)
                .map(|app| InternetSlice {
                    device_id,
                    application_id,
                    is_unknown: !FlowAttribution::known_dimension(app),
                })
        };
        let old = before.and_then(resolve);
        let new = after.and_then(resolve);
        // A missing dimension or an oversized write leaves count > len. The
        // consumer must discard the whole batch and signal loss.
        if old.is_some() != before.is_some() || new.is_some() != after.is_some() {
            return;
        }
        self.events.push(BehaviorChange {
            session,
            minute_ms: current.minute_start_ms,
            before: old,
            after: new,
            upload: tally.upload_bytes,
            download: tally.download_bytes,
        });
    }
}

impl TrafficEngine {
    /// Capture only changes applied by the supplied write, after journal
    /// admission and deduplication. No recovery replay or checkpoint persists
    /// the tap. Publish only on success, outside the writer lock. A missing
    /// projection means that continuity cannot be guaranteed.
    pub fn capture_behavior_changes<T>(
        &mut self,
        limit: usize,
        write: impl FnOnce(&mut Self) -> T,
    ) -> (T, Option<BehaviorChanges>) {
        if let Some(projection) = &mut self.projection {
            projection.traffic.behavior = Some(Box::new(BehaviorChanges {
                limit,
                ..BehaviorChanges::default()
            }));
        }
        let result = write(self);
        let changes = self
            .projection
            .as_mut()
            .and_then(|p| p.traffic.behavior.take());
        (result, changes.map(|changes| *changes))
    }
}
