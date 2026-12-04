use super::*;
use std::borrow::Borrow;
use std::fmt;
use std::sync::{Arc, OnceLock};

/// Session cursor identifier shared by every cold index that references it.
///
/// The cold summaries keep the same identifier in their ordered entry set and
/// in the auxiliary lookup index, so a single `Arc<str>` allocation backs both.
/// It serializes exactly like a plain string to keep checkpoint compatibility.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct SharedSessionId(Arc<str>);

impl SharedSessionId {
    pub(super) fn new(value: &str) -> Self {
        Self(Arc::from(value))
    }

    /// Zero-allocation lower bound for ordered range scans.
    pub(super) fn empty() -> Self {
        static EMPTY: OnceLock<Arc<str>> = OnceLock::new();
        Self(Arc::clone(EMPTY.get_or_init(|| Arc::from(""))))
    }

    /// Adopt an existing shared cursor id without allocating again.
    pub(super) fn from_arc(value: Arc<str>) -> Self {
        Self(value)
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SharedSessionId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SharedSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for SharedSessionId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SharedSessionId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self(Arc::from(value)))
    }
}

/// Identity of an un-ended session's agent policy flow. Lifecycle events may
/// carry a fresh `first_seen_unix_ms`, so this index is used before falling
/// back to a legacy tuple match.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct PolicyLifecycleKey {
    pub(super) gateway_id: GatewayId,
    pub(super) boot_id: BootId,
    pub(super) flow_id: PolicyFlowId,
    pub(super) direction: Direction,
}

pub(super) fn default_max_app_org_entries() -> usize {
    DEFAULT_MAX_APP_ORG_ENTRIES
}

pub(super) fn default_max_dest_meta_entries() -> usize {
    DEFAULT_MAX_DEST_META_ENTRIES
}

pub(super) fn default_max_group_entries() -> usize {
    DEFAULT_MAX_GROUP_SESSION_ENTRIES
}

pub(super) fn default_max_summary_devices() -> usize {
    DEFAULT_MAX_SUMMARY_DEVICES_PER_KEY
}

pub(super) fn default_max_device_traffic_timestamps() -> usize {
    DEFAULT_MAX_DEVICE_TRAFFIC_TIMESTAMPS
}

pub(super) fn default_max_timestamps_per_device() -> usize {
    DEFAULT_MAX_TIMESTAMPS_PER_DEVICE
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct AppOrgEntry {
    pub(super) organization_id: OrganizationId,
    pub(super) last_seen_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct LatestAppOrg {
    pub(super) entries: HashMap<ApplicationId, AppOrgEntry>,
    #[serde(skip)]
    pub(super) order: BTreeSet<(u64, u64)>,
    #[serde(skip, default = "default_max_app_org_entries")]
    pub(super) max_entries: usize,
}

impl Default for LatestAppOrg {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeSet::new(),
            max_entries: DEFAULT_MAX_APP_ORG_ENTRIES,
        }
    }
}

impl LatestAppOrg {
    pub(super) fn rebuild_order(&mut self) {
        self.max_entries = DEFAULT_MAX_APP_ORG_ENTRIES;
        self.order = self
            .entries
            .iter()
            .map(|(&app_id, entry)| (entry.last_seen_at_ms, app_id.0))
            .collect();
    }

    pub(super) fn observe(
        &mut self,
        ingest: &DurabilityPipeline,
        app_id: ApplicationId,
        org_id: OrganizationId,
        last_seen_at_ms: u64,
    ) {
        if app_id.0 == 0
            || org_id.0 == 0
            || matches!(
                ingest.resolve(Application, app_id.0),
                None | Some("" | "unknown")
            )
        {
            return;
        }
        let Some(org_name) = ingest.resolve(Organization, org_id.0) else {
            return;
        };
        if matches!(org_name, "" | "unknown") {
            return;
        }
        match self.entries.entry(app_id) {
            std::collections::hash_map::Entry::Vacant(vacant) => {
                vacant.insert(AppOrgEntry {
                    organization_id: org_id,
                    last_seen_at_ms,
                });
                self.order.insert((last_seen_at_ms, app_id.0));
                self.evict_excess();
            }
            std::collections::hash_map::Entry::Occupied(mut occupied) => {
                let current = *occupied.get();
                let current_name = ingest
                    .resolve(Organization, current.organization_id.0)
                    .unwrap_or("");
                if (last_seen_at_ms, org_name) > (current.last_seen_at_ms, current_name) {
                    self.order.remove(&(current.last_seen_at_ms, app_id.0));
                    occupied.insert(AppOrgEntry {
                        organization_id: org_id,
                        last_seen_at_ms,
                    });
                    self.order.insert((last_seen_at_ms, app_id.0));
                }
            }
        }
    }

    pub(super) fn refresh_if_replaced(
        &mut self,
        ingest: &DurabilityPipeline,
        sessions: &HashMap<FlowSessionKey, Session>,
        has_cold: bool,
        old_app: ApplicationId,
        old_org: OrganizationId,
        old_ls: u64,
    ) {
        let Some(current) = self.entries.get(&old_app).copied() else {
            return;
        };
        if current.organization_id != old_org || current.last_seen_at_ms != old_ls {
            return;
        }
        let mut best: Option<(u64, &str, OrganizationId)> = None;
        for session in sessions.values() {
            let fact = &session.fact;
            if !session.has_traffic() || fact.application_id != old_app {
                continue;
            }
            let Some(org_name) = ingest.resolve(Organization, fact.organization_id.0) else {
                continue;
            };
            if matches!(org_name, "" | "unknown") {
                continue;
            }
            if best.is_none_or(|(ls, name, _)| (fact.last_seen_at_ms, org_name) > (ls, name)) {
                best = Some((fact.last_seen_at_ms, org_name, fact.organization_id));
            }
        }
        if let Some((ls, _, org_id)) = best {
            self.order.remove(&(current.last_seen_at_ms, old_app.0));
            self.entries.insert(
                old_app,
                AppOrgEntry {
                    organization_id: org_id,
                    last_seen_at_ms: ls,
                },
            );
            self.order.insert((ls, old_app.0));
        } else if !has_cold {
            self.order.remove(&(current.last_seen_at_ms, old_app.0));
            self.entries.remove(&old_app);
        }
    }

    pub(super) fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(&(ls, app_raw)) = self.order.first() {
            if ls >= cutoff_ms {
                break;
            }
            self.order.pop_first();
            self.entries.remove(&ApplicationId(app_raw));
        }
    }

    pub(super) fn evict_excess(&mut self) {
        while self.entries.len() > self.max_entries {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&ApplicationId(victim));
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct DestMetaEntry {
    pub(super) last_seen_at_ms: u64,
    pub(super) best_domain: Option<(u64, String)>,
    pub(super) best_app: Option<(u64, ApplicationId)>,
    pub(super) clients: BTreeMap<DeviceId, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct LatestDestinationMeta {
    pub(super) entries: HashMap<IpAddr, DestMetaEntry>,
    #[serde(skip)]
    pub(super) order: BTreeSet<(u64, IpAddr)>,
    #[serde(skip, default = "default_max_dest_meta_entries")]
    pub(super) max_entries: usize,
    #[serde(skip, default = "default_max_summary_devices")]
    pub(super) max_devices_per_key: usize,
}

impl Default for LatestDestinationMeta {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeSet::new(),
            max_entries: DEFAULT_MAX_DEST_META_ENTRIES,
            max_devices_per_key: DEFAULT_MAX_SUMMARY_DEVICES_PER_KEY,
        }
    }
}

impl LatestDestinationMeta {
    pub(super) fn rebuild_order(&mut self) {
        self.max_entries = DEFAULT_MAX_DEST_META_ENTRIES;
        self.max_devices_per_key = DEFAULT_MAX_SUMMARY_DEVICES_PER_KEY;
        self.order = self
            .entries
            .iter()
            .map(|(&ip, entry)| (entry.last_seen_at_ms, ip))
            .collect();
    }

    pub(super) fn observe_fact(
        &mut self,
        ingest: &DurabilityPipeline,
        fact: &FlowSessionFact,
        add_dev: bool,
    ) {
        let ip = fact.key.remote_ip;
        let ls = fact.last_seen_at_ms;
        let domain = (fact.domain_id.0 != 0)
            .then(|| ingest.resolve(Domain, fact.domain_id.0))
            .flatten();
        let app = (fact.application_id.0 != 0)
            .then(|| ingest.resolve(Application, fact.application_id.0))
            .flatten()
            .filter(|name| !name.is_empty() && *name != "unknown")
            .map(|name| (fact.application_id, name));

        let is_new = !self.entries.contains_key(&ip);
        let entry = self.entries.entry(ip).or_insert_with(|| DestMetaEntry {
            last_seen_at_ms: ls,
            best_domain: None,
            best_app: None,
            clients: BTreeMap::new(),
        });
        if is_new {
            self.order.insert((ls, ip));
        } else if ls > entry.last_seen_at_ms {
            self.order.remove(&(entry.last_seen_at_ms, ip));
            entry.last_seen_at_ms = ls;
            self.order.insert((ls, ip));
        }
        if add_dev && fact.device_id != DeviceId::UNIDENTIFIED {
            *entry.clients.entry(fact.device_id).or_insert(0) += 1;
            while entry.clients.len() > self.max_devices_per_key {
                entry.clients.pop_first();
            }
        }
        if let Some(dom) = domain
            && entry
                .best_domain
                .as_ref()
                .is_none_or(|(cur_ls, cur_dom)| (ls, dom) > (*cur_ls, cur_dom.as_str()))
        {
            entry.best_domain = Some((ls, dom.to_owned()));
        }
        if let Some((app_id, app_name)) = app
            && entry.best_app.is_none_or(|(cur_ls, cur_id)| {
                let cur_name = ingest.resolve(Application, cur_id.0).unwrap_or("");
                (ls, app_name) > (cur_ls, cur_name)
            })
        {
            entry.best_app = Some((ls, app_id));
        }
        if is_new {
            self.evict_excess();
        }
    }

    pub(super) fn update_session(
        &mut self,
        ingest: &DurabilityPipeline,
        sessions: &HashMap<FlowSessionKey, Session>,
        sessions_by_remote_ip: &HashMap<IpAddr, Vec<FlowSessionKey>>,
        has_cold: bool,
        old: SessionSummaryState,
        new_fact: &FlowSessionFact,
    ) {
        let ip = new_fact.key.remote_ip;
        let dev_changed = old.device_id != new_fact.device_id;
        if dev_changed && let Some(entry) = self.entries.get_mut(&ip) {
            decrement_device_client(&mut entry.clients, old.device_id);
        }
        self.observe_fact(ingest, new_fact, dev_changed);

        let domain_replaced = old.domain_id.0 != 0 && old.domain_id != new_fact.domain_id;
        let app_replaced =
            old.application_id.0 != 0 && old.application_id != new_fact.application_id;
        if (domain_replaced || app_replaced)
            && let Some(entry) = self.entries.get_mut(&ip)
        {
            let old_domain_held = domain_replaced
                && entry.best_domain.as_ref().is_some_and(|(ls, dom)| {
                    *ls == old.last_seen_at_ms
                        && ingest.resolve(Domain, old.domain_id.0) == Some(dom.as_str())
                });
            let old_app_held = app_replaced
                && entry.best_app.is_some_and(|(ls, app_id)| {
                    ls == old.last_seen_at_ms && app_id == old.application_id
                });
            if old_domain_held || old_app_held {
                let (hot_dom, hot_app) =
                    recompute_hot_dest_best(ingest, sessions, sessions_by_remote_ip, ip);
                if old_domain_held && (hot_dom.is_some() || !has_cold) {
                    entry.best_domain = hot_dom;
                }
                if old_app_held && (hot_app.is_some() || !has_cold) {
                    entry.best_app = hot_app;
                }
            }
        }
    }

    pub(super) fn remove_session(
        &mut self,
        ingest: &DurabilityPipeline,
        sessions: &HashMap<FlowSessionKey, Session>,
        sessions_by_remote_ip: &HashMap<IpAddr, Vec<FlowSessionKey>>,
        has_cold: bool,
        fact: &FlowSessionFact,
    ) {
        let ip = fact.key.remote_ip;
        let Some(entry) = self.entries.get_mut(&ip) else {
            return;
        };
        decrement_device_client(&mut entry.clients, fact.device_id);
        let has_remaining_hot = sessions_by_remote_ip.get(&ip).is_some_and(|keys| {
            keys.iter()
                .any(|k| sessions.get(k).is_some_and(Session::has_traffic))
        });
        if !has_cold && !has_remaining_hot {
            let ls = entry.last_seen_at_ms;
            self.order.remove(&(ls, ip));
            self.entries.remove(&ip);
        } else if !has_cold {
            let (hot_dom, hot_app) =
                recompute_hot_dest_best(ingest, sessions, sessions_by_remote_ip, ip);
            entry.best_domain = hot_dom;
            entry.best_app = hot_app;
        }
    }

    pub(super) fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(&(ls, ip)) = self.order.first() {
            if ls >= cutoff_ms {
                break;
            }
            self.order.pop_first();
            self.entries.remove(&ip);
        }
    }

    pub(super) fn evict_excess(&mut self) {
        while self.entries.len() > self.max_entries {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
    }
}

pub(super) fn recompute_hot_dest_best(
    ingest: &DurabilityPipeline,
    sessions: &HashMap<FlowSessionKey, Session>,
    sessions_by_remote_ip: &HashMap<IpAddr, Vec<FlowSessionKey>>,
    ip: IpAddr,
) -> (Option<(u64, String)>, Option<(u64, ApplicationId)>) {
    let mut best_domain: Option<(u64, &str)> = None;
    let mut best_app: Option<(u64, &str, ApplicationId)> = None;
    if let Some(keys) = sessions_by_remote_ip.get(&ip) {
        for key in keys {
            let Some(session) = sessions.get(key) else {
                continue;
            };
            if !session.has_traffic() {
                continue;
            }
            let fact = &session.fact;
            if fact.domain_id.0 != 0
                && let Some(dom) = ingest.resolve(Domain, fact.domain_id.0)
                && best_domain.is_none_or(|cur| (fact.last_seen_at_ms, dom) > cur)
            {
                best_domain = Some((fact.last_seen_at_ms, dom));
            }
            if fact.application_id.0 != 0
                && let Some(app) = ingest.resolve(Application, fact.application_id.0)
                && !app.is_empty()
                && app != "unknown"
                && best_app.is_none_or(|(ls, name, _)| (fact.last_seen_at_ms, app) > (ls, name))
            {
                best_app = Some((fact.last_seen_at_ms, app, fact.application_id));
            }
        }
    }
    (
        best_domain.map(|(ls, d)| (ls, d.to_owned())),
        best_app.map(|(ls, _, id)| (ls, id)),
    )
}

pub(super) fn decrement_device_client(clients: &mut BTreeMap<DeviceId, u64>, dev: DeviceId) {
    if dev == DeviceId::UNIDENTIFIED {
        return;
    }
    if let Some(count) = clients.get_mut(&dev) {
        if *count <= 1 {
            clients.remove(&dev);
        } else {
            *count -= 1;
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct GroupSessionEntry {
    pub(super) flows: u64,
    pub(super) last_seen_at_ms: u64,
    pub(super) clients: BTreeMap<DeviceId, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct GroupSessionSummary {
    pub(super) entries: HashMap<u64, GroupSessionEntry>,
    #[serde(skip)]
    pub(super) order: BTreeSet<(u64, u64)>,
    #[serde(skip, default = "default_max_group_entries")]
    pub(super) max_entries: usize,
    #[serde(skip, default = "default_max_summary_devices")]
    pub(super) max_devices_per_key: usize,
}

impl Default for GroupSessionSummary {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeSet::new(),
            max_entries: DEFAULT_MAX_GROUP_SESSION_ENTRIES,
            max_devices_per_key: DEFAULT_MAX_SUMMARY_DEVICES_PER_KEY,
        }
    }
}

impl GroupSessionSummary {
    pub(super) fn rebuild_order(&mut self) {
        self.max_entries = DEFAULT_MAX_GROUP_SESSION_ENTRIES;
        self.max_devices_per_key = DEFAULT_MAX_SUMMARY_DEVICES_PER_KEY;
        self.order = self
            .entries
            .iter()
            .map(|(&group_id, entry)| (entry.last_seen_at_ms, group_id))
            .collect();
    }

    pub(super) fn add_session(&mut self, group_id: u64, dev: DeviceId, last_seen_at_ms: u64) {
        let is_new = !self.entries.contains_key(&group_id);
        let entry = self.entries.entry(group_id).or_default();
        if is_new {
            entry.last_seen_at_ms = last_seen_at_ms;
            self.order.insert((last_seen_at_ms, group_id));
        } else if last_seen_at_ms > entry.last_seen_at_ms {
            self.order.remove(&(entry.last_seen_at_ms, group_id));
            entry.last_seen_at_ms = last_seen_at_ms;
            self.order.insert((last_seen_at_ms, group_id));
        }
        entry.flows = entry.flows.saturating_add(1);
        if dev != DeviceId::UNIDENTIFIED {
            *entry.clients.entry(dev).or_insert(0) += 1;
            while entry.clients.len() > self.max_devices_per_key {
                entry.clients.pop_first();
            }
        }
        if is_new {
            self.evict_excess();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn update_session(
        &mut self,
        old_group: u64,
        old_dev: DeviceId,
        old_ls: u64,
        new_group: u64,
        new_dev: DeviceId,
        new_ls: u64,
        recompute_last_seen: impl FnOnce(u64) -> Option<u64>,
    ) {
        if old_group == new_group {
            if let Some(entry) = self.entries.get_mut(&new_group) {
                if new_ls > entry.last_seen_at_ms {
                    self.order.remove(&(entry.last_seen_at_ms, new_group));
                    entry.last_seen_at_ms = new_ls;
                    self.order.insert((new_ls, new_group));
                }
                if old_dev != new_dev {
                    decrement_device_client(&mut entry.clients, old_dev);
                    if new_dev != DeviceId::UNIDENTIFIED {
                        *entry.clients.entry(new_dev).or_insert(0) += 1;
                        while entry.clients.len() > self.max_devices_per_key {
                            entry.clients.pop_first();
                        }
                    }
                }
            } else {
                self.add_session(new_group, new_dev, new_ls);
            }
            return;
        }
        self.remove_session(old_group, old_dev, old_ls, recompute_last_seen);
        self.add_session(new_group, new_dev, new_ls);
    }

    pub(super) fn remove_session(
        &mut self,
        group_id: u64,
        dev: DeviceId,
        ls: u64,
        recompute_last_seen: impl FnOnce(u64) -> Option<u64>,
    ) {
        let Some(entry) = self.entries.get_mut(&group_id) else {
            return;
        };
        if entry.flows <= 1 {
            let entry_ls = entry.last_seen_at_ms;
            self.order.remove(&(entry_ls, group_id));
            self.entries.remove(&group_id);
            return;
        }
        entry.flows -= 1;
        decrement_device_client(&mut entry.clients, dev);
        if entry.last_seen_at_ms == ls
            && let Some(new_ls) = recompute_last_seen(group_id)
            && new_ls != entry.last_seen_at_ms
        {
            self.order.remove(&(entry.last_seen_at_ms, group_id));
            entry.last_seen_at_ms = new_ls;
            self.order.insert((new_ls, group_id));
        }
    }

    pub(super) fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(&(ls, gid)) = self.order.first() {
            if ls >= cutoff_ms {
                break;
            }
            self.order.pop_first();
            self.entries.remove(&gid);
        }
    }

    pub(super) fn evict_excess(&mut self) {
        while self.entries.len() > self.max_entries {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
    }

    pub(super) fn to_stats_map<K: Eq + std::hash::Hash>(
        &self,
        normalize: impl Fn(u64) -> K,
    ) -> io::Result<HashMap<K, FlowGroupSessionStats>> {
        let mut out: HashMap<K, FlowGroupSessionStats> = HashMap::with_capacity(self.entries.len());
        for (&raw_id, entry) in &self.entries {
            if entry.flows == 0 {
                continue;
            }
            let key = normalize(raw_id);
            let ts = i64::try_from(entry.last_seen_at_ms).map_err(invalid)?;
            out.entry(key)
                .and_modify(|acc| {
                    acc.flows = acc.flows.saturating_add(entry.flows);
                    acc.last_seen_ms = Some(acc.last_seen_ms.map_or(ts, |prev| prev.max(ts)));
                    acc.clients = acc.clients.saturating_add(entry.clients.len() as u64);
                })
                .or_insert(FlowGroupSessionStats {
                    flows: entry.flows,
                    last_seen_ms: Some(ts),
                    clients: entry.clients.len() as u64,
                });
        }
        Ok(out)
    }
}

#[derive(Clone, Copy)]
pub(super) struct SessionSummaryState {
    pub(super) client_ip: IpAddr,
    pub(super) device_id: DeviceId,
    pub(super) application_id: ApplicationId,
    pub(super) organization_id: OrganizationId,
    pub(super) protocol_id: ProtocolId,
    pub(super) domain_id: DomainId,
    pub(super) last_seen_at_ms: u64,
    pub(super) revision: u64,
}

impl SessionSummaryState {
    pub(super) fn from_fact(fact: &FlowSessionFact) -> Self {
        Self {
            client_ip: fact.key.client_ip,
            device_id: fact.device_id,
            application_id: fact.application_id,
            organization_id: fact.organization_id,
            protocol_id: fact.protocol_id,
            domain_id: fact.domain_id,
            last_seen_at_ms: fact.last_seen_at_ms,
            revision: fact.revision,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct DeviceLastTrafficSummary {
    pub(super) entries: HashMap<DeviceId, BTreeSet<u64>>,
    #[serde(skip)]
    pub(super) order: BTreeSet<(u64, DeviceId)>,
    #[serde(skip, default = "default_max_device_traffic_timestamps")]
    pub(super) max_total_entries: usize,
    #[serde(skip, default = "default_max_timestamps_per_device")]
    pub(super) max_per_device: usize,
}

impl Default for DeviceLastTrafficSummary {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeSet::new(),
            max_total_entries: DEFAULT_MAX_DEVICE_TRAFFIC_TIMESTAMPS,
            max_per_device: DEFAULT_MAX_TIMESTAMPS_PER_DEVICE,
        }
    }
}

impl DeviceLastTrafficSummary {
    pub(super) fn rebuild_order(&mut self) {
        self.max_total_entries = DEFAULT_MAX_DEVICE_TRAFFIC_TIMESTAMPS;
        self.max_per_device = DEFAULT_MAX_TIMESTAMPS_PER_DEVICE;
        self.order.clear();
        for (&device_id, timestamps) in &self.entries {
            for &ts in timestamps {
                self.order.insert((ts, device_id));
            }
        }
    }

    pub(super) fn record(&mut self, device_id: DeviceId, ts: u64) {
        if device_id == DeviceId::UNIDENTIFIED {
            return;
        }
        let inserted = {
            let set = self.entries.entry(device_id).or_default();
            if !set.insert(ts) {
                return;
            }
            self.order.insert((ts, device_id));
            while set.len() > self.max_per_device {
                let Some(oldest) = set.pop_first() else {
                    break;
                };
                self.order.remove(&(oldest, device_id));
            }
            true
        };
        if inserted {
            self.evict_excess();
        }
    }

    pub(super) fn evict_excess(&mut self) {
        while self.order.len() > self.max_total_entries {
            let Some((oldest_ts, device_id)) = self.order.pop_first() else {
                break;
            };
            if let Some(set) = self.entries.get_mut(&device_id) {
                set.remove(&oldest_ts);
                if set.is_empty() {
                    self.entries.remove(&device_id);
                }
            }
        }
    }

    pub(super) fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(&(ts, device_id)) = self.order.first() {
            if ts >= cutoff_ms {
                break;
            }
            self.order.pop_first();
            if let Some(set) = self.entries.get_mut(&device_id) {
                set.remove(&ts);
                if set.is_empty() {
                    self.entries.remove(&device_id);
                }
            }
        }
    }

    pub(super) fn query_window(
        &self,
        window: TimeWindow,
        by_device: &mut HashMap<DeviceId, i64>,
    ) -> io::Result<()> {
        if window.from_ms >= window.to_ms {
            return Ok(());
        }
        let from_u64 = u64::try_from(window.from_ms.max(0)).unwrap_or(0);
        let to_u64 = u64::try_from(window.to_ms.max(0)).unwrap_or(0);
        if from_u64 >= to_u64 {
            return Ok(());
        }
        for (&device_id, timestamps) in &self.entries {
            if device_id == DeviceId::UNIDENTIFIED {
                continue;
            }
            if let Some(&ts) = timestamps.range(from_u64..to_u64).next_back() {
                let ts_i64 = i64::try_from(ts).map_err(invalid)?;
                let entry = by_device.entry(device_id).or_insert(ts_i64);
                *entry = (*entry).max(ts_i64);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub(super) struct AppClientLastSeen {
    pub(super) last_seen_at_ms: u64,
    pub(super) application_id: ApplicationId,
    pub(super) protocol_id: ProtocolId,
    pub(super) client_ip: IpAddr,
    pub(super) device_id: DeviceId,
}

impl From<SessionSummaryState> for AppClientLastSeen {
    fn from(state: SessionSummaryState) -> Self {
        Self {
            last_seen_at_ms: state.last_seen_at_ms,
            application_id: state.application_id,
            protocol_id: state.protocol_id,
            client_ip: state.client_ip,
            device_id: state.device_id,
        }
    }
}

impl AppClientLastSeen {
    pub(super) fn lower_bound(last_seen_at_ms: u64) -> Self {
        Self {
            last_seen_at_ms,
            application_id: ApplicationId(0),
            protocol_id: ProtocolId(0),
            client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            device_id: DeviceId::UNIDENTIFIED,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub(super) struct ColdAppClientLastSeen {
    pub(super) observation: AppClientLastSeen,
    pub(super) session_id: SharedSessionId,
}

impl ColdAppClientLastSeen {
    pub(super) fn lower_bound(last_seen_at_ms: u64) -> Self {
        Self {
            observation: AppClientLastSeen::lower_bound(last_seen_at_ms),
            session_id: SharedSessionId::empty(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct ColdAppClientSummary {
    pub(super) entries: BTreeSet<ColdAppClientLastSeen>,
    #[serde(skip)]
    pub(super) by_session: HashMap<SharedSessionId, AppClientLastSeen>,
}

impl ColdAppClientSummary {
    pub(super) fn rebuild_index(&mut self) {
        self.by_session.extend(
            self.entries
                .iter()
                .map(|entry| (entry.session_id.clone(), entry.observation)),
        );
    }

    pub(super) fn remove(&mut self, id: &str) {
        if let Some((session_id, observation)) = self.by_session.remove_entry(id) {
            self.entries.remove(&ColdAppClientLastSeen {
                observation,
                session_id,
            });
        }
    }

    pub(super) fn pop_oldest(&mut self) {
        if let Some(entry) = self.entries.pop_first() {
            self.by_session.remove(&entry.session_id);
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct AppClientSummary {
    // Each hot lifetime contributes only its current attribution and timestamp.
    // Multiplicity keeps identical observations from distinct lifetimes intact.
    #[serde(skip)]
    pub(super) hot: BTreeMap<AppClientLastSeen, usize>,
    // A missing field marks a checkpoint written before the cold index existed.
    pub(super) cold: Option<ColdAppClientSummary>,
}

impl AppClientSummary {
    pub(super) fn add_hot(&mut self, entry: AppClientLastSeen) {
        if entry.device_id != DeviceId::UNIDENTIFIED {
            *self.hot.entry(entry).or_default() += 1;
        }
    }

    pub(super) fn remove_hot(&mut self, entry: AppClientLastSeen) {
        if let Entry::Occupied(mut existing) = self.hot.entry(entry) {
            *existing.get_mut() -= 1;
            if *existing.get() == 0 {
                existing.remove();
            }
        }
    }

    pub(super) fn remove_cold(&mut self, id: &str) {
        if let Some(cold) = &mut self.cold {
            cold.remove(id);
        }
    }

    pub(super) fn add_cold(&mut self, id: &str, observation: AppClientLastSeen, day_from: i64) {
        if observation.device_id == DeviceId::UNIDENTIFIED
            || observation.last_seen_at_ms < day_from.max(0) as u64
        {
            return;
        }
        let cold = self.cold.get_or_insert_default();
        cold.remove(id);
        let session_id = SharedSessionId::new(id);
        cold.by_session.insert(session_id.clone(), observation);
        cold.entries.insert(ColdAppClientLastSeen {
            observation,
            session_id,
        });
        if cold.entries.len() > MAX_COLD_APP_CLIENT_LAST_SEEN {
            cold.pop_oldest();
        }
    }

    pub(super) fn prune_cold(&mut self, cutoff: u64) {
        if let Some(cold) = &mut self.cold {
            while cold
                .entries
                .first()
                .is_some_and(|entry| entry.observation.last_seen_at_ms < cutoff)
            {
                cold.pop_oldest();
            }
        }
    }

    pub(super) fn entries(
        &self,
        window: Option<TimeWindow>,
        day_from: i64,
    ) -> impl Iterator<Item = &AppClientLastSeen> {
        let from = window.map_or(0, |w| w.from_ms).max(day_from).max(0) as u64;
        let to = window.map(|w| (w.to_ms.max(0) as u64).max(from));
        let bounds = (
            Included(AppClientLastSeen::lower_bound(from)),
            to.map_or(Unbounded, |to| Excluded(AppClientLastSeen::lower_bound(to))),
        );
        self.hot
            .range(bounds)
            .map(|(entry, _)| entry)
            .chain(self.cold.iter().flat_map(move |cold| {
                cold.entries
                    .range((
                        Included(ColdAppClientLastSeen::lower_bound(from)),
                        to.map_or(Unbounded, |to| {
                            Excluded(ColdAppClientLastSeen::lower_bound(to))
                        }),
                    ))
                    .map(|entry| &entry.observation)
            }))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub(super) enum AppDetailKey {
    App {
        application_id: ApplicationId,
        category_id: CategoryId,
    },
    ProtocolFallback {
        protocol_id: ProtocolId,
    },
    Unknown {
        category_id: CategoryId,
    },
}

impl AppDetailKey {
    pub(super) fn may_match_part(self, refs: &ColdDictRefs) -> bool {
        match self {
            Self::App {
                application_id,
                category_id,
            } => {
                refs.application_ids
                    .binary_search(&application_id.0)
                    .is_ok()
                    && (category_id.0 == 0
                        || refs.category_ids.binary_search(&category_id.0).is_ok())
            }
            Self::ProtocolFallback { protocol_id } => {
                refs.protocol_ids.binary_search(&protocol_id.0).is_ok()
            }
            Self::Unknown { .. } => true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct AppClassificationEntry {
    pub(super) last_seen_at_ms: u64,
    #[serde(default)]
    pub(super) revision: u64,
    pub(super) confidence_bits: u64,
    pub(super) reason: String,
}

impl AppClassificationEntry {
    pub(super) fn rank(&self) -> (u64, u64, u64, &str) {
        (
            self.last_seen_at_ms,
            self.revision,
            self.confidence_bits,
            &self.reason,
        )
    }
}

pub(super) mod app_classification_entries_serde {
    use super::*;
    use serde::de::{SeqAccess, Visitor};

    pub fn serialize<S: Serializer>(
        value: &HashMap<AppDetailKey, AppClassificationEntry>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<HashMap<AppDetailKey, AppClassificationEntry>, D::Error> {
        struct Entries;
        impl<'de> Visitor<'de> for Entries {
            type Value = HashMap<AppDetailKey, AppClassificationEntry>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("app classification entries")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut map = HashMap::new();
                while let Some((key, value)) =
                    seq.next_element::<(AppDetailKey, AppClassificationEntry)>()?
                {
                    map.insert(key, value);
                }
                Ok(map)
            }
        }
        deserializer.deserialize_seq(Entries)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct LatestAppClassification {
    #[serde(with = "app_classification_entries_serde")]
    pub(super) entries: HashMap<AppDetailKey, AppClassificationEntry>,
    // Older v5 summaries lack revision-aware winners and need one rebuild.
    #[serde(default)]
    pub(super) authority_backfilled: bool,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    pub(super) invalidated: HashSet<AppDetailKey>,
    #[serde(skip)]
    pub(super) order: BTreeSet<(u64, AppDetailKey)>,
    #[serde(skip, default = "default_max_app_org_entries")]
    pub(super) max_entries: usize,
}

impl Default for LatestAppClassification {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            authority_backfilled: false,
            invalidated: HashSet::new(),
            order: BTreeSet::new(),
            max_entries: DEFAULT_MAX_APP_ORG_ENTRIES,
        }
    }
}

impl LatestAppClassification {
    pub(super) fn key_for_ids(
        ingest: &DurabilityPipeline,
        app_id: ApplicationId,
        proto_id: ProtocolId,
        category_id: CategoryId,
    ) -> AppDetailKey {
        let app_known = app_id.0 != 0
            && !matches!(
                ingest.resolve(Application, app_id.0),
                None | Some("" | "unknown")
            );
        let norm_cat = if category_id.0 == 0
            || matches!(
                ingest.resolve(Category, category_id.0),
                None | Some("" | "unknown")
            ) {
            CategoryId(0)
        } else {
            category_id
        };
        if app_known {
            AppDetailKey::App {
                application_id: app_id,
                category_id: norm_cat,
            }
        } else if proto_id.0 != 0
            && !matches!(
                ingest.resolve(Protocol, proto_id.0),
                None | Some("" | "unknown")
            )
        {
            AppDetailKey::ProtocolFallback {
                protocol_id: proto_id,
            }
        } else {
            AppDetailKey::Unknown {
                category_id: norm_cat,
            }
        }
    }

    pub(super) fn normalize_reason(reason: &str) -> &str {
        if reason.is_empty() {
            "no matching rule"
        } else {
            reason
        }
    }

    pub(super) fn rebuild_order(&mut self) {
        self.max_entries = DEFAULT_MAX_APP_ORG_ENTRIES;
        self.order = self
            .entries
            .iter()
            .map(|(&key, entry)| (entry.last_seen_at_ms, key))
            .collect();
    }

    pub(super) fn observe_fact(
        &mut self,
        ingest: &DurabilityPipeline,
        fact: &FlowSessionFact,
        attr: &FlowAttribution,
    ) {
        self.observe(
            Self::key_for_ids(
                ingest,
                fact.application_id,
                fact.protocol_id,
                fact.category_id,
            ),
            fact.last_seen_at_ms,
            fact.revision,
            attr.confidence.to_bits(),
            &attr.reason,
        );
    }

    pub(super) fn cold_key(ingest: &DurabilityPipeline, row: &ColdSessionRow) -> AppDetailKey {
        Self::key_for_ids(
            ingest,
            ApplicationId(row.application_id),
            ProtocolId(row.protocol_id),
            CategoryId(row.category_id),
        )
    }

    pub(super) fn observe_cold(
        &mut self,
        key: AppDetailKey,
        row: &ColdSessionRow,
    ) -> io::Result<()> {
        self.observe(
            key,
            u64::try_from(row.last_seen_at_ms).map_err(invalid)?,
            row.revision,
            row.conf.to_bits(),
            &row.reason,
        );
        Ok(())
    }

    pub(super) fn observe(
        &mut self,
        key: AppDetailKey,
        last_seen_at_ms: u64,
        revision: u64,
        confidence_bits: u64,
        reason: &str,
    ) {
        let reason = Self::normalize_reason(reason);
        if let Some(current) = self.entries.get(&key) {
            if (last_seen_at_ms, revision, confidence_bits, reason) <= current.rank() {
                return;
            }
            self.order.remove(&(current.last_seen_at_ms, key));
        }
        self.entries.insert(
            key,
            AppClassificationEntry {
                last_seen_at_ms,
                revision,
                confidence_bits,
                reason: reason.to_owned(),
            },
        );
        self.order.insert((last_seen_at_ms, key));
        self.evict_excess();
    }

    pub(super) fn invalidate_if_winner(
        &mut self,
        key: AppDetailKey,
        last_seen_at_ms: u64,
        revision: u64,
        confidence_bits: u64,
        reason: &str,
    ) {
        let old_rank = (
            last_seen_at_ms,
            revision,
            confidence_bits,
            Self::normalize_reason(reason),
        );
        if !self
            .entries
            .get(&key)
            .is_some_and(|current| current.rank() == old_rank)
        {
            return;
        }
        self.order.remove(&(last_seen_at_ms, key));
        self.entries.remove(&key);
        self.invalidated.insert(key);
    }

    pub(super) fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(&(ls, key)) = self.order.first() {
            if ls >= cutoff_ms {
                break;
            }
            self.order.pop_first();
            self.entries.remove(&key);
        }
    }

    pub(super) fn evict_excess(&mut self) {
        while self.entries.len() > self.max_entries {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
    }

    pub(super) fn get(
        &self,
        ingest: &DurabilityPipeline,
        application: &str,
        category: Option<&str>,
    ) -> Option<AppClassificationSummary> {
        let cat_id = match category {
            None | Some("" | "unknown") => CategoryId(0),
            Some(cat) => CategoryId(ingest.dictionary_id(Category, cat)?),
        };
        let lookup_key = if let Some(proto) = application.strip_prefix("protocol:") {
            let proto_id = ProtocolId(ingest.dictionary_id(Protocol, proto)?);
            AppDetailKey::ProtocolFallback {
                protocol_id: proto_id,
            }
        } else if application == "unknown" {
            AppDetailKey::Unknown {
                category_id: cat_id,
            }
        } else {
            let app_id = ApplicationId(ingest.dictionary_id(Application, application)?);
            AppDetailKey::App {
                application_id: app_id,
                category_id: cat_id,
            }
        };
        if category.is_some() {
            return self
                .entries
                .get(&lookup_key)
                .map(|entry| AppClassificationSummary {
                    last_seen_at_ms: entry.last_seen_at_ms,
                    confidence: f64::from_bits(entry.confidence_bits),
                    reason: entry.reason.clone(),
                });
        }
        let mut best: Option<&AppClassificationEntry> = None;
        for (key, entry) in &self.entries {
            let matches = match (lookup_key, key) {
                (
                    AppDetailKey::App { application_id, .. },
                    AppDetailKey::App {
                        application_id: k_app,
                        ..
                    },
                ) => application_id == *k_app,
                (
                    AppDetailKey::ProtocolFallback { protocol_id },
                    AppDetailKey::ProtocolFallback {
                        protocol_id: k_proto,
                    },
                ) => protocol_id == *k_proto,
                (AppDetailKey::Unknown { .. }, AppDetailKey::Unknown { .. }) => true,
                _ => false,
            };
            if matches && best.is_none_or(|b| entry.rank() > b.rank()) {
                best = Some(entry);
            }
        }
        best.map(|entry| AppClassificationSummary {
            last_seen_at_ms: entry.last_seen_at_ms,
            confidence: f64::from_bits(entry.confidence_bits),
            reason: entry.reason.clone(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct ColdRecognitionData {
    pub(super) last_seen_at_ms: u64,
    pub(super) application_id: ApplicationId,
    pub(super) protocol_id: ProtocolId,
    pub(super) domain_id: DomainId,
    pub(super) has_domain_application_evidence: bool,
    pub(super) has_ndpi_application_evidence: bool,
    pub(super) unmatched_ndpi: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ColdRecognitionSummary {
    pub(super) entries: HashMap<SharedSessionId, ColdRecognitionData>,
    // None identifies checkpoints written before evictions were tracked.
    #[serde(default)]
    pub(super) coverage_from: Option<u64>,
    #[serde(skip)]
    pub(super) order: BTreeSet<(u64, SharedSessionId)>,
}

impl Default for ColdRecognitionSummary {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            coverage_from: Some(0),
            order: BTreeSet::new(),
        }
    }
}

impl ColdRecognitionSummary {
    pub(super) fn rebuild_index(&mut self) {
        self.order = self
            .entries
            .iter()
            .map(|(id, data)| (data.last_seen_at_ms, id.clone()))
            .collect();
    }

    pub(super) fn remove(&mut self, id: &str) {
        if let Some((key, prev)) = self.entries.remove_entry(id) {
            self.order.remove(&(prev.last_seen_at_ms, key));
        }
    }

    pub(super) fn add(&mut self, id: &str, data: ColdRecognitionData) {
        self.remove(id);
        let session_id = SharedSessionId::new(id);
        self.order
            .insert((data.last_seen_at_ms, session_id.clone()));
        self.entries.insert(session_id, data);
        while self.entries.len() > MAX_COLD_RECOGNITION_SESSIONS {
            let Some((last_seen_at_ms, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
            // Other sessions can share the evicted row's timestamp.
            self.coverage_from = Some(
                self.coverage_from
                    .unwrap_or_default()
                    .max(last_seen_at_ms.saturating_add(1)),
            );
        }
    }

    pub(super) fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(&(ls, _)) = self.order.first() {
            if ls >= cutoff_ms {
                break;
            }
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
    }

    pub(super) fn range(
        &self,
        from_ms: u64,
        to_ms: u64,
    ) -> impl Iterator<Item = &ColdRecognitionData> {
        self.order
            .range((
                Included((from_ms, SharedSessionId::empty())),
                Excluded((to_ms, SharedSessionId::empty())),
            ))
            .filter_map(|(_, id)| self.entries.get(id))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct RecentRecognitionSummary {
    pub(super) cold: Option<ColdRecognitionSummary>,
}

impl RecentRecognitionSummary {
    pub(super) fn remove_cold(&mut self, id: &str) {
        if let Some(cold) = &mut self.cold {
            cold.remove(id);
        }
    }

    pub(super) fn add_cold(&mut self, id: &str, data: ColdRecognitionData) {
        self.cold.get_or_insert_default().add(id, data);
    }

    pub(super) fn prune_cold(&mut self, cutoff_ms: u64) {
        if let Some(cold) = &mut self.cold {
            cold.prune_before(cutoff_ms);
        }
    }

    pub(super) fn range(
        &self,
        from_ms: u64,
        to_ms: u64,
    ) -> impl Iterator<Item = &ColdRecognitionData> {
        self.cold
            .iter()
            .flat_map(move |cold| cold.range(from_ms, to_ms))
    }
}

pub(super) fn extract_recognition_evidence(evidence_json: &str) -> (bool, bool, Vec<String>) {
    if evidence_json.is_empty() || evidence_json == "[]" {
        return (false, false, Vec::new());
    }
    let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(evidence_json) else {
        return (false, false, Vec::new());
    };
    let mut has_domain_app = false;
    let mut has_ndpi_app = false;
    let mut unmatched_ndpi = Vec::new();
    for entry in entries {
        match entry["type"].as_str() {
            Some("domain_application" | "domain_exact" | "domain_suffix") => {
                has_domain_app = true;
            }
            Some("ndpi_application") => {
                has_ndpi_app = true;
            }
            Some("unmatched_ndpi_application") => {
                if let Some(val) = entry["value"].as_str() {
                    unmatched_ndpi.push(val.to_owned());
                }
            }
            _ => {}
        }
    }
    (has_domain_app, has_ndpi_app, unmatched_ndpi)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct SessionSummaries {
    pub(super) app_org: LatestAppOrg,
    pub(super) dest_meta: LatestDestinationMeta,
    pub(super) org_stats: GroupSessionSummary,
    pub(super) proto_stats: GroupSessionSummary,
    #[serde(default)]
    pub(super) device_last_traffic: DeviceLastTrafficSummary,
    #[serde(default)]
    pub(super) app_clients: AppClientSummary,
    #[serde(default)]
    pub(super) app_classification: LatestAppClassification,
    #[serde(default)]
    pub(super) recent_recognition: RecentRecognitionSummary,
}

impl SessionSummaries {
    pub(super) fn rebuild_orders(&mut self) {
        self.app_org.rebuild_order();
        self.dest_meta.rebuild_order();
        self.org_stats.rebuild_order();
        self.proto_stats.rebuild_order();
        self.device_last_traffic.rebuild_order();
        if let Some(cold) = &mut self.app_clients.cold {
            cold.rebuild_index();
        }
        self.app_classification.rebuild_order();
        if let Some(cold) = &mut self.recent_recognition.cold {
            cold.rebuild_index();
        }
    }

    pub(super) fn record_cold_session(&mut self, session: &Session, day_from: i64) {
        if let Some(id) = session.cursor_id.as_deref()
            && session.has_traffic()
        {
            if session.fact.device_id != DeviceId::UNIDENTIFIED {
                self.device_last_traffic
                    .record(session.fact.device_id, session.fact.last_seen_at_ms);
                self.app_clients.add_cold(
                    id,
                    SessionSummaryState::from_fact(&session.fact).into(),
                    day_from,
                );
            }
            let (has_domain_application_evidence, has_ndpi_application_evidence, unmatched_ndpi) =
                extract_recognition_evidence(&session.attribution.evidence_json);
            self.recent_recognition.add_cold(
                id,
                ColdRecognitionData {
                    last_seen_at_ms: session.fact.last_seen_at_ms,
                    application_id: session.fact.application_id,
                    protocol_id: session.fact.protocol_id,
                    domain_id: session.fact.domain_id,
                    has_domain_application_evidence,
                    has_ndpi_application_evidence,
                    unmatched_ndpi,
                },
            );
        }
    }

    pub(super) fn normalize_org(ingest: &DurabilityPipeline, id: OrganizationId) -> u64 {
        if id.0 == 0 {
            ingest.dictionary_id(Organization, "unknown").unwrap_or(0)
        } else {
            id.0
        }
    }

    pub(super) fn normalize_proto(ingest: &DurabilityPipeline, id: ProtocolId) -> u64 {
        if id.0 == 0 {
            ingest.dictionary_id(Protocol, "unknown").unwrap_or(0)
        } else {
            id.0
        }
    }

    pub(super) fn on_new_session(
        &mut self,
        ingest: &DurabilityPipeline,
        fact: &FlowSessionFact,
        attr: &FlowAttribution,
    ) {
        self.app_clients
            .add_hot(SessionSummaryState::from_fact(fact).into());
        self.app_org.observe(
            ingest,
            fact.application_id,
            fact.organization_id,
            fact.last_seen_at_ms,
        );
        self.app_classification.observe_fact(ingest, fact, attr);
        self.dest_meta.observe_fact(ingest, fact, true);
        self.org_stats.add_session(
            Self::normalize_org(ingest, fact.organization_id),
            fact.device_id,
            fact.last_seen_at_ms,
        );
        self.proto_stats.add_session(
            Self::normalize_proto(ingest, fact.protocol_id),
            fact.device_id,
            fact.last_seen_at_ms,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_updated_session(
        &mut self,
        ingest: &DurabilityPipeline,
        sessions: &HashMap<FlowSessionKey, Session>,
        sessions_by_remote_ip: &HashMap<IpAddr, Vec<FlowSessionKey>>,
        has_cold: bool,
        old: SessionSummaryState,
        old_category_id: CategoryId,
        old_confidence_bits: u64,
        old_reason: &str,
        new_fact: &FlowSessionFact,
        new_attr: &FlowAttribution,
    ) {
        let old_client = old.into();
        let new_client = SessionSummaryState::from_fact(new_fact).into();
        if old_client != new_client {
            self.app_clients.remove_hot(old_client);
            self.app_clients.add_hot(new_client);
        }
        let old_class_key = LatestAppClassification::key_for_ids(
            ingest,
            old.application_id,
            old.protocol_id,
            old_category_id,
        );
        let new_class_key = LatestAppClassification::key_for_ids(
            ingest,
            new_fact.application_id,
            new_fact.protocol_id,
            new_fact.category_id,
        );
        if old_class_key != new_class_key {
            self.app_classification.invalidate_if_winner(
                old_class_key,
                old.last_seen_at_ms,
                old.revision,
                old_confidence_bits,
                old_reason,
            );
        }
        self.app_classification.observe(
            new_class_key,
            new_fact.last_seen_at_ms,
            new_fact.revision,
            new_attr.confidence.to_bits(),
            &new_attr.reason,
        );
        if (old.application_id, old.organization_id, old.last_seen_at_ms)
            != (
                new_fact.application_id,
                new_fact.organization_id,
                new_fact.last_seen_at_ms,
            )
        {
            self.app_org.observe(
                ingest,
                new_fact.application_id,
                new_fact.organization_id,
                new_fact.last_seen_at_ms,
            );
            if old.application_id != new_fact.application_id
                || old.organization_id != new_fact.organization_id
            {
                self.app_org.refresh_if_replaced(
                    ingest,
                    sessions,
                    has_cold,
                    old.application_id,
                    old.organization_id,
                    old.last_seen_at_ms,
                );
            }
        }
        if (
            old.device_id,
            old.application_id,
            old.domain_id,
            old.last_seen_at_ms,
        ) != (
            new_fact.device_id,
            new_fact.application_id,
            new_fact.domain_id,
            new_fact.last_seen_at_ms,
        ) {
            self.dest_meta.update_session(
                ingest,
                sessions,
                sessions_by_remote_ip,
                has_cold,
                old,
                new_fact,
            );
        }
        let old_org = Self::normalize_org(ingest, old.organization_id);
        let new_org = Self::normalize_org(ingest, new_fact.organization_id);
        self.org_stats.update_session(
            old_org,
            old.device_id,
            old.last_seen_at_ms,
            new_org,
            new_fact.device_id,
            new_fact.last_seen_at_ms,
            |gid| {
                if has_cold {
                    return None;
                }
                sessions
                    .values()
                    .filter(|s| {
                        s.has_traffic()
                            && Self::normalize_org(ingest, s.fact.organization_id) == gid
                    })
                    .map(|s| s.fact.last_seen_at_ms)
                    .max()
            },
        );
        let old_proto = Self::normalize_proto(ingest, old.protocol_id);
        let new_proto = Self::normalize_proto(ingest, new_fact.protocol_id);
        self.proto_stats.update_session(
            old_proto,
            old.device_id,
            old.last_seen_at_ms,
            new_proto,
            new_fact.device_id,
            new_fact.last_seen_at_ms,
            |gid| {
                if has_cold {
                    return None;
                }
                sessions
                    .values()
                    .filter(|s| {
                        s.has_traffic() && Self::normalize_proto(ingest, s.fact.protocol_id) == gid
                    })
                    .map(|s| s.fact.last_seen_at_ms)
                    .max()
            },
        );
    }

    pub(super) fn on_removed_non_cold_session(
        &mut self,
        ingest: &DurabilityPipeline,
        sessions: &HashMap<FlowSessionKey, Session>,
        sessions_by_remote_ip: &HashMap<IpAddr, Vec<FlowSessionKey>>,
        has_cold: bool,
        fact: &FlowSessionFact,
        attr: &FlowAttribution,
    ) {
        let class_key = LatestAppClassification::key_for_ids(
            ingest,
            fact.application_id,
            fact.protocol_id,
            fact.category_id,
        );
        self.app_classification.invalidate_if_winner(
            class_key,
            fact.last_seen_at_ms,
            fact.revision,
            attr.confidence.to_bits(),
            &attr.reason,
        );
        self.app_org.refresh_if_replaced(
            ingest,
            sessions,
            has_cold,
            fact.application_id,
            fact.organization_id,
            fact.last_seen_at_ms,
        );
        self.dest_meta
            .remove_session(ingest, sessions, sessions_by_remote_ip, has_cold, fact);
        let org_gid = Self::normalize_org(ingest, fact.organization_id);
        self.org_stats
            .remove_session(org_gid, fact.device_id, fact.last_seen_at_ms, |gid| {
                if has_cold {
                    return None;
                }
                sessions
                    .values()
                    .filter(|s| {
                        s.has_traffic()
                            && Self::normalize_org(ingest, s.fact.organization_id) == gid
                    })
                    .map(|s| s.fact.last_seen_at_ms)
                    .max()
            });
        let proto_gid = Self::normalize_proto(ingest, fact.protocol_id);
        self.proto_stats
            .remove_session(proto_gid, fact.device_id, fact.last_seen_at_ms, |gid| {
                if has_cold {
                    return None;
                }
                sessions
                    .values()
                    .filter(|s| {
                        s.has_traffic() && Self::normalize_proto(ingest, s.fact.protocol_id) == gid
                    })
                    .map(|s| s.fact.last_seen_at_ms)
                    .max()
            });
    }
}

// Retention without a sessions manifest may still fail before publication.
// Keep the removed rows and their affected index entries until that point.
pub(super) struct RetentionProjectionBackup {
    pub(super) sessions: Vec<Session>,
    pub(super) remote_ip_index: HashMap<IpAddr, Vec<FlowSessionKey>>,
    pub(super) policy_flow_index: HashMap<PolicyLifecycleKey, FlowSessionKey>,
    pub(super) summaries: SessionSummaries,
    pub(super) insights: InsightMinutes,
}

impl RetentionProjectionBackup {
    pub(super) fn new(projection: &Projection, doomed: &HashSet<FlowSessionKey>) -> Self {
        let mut remote_ip_index = HashMap::new();
        let mut policy_flow_index = HashMap::new();
        for key in doomed {
            if let Some(keys) = projection.sessions_by_remote_ip.get(&key.remote_ip) {
                remote_ip_index
                    .entry(key.remote_ip)
                    .or_insert_with(|| keys.clone());
            }
            if let Some(policy_key) = projection.sessions[key].policy_lifecycle_key()
                && projection.sessions_by_policy_flow.get(&policy_key) == Some(key)
            {
                policy_flow_index.insert(policy_key, *key);
            }
        }
        Self {
            sessions: Vec::with_capacity(doomed.len()),
            remote_ip_index,
            policy_flow_index,
            summaries: projection.summaries.clone(),
            insights: projection.insights.clone(),
        }
    }

    pub(super) fn restore(self, projection: &mut Projection) {
        for session in self.sessions {
            let key = session.fact.key;
            if session.cursor_id.is_some() {
                projection
                    .sessions_by_last_seen
                    .insert(session.last_seen_key(), key);
            }
            projection.sessions.insert(key, session);
        }
        projection
            .sessions_by_remote_ip
            .extend(self.remote_ip_index);
        projection
            .sessions_by_policy_flow
            .extend(self.policy_flow_index);
        projection.summaries = self.summaries;
        projection.insights = self.insights;
    }
}

#[cfg(test)]
mod shared_session_id_tests {
    use super::*;

    fn observation(last_seen_at_ms: u64) -> AppClientLastSeen {
        AppClientLastSeen {
            last_seen_at_ms,
            application_id: ApplicationId(1),
            protocol_id: ProtocolId(6),
            client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            device_id: DeviceId(2),
        }
    }

    fn recognition(last_seen_at_ms: u64) -> ColdRecognitionData {
        ColdRecognitionData {
            last_seen_at_ms,
            application_id: ApplicationId(1),
            protocol_id: ProtocolId(6),
            domain_id: DomainId(0),
            has_domain_application_evidence: false,
            has_ndpi_application_evidence: false,
            unmatched_ndpi: Vec::new(),
        }
    }

    #[test]
    fn empty_lower_bound_reuses_one_allocation() {
        assert!(Arc::ptr_eq(
            &SharedSessionId::empty().0,
            &SharedSessionId::empty().0
        ));
    }

    #[test]
    fn app_client_summary_shares_one_id_allocation() {
        let mut summary = AppClientSummary::default();
        summary.add_cold("session-a", observation(1_000), 0);
        let cold = summary.cold.as_ref().unwrap();
        let entry = cold.entries.iter().next().unwrap();
        let key = cold.by_session.keys().next().unwrap();
        assert!(Arc::ptr_eq(&entry.session_id.0, &key.0));
        assert_eq!(cold.entries.len(), 1);
        assert_eq!(cold.by_session.len(), 1);
    }

    #[test]
    fn recognition_remove_keeps_order_in_sync() {
        let mut summary = ColdRecognitionSummary::default();
        summary.add("session-a", recognition(1_000));
        summary.add("session-b", recognition(2_000));
        // Overriding an identifier must not grow either index.
        summary.add("session-a", recognition(3_000));
        assert_eq!(summary.entries.len(), 2);
        assert_eq!(summary.order.len(), 2);
        summary.remove("session-a");
        assert_eq!(summary.entries.len(), 1);
        assert_eq!(summary.order.len(), 1);
        assert_eq!(
            summary
                .range(0, 10_000)
                .map(|data| data.last_seen_at_ms)
                .collect::<Vec<_>>(),
            vec![2_000]
        );
        summary.remove("missing");
        assert_eq!(summary.order.len(), 1);
    }

    #[test]
    fn checkpoint_json_keeps_plain_string_session_ids() {
        let mut summary = SessionSummaries::default();
        summary
            .app_clients
            .add_cold("session-a", observation(1_000), 0);
        summary
            .recent_recognition
            .add_cold("session-a", recognition(1_000));
        let value = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            value["app_clients"]["cold"]["entries"][0]["session_id"].as_str(),
            Some("session-a")
        );
        assert!(
            value["recent_recognition"]["cold"]["entries"]
                .as_object()
                .unwrap()
                .contains_key("session-a")
        );
    }

    #[test]
    fn checkpoint_round_trip_rebuilds_indexes() {
        let mut original = SessionSummaries::default();
        for index in 0..8u64 {
            let id = format!("session-{index}");
            original
                .app_clients
                .add_cold(&id, observation(1_000 + index), 0);
            original
                .recent_recognition
                .add_cold(&id, recognition(1_000 + index));
        }
        let bytes = serde_json::to_vec(&original).unwrap();
        let mut restored: SessionSummaries = serde_json::from_slice(&bytes).unwrap();
        restored.rebuild_orders();

        let original_app = original.app_clients.cold.as_ref().unwrap();
        let restored_app = restored.app_clients.cold.as_ref().unwrap();
        assert_eq!(restored_app.entries, original_app.entries);
        assert_eq!(restored_app.by_session, original_app.by_session);

        let original_recognition = original.recent_recognition.cold.as_ref().unwrap();
        let restored_recognition = restored.recent_recognition.cold.as_ref().unwrap();
        assert_eq!(restored_recognition.entries, original_recognition.entries);
        assert_eq!(restored_recognition.order, original_recognition.order);
    }

    #[test]
    fn recognition_range_includes_empty_lower_bound() {
        let mut summary = ColdRecognitionSummary::default();
        summary.add("", recognition(1_000));
        summary.add("session-a", recognition(2_000));
        assert_eq!(
            summary
                .range(1_000, 3_000)
                .map(|data| data.last_seen_at_ms)
                .collect::<Vec<_>>(),
            vec![1_000, 2_000]
        );
    }
}
