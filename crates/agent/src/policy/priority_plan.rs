#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::config::{MAX_POLICY_CAPACITY_BPS, MIN_POLICY_CAPACITY_BPS};

use super::{
    classid::{self, ClassId},
    priority_delivery::{DeliveryLayout, QueuePort},
    priority_slots::ClientSlotLease,
};

const STRUCTURAL_CAPACITY_BPS: u64 = 100_000_000_000;
const MIN_HTB_BURST_BYTES: u64 = 2_000;
const MAX_HTB_BURST_BYTES: u64 = 16 * 1024 * 1024;
const MIN_HTB_QUANTUM_BYTES: u32 = 1_600;
const MAX_HTB_QUANTUM_BYTES: u32 = 60_000;
pub(crate) const HTB_R2Q: u32 = 10;

pub(crate) fn htb_burst_bytes(rate_bps: u64) -> u64 {
    // HTB receives a 100 ms token budget, clamped above an Ethernet frame
    // and capped at 16 MiB so 100 Gbps structural roots never overflow to 0b.
    (rate_bps / 80).clamp(MIN_HTB_BURST_BYTES, MAX_HTB_BURST_BYTES)
}

pub(crate) fn htb_quantum_bytes(rate_bps: u64) -> u32 {
    // Keep HTB quantum within Linux sch_htb's [MTU, 60000] warning-free range.
    u32::try_from((rate_bps / 80).clamp(
        u64::from(MIN_HTB_QUANTUM_BYTES),
        u64::from(MAX_HTB_QUANTUM_BYTES),
    ))
    .unwrap_or(MAX_HTB_QUANTUM_BYTES)
}

#[derive(Clone, Debug)]
pub(crate) struct ClientBudget {
    pub lease: ClientSlotLease,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct BudgetClass {
    pub mac: String,
    pub slot: u16,
    pub parent_minor: u32,
    pub default_minor: u32,
    pub rate_bps: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct ApplicationBudget {
    pub lease: ClientSlotLease,
    pub policy_id: String,
    pub minor: u32,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ApplicationClass {
    pub mac: String,
    pub slot: u16,
    pub policy_id: String,
    pub minor: u32,
    pub rate_bps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct QueueTree {
    pub port: QueuePort,
    pub major: u32,
    pub capacity_bps: u64,
    pub clients: Vec<BudgetClass>,
    pub applications: Vec<ApplicationClass>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ClassSpec {
    pub classid: u32,
    pub parent: u32,
    pub rate_bps: u64,
    pub ceil_bps: u64,
    pub burst_bytes: u64,
    pub cburst_bytes: u64,
    pub quantum_bytes: u32,
}

impl ClassSpec {
    fn new(classid: u32, parent: u32, rate_bps: u64, ceil_bps: u64) -> Self {
        let rate_bps = rate_bps.min(ceil_bps);
        let burst_bytes = htb_burst_bytes(rate_bps);
        let cburst_bytes = htb_burst_bytes(ceil_bps).max(burst_bytes);
        let quantum_bytes = htb_quantum_bytes(rate_bps);
        Self {
            classid,
            parent,
            rate_bps,
            ceil_bps,
            burst_bytes,
            cburst_bytes,
            quantum_bytes,
        }
    }
}

fn split_root_children_rates(
    capacity_bps: u64,
    clients: &[BudgetClass],
) -> (u64, BTreeMap<u16, u64>) {
    let mut client_rates = BTreeMap::new();
    if clients.is_empty() {
        return (capacity_bps, client_rates);
    }
    let capacity_bytes = capacity_bps / 8;
    let bypass_reserve_bytes = (capacity_bytes / 32)
        .clamp(1, 125_000)
        .min(capacity_bytes / 2);
    let client_pool_bytes = capacity_bytes.saturating_sub(bypass_reserve_bytes);
    let total_client_bytes = clients
        .iter()
        .map(|client| u128::from(client.rate_bps / 8))
        .sum::<u128>();
    if total_client_bytes <= u128::from(client_pool_bytes) {
        let mut used_bytes = 0_u64;
        for client in clients {
            let bytes = client.rate_bps / 8;
            client_rates.insert(client.slot, bytes * 8);
            used_bytes = used_bytes.saturating_add(bytes);
        }
        let bypass_bytes = capacity_bytes.saturating_sub(used_bytes).max(1);
        return (bypass_bytes * 8, client_rates);
    }

    let count = clients.len() as u64;
    let distributable = client_pool_bytes.saturating_sub(count);
    let mut allocated = 0_u64;
    let mut remainders = Vec::with_capacity(clients.len());
    for client in clients {
        let max_bytes = (client.rate_bps / 8).max(1);
        let weighted = u128::from(distributable) * u128::from(max_bytes);
        let extra = u64::try_from(weighted / total_client_bytes).unwrap_or(0);
        let remainder = weighted % total_client_bytes;
        let bytes = 1_u64.saturating_add(extra).min(max_bytes);
        client_rates.insert(client.slot, bytes * 8);
        allocated = allocated.saturating_add(bytes);
        remainders.push((remainder, client.slot, max_bytes));
    }
    remainders.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    let mut leftover = client_pool_bytes.saturating_sub(allocated);
    for (_, slot, max_bytes) in remainders {
        if leftover == 0 {
            break;
        }
        if let Some(rate) = client_rates.get_mut(&slot)
            && *rate / 8 < max_bytes
        {
            *rate += 8;
            allocated = allocated.saturating_add(1);
            leftover -= 1;
        }
    }
    let bypass_bytes = capacity_bytes.saturating_sub(allocated).max(1);
    (bypass_bytes * 8, client_rates)
}

fn split_client_leaf_rates(
    parent_rate_bps: u64,
    parent_ceil_bps: u64,
    default_minor: u32,
    applications: &[&ApplicationClass],
) -> (u64, BTreeMap<u32, u64>) {
    let mut app_rates = BTreeMap::new();
    if applications.is_empty() {
        return (parent_rate_bps, app_rates);
    }

    let parent_bytes = (parent_rate_bps / 8).max(1);
    let total_app_bytes = applications
        .iter()
        .map(|application| u128::from(application.rate_bps / 8))
        .sum::<u128>();
    if total_app_bytes < u128::from(parent_bytes) {
        let mut used_bytes = 0_u64;
        for application in applications {
            let bytes = (application.rate_bps / 8).max(1);
            app_rates.insert(application.minor, bytes * 8);
            used_bytes = used_bytes.saturating_add(bytes);
        }
        let default_bytes = parent_bytes.saturating_sub(used_bytes).max(1);
        return (default_bytes * 8, app_rates);
    }

    // In Linux sch_htb, leaf classes transmit up to their own `rate` without
    // borrowing from their parent. Keep default + application guaranteed rates
    // within `parent_rate_bps <= parent_ceil_bps` while preserving each leaf's
    // own `ceil_bps`.
    let leaf_count = (applications.len() + 1) as u64;
    let default_max_bytes = (parent_ceil_bps / 8).max(1);
    let total_weight = u128::from(default_max_bytes) + total_app_bytes;
    let distributable = parent_bytes.saturating_sub(leaf_count);
    let mut allocated = 0_u64;
    let mut remainders = Vec::with_capacity(applications.len() + 1);

    let default_weighted = u128::from(distributable) * u128::from(default_max_bytes);
    let default_extra = u64::try_from(default_weighted / total_weight).unwrap_or(0);
    let mut default_bytes = 1_u64.saturating_add(default_extra).min(default_max_bytes);
    allocated = allocated.saturating_add(default_bytes);
    remainders.push((
        default_weighted % total_weight,
        default_minor,
        default_max_bytes,
    ));

    for application in applications {
        let max_bytes = (application.rate_bps / 8).max(1);
        let weighted = u128::from(distributable) * u128::from(max_bytes);
        let extra = u64::try_from(weighted / total_weight).unwrap_or(0);
        let bytes = 1_u64.saturating_add(extra).min(max_bytes);
        app_rates.insert(application.minor, bytes * 8);
        allocated = allocated.saturating_add(bytes);
        remainders.push((weighted % total_weight, application.minor, max_bytes));
    }

    remainders.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    let mut leftover = parent_bytes.saturating_sub(allocated);
    for (_, minor, max_bytes) in remainders {
        if leftover == 0 {
            break;
        }
        if minor == default_minor {
            if default_bytes < max_bytes {
                default_bytes += 1;
                leftover -= 1;
            }
        } else if let Some(rate) = app_rates.get_mut(&minor)
            && *rate / 8 < max_bytes
        {
            *rate += 8;
            leftover -= 1;
        }
    }

    (default_bytes * 8, app_rates)
}

impl QueueTree {
    pub(crate) fn classes(&self) -> Result<Vec<ClassSpec>, String> {
        validate_port(&self.port)?;
        if !matches!(self.major, classid::UPLOAD_MAJOR | classid::DOWNLOAD_MAJOR)
            || !(MIN_POLICY_CAPACITY_BPS..=MAX_POLICY_CAPACITY_BPS).contains(&self.capacity_bps)
            || self.clients.len() > 256
        {
            return Err("priority_tree_invalid: root metadata".to_owned());
        }
        let mut macs = BTreeSet::new();
        let mut slots = BTreeSet::new();
        let mut application_minors = BTreeSet::new();
        for client in &self.clients {
            let lease = ClientSlotLease {
                mac: client.mac.clone(),
                slot: client.slot,
                active: true,
            };
            lease.validate()?;
            if !macs.insert(&client.mac)
                || !slots.insert(client.slot)
                || client.parent_minor != lease.parent_minor()?
                || client.default_minor != classid::DEFAULT_FIRST + u32::from(client.slot)
                || !(MIN_POLICY_CAPACITY_BPS..=self.capacity_bps).contains(&client.rate_bps)
            {
                return Err("priority_tree_invalid: client budget or class ancestry".to_owned());
            }
        }
        for application in &self.applications {
            let client = self
                .clients
                .iter()
                .find(|client| client.mac == application.mac && client.slot == application.slot)
                .ok_or("priority_tree_invalid: application class has no client parent")?;
            if !(classid::APPLICATION_FIRST..=classid::APPLICATION_LAST)
                .contains(&application.minor)
                || !application_minors.insert(application.minor)
                || !(MIN_POLICY_CAPACITY_BPS..=client.rate_bps).contains(&application.rate_bps)
                || application.policy_id.is_empty()
            {
                return Err("priority_tree_invalid: application leaf or parent rate".to_owned());
            }
        }

        let root = self.major << 16;
        let ancestor = root | classid::ROOT_MINOR;
        let (bypass_rate_bps, client_parent_rates) =
            split_root_children_rates(self.capacity_bps, &self.clients);
        let mut result = vec![
            ClassSpec::new(ancestor, root, self.capacity_bps, self.capacity_bps),
            ClassSpec::new(
                ClassId::leaf(self.major, classid::BYPASS_MINOR)
                    .map_err(str::to_owned)?
                    .raw(),
                ancestor,
                bypass_rate_bps,
                self.capacity_bps,
            ),
        ];
        for client in &self.clients {
            let parent = root | client.parent_minor;
            let parent_rate_bps = client_parent_rates
                .get(&client.slot)
                .copied()
                .unwrap_or(client.rate_bps);
            let client_apps = self
                .applications
                .iter()
                .filter(|application| {
                    application.mac == client.mac && application.slot == client.slot
                })
                .collect::<Vec<_>>();
            let (default_rate_bps, app_leaf_rates) = split_client_leaf_rates(
                parent_rate_bps,
                client.rate_bps,
                client.default_minor,
                &client_apps,
            );
            result.push(ClassSpec::new(
                parent,
                ancestor,
                parent_rate_bps,
                client.rate_bps,
            ));
            result.push(ClassSpec::new(
                ClassId::leaf(self.major, client.default_minor)
                    .map_err(str::to_owned)?
                    .raw(),
                parent,
                default_rate_bps,
                client.rate_bps,
            ));
            for application in client_apps {
                let app_rate_bps = app_leaf_rates
                    .get(&application.minor)
                    .copied()
                    .unwrap_or(application.rate_bps);
                result.push(ClassSpec::new(
                    ClassId::leaf(self.major, application.minor)
                        .map_err(str::to_owned)?
                        .raw(),
                    parent,
                    app_rate_bps,
                    application.rate_bps,
                ));
            }
        }
        Ok(result)
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct PriorityPlan {
    pub upload: QueueTree,
    pub downloads: Vec<QueueTree>,
}

impl PriorityPlan {
    pub(crate) fn build(
        layout: &DeliveryLayout,
        ifb: QueuePort,
        upload_capacity_bps: u64,
        download_capacities: &BTreeMap<u32, u64>,
        budgets: &[ClientBudget],
        applications: &[ApplicationBudget],
    ) -> Result<Self, String> {
        validate_port(&ifb)?;
        if layout.egress_ports.is_empty() || layout.egress_ports.len() > 32 {
            return Err("priority_tree_invalid: no verified LAN delivery queues".to_owned());
        }
        let mut port_ids = BTreeSet::new();
        let mut port_names = BTreeSet::new();
        let mut downloads = BTreeMap::new();
        for port in &layout.egress_ports {
            validate_port(port)?;
            if port.ifindex == ifb.ifindex
                || port.name == ifb.name
                || !port_ids.insert(port.ifindex)
                || !port_names.insert(&port.name)
                || (layout.bridge && port.name == layout.capture_interface)
            {
                return Err(
                    "priority_tree_invalid: duplicated, IFB or bridge-master queue".to_owned(),
                );
            }
            let capacity = *download_capacities
                .get(&port.ifindex)
                .ok_or("priority_capacity_unknown: LAN port capacity is required")?;
            downloads.insert(
                port.ifindex,
                QueueTree {
                    port: port.clone(),
                    major: classid::DOWNLOAD_MAJOR,
                    capacity_bps: capacity,
                    clients: Vec::new(),
                    applications: Vec::new(),
                },
            );
        }
        if download_capacities.keys().copied().collect::<BTreeSet<_>>() != port_ids {
            return Err(
                "priority_capacity_unknown: capacity does not match actual LAN ports".to_owned(),
            );
        }
        let ingress = layout
            .ingress_ports
            .iter()
            .map(|port| (port.ifindex, port.name.as_str()))
            .collect::<BTreeSet<_>>();
        let egress = layout
            .egress_ports
            .iter()
            .map(|port| (port.ifindex, port.name.as_str()))
            .collect::<BTreeSet<_>>();
        if ingress != egress
            || ingress.len() != layout.ingress_ports.len()
            || (!layout.bridge
                && (egress.len() != 1 || layout.egress_ports[0].name != layout.capture_interface))
        {
            return Err(
                "priority_delivery_unknown: upload capture must cover every LAN queue port"
                    .to_owned(),
            );
        }
        let mut upload = QueueTree {
            port: ifb,
            major: classid::UPLOAD_MAJOR,
            capacity_bps: upload_capacity_bps,
            clients: Vec::new(),
            applications: Vec::new(),
        };
        let mut macs = BTreeSet::new();
        let mut slots = BTreeSet::new();
        for budget in budgets {
            budget.lease.validate()?;
            if !budget.lease.active
                || !macs.insert(&budget.lease.mac)
                || !slots.insert(budget.lease.slot)
                || (budget.upload_bps.is_none() && budget.download_bps.is_none())
            {
                return Err(
                    "priority_tree_invalid: inactive or duplicate client assignment".to_owned(),
                );
            }
            let class = |rate_bps| -> Result<BudgetClass, String> {
                Ok(BudgetClass {
                    mac: budget.lease.mac.clone(),
                    slot: budget.lease.slot,
                    parent_minor: budget.lease.parent_minor()?,
                    default_minor: classid::DEFAULT_FIRST + u32::from(budget.lease.slot),
                    rate_bps,
                })
            };
            if let Some(rate) = budget.upload_bps {
                upload.clients.push(class(rate)?);
            }
            if let Some(rate) = budget.download_bps {
                let delivery = layout
                    .client_delivery
                    .get(&budget.lease.mac)
                    .ok_or("priority_delivery_unknown: selected client has no unique port")?;
                let tree = downloads
                    .get_mut(&delivery.ifindex)
                    .filter(|tree| tree.port == *delivery)
                    .ok_or(
                        "priority_delivery_unknown: client port is outside the verified layout",
                    )?;
                tree.clients.push(class(rate)?);
            }
        }
        let mut application_keys = BTreeSet::new();
        for application in applications {
            application.lease.validate()?;
            if !application.lease.active
                || application.policy_id.is_empty()
                || !application_keys
                    .insert((application.lease.mac.clone(), application.policy_id.clone()))
                || !(classid::APPLICATION_FIRST..=classid::APPLICATION_LAST)
                    .contains(&application.minor)
                || (application.upload_bps.is_none() && application.download_bps.is_none())
            {
                return Err("priority_tree_invalid: application assignment".to_owned());
            }
            let total = budgets
                .iter()
                .find(|budget| budget.lease.mac == application.lease.mac);
            let client_class = |rate_bps: u64| -> Result<BudgetClass, String> {
                Ok(BudgetClass {
                    mac: application.lease.mac.clone(),
                    slot: application.lease.slot,
                    parent_minor: application.lease.parent_minor()?,
                    default_minor: classid::DEFAULT_FIRST + u32::from(application.lease.slot),
                    rate_bps,
                })
            };
            let upload_parent = total
                .and_then(|budget| budget.upload_bps)
                .unwrap_or(upload_capacity_bps);
            if let Some(rate) = application.upload_bps {
                if !upload
                    .clients
                    .iter()
                    .any(|client| client.mac == application.lease.mac)
                {
                    upload.clients.push(client_class(upload_parent)?);
                }
                upload.applications.push(ApplicationClass {
                    mac: application.lease.mac.clone(),
                    slot: application.lease.slot,
                    policy_id: application.policy_id.clone(),
                    minor: application.minor,
                    rate_bps: rate.min(upload_parent),
                });
            }
            let download_parent =
                total
                    .and_then(|budget| budget.download_bps)
                    .unwrap_or_else(|| {
                        downloads
                            .iter()
                            .find(|(_, tree)| {
                                layout
                                    .client_delivery
                                    .get(&application.lease.mac)
                                    .is_some_and(|delivery| delivery.ifindex == tree.port.ifindex)
                            })
                            .map_or(STRUCTURAL_CAPACITY_BPS, |(_, tree)| tree.capacity_bps)
                    });
            if let Some(rate) = application.download_bps {
                let delivery = layout
                    .client_delivery
                    .get(&application.lease.mac)
                    .ok_or("priority_delivery_unknown: app-limited client has no unique port")?;
                let tree = downloads
                    .iter_mut()
                    .find(|(_, tree)| tree.port == *delivery)
                    .ok_or(
                        "priority_delivery_unknown: app-limited client port is outside the layout",
                    )?;
                let (_, tree) = tree;
                if !tree
                    .clients
                    .iter()
                    .any(|client| client.mac == application.lease.mac)
                {
                    tree.clients.push(client_class(download_parent)?);
                }
                tree.applications.push(ApplicationClass {
                    mac: application.lease.mac.clone(),
                    slot: application.lease.slot,
                    policy_id: application.policy_id.clone(),
                    minor: application.minor,
                    rate_bps: rate.min(download_parent),
                });
            }
        }
        upload.clients.sort_by_key(|client| client.slot);
        upload.applications.sort_by_key(|class| class.minor);
        upload.classes()?;
        let mut downloads = downloads.into_values().collect::<Vec<_>>();
        for tree in &mut downloads {
            tree.clients.sort_by_key(|client| client.slot);
            tree.applications.sort_by_key(|class| class.minor);
            tree.classes()?;
        }
        Ok(Self { upload, downloads })
    }
}

fn validate_port(port: &QueuePort) -> Result<(), String> {
    if port.ifindex == 0
        || port.name.is_empty()
        || port.name.len() > 15
        || !port
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("priority_tree_invalid: queue interface".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (
        DeliveryLayout,
        QueuePort,
        Vec<ClientBudget>,
        BTreeMap<u32, u64>,
    ) {
        let a = QueuePort {
            name: "lan-a".to_owned(),
            ifindex: 10,
        };
        let b = QueuePort {
            name: "lan-b".to_owned(),
            ifindex: 11,
        };
        let budgets = (0..2)
            .map(|slot| ClientBudget {
                lease: ClientSlotLease {
                    mac: format!("02:00:00:00:00:{:02x}", slot + 1),
                    slot,
                    active: true,
                },
                upload_bps: Some(8_000_000),
                download_bps: Some(16_000_000),
            })
            .collect::<Vec<_>>();
        let layout = DeliveryLayout {
            capture_interface: "lan".to_owned(),
            bridge: true,
            ingress_ports: vec![a.clone(), b.clone()],
            egress_ports: vec![a.clone(), b.clone()],
            client_delivery: BTreeMap::from([
                (budgets[0].lease.mac.clone(), a),
                (budgets[1].lease.mac.clone(), b),
            ]),
            unresolved_clients: BTreeMap::new(),
        };
        (
            layout,
            QueuePort {
                name: "ifb".to_owned(),
                ifindex: 12,
            },
            budgets,
            BTreeMap::from([(10, 100_000_000), (11, 100_000_000)]),
        )
    }

    #[test]
    fn shared_upload_and_unique_download_budget_with_independent_bypass() {
        let (layout, ifb, budgets, capacities) = fixture();
        let plan =
            PriorityPlan::build(&layout, ifb, 100_000_000, &capacities, &budgets, &[]).unwrap();
        assert_eq!(plan.upload.clients.len(), 2);
        for (slot, tree) in plan.downloads.iter().enumerate() {
            assert_eq!(tree.clients.len(), 1);
            assert_eq!(tree.clients[0].slot, slot as u16);
            let classes = tree.classes().unwrap();
            let bypass = classes.iter().find(|c| c.classid == 0x0051fffe).unwrap();
            let leaf = classes
                .iter()
                .find(|c| c.classid == 0x00510200 + slot as u32)
                .unwrap();
            assert_eq!(bypass.parent, 0x00510001);
            assert_eq!(leaf.parent, 0x00510100 + slot as u32);
            assert_eq!(bypass.ceil_bps, 100_000_000);
            assert_eq!(leaf.ceil_bps, 16_000_000);
            assert_eq!(bypass.rate_bps + leaf.rate_bps, 100_000_000);
            assert!(bypass.burst_bytes >= MIN_HTB_BURST_BYTES);
            assert!(leaf.cburst_bytes >= leaf.burst_bytes);
            assert!((MIN_HTB_QUANTUM_BYTES..=MAX_HTB_QUANTUM_BYTES).contains(&leaf.quantum_bytes));
            assert!(!classes.iter().any(|c| c.parent == bypass.classid));
        }
    }

    #[test]
    fn ambiguous_delivery_and_capacity_never_create_a_fallback_client_tree() {
        let (mut layout, ifb, mut budgets, mut capacities) = fixture();
        let mac = budgets[0].lease.mac.clone();
        let binding = layout.client_delivery.remove(&mac).unwrap();
        assert!(
            PriorityPlan::build(
                &layout,
                ifb.clone(),
                100_000_000,
                &capacities,
                &budgets,
                &[]
            )
            .is_err()
        );
        layout.client_delivery.insert(mac, binding);
        capacities.insert(10, 1_000_000);
        assert!(
            PriorityPlan::build(
                &layout,
                ifb.clone(),
                100_000_000,
                &capacities,
                &budgets,
                &[]
            )
            .is_err()
        );
        capacities.insert(10, 100_000_000);
        budgets[1].lease.slot = budgets[0].lease.slot;
        assert!(
            PriorityPlan::build(&layout, ifb, 100_000_000, &capacities, &budgets, &[]).is_err()
        );
    }

    #[test]
    fn corrupted_parent_leaf_and_bridge_master_are_rejected() {
        let (mut layout, ifb, budgets, capacities) = fixture();
        let plan = PriorityPlan::build(
            &layout,
            ifb.clone(),
            100_000_000,
            &capacities,
            &budgets,
            &[],
        )
        .unwrap();
        for minor in [0, 1, 0x100, 0xfffe, 0xffff, 0x10000] {
            let mut tree = plan.downloads[0].clone();
            tree.clients[0].default_minor = minor;
            assert!(tree.classes().is_err());
        }
        layout.egress_ports[0].name = layout.capture_interface.clone();
        assert!(
            PriorityPlan::build(&layout, ifb, 100_000_000, &capacities, &budgets, &[]).is_err()
        );
    }

    #[test]
    fn incomplete_upload_capture_cannot_advertise_client_totals() {
        let (mut layout, ifb, budgets, capacities) = fixture();
        layout.ingress_ports.pop();
        assert!(
            PriorityPlan::build(&layout, ifb, 100_000_000, &capacities, &budgets, &[]).is_err()
        );
    }

    #[test]
    fn app_leaf_is_a_child_of_the_client_total_parent_and_unknown_flows_keep_default() {
        let (layout, ifb, budgets, capacities) = fixture();
        let lease = budgets[0].lease.clone();
        let app_minor = classid::APPLICATION_FIRST + u32::from(lease.slot) * 16;
        let app = ApplicationBudget {
            lease: lease.clone(),
            policy_id: "app-video".to_owned(),
            minor: app_minor,
            upload_bps: Some(4_000_000),
            download_bps: Some(6_000_000),
        };
        let plan = PriorityPlan::build(
            &layout,
            ifb,
            100_000_000,
            &capacities,
            &budgets[..1],
            &[app],
        )
        .unwrap();
        let upload = plan.upload.classes().unwrap();
        let upload_parent = upload
            .iter()
            .find(|class| class.classid == 0x0052_0100 + u32::from(lease.slot))
            .unwrap();
        let upload_app = upload
            .iter()
            .find(|class| class.classid == 0x0052_0000 + app_minor)
            .unwrap();
        let upload_default = upload
            .iter()
            .find(|class| class.classid == 0x0052_0200 + u32::from(lease.slot))
            .unwrap();
        assert_eq!(upload_app.parent, upload_parent.classid);
        assert_eq!(upload_default.parent, upload_parent.classid);
        assert_eq!(upload_app.ceil_bps, 4_000_000);
        assert_eq!(upload_default.ceil_bps, upload_parent.ceil_bps);
        assert_eq!(
            upload_app.rate_bps + upload_default.rate_bps,
            upload_parent.rate_bps
        );
        assert!(upload_app.rate_bps + upload_default.rate_bps <= upload_parent.ceil_bps);

        let download = plan.downloads[0].classes().unwrap();
        let download_parent = download
            .iter()
            .find(|class| class.classid == 0x0051_0100 + u32::from(lease.slot))
            .unwrap();
        let download_app = download
            .iter()
            .find(|class| class.classid == 0x0051_0000 + app_minor)
            .unwrap();
        let download_default = download
            .iter()
            .find(|class| class.classid == 0x0051_0200 + u32::from(lease.slot))
            .unwrap();
        assert_eq!(download_app.ceil_bps, 6_000_000);
        assert_eq!(download_default.ceil_bps, download_parent.ceil_bps);
        assert_eq!(download_app.parent, 0x0051_0100 + u32::from(lease.slot));
        assert!(download_app.rate_bps + download_default.rate_bps <= download_parent.ceil_bps);
    }

    #[test]
    fn leaf_guaranteed_rates_never_exceed_parent_ceil_even_when_apps_oversubscribe() {
        let (layout, ifb, mut budgets, capacities) = fixture();
        budgets[0].upload_bps = Some(10_000_000);
        budgets[0].download_bps = Some(10_000_000);
        let lease = budgets[0].lease.clone();
        let base_minor = classid::APPLICATION_FIRST + u32::from(lease.slot) * 16;
        let apps = vec![
            ApplicationBudget {
                lease: lease.clone(),
                policy_id: "app-a".to_owned(),
                minor: base_minor,
                upload_bps: Some(6_000_000),
                download_bps: Some(6_000_000),
            },
            ApplicationBudget {
                lease: lease.clone(),
                policy_id: "app-b".to_owned(),
                minor: base_minor + 1,
                upload_bps: Some(6_000_000),
                download_bps: Some(6_000_000),
            },
        ];
        let plan = PriorityPlan::build(
            &layout,
            ifb,
            STRUCTURAL_CAPACITY_BPS,
            &capacities,
            &budgets[..1],
            &apps,
        )
        .unwrap();

        for classes in [
            plan.upload.classes().unwrap(),
            plan.downloads[0].classes().unwrap(),
        ] {
            let root = &classes[0];
            assert_eq!(root.rate_bps, root.ceil_bps);
            assert!(root.burst_bytes >= MIN_HTB_BURST_BYTES);
            assert!(root.burst_bytes <= MAX_HTB_BURST_BYTES);
            assert!(root.cburst_bytes >= root.burst_bytes);
            assert!((MIN_HTB_QUANTUM_BYTES..=MAX_HTB_QUANTUM_BYTES).contains(&root.quantum_bytes));

            let level2_sum: u64 = classes
                .iter()
                .filter(|class| class.parent == root.classid)
                .map(|class| class.rate_bps)
                .sum();
            assert!(level2_sum <= root.ceil_bps);

            let client_parent = classes
                .iter()
                .find(|class| class.classid & 0xffff == 0x0100 + u32::from(lease.slot))
                .unwrap();
            let leaf_specs = classes
                .iter()
                .filter(|class| class.parent == client_parent.classid)
                .collect::<Vec<_>>();
            assert_eq!(leaf_specs.len(), 3);
            let leaf_rate_sum: u64 = leaf_specs.iter().map(|class| class.rate_bps).sum();
            assert!(
                leaf_rate_sum <= client_parent.ceil_bps,
                "leaf rate sum {leaf_rate_sum} exceeded parent ceil {}",
                client_parent.ceil_bps
            );
            assert!(leaf_rate_sum <= client_parent.rate_bps);
            for leaf in leaf_specs {
                assert!(leaf.rate_bps > 0);
                assert!(leaf.rate_bps <= leaf.ceil_bps);
                assert!(leaf.burst_bytes >= MIN_HTB_BURST_BYTES);
                assert!(leaf.cburst_bytes >= leaf.burst_bytes);
                assert!(
                    (MIN_HTB_QUANTUM_BYTES..=MAX_HTB_QUANTUM_BYTES).contains(&leaf.quantum_bytes)
                );
            }
        }
    }

    #[test]
    fn burst_and_quantum_stay_sane_from_minimum_rate_to_100g_structural_root() {
        for rate in [
            8,
            MIN_POLICY_CAPACITY_BPS,
            1_000_000,
            10_000_000,
            1_000_000_000,
            STRUCTURAL_CAPACITY_BPS,
        ] {
            let burst = htb_burst_bytes(rate);
            let quantum = htb_quantum_bytes(rate);
            assert!((MIN_HTB_BURST_BYTES..=MAX_HTB_BURST_BYTES).contains(&burst));
            assert!((MIN_HTB_QUANTUM_BYTES..=MAX_HTB_QUANTUM_BYTES).contains(&quantum));
        }
        assert_eq!(
            htb_burst_bytes(STRUCTURAL_CAPACITY_BPS),
            MAX_HTB_BURST_BYTES
        );
    }
}
