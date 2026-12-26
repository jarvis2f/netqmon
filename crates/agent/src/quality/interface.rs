use super::runtime::now;
use anyhow::{Result, bail, ensure};
use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    RouteNetlinkMessage as Route,
    link::{LinkAttribute, LinkMessage, State as LinkState, Stats64},
    route::{RouteAddress, RouteAttribute, RouteMessage},
    tc::{TcAttribute, TcMessage, TcStats2},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use netqmon_protocol::v1::{
    InterfaceWindow, QualityMetrics, QualityObservation, quality_observation::Detail,
};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

async fn dump(request: Route, mut visit: impl FnMut(Route)) -> Result<()> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.set_non_blocking(true)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    header.sequence_number = 1;
    let mut req = NetlinkMessage::new(header, NetlinkPayload::from(request));
    req.finalize();
    let mut bytes = vec![0; req.header.length as usize];
    req.serialize(&mut bytes);
    socket.send(&bytes, 0)?;
    bytes.resize(65536, 0);
    let mut count = 0;
    let start = Instant::now();
    loop {
        ensure!(
            start.elapsed() < Duration::from_millis(250),
            "netlink deadline"
        );
        let n = match socket.recv(&mut &mut bytes[..], 0) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let mut offset = 0;
        while offset < n {
            let msg: NetlinkMessage<Route> = NetlinkMessage::deserialize(&bytes[offset..n])?;
            let len = msg.header.length as usize;
            count += 1;
            ensure!(
                count <= 4096
                    && len >= 16
                    && offset + len <= n
                    && msg.header.flags & NLM_F_DUMP_INTR == 0
                    && msg.header.sequence_number == 1,
                "incomplete netlink dump"
            );
            match msg.payload {
                NetlinkPayload::Done(done) => {
                    ensure!(done.code == 0, "dump failed");
                    return Ok(());
                }
                NetlinkPayload::InnerMessage(m) => visit(m),
                _ => bail!("invalid dump response"),
            }
            offset += (len + 3) & !3;
        }
        tokio::task::yield_now().await;
    }
}

#[derive(Default)]
pub(super) struct Sampler {
    generation: u64,
    routes: Vec<String>,
    pub(super) paths: Vec<(bool, String, Option<std::net::IpAddr>, u32)>,
    route_generation: u64,
    previous: HashMap<u32, Link>,
    topology: HashMap<u32, TopologyLink>,
    queues: HashMap<(u64, u32, u32, u32, String), [u32; 3]>,
}
struct Link {
    name: String,
    identity: Vec<u8>,
    state: String,
    generation: u64,
    at: Instant,
    stats: Stats64,
}
struct TopologyLink {
    name: String,
    controller: Option<u32>,
    lower_link: Option<u32>,
    oper_up: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct RawQdisc {
    handle: u32,
    parent: u32,
    kind: String,
    backlog: u32,
    qlen: u32,
    drops: u32,
    requeues: u32,
    overlimits: u32,
}
fn scoped_qdisc_kind(kind: &str, device: &str) -> String {
    let mut scoped = format!("{kind}@{device}");
    if scoped.len() > 64 {
        let mut end = 64;
        while !scoped.is_char_boundary(end) {
            end -= 1;
        }
        scoped.truncate(end);
    }
    scoped
}
fn delta(prev: &Link, next: &Link, w: &mut InterfaceWindow) -> bool {
    let a = &prev.stats;
    let b = &next.stats;
    let ms = u64::try_from(next.at.duration_since(prev.at).as_millis()).unwrap_or_default();
    if ms == 0
        || prev.name != next.name
        || prev.identity != next.identity
        || prev.state != next.state
        || b.rx_packets < a.rx_packets
        || b.tx_packets < a.tx_packets
    {
        return false;
    }
    let rate = |new: u64, old: u64| new.checked_sub(old)?.checked_mul(8000)?.checked_div(ms);
    let sum = |x: u64, y: u64, p: u64, q: u64| x.checked_sub(p)?.checked_add(y.checked_sub(q)?);
    let (Some(rx), Some(tx), Some(drops), Some(errors)) = (
        rate(b.rx_bytes, a.rx_bytes),
        rate(b.tx_bytes, a.tx_bytes),
        sum(b.rx_dropped, b.tx_dropped, a.rx_dropped, a.tx_dropped),
        sum(b.rx_errors, b.tx_errors, a.rx_errors, a.tx_errors),
    ) else {
        return false;
    };
    w.rx_bytes = Some(b.rx_bytes - a.rx_bytes);
    w.tx_bytes = Some(b.tx_bytes - a.tx_bytes);
    w.rx_packets = Some(b.rx_packets - a.rx_packets);
    w.tx_packets = Some(b.tx_packets - a.tx_packets);
    w.rx_bps = Some(rx);
    w.tx_bps = Some(tx);
    w.drops = Some(drops);
    w.errors = Some(errors);
    true
}
fn observation(name: &str, w: InterfaceWindow) -> QualityObservation {
    QualityObservation {
        observed_at_ms: now(),
        path: name.into(),
        metrics: Some(QualityMetrics {
            observed: 1,
            eligible: 1,
            ..Default::default()
        }),
        detail: Some(Detail::Interface(w)),
        ..Default::default()
    }
}
impl Sampler {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn name(&self, index: u32) -> Option<&str> {
        self.previous.get(&index).map(|link| link.name.as_str())
    }
    pub(super) fn path_for_ifindex(&self, index: u32) -> Option<&str> {
        if let Some(link) = self.previous.get(&index) {
            return Some(link.name.as_str());
        }
        // Walk bridge/bond master links (e.g. eth0 -> br-lan) up to 4 hops.
        let mut current = index;
        for _ in 0..4 {
            let Some(master) = self.topology.get(&current).and_then(|l| l.controller) else {
                break;
            };
            if master == current {
                break;
            }
            if let Some(link) = self.previous.get(&master) {
                return Some(link.name.as_str());
            }
            current = master;
        }
        // Match a unique sampled upper interface whose lower_link chain reaches `index`
        // (e.g. VLAN eth0.2 -> eth0).
        let mut matched: Option<&str> = None;
        for (&outlet, link) in &self.previous {
            let mut current = outlet;
            for _ in 0..4 {
                let Some(lower) = self.topology.get(&current).and_then(|l| l.lower_link) else {
                    break;
                };
                if lower == current {
                    break;
                }
                if lower == index {
                    if matched.is_some() {
                        return None;
                    }
                    matched = Some(link.name.as_str());
                    break;
                }
                current = lower;
            }
        }
        matched
    }
    fn delegate_qdisc_ifindices(
        &self,
        outlet_ifindex: u32,
        raw_qdiscs: &HashMap<u32, Vec<RawQdisc>>,
    ) -> Vec<u32> {
        if raw_qdiscs.contains_key(&outlet_ifindex) {
            return vec![outlet_ifindex];
        }
        // VLAN / upper interface: follow lower_link to the first physical link with a qdisc.
        let mut current = outlet_ifindex;
        for _ in 0..4 {
            let Some(lower) = self.topology.get(&current).and_then(|l| l.lower_link) else {
                break;
            };
            if lower == current {
                break;
            }
            if raw_qdiscs.contains_key(&lower) {
                return vec![lower];
            }
            current = lower;
        }
        // Bridge / bond master: collect slave interfaces that have non-noqueue qdiscs.
        let mut slaves: Vec<(u32, bool)> = self
            .topology
            .iter()
            .filter_map(|(&idx, info)| {
                (info.controller == Some(outlet_ifindex) && raw_qdiscs.contains_key(&idx))
                    .then_some((idx, info.oper_up))
            })
            .collect();
        if slaves.iter().any(|&(_, up)| up) {
            slaves.retain(|&(_, up)| up);
        }
        slaves.sort_unstable_by_key(|&(idx, _)| idx);
        slaves.into_iter().map(|(idx, _)| idx).collect()
    }
    fn build_queue_observations(
        &mut self,
        raw_qdiscs: &HashMap<u32, Vec<RawQdisc>>,
    ) -> Vec<QualityObservation> {
        let mut queues = HashMap::new();
        let mut observations = Vec::new();
        let mut outlets: Vec<u32> = self.previous.keys().copied().collect();
        outlets.sort_unstable();
        for outlet_ifindex in outlets {
            let Some(link) = self.previous.get(&outlet_ifindex) else {
                continue;
            };
            let sources = self.delegate_qdisc_ifindices(outlet_ifindex, raw_qdiscs);
            let multi_source = sources.len() > 1;
            for src_ifindex in sources {
                let Some(list) = raw_qdiscs.get(&src_ifindex) else {
                    continue;
                };
                let src_name = self
                    .topology
                    .get(&src_ifindex)
                    .map(|l| l.name.as_str())
                    .unwrap_or("");
                for q in list {
                    if observations.len() >= 128 {
                        break;
                    }
                    let key = (
                        link.generation,
                        src_ifindex,
                        q.handle,
                        q.parent,
                        q.kind.clone(),
                    );
                    let current = [q.drops, q.requeues, q.overlimits];
                    let deltas = self.queues.get(&key).and_then(|prev| {
                        Some([
                            u64::from(current[0].checked_sub(prev[0])?),
                            u64::from(current[1].checked_sub(prev[1])?),
                            u64::from(current[2].checked_sub(prev[2])?),
                        ])
                    });
                    let kind = if multi_source && !src_name.is_empty() {
                        scoped_qdisc_kind(&q.kind, src_name)
                    } else {
                        q.kind.clone()
                    };
                    let w = InterfaceWindow {
                        ifindex: outlet_ifindex,
                        generation: link.generation,
                        kind,
                        handle: q.handle,
                        parent: q.parent,
                        backlog_bytes: Some(q.backlog.into()),
                        qlen: Some(q.qlen.into()),
                        qdisc_drops: deltas.map(|v| v[0]),
                        requeues: deltas.map(|v| v[1]),
                        overlimits: deltas.map(|v| v[2]),
                        ..Default::default()
                    };
                    queues.insert(key, current);
                    observations.push(observation(&link.name, w));
                }
            }
        }
        self.queues = queues;
        observations
    }
    pub(super) fn route_generation(&self) -> u64 {
        self.route_generation
    }
    pub(super) fn invalidate(&mut self) {
        self.paths.clear();
        self.previous.clear();
        self.topology.clear();
        self.queues.clear();
        self.route_generation += 1;
    }
    pub(super) async fn sample(
        &mut self,
        allowed: Option<&[String]>,
    ) -> Result<Vec<QualityObservation>> {
        let mut routes = HashSet::new();
        let mut defaults = Vec::new();
        let mut paths = Vec::new();
        dump(Route::GetRoute(RouteMessage::default()), |msg| {
            let Route::NewRoute(r) = msg else { return };
            if r.header.destination_prefix_length != 0 || r.header.table != 254 {
                return;
            }
            let mut gateway = None;
            let mut metric = 0;
            let mut output = None;
            for attr in r.attributes {
                match attr {
                    RouteAttribute::Oif(index) => {
                        routes.insert(index);
                        output = Some(index);
                    }
                    RouteAttribute::Gateway(addr) => gateway = Some(addr),
                    RouteAttribute::Priority(value) => metric = value,
                    _ => {}
                }
            }
            if let Some(index) = output {
                let ip = match &gateway {
                    Some(RouteAddress::Inet(ip)) => Some(std::net::IpAddr::V4(*ip)),
                    Some(RouteAddress::Inet6(ip)) => Some(std::net::IpAddr::V6(*ip)),
                    _ => None,
                };
                paths.push((
                    r.header.address_family == netlink_packet_route::AddressFamily::Inet,
                    index,
                    ip,
                    metric,
                ));
            }
            defaults.push(format!(
                "{:?}/{output:?}/{gateway:?}/{metric}",
                r.header.address_family
            ));
        })
        .await?;
        defaults.sort();
        if defaults != self.routes {
            self.invalidate();
            self.routes = defaults;
        }
        let mut links = HashMap::new();
        let mut topology = HashMap::new();
        let mut output = vec![];
        dump(Route::GetLink(LinkMessage::default()), |msg| {
            let Route::NewLink(l) = msg else { return };
            let index = l.header.index;
            if index == 0 {
                return;
            }
            let mut name = String::new();
            let mut stats = None;
            let mut identity = vec![];
            let mut state = String::new();
            let mut controller = None;
            let mut lower_link = None;
            let mut oper_up = false;
            for a in l.attributes {
                match a {
                    LinkAttribute::IfName(n) => name = n,
                    LinkAttribute::Stats64(s) => stats = Some(s),
                    LinkAttribute::Address(mac) => identity = mac,
                    LinkAttribute::OperState(v) => {
                        oper_up = matches!(v, LinkState::Up | LinkState::Unknown);
                        state = format!("{v:?}");
                    }
                    LinkAttribute::Controller(idx) if idx != 0 => controller = Some(idx),
                    LinkAttribute::Link(idx) if idx != 0 => lower_link = Some(idx),
                    _ => {}
                }
            }
            if name.is_empty() {
                return;
            }
            if topology.len() < 1024 {
                topology.insert(
                    index,
                    TopologyLink {
                        name: name.clone(),
                        controller,
                        lower_link,
                        oper_up,
                    },
                );
            }
            if links.len() >= 8
                || !allowed.map_or_else(|| routes.contains(&index), |v| v.contains(&name))
            {
                return;
            }
            let Some(stats) = stats else { return };
            let mut link = Link {
                name,
                identity,
                state,
                generation: 0,
                at: Instant::now(),
                stats,
            };
            let mut w = InterfaceWindow {
                ifindex: index,
                ..Default::default()
            };
            if let Some(prev) = self
                .previous
                .get(&index)
                .filter(|p| delta(p, &link, &mut w))
            {
                link.generation = prev.generation;
            } else {
                self.generation += 1;
                link.generation = self.generation;
            }
            w.generation = link.generation;
            output.push(observation(&link.name, w));
            links.insert(index, link);
        })
        .await?;
        if !self.previous.is_empty()
            && (links.len() != self.previous.len()
                || links.iter().any(|(index, link)| {
                    self.previous
                        .get(index)
                        .is_none_or(|old| old.generation != link.generation)
                }))
        {
            self.route_generation += 1;
        }
        self.paths = paths
            .into_iter()
            .filter_map(|(v4, index, ip, metric)| {
                Some((v4, links.get(&index)?.name.clone(), ip, metric))
            })
            .collect();
        self.paths.sort_by_key(|v| v.3);
        self.previous = links;
        self.topology = topology;
        let mut raw_qdiscs: HashMap<u32, Vec<RawQdisc>> = HashMap::new();
        let mut raw_count = 0usize;
        let result = dump(Route::GetQueueDiscipline(TcMessage::default()), |msg| {
            let Route::NewQueueDiscipline(t) = msg else {
                return;
            };
            let Ok(index) = u32::try_from(t.header.index) else {
                return;
            };
            if raw_count >= 512 {
                return;
            }
            let mut kind = String::new();
            let mut stats = None;
            for attr in t.attributes {
                match attr {
                    TcAttribute::Kind(k) => kind = k,
                    TcAttribute::Stats2(list) => {
                        for s in list {
                            if let TcStats2::Queue(v) = s {
                                stats = Some(v);
                            }
                        }
                    }
                    _ => {}
                }
            }
            // noqueue has no software backlog or queue counters to report.
            if kind == "noqueue" {
                return;
            }
            let Some(stats) = stats else { return };
            raw_count += 1;
            raw_qdiscs.entry(index).or_default().push(RawQdisc {
                handle: t.header.handle.into(),
                parent: t.header.parent.into(),
                kind,
                backlog: stats.backlog,
                qlen: stats.qlen,
                drops: stats.drops,
                requeues: stats.requeues,
                overlimits: stats.overlimits,
            });
        })
        .await;
        if result.is_ok() {
            let observations = self.build_queue_observations(&raw_qdiscs);
            output.extend(observations);
        } else {
            self.queues.clear();
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::{Link, Sampler, delta, observation};
    use netlink_packet_route::link::Stats64;
    use netqmon_protocol::v1::{InterfaceWindow, quality_observation::Detail};
    use std::time::{Duration, Instant};

    fn stats(
        rx_bytes: u64,
        tx_bytes: u64,
        rx_packets: u64,
        tx_packets: u64,
        rx_dropped: u64,
        tx_dropped: u64,
        rx_errors: u64,
        tx_errors: u64,
    ) -> Stats64 {
        let mut stats = Stats64::default();
        stats.rx_bytes = rx_bytes;
        stats.tx_bytes = tx_bytes;
        stats.rx_dropped = rx_dropped;
        stats.tx_dropped = tx_dropped;
        stats.rx_errors = rx_errors;
        stats.tx_errors = tx_errors;
        stats.rx_packets = rx_packets;
        stats.tx_packets = tx_packets;
        stats
    }

    fn link(name: &str, at: Instant, stats: Stats64) -> Link {
        Link {
            name: name.to_owned(),
            identity: vec![1, 2, 3],
            state: "Up".to_owned(),
            generation: 1,
            at,
            stats,
        }
    }

    #[test]
    fn delta_computes_rates_drops_and_errors() {
        let start = Instant::now();
        let previous = link("eth0", start, stats(1000, 2000, 10, 20, 1, 2, 0, 0));
        let next = link(
            "eth0",
            start + Duration::from_secs(1),
            stats(1500, 3000, 17, 29, 3, 4, 5, 6),
        );
        let mut window = InterfaceWindow::default();
        assert!(delta(&previous, &next, &mut window));
        assert_eq!(window.rx_bytes, Some(500));
        assert_eq!(window.tx_bytes, Some(1000));
        assert_eq!(window.rx_packets, Some(7));
        assert_eq!(window.tx_packets, Some(9));
        assert_eq!(window.rx_bps, Some(4000));
        assert_eq!(window.tx_bps, Some(8000));
        assert_eq!(window.drops, Some(4));
        assert_eq!(window.errors, Some(11));
    }

    #[test]
    fn delta_rejects_identity_state_time_and_counter_regressions() {
        let start = Instant::now();
        let previous = link("eth0", start, stats(1000, 2000, 10, 20, 0, 0, 0, 0));
        let at = start + Duration::from_secs(1);

        let mut window = InterfaceWindow::default();
        let zero_interval = link("eth0", start, stats(1500, 3000, 17, 29, 0, 0, 0, 0));
        assert!(!delta(&previous, &zero_interval, &mut window));
        assert_eq!(window, InterfaceWindow::default());

        let mutations: [fn(&mut Link); 7] = [
            |next| next.name = "eth1".to_owned(),
            |next| next.identity = vec![9],
            |next| next.state = "Down".to_owned(),
            |next| next.stats.rx_packets = 9,
            |next| next.stats.tx_packets = 19,
            |next| next.stats.rx_bytes = 999,
            |next| next.stats.tx_bytes = 1999,
        ];
        for mutate in mutations {
            let mut next = link("eth0", at, stats(1500, 3000, 17, 29, 0, 0, 0, 0));
            let mut probe = InterfaceWindow::default();
            assert!(delta(&previous, &next, &mut probe));
            mutate(&mut next);
            let mut window = InterfaceWindow::default();
            assert!(!delta(&previous, &next, &mut window));
        }

        let reset = link("eth0", at, stats(0, 0, 0, 0, 0, 0, 0, 0));
        let mut window = InterfaceWindow::default();
        assert!(!delta(&previous, &reset, &mut window));
        assert_eq!(window, InterfaceWindow::default());

        let mut too_large = link("eth0", at, stats(1500, 3000, 17, 29, 0, 0, 0, 0));
        too_large.stats.tx_bytes = u64::MAX;
        assert!(!delta(&previous, &too_large, &mut window));
        let mut overflow = link("eth0", at, stats(1500, 3000, 17, 29, 0, 0, 0, 0));
        overflow.stats.rx_dropped = u64::MAX;
        overflow.stats.tx_dropped = u64::MAX;
        assert!(!delta(&previous, &overflow, &mut window));
    }

    #[test]
    fn observation_embeds_interface_window() {
        let window = InterfaceWindow {
            ifindex: 3,
            generation: 4,
            rx_bps: Some(100),
            ..Default::default()
        };
        let observation = observation("eth0", window.clone());
        assert_eq!(observation.path, "eth0");
        let metrics = observation.metrics.as_ref().unwrap();
        assert_eq!(metrics.observed, 1);
        assert_eq!(metrics.eligible, 1);
        assert_eq!(observation.detail, Some(Detail::Interface(window)));
        assert!(observation.observed_at_ms > 0);
    }

    #[test]
    fn sampler_invalidate_increments_route_generation_and_clears_state() {
        let mut sampler = Sampler::default();
        assert_eq!(sampler.route_generation(), 0);
        sampler.previous.insert(
            1,
            link("eth0", Instant::now(), stats(1, 2, 10, 20, 0, 0, 0, 0)),
        );
        sampler.paths.push((true, "eth0".to_owned(), None, 0));
        sampler
            .queues
            .insert((1, 1, 2, 3, "fq_codel".to_owned()), [4, 5, 6]);
        assert_eq!(
            sampler.queues.get(&(1, 1, 2, 3, "fq_codel".to_owned())),
            Some(&[4, 5, 6])
        );
        sampler.invalidate();
        assert_eq!(sampler.route_generation(), 1);
        assert!(sampler.previous.is_empty());
        assert!(sampler.topology.is_empty());
        assert!(sampler.paths.is_empty());
        assert!(sampler.queues.is_empty());
        assert!(sampler.name(1).is_none());
    }

    fn topo(
        name: &str,
        controller: Option<u32>,
        lower_link: Option<u32>,
        oper_up: bool,
    ) -> super::TopologyLink {
        super::TopologyLink {
            name: name.to_owned(),
            controller,
            lower_link,
            oper_up,
        }
    }

    fn raw_qdisc(kind: &str, handle: u32, backlog: u32, qlen: u32, drops: u32) -> super::RawQdisc {
        super::RawQdisc {
            handle,
            parent: u32::MAX,
            kind: kind.to_owned(),
            backlog,
            qlen,
            drops,
            requeues: 0,
            overlimits: 0,
        }
    }

    #[test]
    fn path_for_ifindex_resolves_direct_bridge_slave_and_unique_vlan_lower() {
        let now = Instant::now();
        let mut sampler = Sampler::default();
        sampler
            .previous
            .insert(13, link("br-lan", now, stats(0, 0, 0, 0, 0, 0, 0, 0)));
        sampler
            .topology
            .insert(13, topo("br-lan", None, None, true));
        sampler
            .topology
            .insert(2, topo("eth0", Some(13), None, true));
        sampler
            .topology
            .insert(20, topo("veth0", Some(2), None, true));
        // Cycle safety: 30 <-> 31
        sampler
            .topology
            .insert(30, topo("loop0", Some(31), None, true));
        sampler
            .topology
            .insert(31, topo("loop1", Some(30), None, true));

        assert_eq!(sampler.path_for_ifindex(13), Some("br-lan"));
        assert_eq!(sampler.path_for_ifindex(2), Some("br-lan"));
        assert_eq!(sampler.path_for_ifindex(20), Some("br-lan"));
        assert_eq!(sampler.path_for_ifindex(30), None);
        assert_eq!(sampler.path_for_ifindex(99), None);

        // Unique VLAN upper -> lower physical link resolves to VLAN name.
        let mut vlan = Sampler::default();
        vlan.previous
            .insert(5, link("eth0.2", now, stats(0, 0, 0, 0, 0, 0, 0, 0)));
        vlan.topology.insert(5, topo("eth0.2", None, Some(2), true));
        vlan.topology.insert(2, topo("eth0", None, None, true));
        assert_eq!(vlan.path_for_ifindex(2), Some("eth0.2"));

        // Ambiguous: two VLAN outlets share eth0 -> must return None.
        vlan.previous
            .insert(6, link("eth0.3", now, stats(0, 0, 0, 0, 0, 0, 0, 0)));
        vlan.topology.insert(6, topo("eth0.3", None, Some(2), true));
        assert_eq!(vlan.path_for_ifindex(2), None);
    }

    #[test]
    fn build_queue_observations_delegates_noqueue_bridge_and_vlan_to_underlying_qdiscs() {
        let now = Instant::now();
        let mut sampler = Sampler::default();
        sampler
            .previous
            .insert(13, link("br-lan", now, stats(0, 0, 0, 0, 0, 0, 0, 0)));
        sampler
            .topology
            .insert(13, topo("br-lan", None, None, true));
        sampler
            .topology
            .insert(2, topo("eth0", Some(13), None, true));
        sampler
            .topology
            .insert(3, topo("eth1", Some(13), None, false));

        // First sample: eth0 is UP, eth1 is DOWN -> only eth0 is delegated, kind stays "fq_codel".
        let mut raw = std::collections::HashMap::new();
        raw.insert(2, vec![raw_qdisc("fq_codel", 1, 4096, 3, 10)]);
        raw.insert(3, vec![raw_qdisc("fq_codel", 1, 8192, 6, 20)]);
        let first = sampler.build_queue_observations(&raw);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].path, "br-lan");
        let Some(Detail::Interface(w)) = &first[0].detail else {
            panic!("expected interface detail");
        };
        assert_eq!(w.ifindex, 13);
        assert_eq!(w.generation, 1);
        assert_eq!(w.kind, "fq_codel");
        assert_eq!(w.backlog_bytes, Some(4096));
        assert_eq!(w.qlen, Some(3));
        assert_eq!(w.qdisc_drops, None);

        // Second sample: delta on eth0 drops works across generations.
        raw.insert(2, vec![raw_qdisc("fq_codel", 1, 2048, 2, 15)]);
        let second = sampler.build_queue_observations(&raw);
        assert_eq!(second.len(), 1);
        let Some(Detail::Interface(w2)) = &second[0].detail else {
            panic!("expected interface detail");
        };
        assert_eq!(w2.backlog_bytes, Some(2048));
        assert_eq!(w2.qdisc_drops, Some(5));

        // Multiple UP slaves: both delegated with distinct kind@device and independent deltas.
        sampler.topology.get_mut(&3).unwrap().oper_up = true;
        let third = sampler.build_queue_observations(&raw);
        assert_eq!(third.len(), 2);
        let kinds: Vec<&str> = third
            .iter()
            .map(|o| match &o.detail {
                Some(Detail::Interface(w)) => w.kind.as_str(),
                _ => "",
            })
            .collect();
        assert_eq!(kinds, vec!["fq_codel@eth0", "fq_codel@eth1"]);
        for o in &third {
            assert_eq!(o.path, "br-lan");
            if let Some(Detail::Interface(w)) = &o.detail {
                assert_eq!(w.ifindex, 13);
            }
        }

        // VLAN lower_link delegation.
        let mut vlan = Sampler::default();
        vlan.previous
            .insert(5, link("eth0.2", now, stats(0, 0, 0, 0, 0, 0, 0, 0)));
        vlan.topology.insert(5, topo("eth0.2", None, Some(2), true));
        vlan.topology.insert(2, topo("eth0", None, None, true));
        let mut vlan_raw = std::collections::HashMap::new();
        vlan_raw.insert(2, vec![raw_qdisc("cake", 1, 1024, 1, 2)]);
        let vlan_obs = vlan.build_queue_observations(&vlan_raw);
        assert_eq!(vlan_obs.len(), 1);
        assert_eq!(vlan_obs[0].path, "eth0.2");
        let Some(Detail::Interface(vw)) = &vlan_obs[0].detail else {
            panic!("expected interface detail");
        };
        assert_eq!(vw.ifindex, 5);
        assert_eq!(vw.kind, "cake");
        assert_eq!(vw.backlog_bytes, Some(1024));

        // scoped_qdisc_kind truncates cleanly to <= 64 bytes.
        let long = super::scoped_qdisc_kind(&"a".repeat(50), &"b".repeat(30));
        assert!(long.len() <= 64);
    }
}
