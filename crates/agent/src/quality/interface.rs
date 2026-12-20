use super::runtime::now;
use anyhow::{Result, bail, ensure};
use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    RouteNetlinkMessage as Route,
    link::{LinkAttribute, LinkMessage, Stats64},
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
    queues: HashMap<(u64, u32, u32, String), [u32; 3]>,
}
struct Link {
    name: String,
    identity: Vec<u8>,
    state: String,
    generation: u64,
    at: Instant,
    stats: Stats64,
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
fn observation(name: &str, w: InterfaceWindow, revision: u64) -> QualityObservation {
    QualityObservation {
        observed_at_ms: now(),
        path: name.into(),
        config_revision: revision,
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
    pub(super) fn name(&self, index: u32) -> Option<&str> {
        self.previous.get(&index).map(|link| link.name.as_str())
    }
    pub(super) fn route_generation(&self) -> u64 {
        self.route_generation
    }
    pub(super) fn invalidate(&mut self) {
        self.paths.clear();
        self.previous.clear();
        self.queues.clear();
        self.route_generation += 1;
    }
    pub(super) async fn sample(
        &mut self,
        allowed: Option<&[String]>,
        revision: u64,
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
        let mut output = vec![];
        dump(Route::GetLink(LinkMessage::default()), |msg| {
            let Route::NewLink(l) = msg else { return };
            let index = l.header.index;
            if links.len() >= 8 || index == 0 {
                return;
            }
            let mut name = String::new();
            let mut stats = None;
            let mut identity = vec![];
            let mut state = String::new();
            for a in l.attributes {
                match a {
                    LinkAttribute::IfName(n) => name = n,
                    LinkAttribute::Stats64(s) => stats = Some(s),
                    LinkAttribute::Address(mac) => identity = mac,
                    LinkAttribute::OperState(v) => state = format!("{v:?}"),
                    _ => {}
                }
            }
            if name.is_empty()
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
            output.push(observation(&link.name, w, revision));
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
        let mut queues = HashMap::new();
        let mut observations = vec![];
        let result = dump(Route::GetQueueDiscipline(TcMessage::default()), |msg| {
            let Route::NewQueueDiscipline(t) = msg else {
                return;
            };
            let Ok(index) = u32::try_from(t.header.index) else {
                return;
            };
            let Some(link) = self.previous.get(&index) else {
                return;
            };
            if observations.len() >= 128 {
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
            let Some(stats) = stats else { return };
            let key = (
                link.generation,
                t.header.handle.into(),
                t.header.parent.into(),
                kind.clone(),
            );
            let current = [stats.drops, stats.requeues, stats.overlimits];
            let deltas = self.queues.get(&key).and_then(|prev| {
                Some([
                    u64::from(current[0].checked_sub(prev[0])?),
                    u64::from(current[1].checked_sub(prev[1])?),
                    u64::from(current[2].checked_sub(prev[2])?),
                ])
            });
            let w = InterfaceWindow {
                ifindex: index,
                generation: link.generation,
                kind,
                handle: key.1,
                parent: key.2,
                backlog_bytes: Some(stats.backlog.into()),
                qlen: Some(stats.qlen.into()),
                qdisc_drops: deltas.map(|v| v[0]),
                requeues: deltas.map(|v| v[1]),
                overlimits: deltas.map(|v| v[2]),
                ..Default::default()
            };
            queues.insert(key, current);
            observations.push(observation(&link.name, w, revision));
        })
        .await;
        if result.is_ok() {
            self.queues = queues;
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
    fn observation_embeds_interface_window_and_revision() {
        let window = InterfaceWindow {
            ifindex: 3,
            generation: 4,
            rx_bps: Some(100),
            ..Default::default()
        };
        let observation = observation("eth0", window.clone(), 5);
        assert_eq!(observation.path, "eth0");
        assert_eq!(observation.config_revision, 5);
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
            .insert((1, 2, 3, "fq_codel".to_owned()), [4, 5, 6]);
        assert_eq!(
            sampler.queues.get(&(1, 2, 3, "fq_codel".to_owned())),
            Some(&[4, 5, 6])
        );
        sampler.invalidate();
        assert_eq!(sampler.route_generation(), 1);
        assert!(sampler.previous.is_empty());
        assert!(sampler.paths.is_empty());
        assert!(sampler.queues.is_empty());
        assert!(sampler.name(1).is_none());
    }
}
