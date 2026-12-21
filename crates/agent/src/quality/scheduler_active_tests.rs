#![allow(clippy::too_many_lines)]

use super::{Budget, Scheduler};
use crate::quality::{
    availability::Availability, config::NetworkQualityLocalConfig, probe, test_certs,
    transport::Queue,
};
use futures_util::future::join_all;
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RecordType},
};
use netqmon_protocol::v1::{ActiveProbeWindow, QualityTarget, quality_observation::Detail};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    cell::{Cell, RefCell},
    fs,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    os::fd::OwnedFd,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
};
use tokio_rustls::TlsAcceptor;

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn test_lock() -> MutexGuard<'static, ()> {
    TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn target(host: &str, method: &str, port: u32, timeout_ms: u32) -> QualityTarget {
    QualityTarget {
        id: format!("active-{method}"),
        label: "active probe test".to_owned(),
        host: host.to_owned(),
        family: "ipv4".to_owned(),
        method: method.to_owned(),
        port,
        path: String::new(),
        interval_seconds: 10,
        timeout_ms,
        enabled: true,
        confirmed: true,
    }
}

fn loopback_local() -> NetworkQualityLocalConfig {
    NetworkQualityLocalConfig {
        allowlist: Some(vec![ip("127.0.0.1")]),
        ..Default::default()
    }
}

fn latency_tolerance_us(reference_us: u64) -> u64 {
    (reference_us / 10).max(2_000)
}

fn assert_latency_within_observed(measured_us: u64, observed_us: u64) {
    let tolerance = latency_tolerance_us(observed_us);
    assert!(
        measured_us.abs_diff(observed_us) <= tolerance,
        "measured {measured_us} us is outside observed {observed_us} us +/- {tolerance} us"
    );
}

fn assert_minimum_injected(observed_us: u64, minimum_ms: u64) {
    let minimum_us = minimum_ms * 1_000;
    assert!(
        observed_us >= minimum_us,
        "observed injected delay {observed_us} us is below the {minimum_ms} ms minimum"
    );
}

fn require_isolated_icmp_netns() {
    let current = fs::read_link("/proc/self/ns/net").expect("read current network namespace");
    let initial = fs::read_link("/proc/1/ns/net").expect("read initial network namespace");
    assert_ne!(
        current, initial,
        "raw ICMP responder tests require an isolated Linux network namespace"
    );
    let ignore_all = fs::read_to_string("/proc/sys/net/ipv4/icmp_echo_ignore_all")
        .expect("read /proc/sys/net/ipv4/icmp_echo_ignore_all");
    assert_eq!(
        ignore_all.trim(),
        "1",
        "raw ICMP responder tests require net.ipv4.icmp_echo_ignore_all to already be 1; fix the namespace setup instead of changing sysctl in the test"
    );
}

fn is_loopback_ipv4(bytes: &[u8]) -> bool {
    bytes.len() == 4 && bytes[0] == 127
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = data
        .chunks_exact(2)
        .map(|chunk| u32::from(u16::from_be_bytes([chunk[0], chunk[1]])))
        .sum::<u32>();
    if let Some(&last) = data.chunks_exact(2).remainder().first() {
        sum += u32::from(last) << 8;
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

struct IcmpResponder {
    stop: Arc<AtomicBool>,
    delay_us: Arc<AtomicU64>,
    observed_us: tokio::sync::mpsc::UnboundedReceiver<u64>,
    join: Option<thread::JoinHandle<()>>,
}

impl IcmpResponder {
    fn start() -> io::Result<Self> {
        let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
        raw.set_read_timeout(Some(Duration::from_millis(10)))?;
        let owned: OwnedFd = raw.into();
        let socket = std::net::UdpSocket::from(owned);
        let stop = Arc::new(AtomicBool::new(false));
        let delay_us = Arc::new(AtomicU64::new(0));
        let (observed_tx, observed_us) = tokio::sync::mpsc::unbounded_channel();
        let thread_stop = stop.clone();
        let thread_delay = delay_us.clone();
        let join = thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !thread_stop.load(Ordering::Relaxed) {
                let (n, peer) = match socket.recv_from(&mut buf) {
                    Ok(value) => value,
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                let received = Instant::now();
                if !peer.ip().is_loopback() || n < 28 {
                    continue;
                }
                if buf[0] >> 4 != 4 {
                    continue;
                }
                let ihl = usize::from(buf[0] & 0x0f) * 4;
                if !(20..=60).contains(&ihl) || n < ihl + 8 {
                    continue;
                }
                if buf[9] != 1 {
                    continue;
                }
                let total_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
                if total_len < ihl + 8 || total_len > n {
                    continue;
                }
                if !is_loopback_ipv4(&buf[12..16]) || !is_loopback_ipv4(&buf[16..20]) {
                    continue;
                }
                let icmp = &buf[ihl..total_len];
                if icmp[0] != 8 || icmp[1] != 0 || icmp_checksum(icmp) != 0 {
                    continue;
                }
                let delay = Duration::from_micros(thread_delay.load(Ordering::Relaxed));
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                let mut reply = icmp.to_vec();
                reply[0] = 0;
                reply[1] = 0;
                reply[2] = 0;
                reply[3] = 0;
                let checksum = icmp_checksum(&reply);
                reply[2..4].copy_from_slice(&checksum.to_be_bytes());
                let destination = SocketAddr::new(peer.ip(), 0);
                if socket.send_to(&reply, destination).is_ok() {
                    let observed_us =
                        u64::try_from(received.elapsed().as_micros()).unwrap_or(u64::MAX);
                    let _ = observed_tx.send(observed_us);
                }
            }
        });
        Ok(Self {
            stop,
            delay_us,
            observed_us,
            join: Some(join),
        })
    }

    fn set_delay(&self, delay: Duration) {
        self.delay_us.store(
            u64::try_from(delay.as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    async fn next_observed_us(&mut self) -> u64 {
        tokio::time::timeout(Duration::from_secs(2), self.observed_us.recv())
            .await
            .expect("ICMP responder did not report an injected delay")
            .expect("ICMP responder timing channel closed")
    }
}

impl Drop for IcmpResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn icmp_responder_or_skip() -> Option<IcmpResponder> {
    require_isolated_icmp_netns();
    match IcmpResponder::start() {
        Ok(responder) => Some(responder),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            eprintln!(
                "skipping ICMP socket test: CAP_NET_RAW/raw ICMP socket unavailable: {error}"
            );
            None
        }
        Err(error) => panic!("failed to open local ICMP responder socket: {error}"),
    }
}

fn dns_response(query: &Message, rcode: ResponseCode, truncated: bool) -> Vec<u8> {
    let mut response = Message::new();
    response
        .set_id(query.id())
        .set_message_type(MessageType::Response)
        .set_op_code(query.op_code())
        .set_recursion_desired(query.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(rcode)
        .set_truncated(truncated)
        .add_query(Query::query(Name::root(), RecordType::NS));
    response.to_vec().unwrap()
}

async fn blackhole_dns() -> (SocketAddr, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok(_) => {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }
    });
    (address, received, handle)
}

async fn bind_udp_tcp_pair() -> (UdpSocket, TcpListener) {
    for _ in 0..16 {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        if let Ok(tcp) = TcpListener::bind(("127.0.0.1", port)).await {
            return (udp, tcp);
        }
    }
    panic!("could not bind matching loopback UDP/TCP ports");
}

#[tokio::test]
#[ignore = "requires isolated Linux netns with CAP_NET_RAW and net.ipv4.icmp_echo_ignore_all=1"]
async fn icmp_probe_measures_10_50_100ms_round_trips() {
    let _serial = test_lock();
    let Some(mut responder) = icmp_responder_or_skip() else {
        return;
    };
    let local = loopback_local();
    let mut measured = Vec::new();
    for milliseconds in [10u64, 50, 100] {
        responder.set_delay(Duration::from_millis(milliseconds));
        let probe_target = target("127.0.0.1", "icmp", 0, 1000);
        let mut window = ActiveProbeWindow::default();
        let latency = probe::run(&local, &probe_target, None, &mut window)
            .await
            .expect("ICMP probe should succeed against local responder");
        let observed = responder.next_observed_us().await;
        assert_eq!(window.outcome, "success");
        assert_eq!(window.address, "127.0.0.1");
        assert!(window.dns_us.is_none());
        assert!(window.connect_us.is_none());
        assert!(window.tls_us.is_none());
        assert!(window.ttfb_us.is_none());
        assert!(window.status_code.is_none());
        let total = window.total_us.expect("total duration");
        assert_minimum_injected(observed, milliseconds);
        assert_latency_within_observed(latency, observed);
        assert!(
            total + 1_000 >= latency,
            "total {total} us should cover the probe latency {latency} us"
        );
        measured.push(latency);
    }
    eprintln!("real ICMP loopback RTTs (us) for 10/50/100 ms delays: {measured:?}");
}

#[tokio::test]
async fn dns_udp_probe_preserves_nonzero_rcode_and_reports_dns_stage() {
    let _serial = test_lock();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        let received = Instant::now();
        let query = Message::from_vec(&buf[..n]).unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let response = dns_response(&query, ResponseCode::ServFail, false);
        server.send_to(&response, peer).await.unwrap();
        u64::try_from(received.elapsed().as_micros()).unwrap_or(u64::MAX)
    });
    let local = loopback_local();
    let probe_target = target("127.0.0.1", "dns", u32::from(port), 2000);
    let mut window = ActiveProbeWindow::default();
    let latency = probe::run(&local, &probe_target, None, &mut window)
        .await
        .expect("UDP DNS probe should succeed");
    let observed = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(window.outcome, "success");
    assert_eq!(window.address, "127.0.0.1");
    assert_eq!(window.status_code, Some(u32::from(2u16)));
    let dns_us = window.dns_us.expect("dns timing");
    assert_eq!(Some(latency), window.dns_us);
    assert_minimum_injected(observed, 25);
    assert_latency_within_observed(dns_us, observed);
    assert!(window.connect_us.is_none());
    assert!(window.tls_us.is_none());
    assert!(window.ttfb_us.is_none());
    assert!(window.total_us.expect("total timing") >= dns_us);
}

#[tokio::test]
async fn dns_truncated_udp_response_uses_tcp_fallback_when_enabled() {
    let _serial = test_lock();
    let (udp, tcp) = bind_udp_tcp_pair().await;
    let port = udp.local_addr().unwrap().port();
    let udp_handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
        let query = Message::from_vec(&buf[..n]).unwrap();
        let response = dns_response(&query, ResponseCode::NoError, true);
        udp.send_to(&response, peer).await.unwrap();
    });
    let tcp_handle = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let size = usize::from(stream.read_u16().await.unwrap());
        let mut query_bytes = vec![0u8; size];
        stream.read_exact(&mut query_bytes).await.unwrap();
        let query = Message::from_vec(&query_bytes).unwrap();
        let response = dns_response(&query, ResponseCode::NXDomain, false);
        let length = u16::try_from(response.len()).unwrap();
        stream.write_u16(length).await.unwrap();
        stream.write_all(&response).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let mut local = loopback_local();
    local.dns_tcp_fallback = Some(true);
    let probe_target = target("127.0.0.1", "dns", u32::from(port), 2000);
    let mut window = ActiveProbeWindow::default();
    let latency = probe::run(&local, &probe_target, None, &mut window)
        .await
        .expect("UDP DNS probe with TCP fallback should succeed");
    assert_eq!(window.outcome, "success");
    assert_eq!(window.address, "127.0.0.1");
    assert_eq!(window.status_code, Some(u32::from(3u16)));
    assert!(window.connect_us.is_some(), "TCP fallback connects");
    assert!(window.dns_us.is_some());
    assert_eq!(Some(latency), window.dns_us);
    assert!(window.tls_us.is_none());
    assert!(window.ttfb_us.is_none());
    assert!(window.total_us.is_some());
    tokio::time::timeout(Duration::from_secs(2), udp_handle)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), tcp_handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn dns_timeout_is_deterministic_and_has_no_latency_stage() {
    let _serial = test_lock();
    let (address, received, server) = blackhole_dns().await;
    let local = loopback_local();
    let probe_target = target("127.0.0.1", "dns", u32::from(address.port()), 200);
    let mut window = ActiveProbeWindow::default();
    let started = Instant::now();
    let latency = probe::run(&local, &probe_target, None, &mut window).await;
    let elapsed = started.elapsed();
    assert!(latency.is_none());
    assert_eq!(window.outcome, "timeout");
    assert_eq!(window.address, "127.0.0.1");
    assert_eq!(window.dns_us, None);
    assert_eq!(window.connect_us, None);
    assert_eq!(window.tls_us, None);
    assert_eq!(window.ttfb_us, None);
    assert_eq!(window.status_code, None);
    let total = window.total_us.expect("total timing");
    assert!(
        total >= 195_000,
        "timeout total {total} us is shorter than the 200 ms deadline"
    );
    assert!(total <= 1_500_000, "timeout total {total} us is too long");
    assert!(elapsed >= Duration::from_millis(190));
    tokio::time::timeout(Duration::from_secs(1), async {
        while received.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("blackhole DNS should receive the sent query");
    server.abort();
}

#[tokio::test]
async fn https_probe_rejects_synthetic_ca_and_records_only_connect_stage() {
    let _serial = test_lock();
    let config = test_certs::synthetic_server_config();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let result = acceptor.accept(stream).await;
        assert!(
            result.is_err(),
            "production trust store must not accept the synthetic CA chain"
        );
    });

    let local = loopback_local();
    let probe_target = target("127.0.0.1", "https", u32::from(port), 2000);
    let mut window = ActiveProbeWindow::default();
    let latency = probe::run(&local, &probe_target, None, &mut window).await;
    assert!(latency.is_none());
    assert_eq!(window.outcome, "invalid_response");
    assert_eq!(window.address, "127.0.0.1");
    assert!(window.connect_us.is_some(), "TCP connect phase completed");
    assert!(window.tls_us.is_none(), "TLS stage must not succeed");
    assert!(window.ttfb_us.is_none());
    assert!(window.status_code.is_none());
    assert!(window.total_us.is_some());
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("synthetic TLS server task should finish")
        .unwrap();
}

#[tokio::test]
#[ignore = "requires isolated Linux netns with CAP_NET_RAW and net.ipv4.icmp_echo_ignore_all=1"]
async fn scheduler_jitter_is_average_adjacent_icmp_success_difference() {
    let _serial = test_lock();
    let Some(mut responder) = icmp_responder_or_skip() else {
        return;
    };
    let local = loopback_local();
    let queue = Queue::new(4096);
    let scheduler = Scheduler {
        local: &local,
        queue: &queue,
        concurrency: Semaphore::new(1),
        budget: RefCell::new(Budget {
            tokens: 4.0,
            at: Instant::now(),
        }),
        availability: Availability::default(),
        route_generation: Cell::new(0),
        paths: RefCell::default(),
        due: RefCell::default(),
    };
    let mut probe_target = target("127.0.0.1", "icmp", 0, 1000);
    probe_target.interval_seconds = 0;
    responder.set_delay(Duration::from_millis(10));

    let stream = scheduler.stream(0, &probe_target);
    tokio::pin!(stream);
    let deadline = Instant::now() + Duration::from_millis(5_000);
    let mut second_delay_set = false;
    loop {
        let pending = queue.pending();
        if pending.len() >= 2 {
            break;
        }
        if !second_delay_set && !pending.is_empty() {
            responder.set_delay(Duration::from_millis(50));
            second_delay_set = true;
        }
        assert!(
            Instant::now() < deadline,
            "scheduler did not emit two ICMP observations"
        );
        tokio::select! {
            () = stream.as_mut() => panic!("scheduler stream ended unexpectedly"),
            () = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }

    let pending = queue.pending();
    assert_eq!(pending.len(), 2);
    let first = pending[0].metrics.as_ref().unwrap();
    let second = pending[1].metrics.as_ref().unwrap();
    assert_eq!(first.attempts, 1);
    assert_eq!(first.successes, 1);
    assert_eq!(first.timeouts, 0);
    assert_eq!(first.jitter_count, 0);
    assert_eq!(first.jitter_sum_us, 0);
    assert_eq!(second.attempts, 1);
    assert_eq!(second.successes, 1);
    assert_eq!(second.jitter_count, 1);
    let first_rtt = first.latency_sum_us;
    let second_rtt = second.latency_sum_us;
    let first_observed = responder.next_observed_us().await;
    let second_observed = responder.next_observed_us().await;
    assert_minimum_injected(first_observed, 10);
    assert_minimum_injected(second_observed, 50);
    assert_latency_within_observed(first_rtt, first_observed);
    assert_latency_within_observed(second_rtt, second_observed);
    assert_eq!(second.jitter_sum_us, second_rtt.abs_diff(first_rtt));
    for observation in &pending {
        let Some(Detail::Active(window)) = observation.detail.as_ref() else {
            panic!("expected active observation");
        };
        assert_eq!(window.outcome, "success");
        assert_eq!(window.address, "127.0.0.1");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn scheduler_1000_deterministic_timeouts_keep_denominator_and_no_jitter() {
    let _serial = test_lock();
    const PROBES: u64 = 1_000;
    const WAVE: usize = 128;
    let (address, received, server) = blackhole_dns().await;
    let local = loopback_local();
    let port = u32::from(address.port());
    let mut attempts = 0u64;
    let mut successes = 0u64;
    let mut timeouts = 0u64;
    let mut jitter_samples = 0u64;

    let mut remaining = PROBES;
    while remaining > 0 {
        let wave = u64::try_from(WAVE).unwrap();
        let count = usize::try_from(remaining.min(wave)).unwrap();
        let futures = (0..count).map(|_| {
            let local = local.clone();
            async move {
                let queue = Queue::new(4096);
                let scheduler = Scheduler {
                    local: &local,
                    queue: &queue,
                    concurrency: Semaphore::new(1),
                    budget: RefCell::new(Budget {
                        tokens: 1.0,
                        at: Instant::now(),
                    }),
                    availability: Availability::default(),
                    route_generation: Cell::new(0),
                    paths: RefCell::default(),
                    due: RefCell::default(),
                };
                let probe_target = target("127.0.0.1", "dns", port, 200);
                let stream = scheduler.stream(0, &probe_target);
                tokio::pin!(stream);
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    if !queue.pending().is_empty() {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "timeout probe did not emit an observation"
                    );
                    tokio::select! {
                        () = stream.as_mut() => panic!("scheduler stream ended unexpectedly"),
                        () = tokio::time::sleep(Duration::from_millis(5)) => {}
                    }
                }
                let pending = queue.pending();
                assert_eq!(pending.len(), 1);
                pending.into_iter().next().unwrap()
            }
        });
        for observation in join_all(futures).await {
            let metrics = observation.metrics.as_ref().expect("probe metrics");
            assert_eq!(metrics.attempts, 1);
            assert_eq!(metrics.successes, 0);
            assert_eq!(metrics.timeouts, 1);
            assert_eq!(metrics.eligible, 1);
            assert_eq!(metrics.observed, 1);
            assert_eq!(metrics.excluded, 0);
            assert_eq!(metrics.dropped, 0);
            assert_eq!(metrics.latency_count, 0);
            assert_eq!(metrics.latency_sum_us, 0);
            assert_eq!(metrics.jitter_count, 0);
            assert_eq!(metrics.jitter_sum_us, 0);
            let Some(Detail::Active(window)) = observation.detail.as_ref() else {
                panic!("expected active observation");
            };
            assert_eq!(window.outcome, "timeout");
            assert_eq!(window.method, "dns");
            assert_eq!(window.address, "127.0.0.1");
            assert_eq!(window.dns_us, None);
            assert_eq!(window.connect_us, None);
            assert_eq!(window.tls_us, None);
            assert_eq!(window.ttfb_us, None);
            assert_eq!(window.status_code, None);
            let total = window.total_us.expect("timeout total");
            assert!((195_000..=1_500_000).contains(&total), "{total}");
            attempts += metrics.attempts;
            successes += metrics.successes;
            timeouts += metrics.timeouts;
            jitter_samples += metrics.jitter_count;
        }
        remaining -= u64::try_from(count).unwrap();
    }

    assert_eq!(attempts, PROBES);
    assert_eq!(timeouts, PROBES);
    assert_eq!(successes, 0);
    assert_eq!(jitter_samples, 0);
    tokio::time::timeout(Duration::from_secs(1), async {
        while received.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("blackhole DNS should receive at least one query");
    server.abort();
}
