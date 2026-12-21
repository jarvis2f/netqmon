use super::config::NetworkQualityLocalConfig;
use hickory_proto::{
    op::{Message, MessageType, Query},
    rr::{Name, RecordType},
};
use netqmon_protocol::v1::{ActiveProbeWindow, QualityTarget};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

pub(super) fn icmp_socket(v4: bool) -> io::Result<(Socket, bool)> {
    let (domain, protocol) = if v4 {
        (Domain::IPV4, Protocol::ICMPV4)
    } else {
        (Domain::IPV6, Protocol::ICMPV6)
    };
    Socket::new(domain, Type::DGRAM, Some(protocol))
        .map(|s| (s, false))
        .or_else(|_| Socket::new(domain, Type::RAW, Some(protocol)).map(|s| (s, true)))
}
fn micros(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}
struct Attempt<'a> {
    local: &'a NetworkQualityLocalConfig,
    target: &'a QualityTarget,
    addr: SocketAddr,
    sent: bool,
}
impl Attempt<'_> {
    fn bind(&self, socket: &Socket) -> io::Result<()> {
        socket.set_nonblocking(true)?;
        if !self.target.path.is_empty() {
            socket.bind_device(Some(self.target.path.as_bytes()))?;
        }
        let any = if self.addr.is_ipv4() {
            IpAddr::from([0; 4])
        } else {
            IpAddr::from([0; 16])
        };
        socket.bind(&SocketAddr::new(self.local.source_address.unwrap_or(any), 0).into())
    }
    async fn connect(&mut self, w: &mut ActiveProbeWindow) -> io::Result<TcpStream> {
        let s = Socket::new(
            Domain::for_address(self.addr),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        self.bind(&s)?;
        let socket = TcpSocket::from_std_stream(s.into());
        let start = Instant::now();
        self.sent = true;
        let stream = socket.connect(self.addr).await?;
        w.connect_us = Some(micros(start));
        Ok(stream)
    }
    async fn icmp(&mut self) -> io::Result<u64> {
        let v4 = self.addr.is_ipv4();
        let (s, raw) = icmp_socket(v4)?;
        self.bind(&s)?;
        let socket = UdpSocket::from_std(s.into())?;
        let mut packet = [0u8; 24];
        packet[0] = if v4 { 8 } else { 128 };
        getrandom::fill(&mut packet[4..]).map_err(|_| io::Error::other("nonce"))?;
        if !raw {
            packet[4..6].copy_from_slice(&socket.local_addr()?.port().to_be_bytes());
        }
        if v4 {
            let sum = checksum(&packet);
            packet[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        let start = Instant::now();
        socket
            .send_to(&packet, SocketAddr::new(self.addr.ip(), 0))
            .await?;
        self.sent = true;
        let mut buf = [0u8; 256];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await?;
            if peer.ip() != self.addr.ip() {
                continue;
            }
            let offset = if raw && v4 {
                usize::from(buf[0] & 15) * 4
            } else {
                0
            };
            if n == offset + packet.len()
                && buf[offset] == if v4 { 0 } else { 129 }
                && buf[offset + 1] == 0
                && buf[offset + 4..n] == packet[4..]
                && (!v4 || checksum(&buf[offset..n]) == 0)
            {
                return Ok(micros(start));
            }
        }
    }
    async fn dns(&mut self, w: &mut ActiveProbeWindow) -> io::Result<u64> {
        let mut id = [0; 2];
        getrandom::fill(&mut id).map_err(|_| io::Error::other("txid"))?;
        let mut query = Message::new();
        query
            .set_id(u16::from_be_bytes(id))
            .set_recursion_desired(true)
            .add_query(Query::query(Name::root(), RecordType::NS));
        let bytes = query.to_vec().map_err(io::Error::other)?;
        let s = Socket::new(
            Domain::for_address(self.addr),
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        self.bind(&s)?;
        let socket = UdpSocket::from_std(s.into())?;
        socket.connect(self.addr).await?;
        let start = Instant::now();
        socket.send(&bytes).await?;
        self.sent = true;
        let mut buf = [0; 4096];
        let valid = |m: &Message| {
            m.id() == query.id()
                && m.message_type() == MessageType::Response
                && m.op_code() == query.op_code()
                && m.queries() == query.queries()
        };
        let mut answer = loop {
            let n = socket.recv(&mut buf).await?;
            if let Ok(m) = Message::from_vec(&buf[..n])
                && valid(&m)
            {
                break m;
            }
        };
        if answer.truncated() && self.local.dns_tcp_fallback == Some(true) {
            let mut tcp = self.connect(w).await?;
            tcp.write_u16(u16::try_from(bytes.len()).unwrap()).await?;
            tcp.write_all(&bytes).await?;
            let size = usize::from(tcp.read_u16().await?);
            let data = buf.get_mut(..size).ok_or(ErrorKind::InvalidData)?;
            tcp.read_exact(data).await?;
            answer = Message::from_vec(data).map_err(io::Error::other)?;
            if !valid(&answer) {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        w.status_code = Some(u32::from(u16::from(answer.response_code())));
        let elapsed = micros(start);
        w.dns_us = Some(elapsed);
        Ok(elapsed)
    }
    async fn https(&mut self, w: &mut ActiveProbeWindow) -> io::Result<()> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        self.https_with_roots(w, roots).await
    }

    async fn https_with_roots(
        &mut self,
        w: &mut ActiveProbeWindow,
        roots: RootCertStore,
    ) -> io::Result<()> {
        let name =
            ServerName::try_from(self.target.host.clone()).map_err(|_| ErrorKind::InvalidInput)?;
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = self.connect(w).await?;
        let start = Instant::now();
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await?;
        w.tls_us = Some(micros(start));
        let mut host = if self.target.host.contains(':') {
            format!("[{}]", self.target.host)
        } else {
            self.target.host.clone()
        };
        if self.addr.port() != 443 {
            host.push_str(&format!(":{}", self.addr.port()));
        }
        tls.write_all(
            format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
        tls.flush().await?;
        let request = Instant::now();
        let mut buf = vec![0; 16384];
        let mut n = 0;
        loop {
            let read = tls.read(&mut buf[n..]).await?;
            if read == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            if n == 0 {
                w.ttfb_us = Some(micros(request));
            }
            n += read;
            if buf[..n].windows(4).any(|v| v == b"\r\n\r\n") {
                let mut headers = [httparse::EMPTY_HEADER; 128];
                let mut response = httparse::Response::new(&mut headers);
                if !response
                    .parse(&buf[..n])
                    .map_err(io::Error::other)?
                    .is_complete()
                {
                    return Err(ErrorKind::InvalidData.into());
                }
                let code = response
                    .code
                    .filter(|c| (100..=599).contains(c))
                    .ok_or(ErrorKind::InvalidData)?;
                w.status_code = Some(u32::from(code));
                return Ok(());
            }
        }
    }
    async fn execute(
        &mut self,
        gateway: Option<IpAddr>,
        w: &mut ActiveProbeWindow,
    ) -> io::Result<u64> {
        let start = Instant::now();
        if self.target.host == "upstream-gateway.invalid" {
            self.addr
                .set_ip(gateway.ok_or(ErrorKind::AddrNotAvailable)?);
        } else if self.target.host == "system-dns.invalid" {
            let ipv4 = self.addr.is_ipv4();
            let ip = tokio::task::spawn_blocking(move || {
                use std::io::Read;
                let mut text = String::new();
                std::fs::File::open("/etc/resolv.conf")
                    .ok()?
                    .take(16384)
                    .read_to_string(&mut text)
                    .ok()?;
                text.lines().find_map(|line| {
                    let mut parts = line.split_whitespace();
                    if parts.next()? != "nameserver" {
                        return None;
                    }
                    parts
                        .next()?
                        .parse::<IpAddr>()
                        .ok()
                        .filter(|ip| ip.is_ipv4() == ipv4)
                })
            })
            .await
            .map_err(io::Error::other)?
            .ok_or(ErrorKind::AddrNotAvailable)?;
            self.addr.set_ip(ip);
        } else if self.target.host.parse::<IpAddr>().is_err() {
            let mut ips = tokio::net::lookup_host((self.target.host.as_str(), self.addr.port()))
                .await?
                .filter(|a| a.is_ipv4() == self.addr.is_ipv4());
            let addr = ips.next().ok_or(ErrorKind::AddrNotAvailable)?;
            if !self.local.permits(addr.ip(), self.target)
                || ips.any(|a| !self.local.permits(a.ip(), self.target))
            {
                return Err(ErrorKind::PermissionDenied.into());
            }
            self.addr = addr;
            w.dns_us = Some(micros(start));
        }
        if !self.local.permits_probe(self.addr.ip(), self.target) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        w.address = self.addr.ip().to_string();
        match self.target.method.as_str() {
            "icmp" => self.icmp().await,
            "dns" => self.dns(w).await,
            "tcp" => {
                self.connect(w).await?;
                Ok(w.connect_us.unwrap())
            }
            "https" => {
                self.https(w).await?;
                Ok(micros(start))
            }
            _ => Err(ErrorKind::InvalidInput.into()),
        }
    }
}
fn checksum(packet: &[u8]) -> u16 {
    let mut sum: u32 = packet
        .chunks_exact(2)
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}
pub(super) async fn run(
    local: &NetworkQualityLocalConfig,
    target: &QualityTarget,
    gateway: Option<IpAddr>,
    w: &mut ActiveProbeWindow,
) -> Option<u64> {
    let unspecified = if target.family == "ipv4" {
        IpAddr::from([0; 4])
    } else {
        IpAddr::from([0; 16])
    };
    let addr = SocketAddr::new(
        target.host.parse().unwrap_or(unspecified),
        u16::try_from(target.port).unwrap_or_default(),
    );
    let mut a = Attempt {
        local,
        target,
        addr,
        sent: false,
    };
    let start = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_millis(target.timeout_ms.into()),
        a.execute(gateway, w),
    )
    .await;
    w.total_us = Some(micros(start));
    w.outcome = match result {
        Ok(Ok(us)) => {
            w.outcome = "success".into();
            return Some(us);
        }
        Err(_) if a.sent => "timeout",
        Ok(Err(e)) if a.sent => match e.kind() {
            ErrorKind::ConnectionRefused => "refused",
            ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => "unreachable",
            ErrorKind::TimedOut => "timeout",
            ErrorKind::InvalidData => "invalid_response",
            _ => "socket_error",
        },
        _ => "local_error",
    }
    .into();
    None
}

#[cfg(test)]
mod tests {
    use super::{Attempt, checksum, run};
    use crate::quality::{
        config::NetworkQualityLocalConfig,
        test_certs::{synthetic_root_store, synthetic_server_config},
    };
    use hickory_proto::{
        op::{Message, MessageType, Query, ResponseCode},
        rr::{Name, RecordType},
    };
    use netqmon_protocol::v1::{ActiveProbeWindow, QualityTarget};
    use std::{
        io::ErrorKind,
        net::{IpAddr, SocketAddr},
        sync::Arc,
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
    };
    use tokio_rustls::TlsAcceptor;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn target(host: &str, method: &str, port: u32, timeout_ms: u32) -> QualityTarget {
        QualityTarget {
            id: "probe".to_owned(),
            label: "probe".to_owned(),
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

    #[test]
    fn checksum_matches_known_values_and_round_trips() {
        assert_eq!(checksum(&[]), 0xffff);
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03]), 0x0dfb);
        assert_eq!(checksum(&[0xff; 8]), 0);
        let mut packet = [0u8; 24];
        packet[0] = 8;
        packet[4..].copy_from_slice(&[
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ]);
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(checksum(&packet), 0);
    }

    #[tokio::test]
    async fn run_maps_unpermitted_and_unknown_methods_to_local_error() {
        let local = NetworkQualityLocalConfig::default();
        let denied = target("10.0.0.1", "tcp", 443, 200);
        let mut w = ActiveProbeWindow::default();
        assert!(run(&local, &denied, None, &mut w).await.is_none());
        assert_eq!(w.outcome, "local_error");
        assert!(w.total_us.is_some());
        assert!(w.address.is_empty());

        let local = NetworkQualityLocalConfig {
            allowlist: Some(vec![ip("1.1.1.1")]),
            ..Default::default()
        };
        let unknown = target("1.1.1.1", "smtp", 443, 200);
        let mut w = ActiveProbeWindow::default();
        assert!(run(&local, &unknown, None, &mut w).await.is_none());
        assert_eq!(w.outcome, "local_error");
        assert_eq!(w.address, "1.1.1.1");
        assert!(w.total_us.is_some());
    }

    #[tokio::test]
    async fn tcp_probe_records_refused_and_success_outcomes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let local = loopback_local();
        let refused = target("127.0.0.1", "tcp", u32::from(port), 2000);
        let mut w = ActiveProbeWindow::default();
        assert!(run(&local, &refused, None, &mut w).await.is_none());
        assert_eq!(w.outcome, "refused");
        assert_eq!(w.address, "127.0.0.1");
        assert!(w.connect_us.is_none());
        assert!(w.total_us.is_some());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let accepted = target("127.0.0.1", "tcp", u32::from(port), 2000);
        let mut w = ActiveProbeWindow::default();
        let latency = run(&local, &accepted, None, &mut w).await;
        assert!(latency.is_some());
        assert_eq!(w.outcome, "success");
        assert_eq!(w.address, "127.0.0.1");
        assert!(w.connect_us.is_some());
        assert!(w.total_us.is_some());
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn dns_probe_records_local_response() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (read, peer) = server.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..read]).unwrap();
            let mut response = Message::new();
            response.set_id(query.id());
            response.set_message_type(MessageType::Response);
            response.set_op_code(query.op_code());
            response.set_recursion_desired(query.recursion_desired());
            response.set_recursion_available(true);
            response.set_response_code(ResponseCode::NoError);
            response.add_query(Query::query(Name::root(), RecordType::NS));
            let bytes = response.to_vec().unwrap();
            server.send_to(&bytes, peer).await.unwrap();
        });
        let local = loopback_local();
        let probe = target("127.0.0.1", "dns", u32::from(port), 2000);
        let mut w = ActiveProbeWindow::default();
        let latency = run(&local, &probe, None, &mut w).await;
        assert!(latency.is_some());
        assert_eq!(w.outcome, "success");
        assert_eq!(w.address, "127.0.0.1");
        assert_eq!(w.status_code, Some(0));
        assert!(w.dns_us.is_some());
        assert!(w.total_us.is_some());
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }

    fn assert_https_stages(w: &ActiveProbeWindow) {
        assert!(w.connect_us.is_some(), "TCP connect stage");
        assert!(w.tls_us.is_some(), "TLS handshake stage");
        assert!(w.ttfb_us.is_some(), "TTFB stage");
        assert!(w.dns_us.is_none(), "IP literal must not record DNS stage");
        assert!(w.total_us.is_none(), "https_with_roots leaves total to run");
    }

    #[tokio::test]
    async fn https_with_synthetic_roots_records_head_stages_and_status_code() {
        let acceptor = TlsAcceptor::from(Arc::new(synthetic_server_config()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let expected =
                format!("HEAD / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
            let mut request = vec![0u8; expected.len()];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected.as_bytes());
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
        });

        let local = loopback_local();
        let probe_target = target("127.0.0.1", "https", u32::from(port), 2000);
        let mut attempt = Attempt {
            local: &local,
            target: &probe_target,
            addr: SocketAddr::new(ip("127.0.0.1"), port),
            sent: false,
        };
        let mut w = ActiveProbeWindow::default();
        attempt
            .https_with_roots(&mut w, synthetic_root_store())
            .await
            .expect("trusted synthetic chain should complete the HTTPS probe");
        assert!(attempt.sent);
        assert_eq!(w.status_code, Some(200));
        assert_https_stages(&w);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("synthetic TLS server task should finish")
            .unwrap();
    }

    #[tokio::test]
    async fn https_with_synthetic_roots_records_redirect_without_following() {
        let acceptor = TlsAcceptor::from(Arc::new(synthetic_server_config()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let expected =
                format!("HEAD / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
            let mut request = vec![0u8; expected.len()];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected.as_bytes());
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{port}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(response.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();

            let mut extra = [0u8; 64];
            let mut closed = false;
            let outcome = tokio::time::timeout(Duration::from_millis(500), async {
                loop {
                    tokio::select! {
                        read = tls.read(&mut extra), if !closed => match read {
                            Ok(0) | Err(_) => closed = true,
                            Ok(count) => panic!("probe sent {count} extra bytes after redirect"),
                        },
                        accepted = listener.accept() => {
                            panic!("probe followed redirect with a new connection: {accepted:?}");
                        },
                        () = tokio::time::sleep(Duration::from_millis(50)), if closed => break,
                    }
                }
            })
            .await;
            assert!(
                outcome.is_ok(),
                "probe did not close the redirect connection promptly"
            );
        });

        let local = loopback_local();
        let probe_target = target("127.0.0.1", "https", u32::from(port), 2000);
        let mut attempt = Attempt {
            local: &local,
            target: &probe_target,
            addr: SocketAddr::new(ip("127.0.0.1"), port),
            sent: false,
        };
        let mut w = ActiveProbeWindow::default();
        attempt
            .https_with_roots(&mut w, synthetic_root_store())
            .await
            .expect("redirect response should be parsed without being followed");
        assert_eq!(w.status_code, Some(302));
        assert_https_stages(&w);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("synthetic TLS server task should finish")
            .unwrap();
    }

    #[tokio::test]
    async fn https_with_synthetic_roots_rejects_out_of_range_status_code() {
        let acceptor = TlsAcceptor::from(Arc::new(synthetic_server_config()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let expected =
                format!("HEAD / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
            let mut request = vec![0u8; expected.len()];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected.as_bytes());
            tls.write_all(
                b"HTTP/1.1 999 Invalid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
        });

        let local = loopback_local();
        let probe_target = target("127.0.0.1", "https", u32::from(port), 2000);
        let mut attempt = Attempt {
            local: &local,
            target: &probe_target,
            addr: SocketAddr::new(ip("127.0.0.1"), port),
            sent: false,
        };
        let mut w = ActiveProbeWindow::default();
        let error = attempt
            .https_with_roots(&mut w, synthetic_root_store())
            .await
            .expect_err("status codes outside 100..=599 must be rejected");
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(w.status_code, None);
        assert_https_stages(&w);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("synthetic TLS server task should finish")
            .unwrap();
    }
}
