use super::runtime::{jitter, now};
use crate::transport::Credentials;
use netqmon_protocol::{
    quality::{CONFIG_LIMIT, VERSION, WIRE_LIMIT, encode_batch},
    v1::{QualityAck, QualityBatch, QualityHealth, QualityObservation},
};
use prost::Message;
use std::{
    cell::RefCell,
    collections::VecDeque,
    time::{Duration, Instant},
};
use tokio::sync::{Notify, watch};
const MAX_AGE: Duration = Duration::from_secs(1800);
const MIME: &str = "application/x-protobuf";
pub(super) struct Session<'a> {
    pub client: &'a reqwest::Client,
    pub url: &'a str,
    pub credentials: watch::Receiver<Option<Credentials>>,
    pub rejected: RefCell<Option<watch::Receiver<Option<Credentials>>>>,
    pub gateway: String,
    pub stream: String,
}
#[derive(Default)]
struct Buffer {
    pending: VecDeque<(Instant, Box<[u8]>)>,
    used: usize,
    drops: u64,
}
pub(super) struct Queue {
    limit: usize,
    buffer: RefCell<Buffer>,
    notify: Notify,
}
const COST: usize = 96;
impl Queue {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            buffer: RefCell::default(),
            notify: Notify::new(),
        }
    }
    pub fn drops(&self) -> u64 {
        self.buffer.borrow().drops
    }
    pub fn push(&self, o: &QualityObservation) {
        let mut b = self.buffer.borrow_mut();
        let size = o.encoded_len() + COST;
        if size > self.limit || size > WIRE_LIMIT / 2 {
            b.drops += 1;
            return;
        }
        while b.used + size > self.limit
            || b.pending
                .front()
                .is_some_and(|(at, _)| at.elapsed() >= MAX_AGE)
        {
            let Some((_, old)) = b.pending.pop_front() else {
                b.drops += 1;
                return;
            };
            b.used -= old.len() + COST;
            b.drops += 1;
        }
        b.used += size;
        b.pending
            .push_back((Instant::now(), o.encode_to_vec().into_boxed_slice()));
        self.notify.notify_one();
    }
    async fn pop(&self) -> (Instant, Box<[u8]>, u64) {
        loop {
            {
                let mut b = self.buffer.borrow_mut();
                if let Some((at, item)) = b.pending.pop_front() {
                    if at.elapsed() < MAX_AGE {
                        return (at, item, b.drops);
                    }
                    b.used -= item.len() + COST;
                    b.drops += 1;
                    continue;
                }
            }
            self.notify.notified().await;
        }
    }
}
#[cfg(test)]
impl Queue {
    pub(super) fn pending(&self) -> Vec<QualityObservation> {
        self.buffer
            .borrow()
            .pending
            .iter()
            .map(|(_, bytes)| QualityObservation::decode(&bytes[..]).unwrap())
            .collect()
    }
}
#[derive(Debug, Clone, Copy)]
pub enum Failure {
    Old,
    Rejected,
    RetryAfter(Duration),
    Retry,
}
impl From<reqwest::Error> for Failure {
    fn from(_: reqwest::Error) -> Self {
        Self::Retry
    }
}
impl Session<'_> {
    pub async fn post(
        &self,
        path: &str,
        body: &[u8],
        encoding: Option<&str>,
        data: bool,
    ) -> Result<Vec<u8>, Failure> {
        let mut credentials = self.credentials.clone();
        loop {
            let rejected = self.rejected.borrow().clone();
            if let Some(mut blocked) = rejected {
                blocked.changed().await.map_err(|_| Failure::Retry)?;
                self.rejected.replace(None);
            }
            let auth = credentials
                .wait_for(|v| v.as_ref().is_some_and(|c| c.gateway_id == self.gateway))
                .await
                .map_err(|_| Failure::Retry)?
                .clone()
                .ok_or(Failure::Retry)?;
            let mut request = self
                .client
                .post(format!("{}{path}", self.url))
                .bearer_auth(&auth.agent_token)
                .header("content-type", MIME)
                .body(body.to_vec());
            if let Some(enc) = encoding {
                request = request.header("content-encoding", enc);
            }
            let mut response = tokio::select! {
                result = request.send() => result?,
                _ = credentials.changed() => continue,
            };
            match response.status().as_u16() {
                401 | 403 => {
                    self.rejected.replace(Some(credentials.clone()));
                    continue;
                }
                404 | 405 => return Err(Failure::Old),
                400 | 409 | 413 | 415 | 422 if data => return Err(Failure::Rejected),
                429 | 503 => {
                    let seconds = response
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        .filter(|seconds| *seconds > 0);
                    return Err(seconds.map_or(Failure::Retry, |s| {
                        Failure::RetryAfter(Duration::from_secs(s.min(900)))
                    }));
                }
                204 if data => return Ok(Vec::new()),
                200 if response
                    .headers()
                    .get("content-type")
                    .is_some_and(|h| h == MIME)
                    && (!data
                        || response
                            .headers()
                            .get("x-netqmon-quality-ack")
                            .is_some_and(|h| h == "1")) => {}
                _ => return Err(Failure::Retry),
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if bytes.len() + chunk.len() > CONFIG_LIMIT {
                    return Err(Failure::Retry);
                }
                bytes.extend_from_slice(&chunk);
            }
            if credentials.has_changed().unwrap_or(true) {
                continue;
            }
            return if bytes.is_empty() {
                Err(Failure::Retry)
            } else {
                Ok(bytes)
            };
        }
    }
    async fn transmit(
        &self,
        body: &[u8],
        encoding: Option<&str>,
        sequence: u64,
    ) -> Result<(), Failure> {
        let bytes = self
            .post("/v1/ingest/quality", body, encoding, true)
            .await?;
        if bytes.is_empty() {
            return Ok(());
        }
        let ack = QualityAck::decode(bytes.as_slice()).map_err(|_| Failure::Retry)?;
        if ack.gateway_id != self.gateway
            || ack.stream_id != self.stream
            || ack.sequence != sequence
            || ack.quality_protocol_version != VERSION
        {
            return Err(Failure::Retry);
        }
        Ok(())
    }
    pub async fn send(&self, q: &Queue, boot: &str) {
        let mut sequence = 0;
        loop {
            let (at, item, drops) = q.pop().await;
            let mut size = item.len() + COST;
            let mut observations =
                vec![QualityObservation::decode(&*item).expect("locally encoded observation")];
            drop(item);
            {
                let mut b = q.buffer.borrow_mut();
                while observations.len() < 512
                    && b.pending
                        .front()
                        .is_some_and(|(_, next)| size + next.len() + COST <= WIRE_LIMIT - 1024)
                {
                    let Some((_, next)) = b.pending.pop_front() else {
                        break;
                    };
                    size += next.len() + COST;
                    observations.push(
                        QualityObservation::decode(&*next).expect("locally encoded observation"),
                    );
                }
            }
            let count = observations.len() as u64;
            sequence += 1;
            let batch = QualityBatch {
                gateway_id: self.gateway.clone(),
                boot_id: boot.into(),
                stream_id: self.stream.clone(),
                sequence,
                quality_protocol_version: VERSION,
                sent_at_unix_ms: now(),
                observations,
                health: Some(QualityHealth {
                    dropped_windows: drops,
                    sampling_level: crate::quality_passive::sampling_level(),
                    reasons: vec![],
                }),
            };
            let sent = tokio::time::timeout_at((at + MAX_AGE).into(), async {
                let Ok(encoded) = encode_batch(&batch) else {
                    return false;
                };
                if encoded.body.len() > WIRE_LIMIT {
                    return false;
                }
                let mut delay = 1;
                loop {
                    match self
                        .transmit(&encoded.body, encoded.encoding.http_value(), sequence)
                        .await
                    {
                        Ok(()) => return true,
                        Err(Failure::Old) => {
                            tokio::time::sleep(Duration::from_secs(900)).await;
                            continue;
                        }
                        Err(Failure::Rejected) => return false,
                        Err(Failure::RetryAfter(wait)) => {
                            tokio::time::sleep(wait).await;
                            continue;
                        }
                        Err(Failure::Retry) => {}
                    }
                    tokio::time::sleep(jitter(delay).min(Duration::from_secs(900))).await;
                    delay = (delay * 2).min(900);
                }
            })
            .await
            .unwrap_or(false);
            let mut b = q.buffer.borrow_mut();
            b.used -= size;
            if !sent {
                b.drops += count;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{COST, Failure, MAX_AGE, Queue, Session};
    use crate::transport::Credentials;
    use netqmon_protocol::quality::WIRE_LIMIT;
    use netqmon_protocol::v1::QualityObservation;
    use prost::Message as _;
    use std::{
        cell::RefCell,
        time::{Duration, Instant},
    };
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
        sync::watch,
    };

    fn observation(path: &str) -> QualityObservation {
        QualityObservation {
            path: path.to_owned(),
            ..Default::default()
        }
    }

    fn size(observation: &QualityObservation) -> usize {
        observation.encoded_len() + COST
    }

    fn credentials(token: &str) -> Credentials {
        Credentials {
            gateway_id: "gw".to_owned(),
            agent_token: token.to_owned(),
        }
    }

    #[test]
    fn queue_evicts_oldest_entry_when_limit_is_reached() {
        let one = observation("one");
        let two = observation("two");
        let three = observation("six");
        let size = size(&one);
        let queue = Queue::new(size * 2);
        queue.push(&one);
        queue.push(&two);
        assert_eq!(queue.drops(), 0);
        assert_eq!(queue.pending().len(), 2);
        queue.push(&three);
        assert_eq!(queue.drops(), 1);
        let pending: Vec<_> = queue.pending().into_iter().map(|o| o.path).collect();
        assert_eq!(pending, ["two", "six"]);
    }

    #[test]
    fn queue_rejects_oversized_and_wire_limit_observations() {
        let one = observation("one");
        let queue = Queue::new(size(&one) - 1);
        queue.push(&one);
        assert_eq!(queue.drops(), 1);
        assert!(queue.pending().is_empty());

        let queue = Queue::new(1_048_576);
        let huge = QualityObservation {
            client_id: "x".repeat(WIRE_LIMIT / 2),
            ..Default::default()
        };
        queue.push(&huge);
        assert_eq!(queue.drops(), 1);
        assert!(queue.pending().is_empty());
    }

    #[test]
    fn queue_evicts_expired_entries_on_push() {
        let one = observation("one");
        let two = observation("two");
        let three = observation("six");
        let queue = Queue::new(size(&one) * 2);
        queue.push(&one);
        queue.push(&two);
        queue.buffer.borrow_mut().pending[0].0 = Instant::now()
            .checked_sub(MAX_AGE + Duration::from_secs(1))
            .unwrap();
        queue.push(&three);
        assert_eq!(queue.drops(), 1);
        let pending: Vec<_> = queue.pending().into_iter().map(|o| o.path).collect();
        assert_eq!(pending, ["two", "six"]);
    }

    #[tokio::test]
    async fn queue_pop_skips_expired_entries_and_waits_for_push() {
        let queue = Queue::new(1024);
        let old = observation("old");
        let fresh = observation("fresh");
        queue.push(&old);
        queue.push(&fresh);
        queue.buffer.borrow_mut().pending[0].0 = Instant::now()
            .checked_sub(MAX_AGE + Duration::from_secs(1))
            .unwrap();
        let (_, item, drops) = queue.pop().await;
        assert_eq!(drops, 1);
        assert_eq!(QualityObservation::decode(&item[..]).unwrap().path, "fresh");

        let late = observation("late");
        let (result, ()) = tokio::join!(queue.pop(), async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            queue.push(&late);
        });
        let (_, item, drops) = result;
        assert_eq!(drops, 1);
        assert_eq!(QualityObservation::decode(&item[..]).unwrap().path, "late");
    }

    async fn serve(responses: Vec<String>) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0u8; 4096];
                let mut request = Vec::new();
                loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                requests.push(String::from_utf8_lossy(&request).into_owned());
                stream.write_all(response.as_bytes()).await.unwrap();
                drop(stream);
            }
            requests
        });
        (format!("http://{address}"), handle)
    }

    async fn post_with(
        response: impl Into<String>,
        data: bool,
    ) -> (Result<Vec<u8>, Failure>, Vec<String>) {
        let (url, server) = serve(vec![response.into()]).await;
        let (tx, rx) = watch::channel(Some(credentials("token-1")));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let session = Session {
            client: &client,
            url: &url,
            credentials: rx,
            rejected: RefCell::new(None),
            gateway: "gw".to_owned(),
            stream: "stream".to_owned(),
        };
        let result = session.post("/v1/test", b"body", None, data).await;
        drop(tx);
        (result, server.await.unwrap())
    }

    #[tokio::test]
    async fn post_pauses_after_auth_rejection_until_credentials_refresh() {
        let (url, server) = serve(vec![
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned(),
        ])
        .await;
        let (tx, rx) = watch::channel(Some(credentials("token-1")));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let session = Session {
            client: &client,
            url: &url,
            credentials: rx,
            rejected: RefCell::new(None),
            gateway: "gw".to_owned(),
            stream: "stream".to_owned(),
        };
        let (result, ()) = tokio::join!(session.post("/v1/test", b"body", None, false), async {
            loop {
                if session.rejected.borrow().is_some() {
                    tx.send_replace(Some(credentials("token-2")));
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        assert_eq!(result.unwrap().as_slice(), b"ok");
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].to_ascii_lowercase().contains("bearer token-1"));
        assert!(requests[1].to_ascii_lowercase().contains("bearer token-2"));
    }

    #[tokio::test]
    async fn post_maps_status_content_type_and_ack_boundaries() {
        let (result, _) = post_with(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
        )
        .await;
        assert!(matches!(result, Err(Failure::Old)));
        let (result, _) = post_with(
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
        )
        .await;
        assert!(matches!(result, Err(Failure::Old)));
        let (result, _) = post_with(
            "HTTP/1.1 500 Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
        )
        .await;
        assert!(matches!(result, Err(Failure::Retry)));
        let (result, _) = post_with(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
            false,
        )
        .await;
        assert!(matches!(result, Err(Failure::Retry)));
        let (result, _) = post_with(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            true,
        )
        .await;
        assert!(matches!(result, Err(Failure::Retry)));
        let (result, _) = post_with(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nX-Netqmon-Quality-Ack: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            true,
        )
        .await;
        assert_eq!(result.unwrap().as_slice(), b"ok");
        let (result, _) =
            post_with("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n", true).await;
        assert!(result.unwrap().is_empty());
        let (result, _) = post_with(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 3\r\nConnection: close\r\n\r\ncfg",
            false,
        )
        .await;
        assert_eq!(result.unwrap().as_slice(), b"cfg");
    }

    #[tokio::test]
    async fn post_bounds_retry_after_for_rate_limit_and_unavailable_responses() {
        let cases = [
            ("Retry-After: 1\r\n", Some(1)),
            ("Retry-After: 30\r\n", Some(30)),
            ("Retry-After: 900\r\n", Some(900)),
            ("Retry-After: 901\r\n", Some(900)),
            ("Retry-After: 18446744073709551615\r\n", Some(900)),
            ("Retry-After: 18446744073709551616\r\n", None),
            ("Retry-After: 0\r\n", None),
            ("Retry-After: -5\r\n", None),
            ("Retry-After: 1.5\r\n", None),
            ("Retry-After: Wed, 21 Oct 2015 07:28:00 GMT\r\n", None),
            ("Retry-After: soon\r\n", None),
            ("", None),
        ];
        for status in ["429 Too Many Requests", "503 Service Unavailable"] {
            for (header, expected) in cases {
                let response = format!(
                    "HTTP/1.1 {status}\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let (result, _) = post_with(response, true).await;
                match (expected, result) {
                    (Some(seconds), Err(Failure::RetryAfter(delay))) => {
                        assert_eq!(delay, Duration::from_secs(seconds), "{status} {header}");
                    }
                    (None, Err(Failure::Retry)) => {}
                    (expected, result) => {
                        panic!("{status} {header:?}: expected {expected:?}, got {result:?}")
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn post_rejects_non_retryable_data_statuses_but_retries_control_requests() {
        for status in [
            "400 Bad Request",
            "409 Conflict",
            "413 Payload Too Large",
            "415 Unsupported Media Type",
            "422 Unprocessable Entity",
        ] {
            let response =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let (result, _) = post_with(response.clone(), true).await;
            assert!(
                matches!(result, Err(Failure::Rejected)),
                "data {status}: {result:?}"
            );
            let (result, _) = post_with(response, false).await;
            assert!(
                matches!(result, Err(Failure::Retry)),
                "control {status}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejected_batch_is_dropped_without_blocking_following_traffic() {
        let (url, server) = serve(vec![
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_owned(),
        ])
        .await;
        let (tx, rx) = watch::channel(Some(credentials("token-1")));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let session = Session {
            client: &client,
            url: &url,
            credentials: rx,
            rejected: RefCell::new(None),
            gateway: "gw".to_owned(),
            stream: "stream".to_owned(),
        };
        let queue = Queue::new(1024);
        queue.push(&observation("rejected"));
        let requests = tokio::time::timeout(Duration::from_secs(5), async {
            let (requests, ()) = tokio::join!(
                async {
                    tokio::select! {
                        () = session.send(&queue, "boot") => {
                            panic!("send should keep waiting for more traffic")
                        }
                        requests = server => requests.unwrap(),
                    }
                },
                async {
                    while queue.drops() == 0 {
                        tokio::task::yield_now().await;
                    }
                    queue.push(&observation("second"));
                }
            );
            requests
        })
        .await
        .expect("mock server should receive both batches");
        drop(tx);
        assert_eq!(requests.len(), 2);
        assert_eq!(queue.drops(), 1);
        assert!(queue.pending().is_empty());
    }
}
