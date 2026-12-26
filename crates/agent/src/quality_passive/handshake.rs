use super::{Event, Identity, State, retransmission::Ranges};
use crate::normalization::Direction;

pub(super) struct Connection {
    pub id: Identity,
    start: u64,
    pub last: u64,
    pub deadline: u64,
    isn: u32,
    syn_bytes: u32,
    response: Option<(u32, u32, u64)>,
    pub complete: bool,
    pub expired: bool,
    excluded: bool,
    deep: Option<[Ranges; 2]>,
}

impl State {
    pub(super) fn tcp(&mut self, e: &Event, id: Identity) {
        let key = (id.original, id.segment);
        let side = usize::from(id.direction == Direction::Download);
        let mut tracked = self.tcp.remove(&key);
        if e.flags & 4 != 0 {
            // Leave capacity for tracked connections and DNS under reset floods.
            if tracked.is_none() && self.windows.len() >= super::MAX_ROWS / 8 {
                self.totals.excluded += 1;
                return;
            }
            let phase = tracked.as_ref().map_or(2, |t| usize::from(t.complete));
            let owner = tracked.as_ref().map_or(&id, |t| &t.id);
            self.record(owner, e.time, |row| row.resets[side][phase] += 1);
            return;
        }
        let syn = e.flags & 2 != 0;
        let ack = e.flags & 16 != 0;
        if syn && !ack {
            if side != 0 {
                self.totals.excluded += 1;
                return;
            }
            if let Some(old) = tracked.as_mut()
                && old.isn == e.seq
                && !old.complete
            {
                old.excluded = true;
                self.record(&old.id, e.time, |r| r.retries += 1);
            } else {
                if self.tcp.len() >= 2048 {
                    self.totals.dropped += 1;
                    self.totals.coverage.tcp_drops += 1;
                    return;
                }
                let deep = self.mode.1
                    && e.detail & 2 != 0
                    && self.tcp.values().filter(|v| v.deep.is_some()).count() < 1024;
                let reused = tracked
                    .as_ref()
                    .is_some_and(|t| t.id.first_seen_ns == id.first_seen_ns);
                let mut id = id;
                if reused {
                    id.first_seen_ns = 0;
                }
                tracked = Some(Connection {
                    id,
                    start: e.time,
                    last: e.time,
                    deadline: e.time + self.deadline,
                    isn: e.seq,
                    syn_bytes: e.bytes,
                    response: None,
                    complete: false,
                    expired: false,
                    excluded: e.bytes != 0,
                    deep: deep.then(Default::default),
                });
            }
        }
        let Some(mut t) = tracked else {
            self.totals.excluded += 1;
            return;
        };
        if e.time < t.last {
            self.totals.excluded += 1;
            return;
        }
        t.last = e.time;
        if !t.complete && e.time > t.deadline {
            self.record(&t.id, e.time, |r| {
                r.timeouts += u64::from(!t.expired);
                r.late += u64::from(ack && !syn);
            });
            return;
        }
        if syn && ack {
            let first = t.isn.wrapping_add(1);
            if side != 1
                || (e.ack != first && e.ack != first.wrapping_add(t.syn_bytes))
                || t.response.is_some()
            {
                t.excluded = true;
            } else {
                t.excluded |= e.bytes != 0;
                t.response = Some((e.seq.wrapping_add(1).wrapping_add(e.bytes), e.ack, e.time));
            }
        } else if ack && !syn && !t.complete && side == 0 {
            if let Some((server_next, client_next, time)) = t.response
                && e.ack == server_next
                && e.seq == client_next
            {
                t.complete = true;
                self.record(&t.id, e.time, |r| {
                    r.start_ns = t.start;
                    r.completed += 1;
                    if t.excluded {
                        r.excluded += 1;
                    } else {
                        r.synack_ns = Some(time - t.start);
                        r.handshake_ns = Some(e.time - t.start);
                    }
                });
            } else {
                t.excluded = true;
            }
        }
        if self.mode.1
            && e.detail & 2 != 0
            && let Some(ranges) = t.deep.as_mut()
        {
            let retransmission = self.mode.2;
            let estimate = if self.mode.2 && t.complete && !syn && e.bytes > 0 && e.detail & 16 != 0
            {
                ranges[side].observe(e.time, e.seq, e.bytes, e.key.ifindex, e.key.hook)
            } else {
                None
            };
            self.record(&t.id, e.time, |r| {
                r.zero_window += u64::from(!syn && e.detail & 1 != 0);
                r.ce += u64::from(e.detail & 12 == 12);
                r.ece += u64::from(e.flags & 64 != 0);
                r.cwr += u64::from(e.flags & 128 != 0);
                if let Some(bytes) = estimate {
                    r.payload_bytes[side] += u64::from(e.bytes);
                    r.suspected_bytes[side] += bytes;
                } else if retransmission && e.bytes > 0 {
                    r.excluded += 1;
                }
            });
        }
        if e.flags & 1 == 0 {
            self.tcp.insert(key, t);
        }
    }
}
