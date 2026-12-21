use super::State;
use super::{Event, Identity, SECOND, STATE};
use crate::conntrack::ConntrackContext;
use crate::{conntrack::SharedConntrack, linux::monotonic_ns, topology::TopologyContext};
use libbpf_rs::{MapCore, MapFlags, RingBuffer, RingBufferBuilder};
use std::sync::{Arc, Weak};

const PENDING_LIMIT: usize = 2048;

pub(crate) struct Reader<'a> {
    ring: RingBuffer<'a>,
    network: Arc<TopologyContext>,
    ct: SharedConntrack,
    snapshot: Option<Weak<ConntrackContext>>,
    generation: u32,
    previous: [u64; 7],
    lost: [u64; 4],
    next: u64,
    sweep: u64,
    level: usize,
    quiet: u8,
    busy: bool,
}

fn pressure() -> bool {
    ["cpu", "memory"].iter().any(|kind| {
        std::fs::read_to_string(format!("/proc/pressure/{kind}"))
            .ok()
            .and_then(|text| {
                text.split_whitespace()
                    .find_map(|item| item.strip_prefix("avg10=")?.parse::<f32>().ok())
            })
            .is_some_and(|load| load >= 10.0)
    })
}

impl<'a> Reader<'a> {
    pub(crate) fn new(
        events: &'a impl MapCore,
        network: Arc<TopologyContext>,
        ct: SharedConntrack,
    ) -> libbpf_rs::Result<Self> {
        let mut builder = RingBufferBuilder::new();
        builder.add(events, move |data| {
            let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
            let Some(e) = Event::decode(data) else {
                state.coverage_gap = true;
                state.totals.dropped += 1;
                state.totals.coverage.decode_drops += 1;
                return 0;
            };
            if !state.mode.0 || state.generation != e.generation {
                return 0;
            }
            if state.pending.len() < PENDING_LIMIT {
                state.pending.push(e);
            } else {
                state.coverage_gap = true;
                state.totals.dropped += 1;
                state.totals.coverage.pending_drops += 1;
            }
            0
        })?;
        Ok(Self {
            ring: builder.build()?,
            network,
            ct,
            snapshot: None,
            generation: 0,
            previous: [0; 7],
            lost: [0; 4],
            next: 0,
            sweep: 0,
            level: 0,
            quiet: 0,
            busy: false,
        })
    }

    // A WAN reply can reach the ring before conntrack has published the
    // translation. Keep that reply and subsequent ACKs in arrival order until
    // the next shared snapshot.
    fn process(&mut self, state: &mut State, now: u64) {
        let Ok(ct) = self.ct.read().map(|ct| Arc::clone(&ct)) else {
            return;
        };
        let refreshed = self
            .snapshot
            .as_ref()
            .is_some_and(|previous| !previous.ptr_eq(&Arc::downgrade(&ct)));
        self.snapshot = None;
        let full = state.pending.len() >= PENDING_LIMIT * 3 / 4;
        self.busy |= full;
        let mut consumed = 0;
        let mut events = std::mem::take(&mut state.pending);
        for e in &events {
            if let Some(id) = Identity::resolve(e, &self.network, &ct) {
                if e.key.protocol == 6 {
                    state.tcp(e, id);
                } else {
                    state.dns(e, id);
                }
            } else if !refreshed
                && !full
                && now.saturating_sub(e.time) < 5 * SECOND
                && ((e.key.protocol == 6 && e.flags & 0x12 == 0x12 && !state.tcp.is_empty())
                    || (e.key.protocol == 17 && e.flags & 128 != 0 && !state.dns.is_empty()))
                && e.key
                    .addresses()
                    .is_some_and(|(_, dst)| self.network.is_local(dst))
                && ct.resolve(&e.key).is_none()
            {
                self.snapshot = Some(Arc::downgrade(&ct));
                break;
            } else {
                state.totals.excluded += 1;
            }
            consumed += 1;
        }
        events.drain(..consumed);
        state.pending = events;
    }

    pub(crate) fn tick(
        &mut self,
        control: &impl MapCore,
        stats: &impl MapCore,
    ) -> libbpf_rs::Result<()> {
        self.ring.consume()?;
        let now = monotonic_ns();
        let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let changed = self.generation != state.generation;
        let key = 0u32.to_ne_bytes();
        let values = stats.lookup(&key, MapFlags::ANY)?.unwrap_or_default();
        // quality_stats starts with seven native u64 counters, then two clocks.
        if let Some(words) = values.get(24..56) {
            let lost = std::array::from_fn(|i| {
                u64::from_ne_bytes(words[i * 8..i * 8 + 8].try_into().unwrap())
            });
            if lost != self.lost || state.coverage_gap {
                state.totals.excluded +=
                    (state.tcp.len() + state.dns.len() + state.pending.len()) as u64;
                state.tcp.clear();
                state.dns.clear();
                state.pending.clear();
                state.coverage_gap = false;
                self.lost = lost;
            }
        }
        if !state.pending.is_empty() {
            self.process(&mut state, now);
        }
        if now >= self.sweep {
            let watermark = state.pending.first().map_or(now, |e| e.time);
            state.expire(watermark);
            self.sweep = now + SECOND;
        }
        self.busy |= state.windows.len() >= 768
            || state.tcp.len() >= 1536
            || state.dns.len() >= 768
            || state.totals.dropped != 0;
        if !changed && now < self.next {
            return Ok(());
        }
        let mut delta = [0; 7];
        for (i, word) in values.chunks_exact(8).take(7).enumerate() {
            let value = u64::from_ne_bytes(word.try_into().unwrap());
            delta[i] = value.saturating_sub(self.previous[i]);
            self.previous[i] = value;
        }
        if changed {
            self.level = 0;
            self.quiet = 0;
        } else if self.busy || delta[3..].iter().any(|&n| n > 0) || pressure() {
            self.level = (self.level + 1).min(if state.mode.1 { 6 } else { 3 });
            self.quiet = 0;
        } else {
            self.quiet += 1;
            if self.quiet >= 6 {
                self.level = self.level.saturating_sub(1);
                self.quiet = 0;
            }
        }
        if !changed && state.mode.0 {
            let totals = &mut state.totals;
            if totals.start_ns == 0 {
                totals.start_ns = self.next.saturating_sub(10 * SECOND);
            }
            totals.end_ns = now;
            totals.eligible += delta[0];
            totals.admitted += delta[1];
            totals.excluded += delta[2];
            totals.dropped += delta[3..].iter().sum::<u64>();
            totals.coverage.map_drops += delta[3];
            totals.coverage.rate_drops += delta[4];
            totals.coverage.contention_drops += delta[5];
            totals.coverage.ring_drops += delta[6];
        }
        let basic = if state.mode.1 {
            self.level.saturating_sub(3)
        } else {
            self.level
        };
        let deep = if state.mode.1 {
            [15, 31, 63, 0][self.level.min(3)]
        } else {
            0
        };
        let words = [
            if state.mode.0 { state.generation } else { 0 },
            state.salt,
            (4 << basic) - 1,
            deep,
            u32::from(
                state.mode.2
                    && self.network.snapshot.flow_offloading == Some(false)
                    && self.network.snapshot.flow_offloading_hw == Some(false),
            ),
        ];
        let bytes = words.map(u32::to_ne_bytes).concat();
        control.update(&key, &bytes, MapFlags::ANY)?;
        super::SAMPLING_LEVEL.store(
            if state.mode.0 {
                self.level as u8
            } else {
                u8::MAX
            },
            std::sync::atomic::Ordering::Release,
        );
        self.generation = state.generation;
        self.next = now + 10 * SECOND;
        self.busy = false;
        Ok(())
    }
}
