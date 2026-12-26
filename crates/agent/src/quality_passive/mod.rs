mod event;
mod handshake;
mod identity;
#[cfg(target_os = "linux")]
mod reader;
mod retransmission;
#[cfg(test)]
mod tests;
#[cfg(target_os = "linux")]
pub(crate) mod wire;
pub use identity::Identity;
#[cfg(target_os = "linux")]
pub(crate) use reader::Reader;

use crate::conntrack::FlowTuple;
use crate::topology::NetworkPrefix;
use event::Event;
use handshake::Connection;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

#[cfg(target_os = "linux")]
pub(crate) static AVAILABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

#[cfg(target_os = "linux")]
pub(crate) static RETRANSMISSION_AVAILABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
static SAMPLING_LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(u8::MAX);

#[cfg(target_os = "linux")]
pub(crate) fn sampling_level() -> Option<u32> {
    let level = SAMPLING_LEVEL.load(std::sync::atomic::Ordering::Acquire);
    (level <= 6 && AVAILABLE.load(std::sync::atomic::Ordering::Acquire)).then_some(u32::from(level))
}

const SECOND: u64 = 1_000_000_000;
const MAX_ROWS: usize = 1024;
type Domain = (FlowTuple, Option<NetworkPrefix>);
type Transaction = (Domain, u16, u32);

#[derive(Default, Debug, Clone)]
pub struct PassiveWindow {
    pub identity: Option<Identity>,
    pub start_ns: u64,
    pub end_ns: u64,
    pub eligible: u64,
    pub admitted: u64,
    pub excluded: u64,
    pub dropped: u64,
    pub coverage: netqmon_protocol::v1::QualityCoverage,
    pub retries: u64,
    pub late: u64,
    pub timeouts: u64,
    pub completed: u64,
    pub synack_ns: Option<u64>,
    pub handshake_ns: Option<u64>,
    pub dns_ns: Option<u64>,
    pub rcode: Option<u8>,
    pub dns_timeouts: u64,
    pub resets: [[u64; 3]; 2],
    pub zero_window: u64,
    pub ce: u64,
    pub ece: u64,
    pub cwr: u64,
    pub payload_bytes: [u64; 2],
    pub suspected_bytes: [u64; 2],
}

struct State {
    mode: (bool, bool, bool),
    generation: u32,
    salt: u32,
    deadline: u64,
    coverage_gap: bool,
    pending: Vec<Event>,
    tcp: HashMap<Domain, Connection>,
    dns: HashMap<Transaction, (Identity, u64, bool)>,
    windows: HashMap<[u8; 16], PassiveWindow>,
    totals: PassiveWindow,
}

impl Default for State {
    fn default() -> Self {
        let mut seed = [0; 4];
        let _ = getrandom::fill(&mut seed);
        Self {
            mode: (true, false, false),
            generation: 1,
            salt: u32::from_ne_bytes(seed),
            deadline: 10 * SECOND,
            coverage_gap: false,
            pending: Vec::new(),
            tcp: HashMap::new(),
            dns: HashMap::new(),
            windows: HashMap::new(),
            totals: PassiveWindow::default(),
        }
    }
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

#[cfg(test)]
static TEST_STATE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) fn lock_test_state() -> std::sync::MutexGuard<'static, ()> {
    TEST_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) fn handshake_timeout_seconds() -> u64 {
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .deadline
        / SECOND
}

pub fn set_mode(basic: bool, deep: bool, retransmission: bool) {
    apply_mode(basic, deep, retransmission, false);
}

pub(crate) fn apply_mode(basic: bool, deep: bool, retransmission: bool, settings_changed: bool) {
    let mode = (basic, basic && deep, basic && deep && retransmission);
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if settings_changed || state.mode != mode {
        *state = State {
            mode,
            generation: state.generation.wrapping_add(1).max(1),
            deadline: state.deadline,
            ..State::default()
        };
    }
}

pub fn set_handshake_timeout(seconds: u32) {
    STATE.lock().unwrap_or_else(|e| e.into_inner()).deadline =
        u64::from(seconds.clamp(3, 30)) * SECOND;
}

pub fn drain() -> Vec<PassiveWindow> {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let mut rows: Vec<_> = state.windows.drain().map(|(_, v)| v).collect();
    if state.totals.end_ns != 0 {
        rows.push(std::mem::take(&mut state.totals));
    }
    rows
}

impl State {
    fn record(&mut self, id: &Identity, time: u64, f: impl FnOnce(&mut PassiveWindow)) {
        if self.windows.len() >= MAX_ROWS && !self.windows.contains_key(&id.quality_flow_id) {
            self.totals.dropped += 1;
            self.totals.coverage.window_drops += 1;
            return;
        }
        let row = self
            .windows
            .entry(id.quality_flow_id)
            .or_insert_with(|| PassiveWindow {
                identity: Some(id.clone()),
                start_ns: time,
                ..PassiveWindow::default()
            });
        row.end_ns = time;
        f(row);
    }

    fn dns(&mut self, e: &Event, id: Identity) {
        let key = ((id.original, id.segment), e.tx, e.question);
        if e.flags & 128 == 0 {
            if let Some(query) = self.dns.get_mut(&key) {
                query.2 = true;
            } else if self.dns.len() < 1024 {
                self.dns.insert(key, (id, e.time, false));
            } else {
                self.totals.dropped += 1;
                self.totals.coverage.dns_drops += 1;
            }
        } else if let Some((query, start, retry)) = self.dns.remove(&key) {
            let elapsed = e.time.checked_sub(start);
            if retry || !elapsed.is_some_and(|t| t <= 5 * SECOND) {
                self.totals.excluded += 1;
                return;
            }
            self.record(&query, e.time, |row| {
                row.start_ns = start;
                row.dns_ns = elapsed;
                row.rcode = Some(e.flags & 15);
            });
        } else {
            self.totals.excluded += 1;
        }
    }

    fn expire(&mut self, now: u64) {
        let expired: Vec<_> = self
            .dns
            .extract_if(|_, (_, start, _)| now.saturating_sub(*start) > 5 * SECOND)
            .collect();
        for (_, (id, _, _)) in expired {
            self.record(&id, now, |row| row.dns_timeouts += 1);
        }
        let mut timed_out = Vec::new();
        self.tcp.retain(|_, connection| {
            if !connection.complete && !connection.expired && now > connection.deadline {
                connection.expired = true;
                timed_out.push(connection.id.clone());
            }
            now <= if connection.complete {
                connection.last + 60 * SECOND
            } else {
                connection.deadline + 5 * SECOND
            }
        });
        for id in timed_out {
            self.record(&id, now, |row| row.timeouts += 1);
        }
    }
}
