const GUARD_NS: u64 = 1_000_000;

#[derive(Default)]
pub(super) struct Ranges {
    origin: Option<u32>,
    spans: Vec<(i64, i64)>,
    last: Option<(u64, u32, u8)>,
    // Only overlapping evidence within 1 ms is ambiguous. Bound history even
    // for bursts, falling back to exclusion until evicted evidence ages out.
    recent: std::collections::VecDeque<(u64, i64, i64)>,
    ambiguous_until: u64,
    retired: bool,
}

impl Ranges {
    pub fn observe(
        &mut self,
        time: u64,
        seq: u32,
        bytes: u32,
        ifindex: u32,
        hook: u8,
    ) -> Option<u64> {
        if self.retired || bytes == 0 {
            return None;
        }
        if let Some((last, iface, side)) = self.last
            && (iface != ifindex || side != hook || time <= last)
        {
            self.retired = true;
            return None;
        }
        let start = i64::from(seq.wrapping_sub(*self.origin.get_or_insert(seq)) as i32);
        let end = start + i64::from(bytes);
        let low = self.spans.first().map_or(start, |s| s.0.min(start));
        let high = self.spans.last().map_or(end, |s| s.1.max(end));
        if high - low >= 1 << 31 {
            self.retired = true;
            return None;
        }
        let mut overlap = 0;
        let (mut left, mut right) = (start, end);
        for &(a, b) in &self.spans {
            if a <= end && start <= b {
                overlap += end.min(b) - start.max(a);
                left = left.min(a);
                right = right.max(b);
            }
        }
        while self
            .recent
            .front()
            .is_some_and(|&(at, _, _)| time - at >= GUARD_NS)
        {
            self.recent.pop_front();
        }
        if overlap > 0
            && (time < self.ambiguous_until
                || self.recent.iter().any(|&(_, a, b)| a < end && start < b))
        {
            return None;
        }
        if self.recent.len() == 16
            && let Some((at, _, _)) = self.recent.pop_front()
        {
            self.ambiguous_until = at.saturating_add(GUARD_NS);
        }
        self.recent.push_back((time, start, end));
        self.spans.retain(|&(a, b)| b < start || a > end);
        if self.spans.len() >= 16 {
            self.retired = true;
            return None;
        }
        self.spans.push((left, right));
        self.spans.sort_unstable();
        self.last = Some((time, ifindex, hook));
        u64::try_from(overlap).ok()
    }
}
