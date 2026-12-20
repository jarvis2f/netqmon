#[derive(Default)]
pub(super) struct Ranges {
    origin: Option<u32>,
    spans: Vec<(i64, i64)>,
    last: Option<(u64, u32, u8)>,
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
        if overlap > 0 && self.last.is_some_and(|v| time - v.0 < 1_000_000) {
            return None;
        }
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
