use crate::normalization::Direction;

pub(crate) const ASYMMETRIC_ROUTING_WARNING: &str =
    "Asymmetric routing suspected: reply packet coverage is below 5%.";

const IPPROTO_TCP: u8 = 6;
const MIN_SAMPLE_PACKETS: u64 = 100;
const ASYMMETRY_RATIO_DIVISOR: u64 = 20;
const TRIGGER_CONSECUTIVE_WINDOWS: u32 = 3;
const RECOVERY_CONSECUTIVE_WINDOWS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AsymmetryTransition {
    Unchanged,
    Triggered,
    Cleared,
}

#[derive(Debug, Default)]
pub(crate) struct AsymmetryDetector {
    original_packets: u64,
    reply_packets: u64,
    consecutive_asymmetric: u32,
    consecutive_healthy: u32,
    warning_active: bool,
}

impl AsymmetryDetector {
    pub(crate) fn observe(&mut self, protocol: u8, direction: Direction, packets: u64) {
        if protocol != IPPROTO_TCP {
            return;
        }
        match direction {
            Direction::Upload => {
                self.original_packets = self.original_packets.saturating_add(packets);
            }
            Direction::Download => {
                self.reply_packets = self.reply_packets.saturating_add(packets);
            }
            Direction::Internal | Direction::Unknown => {}
        }
    }

    pub(crate) fn evaluate_window(&mut self) -> AsymmetryTransition {
        let original = std::mem::take(&mut self.original_packets);
        let reply = std::mem::take(&mut self.reply_packets);

        if original < MIN_SAMPLE_PACKETS {
            // Either direction needs a comparable upload sample before we can
            // infer anything about reply coverage.
            self.consecutive_asymmetric = 0;
            self.consecutive_healthy = 0;
            return AsymmetryTransition::Unchanged;
        }

        let is_asymmetric = reply.saturating_mul(ASYMMETRY_RATIO_DIVISOR) < original;
        if is_asymmetric {
            self.consecutive_asymmetric = self.consecutive_asymmetric.saturating_add(1);
            self.consecutive_healthy = 0;
            if !self.warning_active && self.consecutive_asymmetric >= TRIGGER_CONSECUTIVE_WINDOWS {
                self.warning_active = true;
                return AsymmetryTransition::Triggered;
            }
            return AsymmetryTransition::Unchanged;
        }

        self.consecutive_asymmetric = 0;
        if self.warning_active {
            self.consecutive_healthy = self.consecutive_healthy.saturating_add(1);
            if self.consecutive_healthy >= RECOVERY_CONSECUTIVE_WINDOWS {
                self.warning_active = false;
                self.consecutive_healthy = 0;
                return AsymmetryTransition::Cleared;
            }
        }

        AsymmetryTransition::Unchanged
    }

    #[cfg(test)]
    pub(crate) fn is_warning_active(&self) -> bool {
        self.warning_active
    }
}

pub(crate) fn apply_warning_transition(
    warnings: &mut Vec<String>,
    transition: AsymmetryTransition,
) {
    match transition {
        AsymmetryTransition::Triggered => {
            if !warnings
                .iter()
                .any(|value| value == ASYMMETRIC_ROUTING_WARNING)
            {
                warnings.push(ASYMMETRIC_ROUTING_WARNING.to_owned());
            }
        }
        AsymmetryTransition::Cleared => {
            warnings.retain(|value| value != ASYMMETRIC_ROUTING_WARNING);
        }
        AsymmetryTransition::Unchanged => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPPROTO_UDP: u8 = 17;
    const IPPROTO_GRE: u8 = 47;

    #[test]
    fn ignores_non_tcp_unidirectional_bursts() {
        let mut detector = AsymmetryDetector::default();
        for _ in 0..10 {
            detector.observe(IPPROTO_UDP, Direction::Upload, 250);
            detector.observe(IPPROTO_GRE, Direction::Upload, 150);
            assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
            assert!(!detector.is_warning_active());
        }
    }

    #[test]
    fn requires_consecutive_asymmetric_tcp_windows_before_triggering() {
        let mut detector = AsymmetryDetector::default();

        // Single-window burst does not trigger.
        detector.observe(IPPROTO_TCP, Direction::Upload, 100);
        detector.observe(IPPROTO_TCP, Direction::Download, 4);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);

        // Two consecutive windows still do not trigger.
        detector.observe(IPPROTO_TCP, Direction::Upload, 120);
        detector.observe(IPPROTO_TCP, Direction::Download, 0);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);

        // An idle window resets the consecutive streak.
        detector.observe(IPPROTO_TCP, Direction::Upload, 20);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);

        // Three consecutive asymmetric windows trigger exactly once.
        for window in 0..3 {
            detector.observe(IPPROTO_TCP, Direction::Upload, 100);
            detector.observe(IPPROTO_TCP, Direction::Download, 4);
            let expected = if window == 2 {
                AsymmetryTransition::Triggered
            } else {
                AsymmetryTransition::Unchanged
            };
            assert_eq!(detector.evaluate_window(), expected);
        }
        assert!(detector.is_warning_active());

        // Further asymmetric windows keep warning active without re-triggering.
        detector.observe(IPPROTO_TCP, Direction::Upload, 200);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        assert!(detector.is_warning_active());
    }

    #[test]
    fn does_not_trigger_when_tcp_reply_coverage_meets_five_percent_threshold() {
        let mut detector = AsymmetryDetector::default();
        for _ in 0..5 {
            detector.observe(IPPROTO_TCP, Direction::Upload, 100);
            detector.observe(IPPROTO_TCP, Direction::Download, 5);
            assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        }
        assert!(!detector.is_warning_active());
    }

    #[test]
    fn clears_warning_after_healthy_tcp_recovery_windows() {
        let mut detector = AsymmetryDetector::default();
        for _ in 0..3 {
            detector.observe(IPPROTO_TCP, Direction::Upload, 150);
            detector.observe(IPPROTO_TCP, Direction::Download, 2);
            detector.evaluate_window();
        }
        assert!(detector.is_warning_active());

        // Pure idle windows alone do not clear the warning.
        for _ in 0..5 {
            assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
            assert!(detector.is_warning_active());
        }

        // A quiet or download-only window breaks the recovery streak.
        detector.observe(IPPROTO_TCP, Direction::Upload, 100);
        detector.observe(IPPROTO_TCP, Direction::Download, 5);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        for _ in 0..2 {
            detector.observe(IPPROTO_TCP, Direction::Upload, 100);
            detector.observe(IPPROTO_TCP, Direction::Download, 5);
            assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        }
        for _ in 0..3 {
            detector.observe(IPPROTO_TCP, Direction::Download, 120);
            assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        }
        assert!(detector.is_warning_active());

        // An asymmetric relapse resets healthy recovery progress.
        detector.observe(IPPROTO_TCP, Direction::Upload, 100);
        detector.observe(IPPROTO_TCP, Direction::Download, 5);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        detector.observe(IPPROTO_TCP, Direction::Upload, 100);
        detector.observe(IPPROTO_TCP, Direction::Download, 0);
        assert_eq!(detector.evaluate_window(), AsymmetryTransition::Unchanged);
        assert!(detector.is_warning_active());

        // Three healthy windows clear the warning.
        for window in 0..3 {
            detector.observe(IPPROTO_TCP, Direction::Upload, 100);
            detector.observe(IPPROTO_TCP, Direction::Download, 20);
            let expected = if window == 2 {
                AsymmetryTransition::Cleared
            } else {
                AsymmetryTransition::Unchanged
            };
            assert_eq!(detector.evaluate_window(), expected);
        }
        assert!(!detector.is_warning_active());
    }

    #[test]
    fn applies_warning_transitions_without_disturbing_other_topology_warnings() {
        let mut warnings = vec!["Other warning".to_owned()];

        apply_warning_transition(&mut warnings, AsymmetryTransition::Triggered);
        apply_warning_transition(&mut warnings, AsymmetryTransition::Triggered);
        assert_eq!(
            warnings,
            vec![
                "Other warning".to_owned(),
                ASYMMETRIC_ROUTING_WARNING.to_owned(),
            ]
        );

        apply_warning_transition(&mut warnings, AsymmetryTransition::Cleared);
        assert_eq!(warnings, vec!["Other warning".to_owned()]);
    }
}
