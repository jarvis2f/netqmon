use netqmon_protocol::v1::{QualityObservation, quality_observation::Detail};
use rusqlite::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

fn update(a: u64, b: u64, subtract: bool) -> Result<u64> {
    if subtract {
        a.checked_sub(b)
    } else {
        a.checked_add(b)
    }
    .ok_or(Error::InvalidQuery)
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn empty_histogram(bins: &[u64; 20]) -> bool {
    bins.iter().all(is_zero)
}

macro_rules! counters {
    ($($name:ident),*) => {
        #[derive(Clone, Default, Serialize, Deserialize)]
        #[serde(default)]
        pub(super) struct Stats {
            #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
            pub results: std::collections::BTreeMap<String,u64>,
            #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
            pub phases: std::collections::BTreeMap<String,(u64,u64)>,
            $(#[serde(skip_serializing_if = "is_zero")]
            pub $name: u64,)*
            #[serde(skip_serializing_if = "empty_histogram")]
            pub histogram: [u64; 20],
            #[serde(skip_serializing_if = "Option::is_none")]
            pub latency_min_us: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            pub latency_max_us: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            pub drops: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            pub backlog_bytes: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            pub qlen: Option<u64>,
        }

        impl Stats {
            fn merge_counts(&mut self, other: &Self, subtract: bool) -> Result<()> {
                $(self.$name = update(self.$name, other.$name, subtract)?;)*
                Ok(())
            }
        }
    };
}

impl Stats {
    pub fn merge(&mut self, other: &Self, subtract: bool) -> Result<()> {
        for (old, new, min) in [
            (&mut self.latency_min_us, other.latency_min_us, true),
            (&mut self.latency_max_us, other.latency_max_us, false),
        ] {
            if subtract {
                if *old == new {
                    *old = None;
                }
            } else if self.latency_count == 0 {
                *old = new;
            } else if other.latency_count > 0 {
                *old = old
                    .zip(new)
                    .map(|(a, b)| if min { a.min(b) } else { a.max(b) });
            }
        }
        self.merge_counts(other, subtract)?;
        for (key, n) in &other.results {
            let count = self.results.entry(key.clone()).or_default();
            *count = update(*count, *n, subtract)?;
            if *count == 0 {
                self.results.remove(key);
            }
        }
        for (key, (sum, n)) in &other.phases {
            let entry = self.phases.entry(key.clone()).or_default();
            entry.0 = update(entry.0, *sum, subtract)?;
            entry.1 = update(entry.1, *n, subtract)?;
            if entry.1 == 0 {
                self.phases.remove(key);
            }
        }
        for (a, b) in self.histogram.iter_mut().zip(other.histogram) {
            *a = update(*a, b, subtract)?;
        }
        if let Some(n) = other.drops {
            self.drops = Some(update(self.drops.unwrap_or(0), n, subtract)?);
        }
        self.backlog_bytes = self.backlog_bytes.max(other.backlog_bytes);
        self.qlen = self.qlen.max(other.qlen);
        Ok(())
    }
}

counters!(
    windows,
    attempts,
    successes,
    timeouts,
    latency_count,
    latency_sum_us,
    jitter_sum_us,
    jitter_count,
    eligible,
    observed,
    excluded,
    dropped,
    rx_sum,
    rx_count,
    tx_sum,
    tx_count,
    retransmitted,
    segments,
    syn_retries,
    resets,
    zero_windows,
    ecn_ce,
    ece,
    cwr,
    incomplete,
    client_latency_us,
    client_latency_count
);

impl Stats {
    pub fn from_observation(obs: &QualityObservation) -> Result<Self> {
        let m = obs.metrics.clone().unwrap_or_default();
        let mut s = Self {
            windows: 1,
            attempts: m.attempts,
            successes: m.successes,
            timeouts: m.timeouts,
            latency_count: m.latency_count,
            latency_sum_us: m.latency_sum_us,
            latency_min_us: (m.latency_count > 0).then_some(m.latency_min_us),
            latency_max_us: (m.latency_count > 0).then_some(m.latency_max_us),
            jitter_sum_us: m.jitter_sum_us,
            jitter_count: m.jitter_count,
            eligible: m.eligible,
            observed: m.observed,
            excluded: m.excluded,
            dropped: m.dropped,
            ..Default::default()
        };
        if !m.histogram.is_empty() {
            s.histogram = m.histogram.try_into().map_err(|_| Error::InvalidQuery)?;
        }
        match obs.detail.as_ref() {
            Some(Detail::Active(a)) => {
                s.results.insert(a.outcome.clone(), 1);
                if let Some(code) = a.status_code {
                    let prefix = if a.method == "dns" { "rcode" } else { "http" };
                    s.results.insert(format!("{prefix}_{code}"), 1);
                }
                for (name, value) in [
                    ("dns", a.dns_us),
                    ("connect", a.connect_us),
                    ("tls", a.tls_us),
                    ("ttfb", a.ttfb_us),
                    ("total", a.total_us),
                ] {
                    if let Some(us) = value {
                        s.phases.insert(name.into(), (us, 1));
                    }
                }
            }
            Some(Detail::Dns(d)) if m.successes > 0 => {
                s.results.insert(format!("rcode_{}", d.rcode), m.successes);
            }
            Some(Detail::Coverage(c)) => {
                for (name, count) in c.drop_counts() {
                    if count != 0 {
                        s.results.insert(name.into(), count);
                    }
                }
                for reason in &c.reasons {
                    if matches!(
                        reason.as_str(),
                        "wan_available"
                            | "wan_unavailable"
                            | "wan_unknown"
                            | "route_change"
                            | "event_drop"
                            | "interface_reset"
                            | "netlink_unavailable"
                    ) {
                        s.results.insert(reason.clone(), 1);
                    }
                }
            }
            Some(Detail::Interface(i)) => {
                s.rx_sum = i.rx_bps.unwrap_or(0);
                s.rx_count = u64::from(i.rx_bps.is_some());
                s.tx_sum = i.tx_bps.unwrap_or(0);
                s.tx_count = u64::from(i.tx_bps.is_some());
                s.drops = i.drops;
                for (key, count) in [
                    ("interface_errors", i.errors),
                    ("qdisc_drops", i.qdisc_drops),
                    ("rx_bytes", i.rx_bytes),
                    ("tx_bytes", i.tx_bytes),
                    ("rx_packets", i.rx_packets),
                    ("tx_packets", i.tx_packets),
                    ("requeues", i.requeues),
                    ("overlimits", i.overlimits),
                ] {
                    if let Some(n) = count {
                        s.results.insert(key.into(), n);
                    }
                }
                s.qlen = i.qlen;
                s.backlog_bytes = i.backlog_bytes;
            }
            Some(Detail::Tcp(t)) => {
                if t.deep {
                    s.retransmitted = t.retransmitted;
                    s.segments = t.segments;
                }
                s.syn_retries = t.syn_retries;
                s.resets = t.resets;
                s.zero_windows = t.zero_windows;
                s.ecn_ce = t.ecn_ce;
                s.ece = t.ece;
                s.cwr = t.cwr;
                s.incomplete = t.incomplete;
                s.client_latency_us = t.client_latency_us;
                s.client_latency_count = t.client_latency_count;
            }
            _ => (),
        }
        Ok(s)
    }

    pub fn summary(&self, same_source: bool, icmp: bool) -> Value {
        let measured = self.windows > 0;
        let phases: std::collections::BTreeMap<_, _> = self
            .phases
            .iter()
            .map(|(name, (sum, count))| (name, ratio(*sum, *count, 0.001)))
            .collect();
        let quantile = |percent: u64| {
            if !same_source
                || self.latency_count
                    < match percent {
                        50 => 10,
                        95 => 20,
                        _ => 100,
                    }
            {
                return None;
            }
            let mut rank = self.latency_count.saturating_mul(percent).div_ceil(100);
            for (i, n) in self.histogram.iter().enumerate() {
                if rank <= *n {
                    let bound = netqmon_protocol::quality::LATENCY_BOUNDS_US
                        .get(i)
                        .copied()
                        .or(self.latency_max_us)?;
                    return ratio(
                        self.latency_max_us.map_or(bound, |max| bound.min(max)),
                        1,
                        0.001,
                    );
                }
                rank -= *n;
            }
            None
        };
        json!({
        "sample_count":self.latency_count, "eligible_count":self.eligible, "observed_count":self.observed,
        "excluded_count":self.excluded, "drop_count":self.dropped, "results":self.results,
        "coverage_status":if !measured {"no_data"} else if self.dropped > 0 || self.excluded > 0 || self.observed < self.eligible {"partial"} else if self.eligible == 0 {"unknown"} else {"healthy"},
        "latency_p50_ms":quantile(50), "latency_p95_ms":quantile(95),"latency_p99_ms":quantile(99),
        "latency_min_ms":same_source.then(||self.latency_min_us.and_then(|v|ratio(v,1,0.001))),
        "latency_max_ms":same_source.then(||self.latency_max_us.and_then(|v|ratio(v,1,0.001))),
        "phase_ms":same_source.then_some(phases),
        "attempts":measured.then_some(self.attempts),"successes":measured.then_some(self.successes),"timeouts":measured.then_some(self.timeouts),
        "latency_ms":same_source.then(||ratio(self.latency_sum_us,self.latency_count,0.001)),
        "jitter_ms":same_source.then(||ratio(self.jitter_sum_us,self.jitter_count,0.001)),
        "loss_pct":icmp.then(||ratio(self.timeouts,self.attempts,100.0)),
        "availability_pct":same_source.then(||ratio(self.successes,self.attempts,100.0)),
        "coverage_pct":ratio(self.observed,self.eligible,100.0),
        "rx_bps":ratio(self.rx_sum,self.rx_count,1.0),"tx_bps":ratio(self.tx_sum,self.tx_count,1.0),
        "drops":self.drops,"backlog_bytes":self.backlog_bytes,"qlen":self.qlen,
        "retransmission_pct":ratio(self.retransmitted,self.segments,100.0)
        })
    }
}
#[allow(clippy::cast_precision_loss)]
pub(super) fn ratio(n: u64, d: u64, scale: f64) -> Option<f64> {
    (d != 0).then(|| n as f64 / d as f64 * scale)
}

pub(super) fn encode<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| Error::ToSqlConversionFailure(Box::new(e)))
}
pub(super) fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value)
        .map_err(|e| Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::{Stats, decode, encode};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    const LEGACY_FULL: &str = r#"{
        "results":{"success":3,"timeout":1},
        "phases":{"dns":[1000,2]},
        "windows":2,
        "attempts":4,
        "successes":3,
        "timeouts":1,
        "latency_count":3,
        "latency_sum_us":9000,
        "jitter_sum_us":400,
        "jitter_count":2,
        "eligible":4,
        "observed":3,
        "excluded":1,
        "dropped":0,
        "rx_sum":0,
        "rx_count":0,
        "tx_sum":0,
        "tx_count":0,
        "retransmitted":0,
        "segments":0,
        "syn_retries":0,
        "resets":0,
        "zero_windows":0,
        "ecn_ce":0,
        "ece":0,
        "cwr":0,
        "incomplete":0,
        "client_latency_us":0,
        "client_latency_count":0,
        "histogram":[0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        "latency_min_us":1500,
        "latency_max_us":4000,
        "drops":null,
        "backlog_bytes":0,
        "qlen":0
    }"#;

    fn sample_stats() -> Stats {
        let mut histogram = [0u64; 20];
        histogram[2] = 3;
        Stats {
            results: BTreeMap::from([("success".to_owned(), 3), ("timeout".to_owned(), 1)]),
            phases: BTreeMap::from([("dns".to_owned(), (1_000, 2))]),
            windows: 2,
            attempts: 4,
            successes: 3,
            timeouts: 1,
            latency_count: 3,
            latency_sum_us: 9_000,
            jitter_sum_us: 400,
            jitter_count: 2,
            eligible: 4,
            observed: 3,
            excluded: 1,
            histogram,
            latency_min_us: Some(1_500),
            latency_max_us: Some(4_000),
            backlog_bytes: Some(0),
            qlen: Some(0),
            ..Default::default()
        }
    }

    fn value_of(stats: &Stats) -> Value {
        serde_json::to_value(stats).unwrap()
    }

    #[test]
    fn legacy_full_and_compact_bucket_json_decode_to_the_same_stats() {
        let expected = sample_stats();
        let from_legacy = decode::<Stats>(LEGACY_FULL).unwrap();
        assert_eq!(value_of(&from_legacy), value_of(&expected));

        let compact = encode(&from_legacy).unwrap();
        let value: Value = serde_json::from_str(&compact).unwrap();
        let object = value.as_object().unwrap();
        for key in [
            "dropped",
            "rx_sum",
            "rx_count",
            "tx_sum",
            "tx_count",
            "retransmitted",
            "segments",
            "syn_retries",
            "resets",
            "zero_windows",
            "ecn_ce",
            "ece",
            "cwr",
            "incomplete",
            "client_latency_us",
            "client_latency_count",
        ] {
            assert!(
                !object.contains_key(key),
                "compact bucket kept default {key}: {compact}"
            );
        }
        assert!(!object.contains_key("drops"));
        assert_eq!(object["backlog_bytes"], json!(0));
        assert_eq!(object["qlen"], json!(0));
        assert_eq!(object["windows"], json!(2));
        assert_eq!(object["results"], json!({"success": 3, "timeout": 1}));
        assert_eq!(object["phases"], json!({"dns": [1000, 2]}));

        let from_compact = decode::<Stats>(&compact).unwrap();
        assert_eq!(value_of(&from_compact), value_of(&expected));

        let empty = encode(&Stats::default()).unwrap();
        assert_eq!(empty, "{}");
        let decoded_default = decode::<Stats>(&empty).unwrap();
        assert_eq!(value_of(&decoded_default), value_of(&Stats::default()));

        let mut legacy_default: Value = serde_json::from_str(LEGACY_FULL).unwrap();
        let object = legacy_default.as_object_mut().unwrap();
        object.insert("results".to_owned(), json!({}));
        object.insert("phases".to_owned(), json!({}));
        for key in [
            "windows",
            "attempts",
            "successes",
            "timeouts",
            "latency_count",
            "latency_sum_us",
            "jitter_sum_us",
            "jitter_count",
            "eligible",
            "observed",
            "excluded",
            "dropped",
            "rx_sum",
            "rx_count",
            "tx_sum",
            "tx_count",
            "retransmitted",
            "segments",
            "syn_retries",
            "resets",
            "zero_windows",
            "ecn_ce",
            "ece",
            "cwr",
            "incomplete",
            "client_latency_us",
            "client_latency_count",
        ] {
            object.insert(key.to_owned(), json!(0));
        }
        object.insert(
            "histogram".to_owned(),
            json!([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        );
        for key in [
            "latency_min_us",
            "latency_max_us",
            "drops",
            "backlog_bytes",
            "qlen",
        ] {
            object.insert(key.to_owned(), Value::Null);
        }
        let legacy_default = legacy_default.to_string();
        let decoded_full_default = decode::<Stats>(&legacy_default).unwrap();
        assert_eq!(value_of(&decoded_full_default), value_of(&Stats::default()));
        assert_eq!(encode(&decoded_full_default).unwrap(), "{}");
    }

    #[test]
    fn compact_bucket_json_keeps_explicit_zero_options() {
        let stats = Stats {
            latency_min_us: Some(0),
            latency_max_us: Some(0),
            drops: Some(0),
            backlog_bytes: Some(0),
            qlen: Some(0),
            ..Default::default()
        };
        let compact = encode(&stats).unwrap();
        let value: Value = serde_json::from_str(&compact).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 5, "{compact}");
        for key in [
            "latency_min_us",
            "latency_max_us",
            "drops",
            "backlog_bytes",
            "qlen",
        ] {
            assert_eq!(object.get(key), Some(&json!(0)), "{key}: {compact}");
        }
        let decoded = decode::<Stats>(&compact).unwrap();
        assert_eq!(decoded.latency_min_us, Some(0));
        assert_eq!(decoded.latency_max_us, Some(0));
        assert_eq!(decoded.drops, Some(0));
        assert_eq!(decoded.backlog_bytes, Some(0));
        assert_eq!(decoded.qlen, Some(0));
        assert_eq!(value_of(&decoded), value_of(&stats));
    }
}
