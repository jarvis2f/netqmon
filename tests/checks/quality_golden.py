#!/usr/bin/env python3
"""Generate deterministic synthetic golden fixtures for network-quality checks.

This generator is self-contained and uses no wall clock, randomness, network,
private captures or production code. Every timestamp is an injected monotonic
millisecond value plus a synthetic wall-clock value that exercises wall-clock
jumps without affecting durations.

Run directly to emit canonical JSON on stdout, or pass ``--output`` to write the
checked-in fixture used by ``tests/checks/test_quality_golden.py``.
"""
import argparse
import json
import sys
from pathlib import Path

SCHEMA = "netqmon.quality.golden.v1"
BASE_WALL_MS = 1_700_000_000_000
DEFAULT_TIMEOUT_MS = 5000
DEFAULT_DNS_TIMEOUT_MS = 2000
TOLERANCE = {
    "rtt_ms": 0.001,
    "retransmit_pct": 0.001,
    "timeout_pct": 0.001,
    "jitter_ms": 0.001,
    "dns_rtt_ms": 0.001,
    "zero_window_ms": 0.0,
    "counts": "exact",
}
DEFAULT_FIXTURE = Path(__file__).resolve().parent / "fixtures/quality/golden.json"


def _flow(client_ip, client_port, server_ip="203.0.113.10", server_port=443, protocol="tcp"):
    return {
        "protocol": protocol,
        "client_ip": client_ip,
        "client_port": client_port,
        "server_ip": server_ip,
        "server_port": server_port,
    }


def _key(client_ip, client_port, server_ip="203.0.113.10", server_port=443, af=4, protocol="tcp"):
    return {
        "protocol": protocol,
        "af": af,
        "client_ip": client_ip,
        "client_port": client_port,
        "server_ip": server_ip,
        "server_port": server_port,
    }


def _tcp(
    event_id,
    mono_ms,
    flow,
    direction,
    flags,
    seq=0,
    ack=None,
    payload_len=0,
    wall_ms=None,
    window=None,
    policy_action=None,
    nat=None,
):
    event = {
        "id": event_id,
        "type": "tcp",
        "mono_ms": mono_ms,
        "wall_ms": BASE_WALL_MS + mono_ms if wall_ms is None else wall_ms,
        "flow": dict(flow),
        "direction": direction,
        "flags": list(flags),
        "seq": seq,
        "payload_len": payload_len,
    }
    if ack is not None:
        event["ack"] = ack
    if window is not None:
        event["window"] = window
    if policy_action is not None:
        event["policy_action"] = policy_action
    if nat is not None:
        event["nat"] = dict(nat)
    return event


def _tcp_series(
    event_id,
    mono_ms,
    flow,
    direction,
    flags,
    seq_start,
    count,
    seq_step=100,
    interval_ms=1,
    payload_len=100,
    ack=None,
):
    event = {
        "id": event_id,
        "type": "tcp_series",
        "mono_ms": mono_ms,
        "interval_ms": interval_ms,
        "count": count,
        "flow": dict(flow),
        "direction": direction,
        "flags": list(flags),
        "seq_start": seq_start,
        "seq_step": seq_step,
        "payload_len": payload_len,
    }
    if ack is not None:
        event["ack"] = ack
    return event


def _probe_series(event_id, mono_ms, protocol, target, count, interval_ms=1000, default=None, overrides=None):
    event = {
        "id": event_id,
        "type": "active_probe_series",
        "mono_ms": mono_ms,
        "interval_ms": interval_ms,
        "count": count,
        "protocol": protocol,
        "target": target,
        "default": dict(default or {"status": "success", "rtt_ms": 10.0}),
    }
    if overrides:
        event["overrides"] = [dict(override) for override in overrides]
    return event


def _dns(
    event_id,
    mono_ms,
    hop,
    phase,
    correlation_id,
    qname,
    wall_ms=None,
    txid=0x1001,
    rcode=None,
):
    event = {
        "id": event_id,
        "type": "dns",
        "mono_ms": mono_ms,
        "wall_ms": BASE_WALL_MS + mono_ms if wall_ms is None else wall_ms,
        "hop": hop,
        "phase": phase,
        "correlation_id": correlation_id,
        "qname": qname,
        "client_ip": "192.0.2.53",
        "txid": txid,
    }
    if rcode is not None:
        event["rcode"] = rcode
    return event


def _expected_flow(
    key,
    epoch,
    rtt_ms,
    rtt_samples,
    segment_observations=0,
    unique_segments=0,
    retransmissions=0,
    retransmit_pct=None,
    out_of_order_segments=0,
    syn_retries=0,
    zero_window_events=0,
    zero_window_ms=0,
):
    return {
        "key": dict(key),
        "epoch": epoch,
        "rtt_ms": rtt_ms,
        "rtt_samples": rtt_samples,
        "segment_observations": segment_observations,
        "unique_segments": unique_segments,
        "retransmissions": retransmissions,
        "retransmit_pct": retransmit_pct,
        "out_of_order_segments": out_of_order_segments,
        "syn_retries": syn_retries,
        "zero_window_events": zero_window_events,
        "zero_window_ms": zero_window_ms,
    }


def _expected_probe(
    protocol,
    target,
    attempts,
    valid_sends,
    successes,
    timeouts,
    local_errors=0,
    cancelled=0,
    rtt_ms=None,
    rtt_samples=0,
    timeout_pct=None,
    jitter_ms=None,
    jitter_samples=0,
):
    return {
        "protocol": protocol,
        "target": target,
        "attempts": attempts,
        "valid_sends": valid_sends,
        "successes": successes,
        "timeouts": timeouts,
        "local_errors": local_errors,
        "cancelled": cancelled,
        "rtt_ms": rtt_ms,
        "rtt_samples": rtt_samples,
        "timeout_pct": timeout_pct,
        "jitter_ms": jitter_ms,
        "jitter_samples": jitter_samples,
    }


def _expected_dns(correlation_id, qname, rtt_ms, client_rtt_ms):
    return {
        "correlation_id": correlation_id,
        "qname": qname,
        "rtt_ms": rtt_ms,
        "client_rtt_ms": client_rtt_ms,
    }


def _counters(**overrides):
    counters = {
        "duplicate_events": 0,
        "late_events": 0,
        "expired_flows": 0,
        "closed_flows": 0,
        "blocked_events": 0,
        "blocked_flows": 0,
        "dns_client_only": 0,
        "dns_unanswered": 0,
    }
    counters.update(overrides)
    return counters


def _scenario(
    name,
    kind,
    description,
    events,
    expected_flows,
    expected_dns=None,
    expected_probes=None,
    counters=None,
    config=None,
    counterexample=None,
):
    scenario = {
        "name": name,
        "kind": kind,
        "description": description,
        "config": dict(
            {
                "flow_timeout_ms": DEFAULT_TIMEOUT_MS,
                "dns_timeout_ms": DEFAULT_DNS_TIMEOUT_MS,
                "end_mono_ms": 1000,
            },
            **(config or {}),
        ),
        "events": sorted(events, key=lambda event: event["mono_ms"]),
        "expected": {
            "flows": list(expected_flows),
            "dns_samples": list(expected_dns or []),
            "probes": list(expected_probes or []),
            "counters": _counters(**(counters or {})),
        },
        "tolerance": dict(TOLERANCE),
    }
    if counterexample:
        scenario["counterexample"] = counterexample
    return scenario


def _rtt_10_50_100ms():
    server = "203.0.113.10"
    flow_a = _flow("192.0.2.10", 40010, server)
    flow_b = _flow("192.0.2.10", 40020, server)
    flow_c = _flow("192.0.2.10", 40030, server)
    events = [
        _tcp("a1", 0, flow_a, "c2s", ["SYN"], seq=1),
        _tcp("a2", 10, flow_a, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp("a3", 11, flow_a, "c2s", ["ACK"], seq=2, ack=2),
        _tcp("a4", 20, flow_a, "c2s", ["PSH", "ACK"], seq=1000, ack=2, payload_len=100),
        _tcp("a5", 30, flow_a, "s2c", ["ACK"], seq=2, ack=1100, window=65535),
        _tcp("b1", 100, flow_b, "c2s", ["SYN"], seq=10),
        _tcp("b2", 150, flow_b, "s2c", ["SYN", "ACK"], seq=11, ack=11),
        _tcp("b3", 160, flow_b, "c2s", ["PSH", "ACK"], seq=2000, ack=11, payload_len=100),
        _tcp("b4", 210, flow_b, "s2c", ["ACK"], seq=11, ack=2100, window=65535),
        _tcp("c1", 250, flow_c, "c2s", ["SYN"], seq=20),
        _tcp("c2", 350, flow_c, "s2c", ["SYN", "ACK"], seq=21, ack=21),
        _tcp("c3", 360, flow_c, "c2s", ["PSH", "ACK"], seq=3000, ack=21, payload_len=100),
        _tcp("c4", 460, flow_c, "s2c", ["ACK"], seq=21, ack=3100, window=65535),
    ]
    flows = [
        _expected_flow(
            _key("192.0.2.10", 40010, server),
            1,
            10.0,
            2,
            segment_observations=1,
            unique_segments=1,
            retransmit_pct=0.0,
        ),
        _expected_flow(
            _key("192.0.2.10", 40020, server),
            1,
            50.0,
            2,
            segment_observations=1,
            unique_segments=1,
            retransmit_pct=0.0,
        ),
        _expected_flow(
            _key("192.0.2.10", 40030, server),
            1,
            100.0,
            2,
            segment_observations=1,
            unique_segments=1,
            retransmit_pct=0.0,
        ),
    ]
    return _scenario(
        "rtt_10_50_100ms",
        "positive",
        "Three flows with handshake and data-ACK RTTs of exactly 10, 50 and 100 ms.",
        events,
        flows,
        config={"end_mono_ms": 500},
    )


def _loss_1pct_and_5pct():
    server = "203.0.113.20"
    flow_one = _flow("192.0.2.20", 41000, server)
    flow_five = _flow("192.0.2.21", 41001, server)
    events = [
        _tcp("l1-syn", 0, flow_one, "c2s", ["SYN"], seq=1),
        _tcp("l1-synack", 20, flow_one, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp("l5-syn", 10, flow_five, "c2s", ["SYN"], seq=1),
        _tcp("l5-synack", 50, flow_five, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp_series(
            "l1-u",
            100,
            flow_one,
            "c2s",
            ["PSH", "ACK"],
            seq_start=1000,
            seq_step=100,
            count=99,
            interval_ms=1,
            payload_len=100,
            ack=2,
        ),
        _tcp("l1-r000", 300, flow_one, "c2s", ["PSH", "ACK"], seq=1000, ack=2, payload_len=100),
        _tcp_series(
            "l5-u",
            400,
            flow_five,
            "c2s",
            ["PSH", "ACK"],
            seq_start=5000,
            seq_step=100,
            count=95,
            interval_ms=1,
            payload_len=100,
            ack=2,
        ),
        _tcp_series(
            "l5-r",
            600,
            flow_five,
            "c2s",
            ["PSH", "ACK"],
            seq_start=5000,
            seq_step=100,
            count=5,
            interval_ms=1,
            payload_len=100,
            ack=2,
        ),
    ]
    flows = [
        _expected_flow(
            _key("192.0.2.20", 41000, server),
            1,
            20.0,
            1,
            segment_observations=100,
            unique_segments=99,
            retransmissions=1,
            retransmit_pct=1.0,
        ),
        _expected_flow(
            _key("192.0.2.21", 41001, server),
            1,
            40.0,
            1,
            segment_observations=100,
            unique_segments=95,
            retransmissions=5,
            retransmit_pct=5.0,
        ),
    ]
    return _scenario(
        "loss_1pct_and_5pct",
        "positive",
        "TCP retransmit_pct of exactly 1% (99 unique + 1 retransmit) and 5% (95 unique + 5 retransmits) over 100 observed segments; represented with compact series descriptors.",
        events,
        flows,
        config={"end_mono_ms": 700},
    )


def _out_of_order_not_loss():
    server = "203.0.113.30"
    flow = _flow("192.0.2.30", 42000, server)
    events = [
        _tcp("o1", 0, flow, "c2s", ["SYN"], seq=1),
        _tcp("o2", 20, flow, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp("o3", 100, flow, "c2s", ["PSH", "ACK"], seq=1000, ack=2, payload_len=100),
        _tcp("o4", 101, flow, "c2s", ["PSH", "ACK"], seq=1300, ack=2, payload_len=100),
        _tcp("o5", 102, flow, "c2s", ["PSH", "ACK"], seq=1200, ack=2, payload_len=100),
        _tcp("o6", 103, flow, "c2s", ["PSH", "ACK"], seq=1100, ack=2, payload_len=100),
        _tcp("o7", 104, flow, "c2s", ["PSH", "ACK"], seq=1400, ack=2, payload_len=100),
    ]
    flows = [
        _expected_flow(
            _key("192.0.2.30", 42000, server),
            1,
            20.0,
            1,
            segment_observations=5,
            unique_segments=5,
            retransmit_pct=0.0,
            out_of_order_segments=2,
        )
    ]
    return _scenario(
        "out_of_order_not_loss",
        "negative_control",
        "Two reordered unique segments are recorded as out-of-order, never as retransmission or packet loss.",
        events,
        flows,
        config={"end_mono_ms": 300},
        counterexample="A naive arrival-order loss estimator reports nonzero loss for these five unique segments.",
    )


def _syn_retry_and_duplicate_events():
    server = "203.0.113.40"
    flow = _flow("192.0.2.40", 43000, server)
    events = [
        _tcp("r1", 0, flow, "c2s", ["SYN"], seq=1),
        _tcp("r2", 30, flow, "c2s", ["SYN"], seq=1),
        _tcp("r3", 40, flow, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp("r1", 45, flow, "c2s", ["SYN"], seq=1),
        _tcp("r3", 46, flow, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp("r4", 50, flow, "c2s", ["PSH", "ACK"], seq=1000, ack=2, payload_len=100),
        _tcp("r5", 60, flow, "s2c", ["ACK"], seq=2, ack=1100, window=65535),
        _tcp("r4", 61, flow, "c2s", ["PSH", "ACK"], seq=1000, ack=2, payload_len=100),
    ]
    flows = [
        _expected_flow(
            _key("192.0.2.40", 43000, server),
            1,
            10.0,
            1,
            segment_observations=1,
            unique_segments=1,
            retransmit_pct=0.0,
            syn_retries=1,
        )
    ]
    return _scenario(
        "syn_retry_and_duplicate_events",
        "negative_control",
        "SYN retry keeps one flow, counts the retry, ignores duplicate event IDs, and excludes handshake latency from RTT samples; only the 10 ms data ACK contributes.",
        events,
        flows,
        counters={"duplicate_events": 3},
        config={"end_mono_ms": 200},
        counterexample="A retried SYN (10 ms after the retry SYN or 40 ms after the first SYN) is not a valid handshake RTT sample; counting it changes rtt_samples and skews rtt_ms.",
    )


def _nat_and_ipv6_canonicalization():
    server4 = "203.0.113.10"
    nat = {"client_ip": "198.51.100.1", "client_port": 50000}
    flow_nat_a = _flow("192.0.2.2", 40000, server4)
    flow_nat_b = _flow("192.0.2.3", 40000, server4)
    flow_v6 = _flow("2001:db8::2", 40000, "2001:db8::53", 443)
    flow_mapped = _flow("::ffff:192.0.2.2", 40001, "::ffff:203.0.113.10", 443)
    events = [
        _tcp("na1", 0, flow_nat_a, "c2s", ["SYN"], seq=1, nat=nat),
        _tcp("na2", 20, flow_nat_a, "s2c", ["SYN", "ACK"], seq=2, ack=2, nat=nat),
        _tcp("nb1", 30, flow_nat_b, "c2s", ["SYN"], seq=1, nat=nat),
        _tcp("nb2", 90, flow_nat_b, "s2c", ["SYN", "ACK"], seq=2, ack=2, nat=nat),
        _tcp("v1", 100, flow_v6, "c2s", ["SYN"], seq=1),
        _tcp("v2", 130, flow_v6, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp("m1", 200, flow_mapped, "c2s", ["SYN"], seq=1),
        _tcp("m2", 240, flow_mapped, "s2c", ["SYN", "ACK"], seq=2, ack=2),
    ]
    flows = [
        _expected_flow(_key("192.0.2.2", 40000, server4), 1, 20.0, 1),
        _expected_flow(_key("192.0.2.2", 40001, server4), 1, 40.0, 1),
        _expected_flow(_key("192.0.2.3", 40000, server4), 1, 60.0, 1),
        _expected_flow(_key("2001:db8::2", 40000, "2001:db8::53", 443, af=6), 1, 30.0, 1),
    ]
    return _scenario(
        "nat_and_ipv6_canonicalization",
        "identity",
        "Two internal clients sharing one NAT public tuple stay distinct; IPv6 stays IPv6; IPv4-mapped IPv6 folds to IPv4.",
        events,
        flows,
        config={"end_mono_ms": 500},
    )


def _tuple_reuse_after_rst():
    server = "203.0.113.50"
    flow = _flow("192.0.2.50", 45000, server)
    events = [
        _tcp("t1", 0, flow, "c2s", ["SYN"], seq=100),
        _tcp("t2", 10, flow, "s2c", ["SYN", "ACK"], seq=102, ack=101),
        _tcp("t3", 20, flow, "c2s", ["PSH", "ACK"], seq=1000, ack=102, payload_len=100),
        _tcp("t4", 30, flow, "s2c", ["RST"], seq=102),
        _tcp("t5", 100, flow, "c2s", ["SYN"], seq=200),
        _tcp("t6", 200, flow, "s2c", ["SYN", "ACK"], seq=202, ack=201),
        _tcp("t7", 210, flow, "c2s", ["PSH", "ACK"], seq=2000, ack=202, payload_len=100),
        _tcp("t8", 310, flow, "s2c", ["ACK"], seq=202, ack=2100, window=65535),
    ]
    flows = [
        _expected_flow(
            _key("192.0.2.50", 45000, server),
            1,
            10.0,
            1,
            segment_observations=1,
            unique_segments=1,
            retransmit_pct=0.0,
        ),
        _expected_flow(
            _key("192.0.2.50", 45000, server),
            2,
            100.0,
            2,
            segment_observations=1,
            unique_segments=1,
            retransmit_pct=0.0,
        ),
    ]
    return _scenario(
        "tuple_reuse_after_rst",
        "identity",
        "A reused 5-tuple after RST produces a new lifetime with separate RTT and segment accounting.",
        events,
        flows,
        counters={"closed_flows": 1},
        config={"end_mono_ms": 500},
    )


def _zero_window_stall():
    server = "203.0.113.60"
    flow = _flow("192.0.2.60", 46000, server)
    events = [
        _tcp("z1", 0, flow, "c2s", ["SYN"], seq=1),
        _tcp("z2", 50, flow, "s2c", ["SYN", "ACK"], seq=2, ack=2),
        _tcp("z3", 1000, flow, "s2c", ["ACK"], seq=2, ack=2, window=0),
        _tcp("z4", 1250, flow, "s2c", ["ACK"], seq=2, ack=2, window=65535),
    ]
    flows = [
        _expected_flow(
            _key("192.0.2.60", 46000, server),
            1,
            50.0,
            1,
            zero_window_events=1,
            zero_window_ms=250,
        )
    ]
    return _scenario(
        "zero_window_stall",
        "mixed",
        "A zero-window ACK opens a 250 ms stall without becoming an RTT sample or packet loss.",
        events,
        flows,
        config={"end_mono_ms": 1500},
        counterexample="Treating the zero-window ACK as an RTT sample or loss changes both quality metrics.",
    )


def _policy_block_excluded():
    server = "203.0.113.70"
    blocked = _flow("192.0.2.70", 47000, server)
    allowed = _flow("192.0.2.71", 47001, server)
    events = [
        _tcp("p1", 0, blocked, "c2s", ["SYN"], seq=1, policy_action="block"),
        _tcp("p4", 0, allowed, "c2s", ["SYN"], seq=1),
        _tcp("p2", 10, blocked, "s2c", ["SYN", "ACK"], seq=2, ack=2, policy_action="block"),
        _tcp("p3", 20, blocked, "c2s", ["PSH", "ACK"], seq=1000, ack=2, payload_len=100, policy_action="block"),
        _tcp("p5", 30, allowed, "s2c", ["SYN", "ACK"], seq=2, ack=2),
    ]
    flows = [_expected_flow(_key("192.0.2.71", 47001, server), 1, 30.0, 1)]
    return _scenario(
        "policy_block_excluded",
        "negative_control",
        "Policy-blocked observations are counted separately and never emit flow quality metrics.",
        events,
        flows,
        counters={"blocked_events": 3, "blocked_flows": 1},
        config={"end_mono_ms": 100},
        counterexample="An implementation that ingests blocked packets would emit a spurious flow for 192.0.2.70.",
    )


def _dnsmasq_forwarded_dns():
    events = [
        _dns("d1", 1000, "client", "query", "d1c", "api.example.invalid", txid=0x1001),
        _dns("d2", 1001, "forward", "query", "d1c", "api.example.invalid", txid=0x2001),
        _dns("d3", 1031, "forward", "response", "d1c", "api.example.invalid", txid=0x2001, rcode=0),
        _dns("d4", 1032, "client", "response", "d1c", "api.example.invalid", txid=0x1001, rcode=0),
        _dns("d3", 1035, "forward", "response", "d1c", "api.example.invalid", txid=0x2001, rcode=0),
        _dns("d6", 2000, "client", "query", "c2", "cache.example.invalid", txid=0x1002),
        _dns("d7", 2002, "client", "response", "c2", "cache.example.invalid", txid=0x1002, rcode=0),
        _dns("d8", 3000, "forward", "query", "c3", "lost.example.invalid", txid=0x2003),
        _dns("d9", 5001, "forward", "response", "c3", "lost.example.invalid", txid=0x2003, rcode=2),
    ]
    dns_samples = [_expected_dns("d1c", "api.example.invalid", 30.0, 32.0)]
    return _scenario(
        "dnsmasq_forwarded_dns",
        "positive",
        "Only dnsmasq-forwarded query/response pairs produce upstream DNS RTT; cached client-only and timed-out forwards do not.",
        events,
        [],
        expected_dns=dns_samples,
        counters={"duplicate_events": 1, "dns_client_only": 1, "dns_unanswered": 1},
        config={"end_mono_ms": 5100, "dns_timeout_ms": 2000},
        counterexample="Double-counting client and forward hops yields two samples or 32 ms instead of 30 ms upstream.",
    )


def _expiry_and_wall_clock_jump():
    server = "203.0.113.80"
    wall_flow = _flow("192.0.2.80", 48000, server)
    expiry_flow = _flow("192.0.2.81", 48001, server)
    idle_flow = _flow("192.0.2.82", 48002, server)
    events = [
        _tcp("w1", 0, wall_flow, "c2s", ["SYN"], seq=1, wall_ms=BASE_WALL_MS),
        _tcp("e1", 0, expiry_flow, "c2s", ["SYN"], seq=1, wall_ms=BASE_WALL_MS),
        _tcp("i1", 0, idle_flow, "c2s", ["SYN"], seq=1, wall_ms=BASE_WALL_MS),
        _tcp("e2", 10, expiry_flow, "s2c", ["SYN", "ACK"], seq=2, ack=2, wall_ms=BASE_WALL_MS),
        _tcp("i2", 20, idle_flow, "s2c", ["SYN", "ACK"], seq=2, ack=2, wall_ms=BASE_WALL_MS + 20),
        _tcp("w2", 50, wall_flow, "s2c", ["SYN", "ACK"], seq=2, ack=2, wall_ms=BASE_WALL_MS - 3_600_000),
        _tcp("w3", 100, wall_flow, "c2s", ["PSH", "ACK"], seq=1000, ack=2, payload_len=100, wall_ms=BASE_WALL_MS + 90_000_000),
        _tcp("w4", 150, wall_flow, "s2c", ["ACK"], seq=2, ack=1100, window=65535, wall_ms=BASE_WALL_MS - 10_000_000),
        _tcp("e3", 1500, expiry_flow, "s2c", ["ACK"], seq=2, ack=2, window=65535, wall_ms=BASE_WALL_MS - 1000),
        _tcp("e4", 1600, expiry_flow, "c2s", ["SYN"], seq=500, wall_ms=BASE_WALL_MS - 8_000_000),
        _tcp("e5", 1700, expiry_flow, "s2c", ["SYN", "ACK"], seq=502, ack=501, wall_ms=BASE_WALL_MS + 7_000_000),
        _tcp("w5", 1000, wall_flow, "s2c", ["ACK"], seq=2, ack=2, window=65535, wall_ms=BASE_WALL_MS + 500_000_000),
    ]
    flows = [
        _expected_flow(
            _key("192.0.2.80", 48000, server),
            1,
            50.0,
            2,
            segment_observations=1,
            unique_segments=1,
            retransmit_pct=0.0,
        ),
        _expected_flow(_key("192.0.2.81", 48001, server), 1, 10.0, 1),
        _expected_flow(_key("192.0.2.81", 48001, server), 2, 100.0, 1),
        _expected_flow(_key("192.0.2.82", 48002, server), 1, 20.0, 1),
    ]
    return _scenario(
        "expiry_and_wall_clock_jump",
        "mixed",
        "Flow expiry uses monotonic time across large wall-clock jumps; a late non-SYN event after expiry is ignored.",
        events,
        flows,
        counters={"late_events": 1, "expired_flows": 2},
        config={"flow_timeout_ms": 1000, "end_mono_ms": 1800},
        counterexample="Using wall time would prematurely expire the jumped flow or keep the silently expired flows alive.",
    )


def _active_icmp_10_50_100ms():
    targets = (
        ("203.0.113.91", 10.0),
        ("203.0.113.92", 50.0),
        ("203.0.113.93", 100.0),
    )
    events = []
    probes = []
    for index, (target, rtt_ms) in enumerate(targets):
        events.append(
            _probe_series(
                f"icmp-latency-{index}",
                index * 1000,
                "icmp",
                target,
                count=3,
                interval_ms=100,
                default={"status": "success", "rtt_ms": rtt_ms},
            )
        )
        probes.append(
            _expected_probe(
                "icmp",
                target,
                3,
                3,
                3,
                0,
                rtt_ms=rtt_ms,
                rtt_samples=3,
                timeout_pct=0.0,
                jitter_ms=0.0,
                jitter_samples=2,
            )
        )
    return _scenario(
        "active_icmp_10_50_100ms",
        "positive",
        "Independent active ICMP probes report exact 10, 50 and 100 ms mean RTT with zero jitter for constant replies.",
        events,
        [],
        expected_probes=probes,
        config={"end_mono_ms": 5000},
    )


def _active_icmp_timeout_1pct_and_5pct():
    events = [
        _probe_series(
            "icmp-1pct",
            0,
            "icmp",
            "203.0.113.94",
            count=100,
            interval_ms=100,
            default={"status": "success", "rtt_ms": 20.0},
            overrides=[{"seq": 50, "status": "timeout"}],
        ),
        _probe_series(
            "icmp-5pct",
            0,
            "icmp",
            "203.0.113.95",
            count=100,
            interval_ms=100,
            default={"status": "success", "rtt_ms": 40.0},
            overrides=[{"seq": seq, "status": "timeout"} for seq in (20, 40, 60, 80, 100)],
        ),
    ]
    probes = [
        _expected_probe(
            "icmp",
            "203.0.113.94",
            100,
            100,
            99,
            1,
            rtt_ms=20.0,
            rtt_samples=99,
            timeout_pct=1.0,
            jitter_ms=0.0,
            jitter_samples=97,
        ),
        _expected_probe(
            "icmp",
            "203.0.113.95",
            100,
            100,
            95,
            5,
            rtt_ms=40.0,
            rtt_samples=95,
            timeout_pct=5.0,
            jitter_ms=0.0,
            jitter_samples=90,
        ),
    ]
    return _scenario(
        "active_icmp_timeout_1pct_and_5pct",
        "positive",
        "Two active ICMP targets each make 100 valid sends with exactly 1% (1 timeout) and 5% (5 timeouts) timeout ratios.",
        events,
        [],
        expected_probes=probes,
        config={"end_mono_ms": 20000},
    )


def _active_icmp_errors_excluded_and_zero_denominator():
    events = [
        _probe_series(
            "icmp-errors-excluded",
            0,
            "icmp",
            "203.0.113.96",
            count=102,
            interval_ms=100,
            default={"status": "success", "rtt_ms": 15.0},
            overrides=[
                {"seq": 100, "status": "timeout"},
                {"seq": 101, "status": "local_error"},
                {"seq": 102, "status": "cancelled"},
            ],
        ),
        _probe_series(
            "icmp-zero-denominator",
            0,
            "icmp",
            "203.0.113.97",
            count=4,
            interval_ms=100,
            overrides=[
                {"seq": 1, "status": "local_error"},
                {"seq": 2, "status": "cancelled"},
                {"seq": 3, "status": "local_error"},
                {"seq": 4, "status": "cancelled"},
            ],
        ),
    ]
    probes = [
        _expected_probe(
            "icmp",
            "203.0.113.96",
            102,
            100,
            99,
            1,
            local_errors=1,
            cancelled=1,
            rtt_ms=15.0,
            rtt_samples=99,
            timeout_pct=1.0,
            jitter_ms=0.0,
            jitter_samples=98,
        ),
        _expected_probe(
            "icmp",
            "203.0.113.97",
            4,
            0,
            0,
            0,
            local_errors=2,
            cancelled=2,
            rtt_ms=None,
            rtt_samples=0,
            timeout_pct=None,
            jitter_ms=None,
            jitter_samples=0,
        ),
    ]
    return _scenario(
        "active_icmp_errors_excluded_and_zero_denominator",
        "negative_control",
        "local_error and cancelled attempts count as attempts but are excluded from valid sends; with zero valid sends timeout_pct, rtt_ms and jitter_ms are null.",
        events,
        [],
        expected_probes=probes,
        config={"end_mono_ms": 20000},
        counterexample="Counting local_error/cancelled in the denominator reports 1/102 (0.98%) instead of 1.0%; dividing by zero valid sends reports 0% instead of null.",
    )


def _active_icmp_jitter_gap():
    events = [
        _probe_series(
            "icmp-jitter-gap",
            0,
            "icmp",
            "203.0.113.98",
            count=6,
            interval_ms=1000,
            default={"status": "success", "rtt_ms": 10.0},
            overrides=[
                {"seq": 1, "status": "success", "rtt_ms": 10.0},
                {"seq": 2, "status": "success", "rtt_ms": 20.0},
                {"seq": 3, "status": "success", "rtt_ms": 16.0},
                {"seq": 4, "status": "timeout"},
                {"seq": 5, "status": "success", "rtt_ms": 30.0},
                {"seq": 6, "status": "success", "rtt_ms": 40.0},
            ],
        )
    ]
    probes = [
        _expected_probe(
            "icmp",
            "203.0.113.98",
            6,
            6,
            5,
            1,
            rtt_ms=23.2,
            rtt_samples=5,
            timeout_pct=16.667,
            jitter_ms=8.0,
            jitter_samples=3,
        )
    ]
    return _scenario(
        "active_icmp_jitter_gap",
        "negative_control",
        "Jitter averages absolute RTT differences only between consecutive successful adjacent sequence numbers; the timeout at seq 4 breaks the chain.",
        events,
        [],
        expected_probes=probes,
        config={"end_mono_ms": 10000},
        counterexample="Computing jitter across the lost seq 4 compares seq 3 (16 ms) with seq 5 (30 ms), reporting 9.5 ms over 4 pairs instead of 8.0 ms over 3.",
    )


def build_manifest():
    scenarios = [
        _rtt_10_50_100ms(),
        _loss_1pct_and_5pct(),
        _out_of_order_not_loss(),
        _syn_retry_and_duplicate_events(),
        _nat_and_ipv6_canonicalization(),
        _tuple_reuse_after_rst(),
        _zero_window_stall(),
        _policy_block_excluded(),
        _dnsmasq_forwarded_dns(),
        _expiry_and_wall_clock_jump(),
        _active_icmp_10_50_100ms(),
        _active_icmp_timeout_1pct_and_5pct(),
        _active_icmp_errors_excluded_and_zero_denominator(),
        _active_icmp_jitter_gap(),
    ]
    return {
        "schema": SCHEMA,
        "description": "Synthetic, deterministic network-quality golden fixtures with an independent oracle.",
        "deterministic": True,
        "clock": {
            "monotonic_unit": "ms",
            "monotonic_injected": True,
            "wall_clock_injected": True,
            "uses_real_time": False,
            "expiry_rule": "now - last_mono > flow_timeout_ms (strict)",
        },
        "tolerance": dict(TOLERANCE),
        "scenarios": scenarios,
    }


def dumps(manifest):
    return json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None, help="write JSON fixture to this path")
    parser.add_argument("--check", type=Path, default=None, help="verify existing fixture matches generated bytes")
    args = parser.parse_args(argv)
    text = dumps(build_manifest())
    if args.check is not None:
        expected = build_manifest()
        try:
            existing = json.loads(args.check.read_text())
        except (OSError, ValueError) as error:
            print(f"{args.check}: unreadable fixture: {error}", file=sys.stderr)
            return 1
        if existing != expected:
            print(f"{args.check}: generated fixture differs", file=sys.stderr)
            return 1
        print(f"{args.check}: OK")
        return 0
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text)
        print(f"wrote {args.output}")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
