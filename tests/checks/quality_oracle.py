#!/usr/bin/env python3
"""Independent oracle for synthetic NetQMon network-quality golden fixtures.

The oracle is intentionally standalone: it imports no production code and no
fixture generator code. It consumes raw synthetic observation events and derives
flow lifetimes, RTT samples, loss estimates, zero-window stalls, DNS samples and
lifecycle counters using only the injected monotonic clock.

Run ``python3 tests/checks/quality_oracle.py --verify`` to verify the checked-in
golden fixture, or ``--json`` to export computed results as JSON.
"""
import argparse
import ipaddress
import json
import sys
from pathlib import Path

DEFAULT_FIXTURE = Path(__file__).resolve().parent / "fixtures/quality/golden.json"
DEFAULT_TOLERANCE = {
    "rtt_ms": 0.001,
    "retransmit_pct": 0.001,
    "timeout_pct": 0.001,
    "jitter_ms": 0.001,
    "dns_rtt_ms": 0.001,
    "zero_window_ms": 0.0,
    "counts": "exact",
}
COUNTER_NAMES = (
    "duplicate_events",
    "late_events",
    "expired_flows",
    "closed_flows",
    "blocked_events",
    "blocked_flows",
    "dns_client_only",
    "dns_unanswered",
)


def canonical_ip(address):
    """Return ``(address_family, canonical_text)`` with mapped IPv6 folded."""
    parsed = ipaddress.ip_address(str(address))
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        return 4, str(parsed.ipv4_mapped)
    return parsed.version, parsed.compressed


def canonical_key(flow):
    client_af, client_ip = canonical_ip(flow["client_ip"])
    server_af, server_ip = canonical_ip(flow["server_ip"])
    if client_af != server_af:
        raise ValueError(f"mixed address families in flow tuple: {flow!r}")
    return {
        "protocol": str(flow.get("protocol", "tcp")).lower(),
        "af": client_af,
        "client_ip": client_ip,
        "client_port": int(flow["client_port"]),
        "server_ip": server_ip,
        "server_port": int(flow["server_port"]),
    }


def _key_tuple(key):
    return (
        key["protocol"],
        key["af"],
        key["client_ip"],
        key["client_port"],
        key["server_ip"],
        key["server_port"],
    )


def _flags(event):
    return {str(flag).upper() for flag in event.get("flags", ())}


def expand_events(events):
    """Expand compact synthetic series descriptors into raw observation events."""
    expanded = []
    for descriptor in events:
        kind = descriptor.get("type")
        if kind == "tcp_series":
            event_id = descriptor["id"]
            base_mono = int(descriptor["mono_ms"])
            interval = int(descriptor.get("interval_ms", 1))
            seq_start = int(descriptor["seq_start"])
            seq_step = int(descriptor.get("seq_step", 0))
            payload_len = int(descriptor.get("payload_len", 0))
            for index in range(int(descriptor["count"])):
                event = {
                    "id": f"{event_id}-{index:03d}",
                    "type": "tcp",
                    "mono_ms": base_mono + index * interval,
                    "flow": dict(descriptor["flow"]),
                    "direction": descriptor["direction"],
                    "flags": list(descriptor["flags"]),
                    "seq": seq_start + index * seq_step,
                    "payload_len": payload_len,
                }
                for optional in ("ack", "window", "policy_action"):
                    if optional in descriptor:
                        event[optional] = descriptor[optional]
                if "nat" in descriptor:
                    event["nat"] = dict(descriptor["nat"])
                expanded.append(event)
        elif kind == "active_probe_series":
            event_id = descriptor["id"]
            base_mono = int(descriptor["mono_ms"])
            interval = int(descriptor.get("interval_ms", 1000))
            protocol = str(descriptor.get("protocol", "icmp")).lower()
            target = str(descriptor["target"])
            default = dict(descriptor.get("default", {"status": "success", "rtt_ms": 10.0}))
            overrides = {
                int(override["seq"]): override
                for override in descriptor.get("overrides", ())
            }
            for index in range(int(descriptor["count"])):
                seq = index + 1
                outcome = dict(default)
                outcome.update(overrides.get(seq, {}))
                status = str(outcome["status"]).lower()
                event = {
                    "id": f"{event_id}-{seq:03d}",
                    "type": "active_probe",
                    "mono_ms": base_mono + index * interval,
                    "protocol": protocol,
                    "target": target,
                    "seq": seq,
                    "status": status,
                }
                if status == "success":
                    if "rtt_ms" not in outcome:
                        raise ValueError(f"successful probe missing rtt_ms: {descriptor!r}")
                    event["rtt_ms"] = float(outcome["rtt_ms"])
                expanded.append(event)
        else:
            expanded.append(descriptor)
    return sorted(expanded, key=lambda event: int(event["mono_ms"]))


class FlowLifetime:
    def __init__(self, key, epoch, started_mono):
        self.key = key
        self.epoch = epoch
        self.started_mono = started_mono
        self.last_mono = started_mono
        self.syn_seen = False
        self.syn_seq = None
        self.syn_mono = None
        self.handshake_done = False
        self.syn_retries = 0
        self.rtt_samples_ms = []
        self.pending_data = []
        self.seen_segments = set()
        self.max_seq_by_direction = {}
        self.segment_observations = 0
        self.unique_segments = 0
        self.retransmissions = 0
        self.out_of_order_segments = 0
        self.zero_window_events = 0
        self.zero_window_start = None
        self.zero_window_ms = 0
        self.closed = False
        self.expired = False

    def close_zero_window(self, at_mono):
        if self.zero_window_start is not None:
            self.zero_window_ms += max(0, at_mono - self.zero_window_start)
            self.zero_window_start = None

    def result(self):
        rtt = None
        if self.rtt_samples_ms:
            rtt = round(sum(self.rtt_samples_ms) / len(self.rtt_samples_ms), 3)
        retransmit_pct = None
        if self.segment_observations:
            retransmit_pct = round(self.retransmissions * 100.0 / self.segment_observations, 3)
        return {
            "key": dict(self.key),
            "epoch": self.epoch,
            "rtt_ms": rtt,
            "rtt_samples": len(self.rtt_samples_ms),
            "segment_observations": self.segment_observations,
            "unique_segments": self.unique_segments,
            "retransmissions": self.retransmissions,
            "retransmit_pct": retransmit_pct,
            "out_of_order_segments": self.out_of_order_segments,
            "syn_retries": self.syn_retries,
            "zero_window_events": self.zero_window_events,
            "zero_window_ms": self.zero_window_ms,
        }


def compute_scenario(scenario):
    """Derive all observable quality outputs for one scenario from its events."""
    config = scenario.get("config", {})
    flow_timeout_ms = int(config.get("flow_timeout_ms", 5000))
    dns_timeout_ms = int(config.get("dns_timeout_ms", 2000))
    end_mono_ms = config.get("end_mono_ms")

    seen_event_ids = set()
    counters = {name: 0 for name in COUNTER_NAMES}
    blocked_keys = set()
    flows = {}
    dns_transactions = {}
    probe_records = {}

    def start_lifetime(key_tuple, key, now):
        record = flows.setdefault(key_tuple, {"lifetimes": [], "active": None})
        lifetime = FlowLifetime(key, len(record["lifetimes"]) + 1, now)
        record["lifetimes"].append(lifetime)
        record["active"] = lifetime
        return lifetime

    def expire_active(record, at_mono):
        lifetime = record.get("active")
        if lifetime is None:
            return
        lifetime.expired = True
        lifetime.last_mono = max(lifetime.last_mono, at_mono)
        lifetime.close_zero_window(at_mono)
        record["active"] = None
        counters["expired_flows"] += 1

    for event in expand_events(scenario["events"]):
        event_id = event.get("id")
        if event_id is None:
            raise ValueError(f"event missing id: {event!r}")
        if event_id in seen_event_ids:
            counters["duplicate_events"] += 1
            continue
        seen_event_ids.add(event_id)

        event_type = event.get("type")
        now = int(event["mono_ms"])

        if event.get("policy_action", "allow") == "block":
            if event_type == "tcp":
                blocked_keys.add(_key_tuple(canonical_key(event["flow"])))
            counters["blocked_events"] += 1
            continue

        if event_type == "dns":
            hop = event.get("hop")
            phase = event.get("phase")
            correlation_id = event.get("correlation_id")
            if not correlation_id or hop not in ("client", "forward") or phase not in ("query", "response"):
                raise ValueError(f"invalid dns event: {event!r}")
            tx = dns_transactions.setdefault(
                correlation_id,
                {
                    "qname": event.get("qname"),
                    "client_query": None,
                    "client_response": None,
                    "forward_query": None,
                    "forward_response": None,
                    "unanswered_counted": False,
                },
            )
            if event.get("qname") is not None:
                tx["qname"] = event.get("qname")
            if phase == "query":
                if tx[f"{hop}_query"] is None:
                    tx[f"{hop}_query"] = now
            else:
                query_mono = tx[f"{hop}_query"]
                if query_mono is not None and tx[f"{hop}_response"] is None:
                    if now - query_mono <= dns_timeout_ms:
                        tx[f"{hop}_response"] = now
                    elif hop == "forward" and not tx["unanswered_counted"]:
                        tx["unanswered_counted"] = True
                        counters["dns_unanswered"] += 1
            continue

        if event_type == "active_probe":
            protocol = str(event.get("protocol", "")).lower()
            target = str(event.get("target", ""))
            seq = int(event["seq"])
            status = str(event.get("status", "")).lower()
            if not protocol or not target or status not in ("success", "timeout", "local_error", "cancelled"):
                raise ValueError(f"invalid active probe event: {event!r}")
            rtt = None
            if status == "success":
                if event.get("rtt_ms") is None:
                    raise ValueError(f"successful active probe missing rtt_ms: {event!r}")
                rtt = float(event["rtt_ms"])
            probe_records.setdefault((protocol, target), []).append(
                {"seq": seq, "status": status, "rtt_ms": rtt}
            )
            continue

        if event_type != "tcp":
            raise ValueError(f"unsupported event type: {event_type!r}")

        key = canonical_key(event["flow"])
        key_tuple = _key_tuple(key)
        record = flows.get(key_tuple)
        active = record["active"] if record is not None else None
        if active is not None and now - active.last_mono > flow_timeout_ms:
            expire_active(record, active.last_mono + flow_timeout_ms)
            active = None

        flags = _flags(event)
        pure_syn = "SYN" in flags and "ACK" not in flags and "RST" not in flags

        if active is None:
            if not pure_syn:
                counters["late_events"] += 1
                continue
            active = start_lifetime(key_tuple, key, now)
            if record is None:
                record = flows[key_tuple]
        elif pure_syn and active.handshake_done:
            active.last_mono = now
            continue

        active.last_mono = now

        if pure_syn:
            if active.syn_seen:
                active.syn_retries += 1
            active.syn_seen = True
            active.syn_seq = int(event.get("seq", 0))
            active.syn_mono = now
            continue

        if "RST" in flags:
            active.close_zero_window(now)
            active.closed = True
            record["active"] = None
            counters["closed_flows"] += 1
            continue

        if "SYN" in flags and "ACK" in flags:
            if (
                not active.handshake_done
                and active.syn_seen
                and event.get("ack") is not None
                and int(event["ack"]) == int(active.syn_seq) + 1
            ):
                if active.syn_retries == 0:
                    active.rtt_samples_ms.append(now - active.syn_mono)
                active.handshake_done = True
            continue

        direction = event.get("direction")
        if direction not in ("c2s", "s2c"):
            raise ValueError(f"invalid tcp direction: {event!r}")
        payload_len = int(event.get("payload_len", 0))
        seq = int(event.get("seq", 0))

        if payload_len > 0:
            active.segment_observations += 1
            segment_key = (direction, seq, payload_len)
            if segment_key in active.seen_segments:
                active.retransmissions += 1
            else:
                active.seen_segments.add(segment_key)
                active.unique_segments += 1
                highest = active.max_seq_by_direction.get(direction)
                if highest is not None and seq < highest:
                    active.out_of_order_segments += 1
                active.max_seq_by_direction[direction] = max(highest if highest is not None else seq, seq)
                if direction == "c2s":
                    active.pending_data.append({"seq": seq, "len": payload_len, "mono": now})

        if direction == "s2c" and "ACK" in flags:
            window = event.get("window")
            if window is not None and int(window) == 0:
                active.zero_window_events += 1
                if active.zero_window_start is None:
                    active.zero_window_start = now
                continue
            if window is not None and int(window) > 0 and active.zero_window_start is not None:
                active.close_zero_window(now)
            ack_value = event.get("ack")
            if ack_value is not None:
                ack_value = int(ack_value)
                acknowledged = [p for p in active.pending_data if p["seq"] + p["len"] <= ack_value]
                if acknowledged:
                    sampled = max(acknowledged, key=lambda p: p["seq"])
                    active.rtt_samples_ms.append(now - sampled["mono"])
                    active.pending_data = [p for p in active.pending_data if p["seq"] + p["len"] > ack_value]

    if end_mono_ms is not None:
        end_mono_ms = int(end_mono_ms)
        for record in flows.values():
            active = record.get("active")
            if active is not None and end_mono_ms - active.last_mono > flow_timeout_ms:
                expire_active(record, active.last_mono + flow_timeout_ms)
            elif active is not None:
                active.close_zero_window(end_mono_ms)

    dns_samples = []
    for correlation_id, tx in sorted(dns_transactions.items()):
        if tx["forward_query"] is not None and tx["forward_response"] is not None:
            if tx["forward_response"] - tx["forward_query"] <= dns_timeout_ms:
                client_rtt = None
                if (
                    tx["client_query"] is not None
                    and tx["client_response"] is not None
                    and tx["client_response"] - tx["client_query"] <= dns_timeout_ms
                ):
                    client_rtt = float(tx["client_response"] - tx["client_query"])
                dns_samples.append(
                    {
                        "correlation_id": correlation_id,
                        "qname": tx["qname"],
                        "rtt_ms": float(tx["forward_response"] - tx["forward_query"]),
                        "client_rtt_ms": client_rtt,
                    }
                )
        if tx["client_query"] is not None and tx["forward_query"] is None:
            counters["dns_client_only"] += 1
        if (
            tx["forward_query"] is not None
            and tx["forward_response"] is None
            and not tx["unanswered_counted"]
            and end_mono_ms is not None
            and end_mono_ms - tx["forward_query"] > dns_timeout_ms
        ):
            counters["dns_unanswered"] += 1

    flow_results = []
    for key_tuple in sorted(flows):
        for lifetime in flows[key_tuple]["lifetimes"]:
            flow_results.append(lifetime.result())

    probe_results = []
    for (protocol, target) in sorted(probe_records):
        records = probe_records[(protocol, target)]
        successes = [record for record in records if record["status"] == "success"]
        timeouts = sum(1 for record in records if record["status"] == "timeout")
        local_errors = sum(1 for record in records if record["status"] == "local_error")
        cancelled = sum(1 for record in records if record["status"] == "cancelled")
        valid_sends = len(successes) + timeouts
        timeout_pct = None
        if valid_sends:
            timeout_pct = round(timeouts * 100.0 / valid_sends, 3)
        rtt_ms = None
        if successes:
            rtt_ms = round(sum(record["rtt_ms"] for record in successes) / len(successes), 3)
        jitter_samples = []
        ordered = sorted(successes, key=lambda record: record["seq"])
        for previous, current in zip(ordered, ordered[1:]):
            if current["seq"] == previous["seq"] + 1:
                jitter_samples.append(abs(current["rtt_ms"] - previous["rtt_ms"]))
        jitter_ms = None
        if jitter_samples:
            jitter_ms = round(sum(jitter_samples) / len(jitter_samples), 3)
        probe_results.append(
            {
                "protocol": protocol,
                "target": target,
                "attempts": len(records),
                "valid_sends": valid_sends,
                "successes": len(successes),
                "timeouts": timeouts,
                "local_errors": local_errors,
                "cancelled": cancelled,
                "rtt_ms": rtt_ms,
                "rtt_samples": len(successes),
                "timeout_pct": timeout_pct,
                "jitter_ms": jitter_ms,
                "jitter_samples": len(jitter_samples),
            }
        )

    counters["blocked_flows"] = len(blocked_keys)
    return {
        "flows": flow_results,
        "dns_samples": dns_samples,
        "probes": probe_results,
        "counters": counters,
    }


def compare_number(actual, expected, tolerance, label, errors):
    if expected is None or actual is None:
        if actual != expected:
            errors.append(f"{label}: expected {expected!r}, got {actual!r}")
        return
    if isinstance(expected, int) and not isinstance(expected, bool) and tolerance == 0:
        if actual != expected:
            errors.append(f"{label}: expected {expected!r}, got {actual!r}")
        return
    if isinstance(expected, int) and isinstance(actual, int) and tolerance == 0:
        if actual != expected:
            errors.append(f"{label}: expected {expected!r}, got {actual!r}")
        return
    if not isinstance(actual, (int, float)) or isinstance(actual, bool):
        errors.append(f"{label}: expected numeric, got {actual!r}")
        return
    if abs(float(actual) - float(expected)) > tolerance:
        errors.append(
            f"{label}: expected {expected!r} +/- {tolerance}, got {actual!r}"
        )


def compare_scenario(actual, expected, tolerance=None):
    """Compare oracle output to expected values, honoring explicit tolerances."""
    tolerance = dict(DEFAULT_TOLERANCE, **(tolerance or {}))
    errors = []

    actual_flows = {(json.dumps(f["key"], sort_keys=True), f["epoch"]): f for f in actual["flows"]}
    expected_flows = {(json.dumps(f["key"], sort_keys=True), f["epoch"]): f for f in expected["flows"]}
    if set(actual_flows) != set(expected_flows):
        missing = sorted(set(expected_flows) - set(actual_flows))
        extra = sorted(set(actual_flows) - set(expected_flows))
        if missing:
            errors.append(f"flows missing: {missing}")
        if extra:
            errors.append(f"flows unexpected: {extra}")
    for flow_key in sorted(set(actual_flows) & set(expected_flows)):
        actual_flow = actual_flows[flow_key]
        expected_flow = expected_flows[flow_key]
        if set(actual_flow) != set(expected_flow):
            errors.append(
                f"flow {flow_key}: field set expected {sorted(expected_flow)}, got {sorted(actual_flow)}"
            )
        for field in sorted(set(actual_flow) & set(expected_flow)):
            if field == "key":
                if actual_flow[field] != expected_flow[field]:
                    errors.append(f"flow {flow_key}.key: expected {expected_flow[field]!r}, got {actual_flow[field]!r}")
            elif field in ("rtt_ms",):
                compare_number(actual_flow[field], expected_flow[field], tolerance["rtt_ms"], f"flow {flow_key}.{field}", errors)
            elif field in ("retransmit_pct",):
                compare_number(actual_flow[field], expected_flow[field], tolerance["retransmit_pct"], f"flow {flow_key}.{field}", errors)
            elif field in ("zero_window_ms",):
                compare_number(actual_flow[field], expected_flow[field], tolerance["zero_window_ms"], f"flow {flow_key}.{field}", errors)
            elif actual_flow[field] != expected_flow[field]:
                errors.append(
                    f"flow {flow_key}.{field}: expected {expected_flow[field]!r}, got {actual_flow[field]!r}"
                )

    actual_dns = {sample["correlation_id"]: sample for sample in actual["dns_samples"]}
    expected_dns = {sample["correlation_id"]: sample for sample in expected["dns_samples"]}
    if set(actual_dns) != set(expected_dns):
        missing = sorted(set(expected_dns) - set(actual_dns))
        extra = sorted(set(actual_dns) - set(expected_dns))
        if missing:
            errors.append(f"dns missing: {missing}")
        if extra:
            errors.append(f"dns unexpected: {extra}")
    for cid in sorted(set(actual_dns) & set(expected_dns)):
        a = actual_dns[cid]
        e = expected_dns[cid]
        if set(a) != set(e):
            errors.append(f"dns {cid}: field set expected {sorted(e)}, got {sorted(a)}")
        for field in sorted(set(a) & set(e)):
            if field in ("rtt_ms", "client_rtt_ms"):
                compare_number(a[field], e[field], tolerance["dns_rtt_ms"], f"dns {cid}.{field}", errors)
            elif a[field] != e[field]:
                errors.append(f"dns {cid}.{field}: expected {e[field]!r}, got {a[field]!r}")

    actual_probes = {(sample["protocol"], sample["target"]): sample for sample in actual.get("probes", [])}
    expected_probes = {(sample["protocol"], sample["target"]): sample for sample in expected.get("probes", [])}
    if set(actual_probes) != set(expected_probes):
        missing = sorted(set(expected_probes) - set(actual_probes))
        extra = sorted(set(actual_probes) - set(expected_probes))
        if missing:
            errors.append(f"probes missing: {missing}")
        if extra:
            errors.append(f"probes unexpected: {extra}")
    for probe_key in sorted(set(actual_probes) & set(expected_probes)):
        a = actual_probes[probe_key]
        e = expected_probes[probe_key]
        if set(a) != set(e):
            errors.append(f"probe {probe_key}: field set expected {sorted(e)}, got {sorted(a)}")
        for field in sorted(set(a) & set(e)):
            if field in ("protocol", "target"):
                if a[field] != e[field]:
                    errors.append(f"probe {probe_key}.{field}: expected {e[field]!r}, got {a[field]!r}")
            elif field == "rtt_ms":
                compare_number(a[field], e[field], tolerance["rtt_ms"], f"probe {probe_key}.{field}", errors)
            elif field == "timeout_pct":
                compare_number(a[field], e[field], tolerance["timeout_pct"], f"probe {probe_key}.{field}", errors)
            elif field == "jitter_ms":
                compare_number(a[field], e[field], tolerance["jitter_ms"], f"probe {probe_key}.{field}", errors)
            elif a[field] != e[field]:
                errors.append(f"probe {probe_key}.{field}: expected {e[field]!r}, got {a[field]!r}")

    if set(actual["counters"]) != set(expected["counters"]):
        errors.append(
            f"counter field set expected {sorted(expected['counters'])}, got {sorted(actual['counters'])}"
        )
    for name in sorted(set(actual["counters"]) & set(expected["counters"])):
        if actual["counters"][name] != expected["counters"][name]:
            errors.append(
                f"counter {name}: expected {expected['counters'][name]!r}, got {actual['counters'][name]!r}"
            )
    return errors


def verify_manifest(manifest):
    tolerance = manifest.get("tolerance")
    errors = []
    results = {}
    for scenario in manifest["scenarios"]:
        actual = compute_scenario(scenario)
        results[scenario["name"]] = actual
        scenario_errors = compare_scenario(actual, scenario["expected"], scenario.get("tolerance", tolerance))
        errors.extend(f"{scenario['name']}: {error}" for error in scenario_errors)
    return results, errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", nargs="?", type=Path, default=DEFAULT_FIXTURE)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="verify expected values, exit nonzero on mismatch")
    mode.add_argument("--json", action="store_true", help="export computed results as JSON")
    args = parser.parse_args(argv)
    manifest = json.loads(args.fixture.read_text())
    if args.verify:
        results, errors = verify_manifest(manifest)
        payload = {
            "status": "PASS" if not errors else "FAIL",
            "scenarios": len(results),
            "errors": errors,
        }
        print(json.dumps(payload, sort_keys=True, ensure_ascii=False))
        return 0 if not errors else 1
    results = {
        scenario["name"]: compute_scenario(scenario)
        for scenario in manifest["scenarios"]
    }
    print(json.dumps(results, sort_keys=True, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
