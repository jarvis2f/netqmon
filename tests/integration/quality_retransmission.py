#!/usr/bin/env python3
"""Real veth/tc-netem TCP retransmission estimator integration test.

Run as root inside a disposable Linux network and mount namespace, for example:

    sudo unshare --net --mount --mount-proc sh -ec '
      exec python3 tests/integration/quality_retransmission.py \
        --test-binary /path/to/netqmon_agent-<hash>
    '

Build the Agent test executable first, for example:

    cargo test --locked -p netqmon-agent --no-run --message-format=json | \
      jq -r 'select(.profile.test == true) | .executable // empty' | head -1

The script refuses the host network or mount namespace, a non-empty network
namespace or a namespace with pre-existing main routes. It creates temporary
veth pairs and client/server network namespaces, applies tc netem delay,
reordering, duplication and loss, and captures only this test's synthetic TCP
traffic at the observation point before the loss qdisc. It parses its own
capture files with the Python standard library, computes an independent
per-byte sequence-space duplicate ratio, passes the captured packet metadata to
the real Rust `Ranges::observe` via the ignored Agent test entry, compares
totals, coverage and each observed segment's `Option<overlap_bytes>` while
summing overcounts and undercounts separately, and removes all temporary
interfaces, namespaces and files. Packet payload bytes and raw sequence numbers
are never written to the evaluation output or result JSON, and no user traffic
or external network is used.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path


CLIENT_IP = "192.0.2.2"
CLIENT_PREFIX = "24"
GATEWAY_LAN_IP = "192.0.2.1"
GATEWAY_LAN_PREFIX = "24"
GATEWAY_WAN_IP = "198.51.100.1"
GATEWAY_WAN_PREFIX = "24"
SERVER_IP = "198.51.100.2"
SERVER_PREFIX = "24"
CLIENT_IF = "nqr-cli"
LAN_IF = "nqr-lan"
WAN_IF = "nqr-wan"
SERVER_IF = "nqr-srv"
CLIENT_MAC = "02:51:00:00:01:02"
ROUTER_LAN_MAC = "02:51:00:00:01:01"
ROUTER_WAN_MAC = "02:51:00:00:02:01"
SERVER_MAC = "02:51:00:00:02:02"
TCP_PORT = 18555
HOOK_INGRESS = 1
DEFAULT_DELAY_MS = 5
SEGMENT_BYTES = 1400
SEGMENTS_PER_BURST = 4
ROUNDS = 47
BURST_BYTES = SEGMENT_BYTES * SEGMENTS_PER_BURST
SEGMENT_GAP_SECONDS = 0.0005
METADATA_ENV = "NETQMON_QUALITY_RETRANSMISSION_METADATA"
OUTPUT_ENV = "NETQMON_QUALITY_RETRANSMISSION_OUTPUT"
RUST_TEST_NAME = (
    "quality_passive::tests::retransmission_integration::"
    "captured_metadata_is_evaluated_with_ranges"
)
COVERAGE_MIN_PCT = 95.0


class StageError(RuntimeError):
    """Failure with a clear integration-test stage."""


def tool_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_cmd(
    args: list[str],
    *,
    timeout: float = 20.0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=tool_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise StageError(f"command timed out: {args[0]}") from exc
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-800:]
        raise StageError(
            f"command failed ({proc.returncode}): {args[0]}: {detail}"
        )
    return proc


def parse_link_names(output: str) -> set[str]:
    names: set[str] = set()
    for line in output.splitlines():
        match = re.match(r"^\d+:\s+([^:@\s]+)", line.strip())
        if match:
            names.add(match.group(1))
    return names


def read_text_tail(path: Path, limit: int = 1200) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return "(log unavailable)"
    text = data[-limit:].decode("utf-8", "replace").strip()
    return text or "(log empty)"


def stop_process(
    proc: subprocess.Popen[bytes] | None,
    *,
    timeout: float = 5.0,
    sig: int = signal.SIGTERM,
) -> int | None:
    if proc is None:
        return None
    if proc.poll() is None:
        try:
            proc.send_signal(sig)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                pass
    return proc.poll()


def _synthetic_segment(seed: int) -> bytes:
    return bytes((seed + index) & 0xFF for index in range(SEGMENT_BYTES))


UPLOAD_SEGMENT = _synthetic_segment(17)
DOWNLOAD_SEGMENT = _synthetic_segment(91)


def _write_ready(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "w", encoding="ascii") as handle:
        handle.write("ready\n")
        handle.flush()
    os.replace(temporary, path)


def _recv_exact(sock: socket.socket, count: int) -> None:
    remaining = count
    while remaining > 0:
        data = sock.recv(min(65536, remaining))
        if not data:
            raise RuntimeError("peer closed connection before expected payload")
        remaining -= len(data)


def _send_burst(sock: socket.socket, segment: bytes) -> None:
    for _ in range(SEGMENTS_PER_BURST):
        sock.sendall(segment)
        if SEGMENT_GAP_SECONDS > 0:
            time.sleep(SEGMENT_GAP_SECONDS)


def internal_server(ready_path: Path) -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    connection: socket.socket | None = None
    try:
        listener.bind((SERVER_IP, TCP_PORT))
        listener.listen(1)
        listener.settimeout(45.0)
        _write_ready(ready_path)
        connection, _peer = listener.accept()
        connection.settimeout(45.0)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for _ in range(ROUNDS):
            _recv_exact(connection, BURST_BYTES)
            _send_burst(connection, DOWNLOAD_SEGMENT)
        return 0
    except Exception as exc:
        print(f"helper server error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass
        try:
            listener.close()
        except OSError:
            pass


def internal_client() -> int:
    connection: socket.socket | None = None
    try:
        connection = socket.create_connection((SERVER_IP, TCP_PORT), timeout=45.0)
        connection.settimeout(45.0)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for _ in range(ROUNDS):
            _send_burst(connection, UPLOAD_SEGMENT)
            _recv_exact(connection, BURST_BYTES)
        return 0
    except Exception as exc:
        print(f"helper client error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass


@dataclass(frozen=True)
class Observation:
    time_ns: int
    seq: int
    bytes: int
    flags: int


@dataclass
class DirectionCapture:
    observations: list[Observation]
    syn_seq: int | None = None
    syn_seen: bool = False
    sack_permitted: bool | None = None
    source_port: int | None = None
    destination_port: int | None = None


def _parse_tcp_options(options: bytes) -> bool:
    sack_permitted = False
    offset = 0
    while offset < len(options):
        kind = options[offset]
        if kind == 0:
            break
        if kind == 1:
            offset += 1
            continue
        if offset + 1 >= len(options):
            break
        length = options[offset + 1]
        if length < 2 or offset + length > len(options):
            break
        if kind == 4 and length == 2:
            sack_permitted = True
        offset += length
    return sack_permitted


def parse_direction_pcap(
    path: Path,
    *,
    direction: str,
    source_ip: str,
    destination_ip: str,
    server_port: int,
    client_port: int | None = None,
) -> DirectionCapture:
    data = path.read_bytes()
    if len(data) < 24:
        raise StageError(f"{direction} pcap is shorter than the global header")
    magic = data[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", False),
        b"\xa1\xb2\xc3\xd4": (">", False),
        b"\x4d\x3c\xb2\xa1": ("<", True),
        b"\xa1\xb2\x3c\x4d": (">", True),
    }
    if magic not in formats:
        raise StageError(f"{direction} pcap has an unsupported magic")
    endian, nanoseconds = formats[magic]
    _major, _minor, _zone, _sigfigs, _snaplen, network = struct.unpack_from(
        endian + "HHiIII", data, 4
    )
    if network != 1:
        raise StageError(f"{direction} pcap linktype {network} is not Ethernet")
    capture = DirectionCapture(observations=[])
    offset = 24
    packet_index = 0
    while offset + 16 <= len(data):
        ts_sec, ts_frac, included, _original = struct.unpack_from(
            endian + "IIII", data, offset
        )
        offset += 16
        packet_index += 1
        if included > len(data) - offset:
            raise StageError(
                f"{direction} pcap packet {packet_index} is truncated"
            )
        if included > 4 * 1024 * 1024:
            raise StageError(
                f"{direction} pcap packet {packet_index} has invalid length"
            )
        if not nanoseconds and ts_frac >= 1_000_000:
            raise StageError(
                f"{direction} pcap packet {packet_index} has invalid timestamp"
            )
        if nanoseconds and ts_frac >= 1_000_000_000:
            raise StageError(
                f"{direction} pcap packet {packet_index} has invalid timestamp"
            )
        frame = data[offset : offset + included]
        offset += included
        time_ns = ts_sec * 1_000_000_000 + (ts_frac if nanoseconds else ts_frac * 1000)

        if len(frame) < 14:
            raise StageError(
                f"{direction} pcap packet {packet_index} has a short Ethernet header"
            )
        ethertype = int.from_bytes(frame[12:14], "big")
        network_offset = 14
        if ethertype in (0x8100, 0x88A8):
            if len(frame) < 18:
                raise StageError(
                    f"{direction} pcap packet {packet_index} has a short VLAN header"
                )
            ethertype = int.from_bytes(frame[16:18], "big")
            network_offset = 18
        if ethertype != 0x0800:
            continue
        if len(frame) < network_offset + 20:
            raise StageError(
                f"{direction} pcap packet {packet_index} has a short IPv4 header"
            )
        version_ihl = frame[network_offset]
        if version_ihl >> 4 != 4:
            continue
        ihl = (version_ihl & 0x0F) * 4
        if ihl < 20:
            raise StageError(
                f"{direction} pcap packet {packet_index} has an invalid IPv4 header"
            )
        total_length = int.from_bytes(
            frame[network_offset + 2 : network_offset + 4], "big"
        )
        protocol = frame[network_offset + 9]
        fragment = int.from_bytes(
            frame[network_offset + 6 : network_offset + 8], "big"
        ) & 0x1FFF
        source = socket.inet_ntoa(
            frame[network_offset + 12 : network_offset + 16]
        )
        destination = socket.inet_ntoa(
            frame[network_offset + 16 : network_offset + 20]
        )
        if protocol != 6 or source != source_ip or destination != destination_ip:
            continue
        if fragment != 0:
            raise StageError(
                f"{direction} pcap packet {packet_index} is a fragmented TCP packet"
            )
        tcp_offset = network_offset + ihl
        if len(frame) < tcp_offset + 20:
            raise StageError(
                f"{direction} pcap packet {packet_index} has a short TCP header"
            )
        data_offset = (frame[tcp_offset + 12] >> 4) * 4
        if data_offset < 20 or len(frame) < tcp_offset + data_offset:
            raise StageError(
                f"{direction} pcap packet {packet_index} has an invalid TCP header"
            )
        if total_length == 0:
            ip_length = len(frame) - network_offset
        else:
            ip_length = total_length
        payload_length = ip_length - ihl - data_offset
        if payload_length < 0:
            raise StageError(
                f"{direction} pcap packet {packet_index} has a negative payload length"
            )
        source_port = int.from_bytes(frame[tcp_offset : tcp_offset + 2], "big")
        destination_port = int.from_bytes(
            frame[tcp_offset + 2 : tcp_offset + 4], "big"
        )
        if direction == "upload":
            if destination_port != server_port:
                continue
        else:
            if source_port != server_port:
                continue
            if client_port is not None and destination_port != client_port:
                continue
        if capture.source_port is None:
            capture.source_port = source_port
            capture.destination_port = destination_port
        elif (
            capture.source_port != source_port
            or capture.destination_port != destination_port
        ):
            raise StageError(f"{direction} pcap contains multiple TCP connections")

        sequence = int.from_bytes(frame[tcp_offset + 4 : tcp_offset + 8], "big")
        flags = frame[tcp_offset + 13]
        if flags & 0x02:
            capture.syn_seen = True
            if capture.syn_seq is None:
                capture.syn_seq = sequence
            options = frame[
                tcp_offset + 20 : tcp_offset + data_offset
            ]
            sack_option = _parse_tcp_options(options)
            if capture.sack_permitted is None:
                capture.sack_permitted = sack_option
            else:
                capture.sack_permitted = (
                    capture.sack_permitted or sack_option
                )
            continue
        if payload_length == 0:
            continue
        capture.observations.append(
            Observation(
                time_ns=time_ns,
                seq=sequence,
                bytes=payload_length,
                flags=flags,
            )
        )
    if offset != len(data):
        raise StageError(f"{direction} pcap has trailing bytes")
    if not capture.observations:
        raise StageError(f"{direction} pcap has no TCP payload observations")
    return capture


def _signed_delta(sequence: int, origin: int) -> int:
    delta = (sequence - origin) & 0xFFFFFFFF
    if delta & 0x80000000:
        return delta - 0x1_0000_0000
    return delta


class PayloadBitmap:
    """Independent per-byte sequence-space bitmap (4096-byte pages)."""

    PAGE_BITS = 4096

    def __init__(self) -> None:
        self.pages: dict[int, int] = {}

    def consume(self, offset: int, length: int) -> tuple[int, int]:
        duplicate = 0
        position = offset
        end = offset + length
        while position < end:
            page = position // self.PAGE_BITS
            within = position - page * self.PAGE_BITS
            take = min(end - position, self.PAGE_BITS - within)
            mask = ((1 << take) - 1) << within
            previous = self.pages.get(page, 0)
            fresh = mask & ~previous
            fresh_count = fresh.bit_count()
            duplicate += take - fresh_count
            if fresh:
                self.pages[page] = previous | mask
            position += take
        return duplicate, length - duplicate


def reference_metrics(
    capture: DirectionCapture,
) -> dict[str, object]:
    observations = capture.observations
    origin = (
        (capture.syn_seq + 1) & 0xFFFFFFFF
        if capture.syn_seq is not None
        else observations[0].seq
    )
    bitmap = PayloadBitmap()
    payload_bytes = 0
    duplicate_bytes = 0
    out_of_order_packets = 0
    maximum_end: int | None = None
    duplicate_overlaps: list[int] = []
    observation_bytes: list[int] = []
    for observation in observations:
        start = _signed_delta(observation.seq, origin)
        end = start + observation.bytes
        duplicate, fresh = bitmap.consume(start, observation.bytes)
        if maximum_end is not None and start < maximum_end and fresh > 0:
            out_of_order_packets += 1
        if maximum_end is None or end > maximum_end:
            maximum_end = end
        payload_bytes += observation.bytes
        duplicate_bytes += duplicate
        duplicate_overlaps.append(duplicate)
        observation_bytes.append(observation.bytes)
    unique_bytes = payload_bytes - duplicate_bytes
    ratio = (
        duplicate_bytes * 100.0 / payload_bytes if payload_bytes > 0 else 0.0
    )
    return {
        "observation_count": len(observations),
        "payload_bytes": payload_bytes,
        "duplicate_bytes": duplicate_bytes,
        "unique_bytes": unique_bytes,
        "duplicate_pct": ratio,
        "out_of_order_packets": out_of_order_packets,
        "duplicate_overlaps": duplicate_overlaps,
        "observation_bytes": observation_bytes,
    }


@dataclass(frozen=True)
class Scenario:
    name: str
    loss_percent: int = 0
    reorder_percent: int = 0
    duplicate_percent: int = 0
    sack: bool = True
    gro: bool = True
    delay_ms: int = DEFAULT_DELAY_MS
    fp_limit_pp: float | None = None
    error_limit_pp: float | None = None
    relative_error_limit_pct: float | None = None
    require_retransmission: bool = False
    require_reorder: bool = False
    require_duplicate: bool = False


SCENARIOS = (
    Scenario(
        "loss-0-baseline-sack-on-gro-on",
        loss_percent=0,
        sack=True,
        gro=True,
    ),
    Scenario(
        "loss-1-sack-on-gro-on",
        loss_percent=1,
        sack=True,
        gro=True,
    ),
    Scenario(
        "loss-1-sack-off-gro-off",
        loss_percent=1,
        sack=False,
        gro=False,
    ),
    Scenario(
        "loss-5-sack-on-gro-on",
        loss_percent=5,
        sack=True,
        gro=True,
        error_limit_pp=1.0,
        relative_error_limit_pct=20.0,
        require_retransmission=True,
    ),
    Scenario(
        "loss-5-sack-off-gro-on",
        loss_percent=5,
        sack=False,
        gro=True,
        error_limit_pp=1.0,
        relative_error_limit_pct=20.0,
        require_retransmission=True,
    ),
    Scenario(
        "loss-5-sack-on-gro-off",
        loss_percent=5,
        sack=True,
        gro=False,
        error_limit_pp=1.0,
        relative_error_limit_pct=20.0,
        require_retransmission=True,
    ),
    Scenario(
        "loss-5-sack-off-gro-off",
        loss_percent=5,
        sack=False,
        gro=False,
        error_limit_pp=1.0,
        relative_error_limit_pct=20.0,
        require_retransmission=True,
    ),
    Scenario(
        "reorder-0-sack-on-gro-on",
        loss_percent=0,
        reorder_percent=25,
        sack=True,
        gro=True,
        fp_limit_pp=0.1,
        require_reorder=True,
    ),
    Scenario(
        "reorder-0-sack-off-gro-off",
        loss_percent=0,
        reorder_percent=25,
        sack=False,
        gro=False,
        fp_limit_pp=0.1,
        require_reorder=True,
    ),
    Scenario(
        "dup-0-sack-on-gro-on",
        loss_percent=0,
        duplicate_percent=5,
        sack=True,
        gro=True,
        require_duplicate=True,
    ),
    Scenario(
        "dup-0-sack-off-gro-off",
        loss_percent=0,
        duplicate_percent=5,
        sack=False,
        gro=False,
        require_duplicate=True,
    ),
)


def build_metadata(
    upload: DirectionCapture,
    download: DirectionCapture,
    lan_ifindex: int,
    wan_ifindex: int,
) -> dict:
    directions = []
    for name, capture, ifindex in (
        ("upload", upload, lan_ifindex),
        ("download", download, wan_ifindex),
    ):
        directions.append(
            {
                "name": name,
                "ifindex": ifindex,
                "hook": HOOK_INGRESS,
                "observations": [
                    {
                        "time_ns": observation.time_ns,
                        "seq": observation.seq,
                        "bytes": observation.bytes,
                    }
                    for observation in capture.observations
                ],
            }
        )
    return {"schema": 1, "directions": directions}


def _nonnegative_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def evaluate_rust_output(
    evaluation: dict,
    metadata: dict,
    expected_names: tuple[str, ...],
) -> dict[str, dict[str, object]]:
    if not isinstance(evaluation, dict) or evaluation.get("schema") != 1:
        raise StageError("Rust retransmission output has an unexpected schema")
    raw_directions = evaluation.get("directions")
    if not isinstance(raw_directions, list):
        raise StageError("Rust retransmission output is missing directions")
    expected_observations = {
        direction["name"]: [
            int(observation["bytes"])
            for observation in direction["observations"]
        ]
        for direction in metadata["directions"]
    }
    result: dict[str, dict[str, object]] = {}
    for raw in raw_directions:
        if not isinstance(raw, dict):
            raise StageError("Rust retransmission direction is not an object")
        name = raw.get("name")
        if name not in expected_names or name in result:
            raise StageError("Rust retransmission direction name mismatch")
        observation_bytes = expected_observations[name]
        if raw.get("calls") != len(observation_bytes):
            raise StageError(
                f"Rust direction {name} did not evaluate every observation"
            )
        integers: dict[str, int] = {}
        for field in (
            "ifindex",
            "hook",
            "calls",
            "accounted_observations",
            "excluded_observations",
            "payload_bytes",
            "excluded_bytes",
            "suspected_bytes",
        ):
            value = raw.get(field)
            if not _nonnegative_int(value):
                raise StageError(
                    f"Rust direction {name} has invalid field {field}"
                )
            integers[field] = int(value)
        if (
            integers["accounted_observations"]
            + integers["excluded_observations"]
            != integers["calls"]
        ):
            raise StageError(
                f"Rust direction {name} observation counts are inconsistent"
            )
        raw_overlaps = raw.get("overlap_bytes")
        if not isinstance(raw_overlaps, list):
            raise StageError(
                f"Rust direction {name} is missing per-segment overlap_bytes"
            )
        if len(raw_overlaps) != len(observation_bytes):
            raise StageError(
                f"Rust direction {name} per-segment overlap count "
                "does not match observations"
            )
        overlaps: list[int | None] = []
        accounted = 0
        excluded = 0
        suspected = 0
        payload = 0
        excluded_bytes = 0
        for index, (value, segment_bytes) in enumerate(
            zip(raw_overlaps, observation_bytes)
        ):
            if value is None:
                excluded += 1
                excluded_bytes += segment_bytes
                overlaps.append(None)
                continue
            if not _nonnegative_int(value):
                raise StageError(
                    f"Rust direction {name} segment {index} has invalid "
                    "overlap_bytes"
                )
            overlap = int(value)
            if overlap > segment_bytes:
                raise StageError(
                    f"Rust direction {name} segment {index} overlaps more "
                    "bytes than it observed"
                )
            accounted += 1
            payload += segment_bytes
            suspected += overlap
            overlaps.append(overlap)
        if (
            accounted != integers["accounted_observations"]
            or excluded != integers["excluded_observations"]
            or suspected != integers["suspected_bytes"]
            or payload != integers["payload_bytes"]
            or excluded_bytes != integers["excluded_bytes"]
        ):
            raise StageError(
                f"Rust direction {name} per-segment totals are inconsistent"
            )
        entry: dict[str, object] = dict(integers)
        entry["overlap_bytes"] = overlaps
        entry["observation_bytes"] = observation_bytes
        result[name] = entry
    if set(result) != set(expected_names):
        raise StageError("Rust retransmission output is missing a direction")
    return result


def _ratio_metrics(
    reference: dict[str, object],
    rust: dict[str, object],
) -> dict[str, int | float | None]:
    payload = int(reference["payload_bytes"])
    duplicate = int(reference["duplicate_bytes"])
    observations = int(reference["observation_count"])
    rust_payload = int(rust["payload_bytes"])
    rust_suspected = int(rust["suspected_bytes"])
    rust_accounted = int(rust["accounted_observations"])
    rust_excluded = int(rust["excluded_observations"])
    if rust_payload + int(rust["excluded_bytes"]) != payload:
        raise StageError("Rust observed byte total does not match captured metadata")
    reference_overlaps = reference["duplicate_overlaps"]
    observation_bytes = reference["observation_bytes"]
    rust_overlaps = rust["overlap_bytes"]
    if (
        not isinstance(reference_overlaps, list)
        or not isinstance(observation_bytes, list)
        or not isinstance(rust_overlaps, list)
        or not (
            len(reference_overlaps)
            == len(observation_bytes)
            == len(rust_overlaps)
        )
    ):
        raise StageError("per-segment oracle inputs are not aligned")
    evaluable_payload = 0
    evaluable_reference_duplicate = 0
    overcount_bytes = 0
    undercount_bytes = 0
    overcount_segments = 0
    undercount_segments = 0
    for expected_raw, actual, segment_bytes_raw in zip(
        reference_overlaps, rust_overlaps, observation_bytes
    ):
        expected = int(expected_raw)
        segment_bytes = int(segment_bytes_raw)
        if actual is None:
            continue
        if not _nonnegative_int(actual):
            raise StageError("Rust overlapped segment value is invalid")
        actual_overlap = int(actual)
        evaluable_payload += segment_bytes
        evaluable_reference_duplicate += expected
        if actual_overlap > expected:
            overcount_bytes += actual_overlap - expected
            overcount_segments += 1
        elif expected > actual_overlap:
            undercount_bytes += expected - actual_overlap
            undercount_segments += 1
    if evaluable_payload != rust_payload:
        raise StageError("Rust accounted byte total does not match per-segment data")
    reference_pct = duplicate * 100.0 / payload if payload > 0 else 0.0
    rust_pct = (
        rust_suspected * 100.0 / rust_payload if rust_payload > 0 else 0.0
    )
    error_pp = abs(rust_pct - reference_pct)
    relative_error_pct: float | None
    if duplicate > 0:
        relative_error_pct = abs(rust_pct - reference_pct) * 100.0 / reference_pct
    elif error_pp == 0.0:
        relative_error_pct = 0.0
    else:
        relative_error_pct = None
    evaluable_reference_pct = (
        evaluable_reference_duplicate * 100.0 / evaluable_payload
        if evaluable_payload > 0
        else 0.0
    )
    segment_error_bytes = overcount_bytes + undercount_bytes
    evaluable_error_pp = (
        segment_error_bytes * 100.0 / evaluable_payload
        if evaluable_payload > 0
        else 0.0
    )
    evaluable_relative_error_pct: float | None
    if evaluable_reference_duplicate > 0:
        evaluable_relative_error_pct = (
            segment_error_bytes * 100.0 / evaluable_reference_duplicate
        )
    elif segment_error_bytes == 0:
        evaluable_relative_error_pct = 0.0
    else:
        evaluable_relative_error_pct = None
    false_positive_pp = (
        overcount_bytes * 100.0 / evaluable_payload
        if evaluable_payload > 0
        else 0.0
    )
    false_negative_pp = (
        undercount_bytes * 100.0 / evaluable_payload
        if evaluable_payload > 0
        else 0.0
    )
    return {
        "reference_payload_bytes": payload,
        "reference_duplicate_bytes": duplicate,
        "reference_duplicate_pct": reference_pct,
        "reference_out_of_order_packets": int(reference["out_of_order_packets"]),
        "rust_calls": int(rust["calls"]),
        "rust_accounted_observations": rust_accounted,
        "rust_excluded_observations": rust_excluded,
        "rust_payload_bytes": rust_payload,
        "rust_suspected_bytes": rust_suspected,
        "rust_excluded_bytes": int(rust["excluded_bytes"]),
        "rust_coverage_payload_pct": (
            rust_payload * 100.0 / payload if payload > 0 else 0.0
        ),
        "rust_coverage_observations_pct": (
            rust_accounted * 100.0 / observations if observations > 0 else 0.0
        ),
        "rust_retransmission_pct": rust_pct,
        "error_pp": error_pp,
        "relative_error_pct": relative_error_pct,
        "evaluable_payload_bytes": evaluable_payload,
        "evaluable_reference_duplicate_bytes": evaluable_reference_duplicate,
        "evaluable_reference_duplicate_pct": evaluable_reference_pct,
        "overcount_bytes": overcount_bytes,
        "undercount_bytes": undercount_bytes,
        "overcount_segments": overcount_segments,
        "undercount_segments": undercount_segments,
        "false_positive_pp": false_positive_pp,
        "false_negative_pp": false_negative_pp,
        "evaluable_error_pp": evaluable_error_pp,
        "evaluable_relative_error_pct": evaluable_relative_error_pct,
    }


def _aggregate_metrics(
    references: dict[str, dict[str, object]],
    rust_directions: dict[str, dict[str, object]],
    names: tuple[str, ...] = ("upload", "download"),
) -> dict[str, int | float | None]:
    aggregate_reference: dict[str, object] = {
        "observation_count": sum(
            int(references[name]["observation_count"]) for name in names
        ),
        "payload_bytes": sum(
            int(references[name]["payload_bytes"]) for name in names
        ),
        "duplicate_bytes": sum(
            int(references[name]["duplicate_bytes"]) for name in names
        ),
        "out_of_order_packets": sum(
            int(references[name]["out_of_order_packets"]) for name in names
        ),
        "duplicate_overlaps": [
            overlap
            for name in names
            for overlap in references[name]["duplicate_overlaps"]
        ],
        "observation_bytes": [
            segment_bytes
            for name in names
            for segment_bytes in references[name]["observation_bytes"]
        ],
    }
    aggregate_rust: dict[str, object] = {
        "ifindex": 0,
        "hook": HOOK_INGRESS,
        "calls": sum(int(rust_directions[name]["calls"]) for name in names),
        "accounted_observations": sum(
            int(rust_directions[name]["accounted_observations"])
            for name in names
        ),
        "excluded_observations": sum(
            int(rust_directions[name]["excluded_observations"])
            for name in names
        ),
        "payload_bytes": sum(
            int(rust_directions[name]["payload_bytes"]) for name in names
        ),
        "excluded_bytes": sum(
            int(rust_directions[name]["excluded_bytes"]) for name in names
        ),
        "suspected_bytes": sum(
            int(rust_directions[name]["suspected_bytes"]) for name in names
        ),
        "overlap_bytes": [
            overlap
            for name in names
            for overlap in rust_directions[name]["overlap_bytes"]
        ],
    }
    return _ratio_metrics(aggregate_reference, aggregate_rust)


def _rounded(value: object) -> object:
    if isinstance(value, float):
        return round(value, 6)
    if isinstance(value, dict):
        return {key: _rounded(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_rounded(item) for item in value]
    return value


def _verify_oracle_counterexamples() -> None:
    def check(condition: bool, message: str) -> None:
        if not condition:
            raise StageError(
                f"synthetic per-segment oracle counterexample failed: {message}"
            )

    def close(actual: object, expected: float, label: str) -> None:
        check(
            isinstance(actual, (int, float))
            and abs(float(actual) - expected) < 1e-9,
            f"{label}={actual!r}, expected {expected}",
        )

    def metadata_for(
        segment_bytes: dict[str, list[int]],
    ) -> dict:
        directions = []
        for index, (name, sizes) in enumerate(segment_bytes.items(), start=1):
            observations = []
            seq = 1_000 * index
            time_ns = 1_000 * index
            for size in sizes:
                observations.append(
                    {"time_ns": time_ns, "seq": seq, "bytes": size}
                )
                seq += size
                time_ns += 1_000
            directions.append(
                {
                    "name": name,
                    "ifindex": index,
                    "hook": HOOK_INGRESS,
                    "observations": observations,
                }
            )
        return {"schema": 1, "directions": directions}

    def rust_direction(
        name: str,
        ifindex: int,
        segment_bytes: list[int],
        overlaps: list[int | None],
    ) -> dict:
        accounted = [
            segment_bytes[index]
            for index, overlap in enumerate(overlaps)
            if overlap is not None
        ]
        excluded = [
            segment_bytes[index]
            for index, overlap in enumerate(overlaps)
            if overlap is None
        ]
        return {
            "name": name,
            "ifindex": ifindex,
            "hook": HOOK_INGRESS,
            "calls": len(overlaps),
            "accounted_observations": len(accounted),
            "excluded_observations": len(excluded),
            "payload_bytes": sum(accounted),
            "excluded_bytes": sum(excluded),
            "suspected_bytes": sum(
                overlap for overlap in overlaps if overlap is not None
            ),
            "overlap_bytes": list(overlaps),
        }

    def reference_for(
        segment_bytes: list[int], expected: list[int]
    ) -> dict[str, object]:
        return {
            "observation_count": len(segment_bytes),
            "payload_bytes": sum(segment_bytes),
            "duplicate_bytes": sum(expected),
            "duplicate_overlaps": list(expected),
            "observation_bytes": list(segment_bytes),
            "out_of_order_packets": 0,
        }

    upload_bytes = [1_000, 1_000]
    upload_expected = [100, 200]
    upload_overlaps: list[int | None] = [200, 100]
    download_bytes = [500, 500]
    download_expected = [50, 50]
    download_overlaps: list[int | None] = [150, 50]
    segment_bytes = {
        "upload": upload_bytes,
        "download": download_bytes,
    }
    metadata = metadata_for(segment_bytes)
    evaluation = {
        "schema": 1,
        "directions": [
            rust_direction("upload", 1, upload_bytes, upload_overlaps),
            rust_direction("download", 2, download_bytes, download_overlaps),
        ],
    }
    rust_directions = evaluate_rust_output(
        evaluation, metadata, ("upload", "download")
    )
    references = {
        "upload": reference_for(upload_bytes, upload_expected),
        "download": reference_for(download_bytes, download_expected),
    }
    upload = _ratio_metrics(references["upload"], rust_directions["upload"])
    check(upload["overcount_bytes"] == 100, "upload overcount")
    check(upload["undercount_bytes"] == 100, "upload undercount")
    check(upload["overcount_segments"] == 1, "upload overcount segments")
    check(upload["undercount_segments"] == 1, "upload undercount segments")
    close(upload["false_positive_pp"], 5.0, "upload false_positive_pp")
    close(upload["false_negative_pp"], 5.0, "upload false_negative_pp")
    close(upload["evaluable_error_pp"], 10.0, "upload evaluable_error_pp")
    close(upload["error_pp"], 0.0, "upload raw error_pp")
    aggregate = _aggregate_metrics(references, rust_directions)
    check(aggregate["overcount_bytes"] == 200, "aggregate overcount")
    check(aggregate["undercount_bytes"] == 100, "aggregate undercount")
    close(
        aggregate["false_positive_pp"], 200.0 * 100.0 / 3_000.0,
        "aggregate false_positive_pp",
    )
    close(
        aggregate["false_negative_pp"], 100.0 * 100.0 / 3_000.0,
        "aggregate false_negative_pp",
    )
    close(
        aggregate["evaluable_error_pp"], 300.0 * 100.0 / 3_000.0,
        "aggregate evaluable_error_pp",
    )

    excluded_bytes = [1_000, 500, 1_000]
    excluded_expected = [100, 50, 200]
    excluded_overlaps: list[int | None] = [100, None, 200]
    excluded_metadata = metadata_for({"upload": excluded_bytes})
    excluded_evaluation = {
        "schema": 1,
        "directions": [
            rust_direction("upload", 1, excluded_bytes, excluded_overlaps)
        ],
    }
    excluded_rust = evaluate_rust_output(
        excluded_evaluation, excluded_metadata, ("upload",)
    )["upload"]
    excluded_metrics = _ratio_metrics(
        reference_for(excluded_bytes, excluded_expected), excluded_rust
    )
    check(
        excluded_metrics["evaluable_payload_bytes"] == 2_000,
        "excluded evaluable_bytes",
    )
    check(
        excluded_metrics["evaluable_reference_duplicate_bytes"] == 300,
        "excluded evaluable reference duplicate",
    )
    check(excluded_metrics["overcount_bytes"] == 0, "excluded overcount")
    check(excluded_metrics["undercount_bytes"] == 0, "excluded undercount")
    close(excluded_metrics["evaluable_error_pp"], 0.0, "excluded error_pp")


class RetransmissionIntegration:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.tools: dict[str, str] = {}
        self.test_binary: Path | None = None
        self.workdir: Path | None = None
        self.netns_pids: dict[str, int] = {}
        self.helper_procs: list[subprocess.Popen[bytes]] = []
        self.created_links: set[str] = set()
        self.network_attempted = False
        self.original_ip_forward: str | None = None
        self.lan_ifindex = 0
        self.wan_ifindex = 0
        self.results: list[dict] = []
        self.failures: list[str] = []
        self.cleaned_up = False
        self.stage = "preflight"

    def note(self, message: str) -> None:
        print(f"[quality-retransmission] {message}", file=sys.stderr, flush=True)

    def preflight(self) -> None:
        self.stage = "preflight"
        if platform.system() != "Linux":
            raise StageError(
                "this integration test requires Linux and must run in a disposable VM/namespace"
            )
        if os.geteuid() != 0:
            raise StageError(
                "must run as root inside an isolated network/mount namespace"
            )
        required_links = (
            Path("/proc/self/ns/net"),
            Path("/proc/self/ns/mnt"),
            Path("/proc/1/ns/net"),
            Path("/proc/1/ns/mnt"),
        )
        for path in required_links:
            if not path.exists():
                raise StageError(f"required namespace link missing: {path}")
        if (
            os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino
            or os.stat("/proc/self/ns/mnt").st_ino
            == os.stat("/proc/1/ns/mnt").st_ino
        ):
            raise StageError(
                "refusing host network or mount namespace; run inside "
                "unshare --net --mount --mount-proc"
            )
        for command in (
            "ip",
            "tc",
            "tcpdump",
            "ethtool",
            "unshare",
            "nsenter",
            "mount",
        ):
            path = shutil.which(command)
            if not path:
                raise StageError(f"required command not found: {command}")
            self.tools[command] = path
        raw_binary = Path(self.args.test_binary).expanduser().resolve()
        try:
            metadata = raw_binary.stat()
        except OSError as exc:
            raise StageError(f"--test-binary is not accessible: {exc}") from exc
        if not stat.S_ISREG(metadata.st_mode) or not os.access(raw_binary, os.X_OK):
            raise StageError("--test-binary must be an executable regular file")
        self.test_binary = raw_binary
        links = parse_link_names(
            run_cmd([self.tools["ip"], "-o", "link", "show"]).stdout
        )
        if links != {"lo"}:
            raise StageError(
                "refusing non-empty network namespace; expected only lo, found "
                f"{sorted(links)}"
            )
        routes_v4 = run_cmd(
            [
                self.tools["ip"],
                "-o",
                "-4",
                "route",
                "show",
                "table",
                "main",
            ]
        ).stdout.strip()
        routes_v6 = run_cmd(
            [
                self.tools["ip"],
                "-o",
                "-6",
                "route",
                "show",
                "table",
                "main",
            ],
            check=False,
        ).stdout.strip()
        if routes_v4 or routes_v6:
            raise StageError(
                "refusing network namespace with pre-existing main routes"
            )
        run_cmd([self.tools["mount"], "--make-rprivate", "/"])

    def create_workdir(self) -> None:
        self.stage = "workdir"
        root = Path(
            tempfile.mkdtemp(prefix="netqmon-quality-retransmission-")
        ).resolve()
        os.chmod(root, 0o700)
        self.workdir = root

    def _ns_args(self, pid: int, args: list[str]) -> list[str]:
        return [
            self.tools["nsenter"],
            "-t",
            str(pid),
            "-n",
            "--",
            *args,
        ]

    def ns_run(
        self,
        pid: int,
        args: list[str],
        *,
        timeout: float = 20.0,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        return run_cmd(
            self._ns_args(pid, args), timeout=timeout, check=check
        )

    def ip(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run_cmd([self.tools["ip"], *args], check=check)

    def spawn_netns_holder(self, label: str) -> int:
        assert self.workdir is not None
        log_path = self.workdir / f"{label}-holder.log"
        handle = open(log_path, "ab", buffering=0)
        try:
            proc = subprocess.Popen(
                [
                    self.tools["unshare"],
                    "--net",
                    "--",
                    sys.executable,
                    "-c",
                    "import time; time.sleep(86400)",
                ],
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                env=tool_env(),
            )
        finally:
            handle.close()
        self.helper_procs.append(proc)
        self_net = os.stat("/proc/self/ns/net").st_ino
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise StageError(
                    f"failed to create {label} network namespace; log tail:\n"
                    f"{read_text_tail(log_path)}"
                )
            try:
                if os.stat(f"/proc/{proc.pid}/ns/net").st_ino != self_net:
                    result = self.ns_run(
                        proc.pid,
                        [self.tools["ip"], "-o", "link", "show"],
                        check=False,
                        timeout=5.0,
                    )
                    if result.returncode == 0:
                        return proc.pid
            except OSError:
                pass
            time.sleep(0.05)
        raise StageError(f"timed out creating {label} network namespace")

    def setup_network(self) -> None:
        self.stage = "network"
        assert self.workdir is not None
        self.network_attempted = True
        client_pid = self.spawn_netns_holder("client")
        server_pid = self.spawn_netns_holder("server")
        self.netns_pids = {"client": client_pid, "server": server_pid}
        self.created_links.update({LAN_IF, CLIENT_IF, WAN_IF, SERVER_IF})
        self.ip("link", "add", LAN_IF, "type", "veth", "peer", "name", CLIENT_IF)
        self.ip("link", "add", WAN_IF, "type", "veth", "peer", "name", SERVER_IF)
        self.ip("link", "set", "dev", CLIENT_IF, "netns", str(client_pid))
        self.ip("link", "set", "dev", SERVER_IF, "netns", str(server_pid))

        self.ip("link", "set", "dev", LAN_IF, "address", ROUTER_LAN_MAC)
        self.ip("link", "set", "dev", WAN_IF, "address", ROUTER_WAN_MAC)
        self.ip(
            "addr", "add", f"{GATEWAY_LAN_IP}/{GATEWAY_LAN_PREFIX}", "dev", LAN_IF
        )
        self.ip(
            "addr", "add", f"{GATEWAY_WAN_IP}/{GATEWAY_WAN_PREFIX}", "dev", WAN_IF
        )
        self.ip("link", "set", "dev", LAN_IF, "up")
        self.ip("link", "set", "dev", WAN_IF, "up")
        self.ip(
            "neigh",
            "replace",
            CLIENT_IP,
            "lladdr",
            CLIENT_MAC,
            "nud",
            "permanent",
            "dev",
            LAN_IF,
        )
        self.ip(
            "neigh",
            "replace",
            SERVER_IP,
            "lladdr",
            SERVER_MAC,
            "nud",
            "permanent",
            "dev",
            WAN_IF,
        )

        client_commands = [
            [
                self.tools["ip"],
                "link",
                "set",
                "dev",
                CLIENT_IF,
                "address",
                CLIENT_MAC,
            ],
            [
                self.tools["ip"],
                "addr",
                "add",
                f"{CLIENT_IP}/{CLIENT_PREFIX}",
                "dev",
                CLIENT_IF,
            ],
            [self.tools["ip"], "link", "set", "dev", CLIENT_IF, "up"],
            [
                self.tools["ip"],
                "route",
                "add",
                "default",
                "via",
                GATEWAY_LAN_IP,
                "dev",
                CLIENT_IF,
            ],
            [
                self.tools["ip"],
                "neigh",
                "replace",
                GATEWAY_LAN_IP,
                "lladdr",
                ROUTER_LAN_MAC,
                "nud",
                "permanent",
                "dev",
                CLIENT_IF,
            ],
        ]
        server_commands = [
            [
                self.tools["ip"],
                "link",
                "set",
                "dev",
                SERVER_IF,
                "address",
                SERVER_MAC,
            ],
            [
                self.tools["ip"],
                "addr",
                "add",
                f"{SERVER_IP}/{SERVER_PREFIX}",
                "dev",
                SERVER_IF,
            ],
            [self.tools["ip"], "link", "set", "dev", SERVER_IF, "up"],
            [
                self.tools["ip"],
                "route",
                "add",
                "default",
                "via",
                GATEWAY_WAN_IP,
                "dev",
                SERVER_IF,
            ],
            [
                self.tools["ip"],
                "neigh",
                "replace",
                GATEWAY_WAN_IP,
                "lladdr",
                ROUTER_WAN_MAC,
                "nud",
                "permanent",
                "dev",
                SERVER_IF,
            ],
        ]
        for command in client_commands:
            self.ns_run(client_pid, command)
        for command in server_commands:
            self.ns_run(server_pid, command)

        forward_path = Path("/proc/sys/net/ipv4/ip_forward")
        try:
            original = forward_path.read_text(encoding="ascii").strip()
        except OSError as exc:
            raise StageError(
                f"could not read ip_forward in isolated namespace: {exc}"
            ) from exc
        self.original_ip_forward = original
        forward_path.write_text("1\n", encoding="ascii")
        if forward_path.read_text(encoding="ascii").strip() != "1":
            raise StageError(
                "could not enable IPv4 forwarding in isolated namespace"
            )
        self.lan_ifindex = socket.if_nametoindex(LAN_IF)
        self.wan_ifindex = socket.if_nametoindex(WAN_IF)
        if self.lan_ifindex == 0 or self.wan_ifindex == 0:
            raise StageError("could not resolve temporary capture interface index")

    def _sysctl(self, ns_pid: int | None, path: str, value: str) -> str:
        code = (
            "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
            "p.write_text(sys.argv[2]+'\\n'); print(p.read_text().strip())"
        )
        args = [sys.executable, "-c", code, path, value]
        if ns_pid is None:
            result = run_cmd(args)
        else:
            result = self.ns_run(ns_pid, args)
        return result.stdout.strip()

    def apply_sack(self, enabled: bool) -> None:
        value = "1" if enabled else "0"
        for name in ("client", "server"):
            observed = self._sysctl(
                self.netns_pids[name], "/proc/sys/net/ipv4/tcp_sack", value
            )
            if observed != value:
                raise StageError(
                    f"could not set tcp_sack={value} in {name} namespace"
                )

    def _ethtool_gro(
        self, ns_pid: int | None, device: str, enabled: bool
    ) -> bool | None:
        state = "on" if enabled else "off"
        args = [self.tools["ethtool"], "-K", device, "gro", state]
        if ns_pid is None:
            run_cmd(args)
        else:
            self.ns_run(ns_pid, args)
        query_args = [self.tools["ethtool"], "-k", device]
        if ns_pid is None:
            result = run_cmd(query_args, check=False)
        else:
            result = self.ns_run(ns_pid, query_args, check=False)
        observed_states: list[bool] = []
        for line in result.stdout.splitlines():
            key, separator, raw_value = line.partition(":")
            if not separator or key.strip() not in (
                "gro",
                "generic-receive-offload",
            ):
                continue
            tokens = raw_value.strip().split()
            if not tokens:
                continue
            value = tokens[0].lower()
            if value in ("on", "off"):
                observed_states.append(value == "on")
        if observed_states and enabled not in observed_states:
            raise StageError(
                f"ethtool reported gro={observed_states} on {device} "
                f"after setting {state}"
            )
        return observed_states[-1] if observed_states else None

    def apply_gro(self, enabled: bool) -> dict[str, dict[str, bool | None]]:
        result: dict[str, dict[str, bool | None]] = {"router": {}, "client": {}, "server": {}}
        for device in (LAN_IF, WAN_IF):
            result["router"][device] = self._ethtool_gro(None, device, enabled)
        result["client"][CLIENT_IF] = self._ethtool_gro(
            self.netns_pids["client"], CLIENT_IF, enabled
        )
        result["server"][SERVER_IF] = self._ethtool_gro(
            self.netns_pids["server"], SERVER_IF, enabled
        )
        return result

    def apply_netem(self, scenario: Scenario) -> None:
        # Delay/reorder/duplication act on each endpoint's egress, so the
        # captures on the router's LAN/WAN ingress observe their real effect.
        # Loss acts on the router's egress, after both capture points.
        for name, device in (("client", CLIENT_IF), ("server", SERVER_IF)):
            args = [
                self.tools["tc"],
                "qdisc",
                "replace",
                "dev",
                device,
                "root",
                "netem",
                "delay",
                f"{scenario.delay_ms}ms",
            ]
            if scenario.reorder_percent > 0:
                args.extend(["reorder", f"{scenario.reorder_percent}%"])
            if scenario.duplicate_percent > 0:
                args.extend(["duplicate", f"{scenario.duplicate_percent}%"])
            self.ns_run(self.netns_pids[name], args)
        for device in (LAN_IF, WAN_IF):
            run_cmd(
                [
                    self.tools["tc"],
                    "qdisc",
                    "replace",
                    "dev",
                    device,
                    "root",
                    "netem",
                    "loss",
                    f"{scenario.loss_percent}%",
                ]
            )

    def _start_logged(
        self, args: list[str], log_path: Path
    ) -> subprocess.Popen[bytes]:
        handle = open(log_path, "ab", buffering=0)
        try:
            return subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                env=tool_env(),
            )
        finally:
            handle.close()

    def _start_tcpdump(
        self,
        iface: str,
        pcap_path: Path,
        log_path: Path,
        expression: str,
    ) -> subprocess.Popen[bytes]:
        if pcap_path.exists():
            pcap_path.unlink()
        proc = self._start_logged(
            [
                self.tools["tcpdump"],
                "-i",
                iface,
                "-n",
                "-s",
                "0",
                "-U",
                "--time-stamp-precision=nano",
                "-w",
                str(pcap_path),
                expression,
            ],
            log_path,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise StageError(
                    f"tcpdump exited before capture on {iface} "
                    f"({proc.returncode})"
                )
            if pcap_path.exists() and pcap_path.stat().st_size >= 24:
                return proc
            time.sleep(0.02)
        stop_process(proc, timeout=2.0, sig=signal.SIGINT)
        raise StageError(f"timed out starting tcpdump on {iface}")

    def _wait_for_ready(
        self,
        proc: subprocess.Popen[bytes],
        ready_path: Path,
        log_path: Path,
        label: str,
    ) -> None:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise StageError(
                    f"{label} exited before ready ({proc.returncode}): "
                    f"{read_text_tail(log_path)}"
                )
            if ready_path.exists():
                return
            time.sleep(0.03)
        raise StageError(f"timed out waiting for {label} readiness")

    def _invoke_rust(
        self, metadata_path: Path, output_path: Path
    ) -> dict:
        assert self.test_binary is not None
        assert self.workdir is not None
        if output_path.exists():
            output_path.unlink()
        env = tool_env()
        env[METADATA_ENV] = str(metadata_path)
        env[OUTPUT_ENV] = str(output_path)
        command = [
            str(self.test_binary),
            "--exact",
            RUST_TEST_NAME,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]
        try:
            proc = subprocess.run(
                command,
                cwd=str(self.workdir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30.0,
            )
        except subprocess.TimeoutExpired as exc:
            raise StageError("Agent test binary timed out") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[-1500:]
            raise StageError(
                f"Agent test binary failed ({proc.returncode}): {detail}"
            )
        try:
            raw = output_path.read_bytes()
        except OSError as exc:
            detail = (proc.stdout or "").strip()[-800:]
            raise StageError(
                f"Agent test binary did not write evaluation output: {exc}: {detail}"
            ) from exc
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StageError(
                "Agent test binary wrote invalid evaluation JSON"
            ) from exc

    def run_scenario(self, scenario: Scenario) -> dict:
        assert self.workdir is not None
        self.stage = f"scenario:{scenario.name}"
        self.note(f"scenario={scenario.name} starting")
        self.apply_sack(scenario.sack)
        gro_observed = self.apply_gro(scenario.gro)
        self.apply_netem(scenario)

        ready_path = self.workdir / f"{scenario.name}.ready"
        server_log = self.workdir / f"{scenario.name}.server.log"
        client_log = self.workdir / f"{scenario.name}.client.log"
        upload_pcap = self.workdir / f"{scenario.name}.upload.pcap"
        download_pcap = self.workdir / f"{scenario.name}.download.pcap"
        upload_log = self.workdir / f"{scenario.name}.upload.tcpdump.log"
        download_log = self.workdir / f"{scenario.name}.download.tcpdump.log"
        if ready_path.exists():
            ready_path.unlink()
        server_proc: subprocess.Popen[bytes] | None = None
        client_proc: subprocess.Popen[bytes] | None = None
        upload_dump: subprocess.Popen[bytes] | None = None
        download_dump: subprocess.Popen[bytes] | None = None
        try:
            server_proc = self._start_logged(
                self._ns_args(
                    self.netns_pids["server"],
                    [
                        sys.executable,
                        str(Path(__file__).resolve()),
                        "--_server",
                        str(ready_path),
                    ],
                ),
                server_log,
            )
            self._wait_for_ready(server_proc, ready_path, server_log, "helper server")
            upload_dump = self._start_tcpdump(
                LAN_IF,
                upload_pcap,
                upload_log,
                f"tcp and src host {CLIENT_IP} and dst host {SERVER_IP}",
            )
            download_dump = self._start_tcpdump(
                WAN_IF,
                download_pcap,
                download_log,
                f"tcp and src host {SERVER_IP} and dst host {CLIENT_IP}",
            )
            time.sleep(0.2)
            client_proc = self._start_logged(
                self._ns_args(
                    self.netns_pids["client"],
                    [
                        sys.executable,
                        str(Path(__file__).resolve()),
                        "--_client",
                    ],
                ),
                client_log,
            )
            try:
                client_proc.wait(timeout=45.0)
            except subprocess.TimeoutExpired as exc:
                raise StageError(
                    f"{scenario.name} helper client timed out"
                ) from exc
            if client_proc.returncode != 0:
                raise StageError(
                    f"{scenario.name} helper client failed "
                    f"({client_proc.returncode}): {read_text_tail(client_log)}"
                )
            try:
                server_proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired as exc:
                raise StageError(
                    f"{scenario.name} helper server timed out"
                ) from exc
            if server_proc.returncode != 0:
                raise StageError(
                    f"{scenario.name} helper server failed "
                    f"({server_proc.returncode}): {read_text_tail(server_log)}"
                )
            time.sleep(0.15)
            for dump, log_path, label in (
                (upload_dump, upload_log, "upload tcpdump"),
                (download_dump, download_log, "download tcpdump"),
            ):
                if dump.poll() is not None:
                    raise StageError(
                        f"{scenario.name} {label} exited early "
                        f"({dump.returncode}): {read_text_tail(log_path)}"
                    )
            upload_code = stop_process(
                upload_dump, timeout=5.0, sig=signal.SIGINT
            )
            download_code = stop_process(
                download_dump, timeout=5.0, sig=signal.SIGINT
            )
            upload_dump = None
            download_dump = None
            for label, code, log_path in (
                ("upload tcpdump", upload_code, upload_log),
                ("download tcpdump", download_code, download_log),
            ):
                if code not in (0, -signal.SIGINT, -signal.SIGTERM):
                    raise StageError(
                        f"{scenario.name} {label} failed ({code}): "
                        f"{read_text_tail(log_path)}"
                    )
        finally:
            stop_process(upload_dump, timeout=2.0, sig=signal.SIGINT)
            stop_process(download_dump, timeout=2.0, sig=signal.SIGINT)
            stop_process(client_proc, timeout=2.0)
            stop_process(server_proc, timeout=2.0)
            if ready_path.exists():
                try:
                    ready_path.unlink()
                except OSError:
                    pass

        upload = parse_direction_pcap(
            upload_pcap,
            direction="upload",
            source_ip=CLIENT_IP,
            destination_ip=SERVER_IP,
            server_port=TCP_PORT,
        )
        if upload.source_port is None:
            raise StageError(f"{scenario.name} upload pcap has no TCP handshake")
        download = parse_direction_pcap(
            download_pcap,
            direction="download",
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            server_port=TCP_PORT,
            client_port=upload.source_port,
        )
        if not download.syn_seen or not upload.syn_seen:
            raise StageError(f"{scenario.name} capture is missing the TCP handshake")
        for direction_name, capture in (
            ("upload", upload),
            ("download", download),
        ):
            if capture.sack_permitted != scenario.sack:
                raise StageError(
                    f"{scenario.name} {direction_name} SACK negotiation "
                    f"{capture.sack_permitted} does not match configured {scenario.sack}"
                )

        metadata = build_metadata(
            upload, download, self.lan_ifindex, self.wan_ifindex
        )
        metadata_path = self.workdir / f"{scenario.name}.metadata.json"
        output_path = self.workdir / f"{scenario.name}.evaluation.json"
        metadata_path.write_text(
            json.dumps(metadata, separators=(",", ":")), encoding="utf-8"
        )
        evaluation = self._invoke_rust(metadata_path, output_path)
        rust_directions = evaluate_rust_output(
            evaluation, metadata, ("upload", "download")
        )

        references: dict[str, dict[str, object]] = {}
        directions: dict[str, dict] = {}
        for name, capture in (("upload", upload), ("download", download)):
            reference = reference_metrics(capture)
            references[name] = reference
            metrics = _ratio_metrics(reference, rust_directions[name])
            metrics["syn_seen"] = capture.syn_seen
            metrics["sack_permitted"] = capture.sack_permitted
            directions[name] = metrics

        aggregate = _aggregate_metrics(references, rust_directions)
        aggregate["sack_permitted"] = [
            directions[name]["sack_permitted"]
            for name in ("upload", "download")
        ]

        scenario_failures: list[str] = []
        if scenario.require_retransmission and (
            int(aggregate["reference_duplicate_bytes"]) <= 0
        ):
            scenario_failures.append(
                f"{scenario.name}: no captured retransmission duplicate bytes"
            )
        if scenario.require_reorder and (
            int(aggregate["reference_out_of_order_packets"]) <= 0
        ):
            scenario_failures.append(
                f"{scenario.name}: capture did not observe out-of-order payload"
            )
        if scenario.require_duplicate and (
            int(aggregate["reference_duplicate_bytes"]) <= 0
        ):
            scenario_failures.append(
                f"{scenario.name}: capture did not observe duplicated payload bytes"
            )
        if scenario.fp_limit_pp is not None:
            for label, metrics in (
                ("upload", directions["upload"]),
                ("download", directions["download"]),
                ("aggregate", aggregate),
            ):
                if float(metrics["rust_coverage_payload_pct"]) < COVERAGE_MIN_PCT:
                    scenario_failures.append(
                        f"{scenario.name} {label}: coverage "
                        f"{metrics['rust_coverage_payload_pct']:.3f}% below "
                        f"{COVERAGE_MIN_PCT:.1f}%"
                    )
                if float(metrics["false_positive_pp"]) > scenario.fp_limit_pp:
                    scenario_failures.append(
                        f"{scenario.name} {label}: false positive "
                        f"{metrics['false_positive_pp']:.4f} pp exceeds "
                        f"{scenario.fp_limit_pp:.2f} pp"
                    )
        if scenario.error_limit_pp is not None:
            assert scenario.relative_error_limit_pct is not None
            for label, metrics in (
                ("upload", directions["upload"]),
                ("download", directions["download"]),
                ("aggregate", aggregate),
            ):
                if float(metrics["rust_coverage_payload_pct"]) < COVERAGE_MIN_PCT:
                    scenario_failures.append(
                        f"{scenario.name} {label}: coverage "
                        f"{metrics['rust_coverage_payload_pct']:.3f}% below "
                        f"{COVERAGE_MIN_PCT:.1f}%"
                    )
                error_ok = float(metrics["error_pp"]) <= scenario.error_limit_pp
                relative = metrics["relative_error_pct"]
                relative_ok = (
                    relative is not None
                    and float(relative) <= scenario.relative_error_limit_pct
                )
                if not (error_ok or relative_ok):
                    scenario_failures.append(
                        f"{scenario.name} {label}: error "
                        f"{metrics['error_pp']:.4f} pp / relative "
                        f"{metrics['relative_error_pct']}% exceeds "
                        f"{scenario.error_limit_pp:.2f} pp or "
                        f"{scenario.relative_error_limit_pct:.1f}%"
                    )
                evaluable_error_ok = (
                    float(metrics["evaluable_error_pp"])
                    <= scenario.error_limit_pp
                )
                evaluable_relative = metrics["evaluable_relative_error_pct"]
                evaluable_relative_ok = (
                    evaluable_relative is not None
                    and float(evaluable_relative)
                    <= scenario.relative_error_limit_pct
                )
                if not (evaluable_error_ok or evaluable_relative_ok):
                    scenario_failures.append(
                        f"{scenario.name} {label}: evaluable error "
                        f"{metrics['evaluable_error_pp']:.4f} pp / relative "
                        f"{metrics['evaluable_relative_error_pct']}% exceeds "
                        f"{scenario.error_limit_pp:.2f} pp or "
                        f"{scenario.relative_error_limit_pct:.1f}%"
                    )

        result = {
            "name": scenario.name,
            "config": {
                "loss_percent": scenario.loss_percent,
                "reorder_percent": scenario.reorder_percent,
                "duplicate_percent": scenario.duplicate_percent,
                "sack": scenario.sack,
                "gro": scenario.gro,
                "delay_ms": scenario.delay_ms,
            },
            "environment": {
                "gro_observed": gro_observed,
                "lan_ifindex": self.lan_ifindex,
                "wan_ifindex": self.wan_ifindex,
            },
            "directions": directions,
            "aggregate": aggregate,
            "checks": {
                "false_positive_limit_pp": scenario.fp_limit_pp,
                "error_limit_pp": scenario.error_limit_pp,
                "relative_error_limit_pct": scenario.relative_error_limit_pct,
                "passed": not scenario_failures,
                "failures": scenario_failures,
            },
        }
        result = _rounded(result)
        if scenario_failures:
            self.failures.extend(scenario_failures)
            for failure in scenario_failures:
                self.note(f"FAIL {failure}")
        agg = result["aggregate"]
        self.note(
            f"scenario={scenario.name} reference={agg['reference_duplicate_pct']:.3f}% "
            f"rust={agg['rust_retransmission_pct']:.3f}% "
            f"error={agg['error_pp']:.3f}pp "
            f"coverage={agg['rust_coverage_payload_pct']:.2f}% "
            f"passed={not scenario_failures}"
        )
        return result

    def cleanup(self) -> list[str]:
        if self.cleaned_up:
            return []
        self.cleaned_up = True
        errors: list[str] = []
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            try:
                signal.signal(sig, signal.SIG_IGN)
            except (ValueError, OSError):
                pass
        for proc in reversed(self.helper_procs):
            stop_process(proc, timeout=3.0)
        self.helper_procs.clear()
        if self.network_attempted and self.tools.get("ip"):
            try:
                remaining_links = parse_link_names(
                    self.ip("-o", "link", "show").stdout
                )
            except Exception as exc:
                remaining_links = set()
                errors.append(f"list interfaces during cleanup: {exc}")
            for name in sorted(self.created_links):
                if name not in remaining_links:
                    continue
                try:
                    result = self.ip("link", "delete", "dev", name, check=False)
                    stderr = result.stderr or ""
                    if (
                        result.returncode != 0
                        and "Cannot find device" not in stderr
                        and "does not exist" not in stderr
                    ):
                        errors.append(
                            f"delete temporary interface {name}: "
                            f"{stderr.strip()[-200:]}"
                        )
                except Exception as exc:
                    errors.append(f"delete temporary interface {name}: {exc}")
            try:
                remaining = parse_link_names(
                    self.ip("-o", "link", "show").stdout
                )
                unexpected = remaining - {"lo"}
                if unexpected:
                    errors.append(
                        f"leftover interfaces after cleanup: {sorted(unexpected)}"
                    )
            except Exception as exc:
                errors.append(f"verify interfaces after cleanup: {exc}")
        if self.original_ip_forward is not None:
            try:
                Path("/proc/sys/net/ipv4/ip_forward").write_text(
                    self.original_ip_forward + "\n", encoding="ascii"
                )
            except OSError as exc:
                errors.append(f"restore ip_forward: {exc}")
        if self.workdir is not None:
            try:
                mountinfo = Path("/proc/self/mountinfo")
                if mountinfo.exists():
                    prefix = str(self.workdir)
                    for line in mountinfo.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines():
                        fields = line.split()
                        if len(fields) > 4 and (
                            fields[4] == prefix
                            or fields[4].startswith(prefix + "/")
                        ):
                            errors.append(
                                "temporary workdir has an unexpected mount"
                            )
                            break
            except OSError as exc:
                errors.append(f"verify workdir mounts: {exc}")
            try:
                shutil.rmtree(self.workdir)
            except OSError as exc:
                errors.append(f"remove temporary workdir: {exc}")
            if self.workdir.exists():
                errors.append("temporary workdir still exists after cleanup")
            else:
                self.workdir = None
        return errors

    def summary(self, execute_ok: bool, cleanup_errors: list[str]) -> dict:
        normalized = _rounded(self.results)
        feature_coverage = {
            "scenario_count": len(self.results),
            "loss_percents": sorted(
                {int(result["config"]["loss_percent"]) for result in normalized}
            ),
            "reorder_scenarios": sum(
                1
                for result in normalized
                if int(result["config"]["reorder_percent"]) > 0
            ),
            "duplicate_scenarios": sum(
                1
                for result in normalized
                if int(result["config"]["duplicate_percent"]) > 0
            ),
            "sack_off_scenarios": sum(
                1 for result in normalized if not result["config"]["sack"]
            ),
            "gro_off_scenarios": sum(
                1 for result in normalized if not result["config"]["gro"]
            ),
            "out_of_order_packets": sum(
                int(result["aggregate"]["reference_out_of_order_packets"])
                for result in normalized
            ),
            "reference_duplicate_bytes": sum(
                int(result["aggregate"]["reference_duplicate_bytes"])
                for result in normalized
            ),
            "rust_accounted_observations": sum(
                int(result["aggregate"]["rust_accounted_observations"])
                for result in normalized
            ),
            "rust_excluded_observations": sum(
                int(result["aggregate"]["rust_excluded_observations"])
                for result in normalized
            ),
        }
        return {
            "schema": 1,
            "scenarios": normalized,
            "feature_coverage": feature_coverage,
            "failures": list(self.failures),
            "cleanup_ok": not cleanup_errors,
            "cleanup_errors": list(cleanup_errors),
            "passed": execute_ok
            and not self.failures
            and not cleanup_errors,
        }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Real veth/tc-netem TCP retransmission estimator integration test "
            "(root, isolated Linux netns + mount namespace)"
        )
    )
    parser.add_argument(
        "--test-binary",
        required=True,
        help=(
            "path to the built netqmon-agent test executable "
            "(cargo test --locked -p netqmon-agent --no-run)"
        ),
    )
    return parser


def _require_helper_namespace() -> None:
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise StageError("internal helper requires root on Linux")
    for path in (
        Path("/proc/self/ns/net"),
        Path("/proc/self/ns/mnt"),
        Path("/proc/1/ns/net"),
        Path("/proc/1/ns/mnt"),
    ):
        if not path.exists():
            raise StageError("internal helper requires procfs namespace links")
    if (
        os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino
        or os.stat("/proc/self/ns/mnt").st_ino
        == os.stat("/proc/1/ns/mnt").st_ino
    ):
        raise StageError("internal helper refuses host network or mount namespace")


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    if raw[:1] == ["--_server"] and len(raw) == 2:
        try:
            _require_helper_namespace()
        except StageError as exc:
            print(f"helper server error: {exc}", file=sys.stderr)
            return 1
        return internal_server(Path(raw[1]))
    if raw == ["--_client"]:
        try:
            _require_helper_namespace()
        except StageError as exc:
            print(f"helper client error: {exc}", file=sys.stderr)
            return 1
        return internal_client()

    os.umask(0o077)
    args = build_parser().parse_args(raw)
    integration = RetransmissionIntegration(args)

    def handle_signal(signum: int, _frame) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, handle_signal)
        except (ValueError, OSError):
            pass

    exit_code = 0
    execute_ok = False
    try:
        integration.stage = "oracle-self-test"
        _verify_oracle_counterexamples()
        print(
            "[quality-retransmission] synthetic per-segment oracle "
            "counterexamples passed",
            file=sys.stderr,
        )
        integration.preflight()
        integration.create_workdir()
        integration.setup_network()
        for scenario in SCENARIOS:
            integration.results.append(integration.run_scenario(scenario))
        execute_ok = not integration.failures
        if not execute_ok:
            exit_code = 1
    except KeyboardInterrupt as exc:
        print(
            f"[quality-retransmission] ERROR stage={integration.stage}: "
            f"interrupted: {exc}",
            file=sys.stderr,
        )
        exit_code = 130
    except StageError as exc:
        print(
            f"[quality-retransmission] ERROR stage={integration.stage}: {exc}",
            file=sys.stderr,
        )
        exit_code = 1
    except Exception as exc:
        print(
            f"[quality-retransmission] ERROR stage={integration.stage}: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        exit_code = 1
    finally:
        cleanup_errors = integration.cleanup()
        if cleanup_errors:
            print(
                "[quality-retransmission] ERROR stage=cleanup: "
                + "; ".join(cleanup_errors),
                file=sys.stderr,
            )
            exit_code = 1
        summary = integration.summary(execute_ok, cleanup_errors)
        if integration.results or cleanup_errors:
            try:
                print(json.dumps(summary, indent=2, sort_keys=True))
            except BrokenPipeError:
                pass
        if exit_code == 0:
            print(
                "[quality-retransmission] cleanup=ok "
                f"workdir_removed={integration.workdir is None}",
                file=sys.stderr,
            )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
