#!/usr/bin/env python3
"""Verify TC programs without kernel BTF and MIPS32 subprogram calls (#1/#6/#7).

Run as root on Linux with clang and bpftool. Renaming the UAPI context makes
global skb arguments unrecognizable even on CI kernels with working BTF.
Static helpers still inherit the caller's context type. No live hooks change.
"""

import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
VARIANTS = {
    "default": [],
    "path": ["NETQMON_QOS_PATH_PROBE"],
    "poc": ["NETQMON_QOS_POC"],
    "priority": ["NETQMON_QOS_PATH_PROBE", "NETQMON_QOS_PRIORITY"],
    "all": ["NETQMON_QOS_PATH_PROBE", "NETQMON_QOS_PRIORITY", "NETQMON_QOS_POC"],
}
CLIENT_MAC = bytes.fromhex("020000000001")
REMOTE_MAC = bytes.fromhex("020000000002")


def find_bpftool():
    # Ubuntu's /usr/sbin wrapper can target a different running kernel.
    candidates = [shutil.which("bpftool")]
    candidates.extend(Path("/usr/lib/linux-tools").glob("**/bpftool"))
    for candidate in candidates:
        if candidate and subprocess.run([str(candidate), "version"], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL).returncode == 0:
            return str(candidate)
    raise SystemExit("A working bpftool executable is required")


BPFTOOL = find_bpftool()


def run(*args):
    return subprocess.check_output([str(arg) for arg in args], text=True)


def bpf(*args):
    return run(BPFTOOL, *args)


def check_subprogram_calls(obj, expected):
    instructions = run("llvm-objdump", "-d", obj)
    # BPF_PSEUDO_CALL (src_reg=1), unlike ordinary helper or tail calls.
    calls = re.findall(r"^\s*\d+:\s+85\s+10\s", instructions, re.MULTILINE)
    assert bool(calls) == expected, (obj, len(calls))


def update(path, key, value):
    bpf("map", "update", "pinned", path, "key", "hex", *key.hex(" ").split(),
        "value", "hex", *value.hex(" ").split())


def lookup_u64(path, key):
    result = json.loads(bpf("-j", "map", "lookup", "pinned", path,
                            "key", "hex", *key.hex(" ").split()))
    value = result["value"]
    if isinstance(value, dict):
        return value["packets"]
    if isinstance(value, int):
        return value
    return struct.unpack_from("=Q", bytes(int(byte, 16) for byte in value))[0]


FLOW_FIELDS = ("packets", "bytes", "first_seen_ns", "last_seen_ns", "tcp_flags")


def raw_value(path, key):
    result = json.loads(bpf("-j", "map", "lookup", "pinned", path,
                            "key", "hex", *key.hex(" ").split()))
    value = result["value"]
    if isinstance(value, dict):
        return value
    if isinstance(value, int):
        return {"packets": value}
    if isinstance(value, str):
        return bytes.fromhex(value.replace("0x", "").replace(" ", ""))
    return bytes(int(byte, 16) if isinstance(byte, str) else byte for byte in value)


def lookup_flow(path, key):
    value = raw_value(path, key)
    if isinstance(value, dict):
        return tuple(value[name] for name in FLOW_FIELDS)
    return struct.unpack("=QQQQQ", value)


def lookup_present(path, key):
    result = subprocess.run(
        [BPFTOOL, "-j", "map", "lookup", "pinned", str(path),
         "key", "hex", *key.hex(" ").split()],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return result.returncode == 0


def verdict(kind, tag=0):
    return (struct.pack("=QQ", time.monotonic_ns() + 60_000_000_000, 1)
            + bytes(32) + CLIENT_MAC + bytes(2) + struct.pack("=IB3x", tag, kind))


def check_suppressed_egress_flags(pins, work, version, source, destination, ethernet):
    """Policy-only egress keeps close evidence without double counting."""
    maps = pins / "maps"
    ports = (443, 12347)
    tcp = struct.pack("!HHIIBBHHH", *ports, 1, 1, 5 << 4, 0x12, 1024, 0, 0)
    if version == 4:
        network = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 4, 0, 64, 6, 0,
                              source, destination)
    else:
        network = struct.pack("!IHBB16s16s", 6 << 28, len(tcp), 6, 64, source, destination)
    packet_path = work / "tcp-policy-packet"
    packet_path.write_bytes(ethernet + network + tcp)
    key = (struct.pack("=BBBBI", version, 6, 0, 2, 1)
           + source.ljust(16, b"\0") + destination.ljust(16, b"\0")
           + struct.pack("!HH", *ports))
    update(maps / "flow_map", key, struct.pack("=QQQQQ", 1, 60, 111, 222, 0))

    def packet():
        result = json.loads(bpf(
            "-j", "prog", "run", "pinned", pins / "progs" / "netqmon_egress",
            "data_in", packet_path, "ctx_in", work / "ctx"))
        assert result["retval"] == 0, (version, result)
        if not lookup_present(maps / "flow_map", key):
            return None
        return lookup_flow(maps / "flow_map", key)

    expected = (1, 60, 111, 222, 0x12)
    assert packet() == expected, version
    # Repeating the FIN and then removing the entry must stay idempotent and
    # must never create an entry for a suppressed packet.
    assert packet() == expected, version
    bpf("map", "delete", "pinned", maps / "flow_map", "key", "hex",
        *key.hex(" ").split())
    assert packet() is None, version


def check_policy(pins, work):
    maps = pins / "maps"
    bss = next(path for path in maps.iterdir() if path.name.endswith((".bss", "_bss")))
    update(bss, bytes(4), struct.pack("=B7xQ", 1, 1))
    original_mark = 0x123456
    original_priority = 7
    context = bytearray(192)
    struct.pack_into("=I", context, 8, original_mark)
    struct.pack_into("=I", context, 32, original_priority)
    (work / "ctx").write_bytes(context)

    for version in (4, 6):
        client = ipaddress.ip_address("192.0.2.1" if version == 4 else "2001:db8::1").packed
        remote = ipaddress.ip_address("198.51.100.2" if version == 4 else "2001:db8::2").packed
        for hook, program in ((1, "netqmon_ingress"), (2, "netqmon_egress")):
            source, destination = (client, remote) if hook == 1 else (remote, client)
            ports = (12345, 443) if hook == 1 else (443, 12345)
            ethernet = (REMOTE_MAC + CLIENT_MAC if hook == 1 else CLIENT_MAC + REMOTE_MAC)
            ethernet += struct.pack("!H", 0x800 if version == 4 else 0x86DD)
            udp = struct.pack("!HHHH", *ports, 8, 0)
            if version == 4:
                network = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0,
                                      source, destination)
            else:
                network = struct.pack("!IHBB16s16s", 6 << 28, 8, 17, 64, source, destination)
            (work / "packet").write_bytes(ethernet + network + udp)
            key = (struct.pack("=BBBBI", version, 17, 0, hook, 1)
                   + source.ljust(16, b"\0") + destination.ljust(16, b"\0")
                   + struct.pack("!HH", *ports))
            packet_count = 0

            def packet(expected_action, expected_mark=original_mark, accounted=True):
                nonlocal packet_count
                result = json.loads(bpf(
                    "-j", "prog", "run", "pinned", pins / "progs" / program,
                    "data_in", work / "packet", "ctx_in", work / "ctx",
                    "ctx_out", work / "ctx-out"))
                assert result["retval"] == expected_action, (version, hook, result)
                output = (work / "ctx-out").read_bytes()
                assert struct.unpack_from("=I", output, 8)[0] == expected_mark
                assert struct.unpack_from("=I", output, 32)[0] == original_priority
                packet_count += int(accounted)
                assert lookup_u64(maps / "flow_map", key) == packet_count

            packet(0)
            update(maps / "flow_verdict_map", key, verdict(1))
            packet(2)
            update(maps / "flow_verdict_map", key, verdict(2, 3))
            packet(0, original_mark | (3 << 25))
            bpf("map", "delete", "pinned", maps / "flow_verdict_map", "key", "hex",
                *key.hex(" ").split())
            endpoint = (struct.pack("!BBH", version, 17, 443) + client.ljust(16, b"\0")
                        + remote.ljust(16, b"\0") + CLIENT_MAC + bytes(2))
            update(maps / "endpoint_blocks", endpoint, verdict(1))
            packet(2)
            bpf("map", "delete", "pinned", maps / "endpoint_blocks", "key", "hex",
                *endpoint.hex(" ").split())
            packet(0)

            if hook == 2:
                update(maps / "observed_ifindexes", struct.pack("=I", 7), bytes([1]))
                struct.pack_into("=I", context, 36, 7)
                (work / "ctx").write_bytes(context)
                packet(0, accounted=False)
                update(maps / "flow_verdict_map", key, verdict(1))
                packet(2)
                bpf("map", "delete", "pinned", maps / "flow_verdict_map", "key", "hex",
                    *key.hex(" ").split())
                check_suppressed_egress_flags(pins, work, version, source, destination,
                                              ethernet)
                bpf("map", "delete", "pinned", maps / "observed_ifindexes", "key", "hex",
                    "07", "00", "00", "00")
                struct.pack_into("=I", context, 36, 0)
                (work / "ctx").write_bytes(context)

    assert lookup_u64(maps / "sample_counters", struct.pack("=I", 4)) == 8
    assert lookup_u64(maps / "sample_counters", struct.pack("=I", 1)) == 304

def check_raw_ip(pins, work):
    maps = pins / "maps"
    update(maps / "l3_ifindexes", struct.pack("=I", 1), bytes([1]))
    context = bytearray(192)
    (work / "ctx").write_bytes(context)

    for version in (4, 6):
        client = ipaddress.ip_address("203.0.113.3" if version == 4 else "2001:db8:1::3").packed
        remote = ipaddress.ip_address("198.51.100.4" if version == 4 else "2001:db8:2::4").packed
        for hook, program in ((1, "netqmon_ingress"), (2, "netqmon_egress")):
            source, destination = (client, remote) if hook == 1 else (remote, client)
            ports = (12346, 443) if hook == 1 else (443, 12346)
            udp = struct.pack("!HHHH", *ports, 8, 0)
            if version == 4:
                network = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0,
                                      source, destination)
            else:
                network = struct.pack("!IHBB16s16s", 6 << 28, 8, 17, 64, source, destination)
            (work / "packet").write_bytes(network + udp)
            key = (struct.pack("=BBBBI", version, 17, 0, hook, 1)
                   + source.ljust(16, b"\0") + destination.ljust(16, b"\0")
                   + struct.pack("!HH", *ports))

            def packet(expected_action, expected_packets):
                result = json.loads(bpf(
                    "-j", "prog", "run", "pinned", pins / "progs" / program,
                    "data_in", work / "packet", "ctx_in", work / "ctx"))
                assert result["retval"] == expected_action, (version, hook, result)
                assert lookup_u64(maps / "flow_map", key) == expected_packets

            packet(0, 1)
            update(maps / "flow_verdict_map", key, verdict(1))
            packet(2, 2)
            bpf("map", "delete", "pinned", maps / "flow_verdict_map", "key", "hex",
                *key.hex(" ").split())

    assert lookup_u64(maps / "sample_counters", struct.pack("=I", 4)) == 12
    assert lookup_u64(maps / "sample_counters", struct.pack("=I", 1)) == 456


def check_ipv6_extensions(pins, work):
    maps = pins / "maps"
    ifindex = struct.pack("=I", 1)
    bpf("map", "delete", "pinned", maps / "l3_ifindexes", "key", "hex",
        *ifindex.hex(" ").split())
    context = work / "ipv6-ctx"
    context.write_bytes(bytes(192))
    packet = work / "ipv6-packet"
    destination = ipaddress.IPv6Address("2001:db8:2::1").packed
    source_base = int(ipaddress.IPv6Address("2001:db8:3::"))
    udp = struct.pack("!HHHH", 443, 12345, 8, 0)
    # Hop-by-hop, routing, destination options, AH, then a first fragment.
    mixed_extensions = (bytes([43, 0]) + bytes(6) + bytes([60, 0]) + bytes(6)
                        + bytes([51, 0]) + bytes(6) + bytes([44, 1]) + bytes(10)
                        + struct.pack("!BBHI", 17, 0, 1, 0))
    six_extensions = (bytes([0, 0]) + bytes(6)) * 5 + bytes([17, 0]) + bytes(6)
    cases = (
        # name, next header, extension bytes, payload, flow protocol, ports, verdict
        ("mixed five headers", 0, mixed_extensions, udp, 17, udp[:4], 2),
        ("six headers reach accounting fallback", 0, six_extensions, udp, 17, udp[:4], 0),
        ("non-first fragment", 44, struct.pack("!BBHI", 17, 0, 8, 0),
         udp, 17, bytes(4), 0),
        ("short extension prefix", 0, bytes([17, 0, 0]), b"", 0, bytes(4), 0),
        ("truncated options", 0, bytes([17, 0]) + bytes(5), b"", 0, bytes(4), 0),
    )
    for raw in (False, True):
        ethernet = CLIENT_MAC + REMOTE_MAC + bytes.fromhex("86dd")
        if raw:
            update(maps / "l3_ifindexes", ifindex, bytes([1]))
            ethernet = b""
        for index, case in enumerate(cases, 1):
            name, next_header, extensions, payload, protocol, ports, action = case
            source = ipaddress.IPv6Address(source_base + index + raw * len(cases)).packed
            network = struct.pack("!IHBB16s16s", 6 << 28, len(extensions) + len(payload),
                                  next_header, 64, source, destination)
            packet.write_bytes(ethernet + network + extensions + payload)
            addresses = source + destination
            verdict_key = struct.pack("=BBBBI", 6, 17, 0, 2, 1) + addresses + udp[:4]
            flow_key = struct.pack("=BBBBI", 6, protocol, 0, 2, 1) + addresses + ports
            update(maps / "flow_verdict_map", verdict_key, verdict(1))
            result = json.loads(bpf(
                "-j", "prog", "run", "pinned", pins / "progs" / "netqmon_egress",
                "data_in", packet, "ctx_in", context))
            assert result["retval"] == action, (raw, name, result)
            assert lookup_u64(maps / "flow_map", flow_key) == 1, (raw, name)
            bpf("map", "delete", "pinned", maps / "flow_verdict_map", "key", "hex",
                *verdict_key.hex(" ").split())


def check_client_priority_packets(pins, work):
    maps = pins / "maps"
    client_map = maps / "qos_clients_empty"
    ingress_ports = maps / "qos_priority_ingress_ports"
    client_key = CLIENT_MAC + bytes(2)
    update(client_map, client_key,
           struct.pack("=IIIIQII", 0, 1, 4, 1, (1 << 63) - 1,
                       0x00520200, 0x00510200))
    update(ingress_ports, struct.pack("=I", 1), bytes([1]))
    context = bytearray(192)
    struct.pack_into("=I", context, 40, 1)
    (work / "ctx").write_bytes(context)
    # test_run rejects frames shorter than an Ethernet plus IP header; a
    # zero-filled L3 header still exercises the malformed-IPv4 drop path.
    for packet, expected in (
        (bytes.fromhex("ffffffffffff0200000000010806") + bytes(28), 0),
        (bytes.fromhex("0200000000020200000000010800") + bytes(20), 2),
    ):
        (work / "packet").write_bytes(packet)
        result = json.loads(bpf(
            "-j", "prog", "run", "pinned", pins / "progs" / "netqmon_ingress",
            "data_in", work / "packet", "ctx_in", work / "ctx"))
        assert result["retval"] == expected, result
    roots = maps / "qos_priority_roots"
    update(roots, struct.pack("=I", 1), bytes([1]))
    (work / "packet").write_bytes(CLIENT_MAC + REMOTE_MAC + bytes.fromhex("0806") + bytes(28))
    download_class = 0x00510200
    upload_class = 0x00520200
    application_class = 0x00511000
    bypass_class = 0x0051fffe
    for delivery, flags, incoming, action, outgoing in (
        (1, 2, upload_class, 0, download_class),
        (2, 2, upload_class, 2, bypass_class),
        (1, 0, application_class, 0, application_class),
        (1, 0, upload_class, 0, bypass_class),
    ):
        update(client_map, client_key, struct.pack(
            "=IIIIQII", 0, delivery, flags, 1, (1 << 63) - 1, upload_class, download_class))
        struct.pack_into("=I", context, 32, incoming)
        (work / "ctx").write_bytes(context)
        result = json.loads(bpf(
            "-j", "prog", "run", "pinned", pins / "progs" / "netqmon_egress",
            "data_in", work / "packet", "ctx_in", work / "ctx", "ctx_out", work / "ctx-out"))
        assert result["retval"] == action, (delivery, incoming, result)
        assert struct.unpack_from("=I", (work / "ctx-out").read_bytes(), 32)[0] == outgoing
    bpf("map", "delete", "pinned", roots, "key", "hex", "01", "00", "00", "00")
    bpf("map", "delete", "pinned", client_map, "key", "hex",
        *client_key.hex(" ").split())
    bpf("map", "delete", "pinned", ingress_ports, "key", "hex",
        "01", "00", "00", "00")


def check_missing_continuation(pins, work):
    maps = pins / "maps"
    bpf("map", "delete", "pinned", maps / "packet_stages", "key", "hex", "04", "00", "00", "00")
    result = json.loads(bpf("-j", "prog", "run", "pinned", pins / "progs" / "netqmon_ingress",
                            "data_in", work / "packet", "ctx_in", work / "ctx"))
    assert result["retval"] == 2, result


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run as root")
    if not os.path.ismount("/sys/fs/bpf"):
        run("mount", "-t", "bpf", "bpf", "/sys/fs/bpf")
    with tempfile.TemporaryDirectory(prefix="netqmon-bpf-context-") as tmp:
        work = Path(tmp)
        clang = ["clang", "-O2", "-g", "-target", "bpf", "-mcpu=v3", "-Wall", "-Werror",
                 "-D__sk_buff=netqmon_test_skb", "-I", str(ROOT / "bpf/include")]
        control = work / "control.c"
        control.write_text('#include "netqmon_bpf.h"\n'
                           '__attribute__((noinline)) int global_ctx(struct __sk_buff *skb) '
                           '{ return skb ? skb->len : 0; }\n'
                           'SEC("tc") int entry(struct __sk_buff *skb) { return global_ctx(skb); }\n'
                           'char LICENSE[] SEC("license") = "GPL";\n')
        run(*clang, "-c", control, "-o", work / "control.o")
        with tempfile.TemporaryDirectory(prefix="nqm-ctx-", dir="/sys/fs/bpf") as pin_dir:
            pins = Path(pin_dir)
            rejected = subprocess.run(
                [BPFTOOL, "prog", "loadall", str(work / "control.o"), str(pins / "control"),
                 "type", "classifier"], text=True, capture_output=True)
            assert rejected.returncode and "Caller passes invalid args" in rejected.stderr, rejected

        variants = [(name, defines, False) for name, defines in VARIANTS.items()]
        variants += [(f"mips32-{name}", defines + ["NETQMON_BPF_NO_SUBPROGRAMS"], True)
                     for name, defines in VARIANTS.items()]
        for name, defines, mips32 in variants:
            obj = work / "flow.bpf.o"
            run(*clang, *(f"-D{define}=1" for define in defines), "-c", ROOT / "bpf/flow.bpf.c",
                "-o", obj)
            check_subprogram_calls(obj, expected=not mips32)
            with tempfile.TemporaryDirectory(prefix="nqm-ctx-", dir="/sys/fs/bpf") as pin_dir:
                pins = Path(pin_dir)
                (pins / "maps").mkdir()
                try:
                    bpf("prog", "loadall", obj, pins / "progs", "type", "classifier",
                        "pinmaps", pins / "maps")
                    check_policy(pins, work)
                    if "NETQMON_QOS_PRIORITY" in defines:
                        check_client_priority_packets(pins, work)
                    check_raw_ip(pins, work)
                    check_ipv6_extensions(pins, work)
                    if (pins / "maps" / "packet_stages").exists():
                        check_missing_continuation(pins, work)
                finally:
                    # bpffs files must be unlinked before removing their directories.
                    shutil.rmtree(pins / "progs", ignore_errors=True)
                    shutil.rmtree(pins / "maps", ignore_errors=True)
            print(f"{name}: context-independent loading, policy, RAW IP, and IPv6 checks passed",
                  flush=True)


if __name__ == "__main__":
    main()
