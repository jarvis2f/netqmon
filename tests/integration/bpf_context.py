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
    "priority": ["NETQMON_QOS_PRIORITY"],
    "priority-path": ["NETQMON_QOS_PATH_PROBE", "NETQMON_QOS_PRIORITY"],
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


def patch_quality_rodata(obj, enabled):
    """Set the quality enable flags in the object's .rodata initial image."""
    data = bytearray(obj.read_bytes())
    assert data[:4] == b"\x7fELF" and data[4:6] == bytes([2, 1]), obj
    section_offset = struct.unpack_from("<Q", data, 40)[0]
    section_size, section_count, string_index = struct.unpack_from("<HHH", data, 58)
    sections = []
    for index in range(section_count):
        entry = struct.unpack_from(
            "<IIQQQQIIQQ", data, section_offset + index * section_size)
        sections.append({
            "name_offset": entry[0],
            "type": entry[1],
            "offset": entry[4],
            "size": entry[5],
            "link": entry[6],
            "entsize": entry[9],
        })

    def section_name(section):
        table = sections[string_index]
        start = table["offset"] + section["name_offset"]
        return data[start:data.index(0, start)].decode()

    rodata_index = next(
        index for index, section in enumerate(sections)
        if section_name(section) == ".rodata")
    rodata = sections[rodata_index]
    symtab = next(section for section in sections if section["type"] == 2)
    strtab = sections[symtab["link"]]
    targets = {
        "quality_basic_enabled": int(enabled),
        "quality_deep_enabled": int(enabled),
    }
    patched = set()
    for offset in range(symtab["offset"],
                        symtab["offset"] + symtab["size"],
                        symtab["entsize"] or 24):
        name_offset, _, _, section, value, size = struct.unpack_from(
            "<IBBHQQ", data, offset)
        if section != rodata_index:
            continue
        start = strtab["offset"] + name_offset
        name = data[start:data.index(0, start)].decode()
        if name in targets:
            assert size >= 1 and value < rodata["size"], (obj, name, value, size)
            data[rodata["offset"] + value] = targets[name]
            patched.add(name)
    assert patched == set(targets), (obj, sorted(patched))
    obj.write_bytes(data)


def configure_quality_control(pins):
    maps = pins / "maps"
    assert (maps / "quality_control").exists(), pins
    update(maps / "quality_control", struct.pack("=I", 0),
           struct.pack("=IIIII", 1, 0x1234, 0, 15, 0))


def ipv4_packet(protocol, transport):
    source = ipaddress.IPv4Address("203.0.113.50").packed
    destination = ipaddress.IPv4Address("198.51.100.53").packed
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 0, 0,
                         64, protocol, 0, source, destination)
    return header + transport


def quality_probe_packets():
    dns_payload = (struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
                   + bytes([0]) + struct.pack("!HH", 1, 1))
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns_payload), 0) + dns_payload
    tcp = struct.pack("!HHIIBBHHH", 53001, 443, 1000, 0, 0x50, 0x02, 65535, 0, 0)
    return (("dns", ipv4_packet(17, udp)), ("tcp-syn", ipv4_packet(6, tcp)))


def verdict(kind, tag=0):
    return (struct.pack("=QQ", time.monotonic_ns() + 60_000_000_000, 1)
            + bytes(32) + CLIENT_MAC + bytes(2) + struct.pack("=IB3x", tag, kind))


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
        (2, 2, upload_class, 0, bypass_class),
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


def check_missing_quality_stage(pins, work, quality_enabled):
    maps = pins / "maps"
    stages = maps / "packet_stages"
    keys = (6, 7)
    if not stages.exists():
        stages = maps / "quality_stages"
        keys = (0, 1)
    assert stages.exists(), sorted(path.name for path in maps.iterdir())
    update(maps / "l3_ifindexes", struct.pack("=I", 1), bytes([1]))
    context = work / "quality-ctx"
    context.write_bytes(bytes(192))
    packets = quality_probe_packets()
    baseline = {}
    for name, raw in packets:
        packet = work / f"quality-{name}"
        packet.write_bytes(raw)
        for program in ("netqmon_ingress", "netqmon_egress"):
            output = work / f"quality-{name}-{program}-out"
            result = json.loads(bpf(
                "-j", "prog", "run", "pinned", pins / "progs" / program,
                "data_in", packet, "data_out", output, "ctx_in", context))
            assert result["retval"] == 0, (quality_enabled, name, program, result)
            assert output.read_bytes() == raw, (name, program, "packet bytes changed")
            baseline[(name, program)] = result["retval"]
    if quality_enabled:
        # The stats prefix is read by the Rust reader as seven native u64s.
        info = json.loads(bpf("-j", "map", "show", "pinned", maps / "quality_stats"))
        assert info["bytes_value"] == 72, info
        # Freeze the unknown-RST limiter. This reset must be excluded before
        # consuming the general event budget, without creating a loss gap.
        stats = maps / "quality_stats"
        key = bytes(4)
        update(stats, key, struct.pack("=9Q", *([0] * 8), (1 << 64) - 1))
        rst = work / "quality-unknown-rst"
        rst.write_bytes(ipv4_packet(6, struct.pack("!HHIIBBHHH", 53003, 443, 0, 0,
                                                   0x50, 4, 65535, 0, 0)))
        result = json.loads(bpf("-j", "prog", "run", "pinned", pins / "progs" / "netqmon_ingress",
                                "data_in", rst, "ctx_in", context))
        assert result["retval"] == 0, result
        value = json.loads(bpf("-j", "map", "lookup", "pinned", stats,
                               "key", "hex", *key.hex(" ").split()))["value"]
        if isinstance(value, dict):
            assert value["excluded"] == 1 and value["next_ns"] == 0, value
        else:
            counters = struct.unpack("=9Q", bytes(int(byte, 16) for byte in value))
            assert counters[2:8] == (1, 0, 0, 0, 0, 0), counters
        # Fast Open needs both the accepted-data and SYN-only challenge keys.
        packet = work / "quality-tfo"
        tcp = struct.pack("!HHIIBBHHH", 53002, 443, 3000, 0, 0x50, 2, 65535, 0, 0)
        packet.write_bytes(ipv4_packet(6, tcp + bytes(12)))
        result = json.loads(bpf("-j", "prog", "run", "pinned", pins / "progs" / "netqmon_ingress",
                                "data_in", packet, "ctx_in", context))
        assert result["retval"] == 0, result
        for ack in (3001, 3013):
            challenge = (struct.pack("=I", ack) + ipaddress.IPv4Address("198.51.100.53").packed
                         + bytes(12) + struct.pack("!HBB", 443, 4, 0))
            bpf("map", "lookup", "pinned", maps / "quality_syn",
                "key", "hex", *challenge.hex(" ").split())
    for key in keys:
        bpf("map", "delete", "pinned", stages, "key", "hex",
            *struct.pack("=I", key).hex(" ").split())
    for name, raw in packets:
        packet = work / f"quality-{name}"
        for program in ("netqmon_ingress", "netqmon_egress"):
            output = work / f"quality-{name}-{program}-out"
            result = json.loads(bpf(
                "-j", "prog", "run", "pinned", pins / "progs" / program,
                "data_in", packet, "data_out", output, "ctx_in", context))
            assert result["retval"] == baseline[(name, program)], (
                quality_enabled, name, program, result)
            assert output.read_bytes() == raw, (
                quality_enabled, name, program, "missing quality stage changed packet bytes")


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
            quality_obj = work / "flow-quality.bpf.o"
            quality_obj.write_bytes(obj.read_bytes())
            patch_quality_rodata(quality_obj, True)
            for quality_enabled in (False, True):
                object_file = quality_obj if quality_enabled else obj
                with tempfile.TemporaryDirectory(prefix="nqm-ctx-", dir="/sys/fs/bpf") as pin_dir:
                    pins = Path(pin_dir)
                    (pins / "maps").mkdir()
                    try:
                        bpf("prog", "loadall", object_file, pins / "progs", "type", "classifier",
                            "pinmaps", pins / "maps")
                        if quality_enabled:
                            configure_quality_control(pins)
                        check_policy(pins, work)
                        if "NETQMON_QOS_PRIORITY" in defines:
                            check_client_priority_packets(pins, work)
                        check_raw_ip(pins, work)
                        check_ipv6_extensions(pins, work)
                        check_missing_quality_stage(pins, work, quality_enabled)
                        if (pins / "maps" / "packet_stages").exists():
                            check_missing_continuation(pins, work)
                    finally:
                        # bpffs files must be unlinked before removing their directories.
                        shutil.rmtree(pins / "progs", ignore_errors=True)
                        shutil.rmtree(pins / "maps", ignore_errors=True)
                mode = "enabled" if quality_enabled else "disabled"
                print(f"{name} quality {mode}: context-independent loading, policy, RAW IP, "
                      "IPv6, and quality-stage checks passed", flush=True)


if __name__ == "__main__":
    main()
