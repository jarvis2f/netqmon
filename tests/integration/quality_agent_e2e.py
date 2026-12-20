#!/usr/bin/env python3
"""Real built Agent + Collector network-quality integration test.

Run as root inside a disposable Linux network and mount namespace, for example:

    sudo unshare --net --mount --mount-proc sh -ec '
      exec python3 tests/integration/quality_agent_e2e.py \
        --agent target/debug/netqmon-agent \
        --collector target/debug/netqmon-collector
    '

The script refuses the host network/mount namespace and non-empty namespaces.
It confines all files to a temporary directory, runs the real built Agent in a
temporary chroot (with a fresh netns-scoped sysfs/procfs), creates isolated veth
segments and client/server helper namespaces, and uses synthetic credentials.
Logs and diagnostics never print tokens or credential files.

Opt-in ClickHouse traffic mode (`--storage-backend clickhouse`) reads only
NETQMON_TEST_CLICKHOUSE_{URL,DATABASE,USER,PASSWORD} from the environment. The
URL must be an http:// IPv4 loopback endpoint, NETQMON_TEST_CLICKHOUSE_DATABASE
names an existing admin context (for example `default`), and the script creates
a fresh randomly named one-time database that must not already exist and must be
empty before the Collector starts. It never runs DROP/TRUNCATE/DELETE/ALTER on
the test server and leaves the one-time database in place; the Collector uses
the real ClickHouse configuration while quality remains in its independent
quality.sqlite3 database. Real forwarded telemetry must be committed to
ClickHouse and stay unchanged across Collector restart and quality batch replay;
the Collector talks to the existing mock-classifierd helper (a repository
example binary) in this mode so real telemetry batches are accepted instead of
waiting for a classifier.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from pathlib import Path


CLIENT_IP = "10.250.10.2"
CLIENT_PREFIX = "24"
GATEWAY_LAN_IP = "10.250.10.1"
GATEWAY_WAN_IP = "10.250.20.1"
SERVER_IP = "10.250.20.2"
LAN_IF = "nqm-lan"
WAN_IF = "nqm-wan"
CLIENT_IF = "nqm-cli"
SERVER_IF = "nqm-srv"
TCP_PROBE_PORT = 18443
TCP_PASSIVE_PORT = 18444
DNS_PORT = 53
TARGET_TCP = "e2e-tcp"
TARGET_DNS = "e2e-dns"
TARGET_ICMP = "e2e-icmp"
PROTOCOL_VERSION = 1
QUALITY_MIME = "application/x-protobuf"
MAX_BODY = 1024 * 1024
CLICKHOUSE_URL_ENV = "NETQMON_TEST_CLICKHOUSE_URL"
CLICKHOUSE_DATABASE_ENV = "NETQMON_TEST_CLICKHOUSE_DATABASE"
CLICKHOUSE_USER_ENV = "NETQMON_TEST_CLICKHOUSE_USER"
CLICKHOUSE_PASSWORD_ENV = "NETQMON_TEST_CLICKHOUSE_PASSWORD"
CLICKHOUSE_DEFAULT_PORT = 8123
CLICKHOUSE_QUERY_TIMEOUT = 10.0


class StageError(RuntimeError):
    """Failure with a clear test stage."""


class ClickHouseRequestError(RuntimeError):
    """Failure talking to the disposable test ClickHouse server."""


def unix_ms() -> int:
    return int(time.time() * 1000)


def random_hex(nbytes: int) -> str:
    return os.urandom(nbytes).hex()


def parse_link_names(output: str) -> set[str]:
    names: set[str] = set()
    for line in output.splitlines():
        match = re.match(r"^\d+:\s+([^:@\s]+)", line.strip())
        if match:
            names.add(match.group(1))
    return names


def read_text_tail(path: Path, limit: int = 4000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return "(log unavailable)"
    text = data[-limit:].decode("utf-8", "replace").strip()
    return text or "(log empty)"


def parse_credentials_file(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return result
    for key in ("gateway_id", "agent_token"):
        match = re.search(rf"(?m)^\s*{key}\s*=\s*[\"']([^\"']+)[\"']\s*$", text)
        if match:
            result[key] = match.group(1)
    return result


def sanitize_text(text: str, secrets: set[str]) -> str:
    sanitized = text
    for secret in sorted((value for value in secrets if value), key=len, reverse=True):
        if len(secret) >= 4:
            sanitized = sanitized.replace(secret, "<redacted>")
    sanitized = re.sub(
        r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1<redacted>", sanitized
    )
    sanitized = re.sub(
        r"(?i)((?:agent_token|enrollment_token|session_token|password)\s*[=:]\s*)"
        r"[\"']?[^\"'\s,}]+[\"']?",
        r"\1<redacted>",
        sanitized,
    )
    sanitized = re.sub(
        r"(?i)((?:x-clickhouse-key|netqmon_(?:test_)?clickhouse_password)\s*[=:]\s*)"
        r"[^\r\n]+",
        r"\1<redacted>",
        sanitized,
    )
    return sanitized


def validate_clickhouse_identifier(raw: str, label: str) -> str:
    if not isinstance(raw, str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]{0,95}", raw
    ):
        raise StageError(
            f"{label} must be a simple ASCII ClickHouse identifier "
            "(letters, digits, underscore; not starting with a digit)"
        )
    if raw.lower() in {
        "information_schema",
        "system",
        "_temporary_and_external_tables",
    }:
        raise StageError(f"{label} must not name a ClickHouse system database")
    return raw


def validate_clickhouse_loopback_url(raw: str) -> tuple[str, str, int]:
    if not isinstance(raw, str) or not raw.strip():
        raise StageError(f"{CLICKHOUSE_URL_ENV} must be set to an http:// loopback URL")
    value = raw.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise StageError(f"{CLICKHOUSE_URL_ENV} contains control characters")
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError as exc:
        raise StageError(f"{CLICKHOUSE_URL_ENV} is not a valid URL") from exc
    if parsed.scheme.lower() != "http":
        raise StageError(f"{CLICKHOUSE_URL_ENV} must use http://")
    if parsed.username is not None or parsed.password is not None:
        raise StageError(
            f"{CLICKHOUSE_URL_ENV} must not embed credentials; use "
            f"{CLICKHOUSE_USER_ENV} and {CLICKHOUSE_PASSWORD_ENV}"
        )
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise StageError(
            f"{CLICKHOUSE_URL_ENV} must be a bare http://loopback:port URL"
        )
    host = parsed.hostname
    if not host:
        raise StageError(f"{CLICKHOUSE_URL_ENV} is missing a host")
    host = host.lower()
    try:
        port = parsed.port
    except ValueError as exc:
        raise StageError(f"{CLICKHOUSE_URL_ENV} has an invalid port") from exc
    if port is None:
        port = CLICKHOUSE_DEFAULT_PORT
    if not (1 <= port <= 65535):
        raise StageError(f"{CLICKHOUSE_URL_ENV} must use a port between 1 and 65535")
    if host == "localhost":
        try:
            infos = socket.getaddrinfo("localhost", port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise StageError(
                f"{CLICKHOUSE_URL_ENV} host localhost could not be resolved"
            ) from exc
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for info in infos:
            try:
                address = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
            except ValueError as exc:
                raise StageError(
                    f"{CLICKHOUSE_URL_ENV} host localhost resolved to an invalid address"
                ) from exc
            if not address.is_loopback:
                raise StageError(
                    f"{CLICKHOUSE_URL_ENV} host localhost must resolve only to loopback addresses"
                )
            addresses.append(address)
        ipv4 = [address for address in addresses if address.version == 4]
        if not ipv4:
            raise StageError(
                f"{CLICKHOUSE_URL_ENV} must resolve to an IPv4 loopback address "
                "for the Collector ClickHouse client"
            )
        host = str(ipv4[0])
    else:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise StageError(
                f"{CLICKHOUSE_URL_ENV} host must be localhost or an IPv4 loopback address"
            ) from exc
        if address.version != 4 or not address.is_loopback:
            raise StageError(
                f"{CLICKHOUSE_URL_ENV} must point to an IPv4 loopback address"
            )
        host = str(address)
    normalized = f"http://{host}:{port}"
    return normalized, host, port


def validate_clickhouse_header_value(
    value: str | None, env_name: str
) -> str | None:
    if value is None or value == "":
        return None
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
        raise StageError(
            f"{env_name} must contain printable ASCII characters without CR/LF"
        )
    return value


class ClickHouseTestConfig:
    def __init__(
        self,
        *,
        url: str,
        host: str,
        port: int,
        admin_database: str,
        test_database: str,
        user: str | None,
        password: str | None,
    ) -> None:
        self.url = url
        self.host = host
        self.port = port
        self.admin_database = admin_database
        self.test_database = test_database
        self.user = user
        self.password = password


def load_clickhouse_test_config(
    environ: dict[str, str] | None = None,
) -> ClickHouseTestConfig:
    env = os.environ if environ is None else environ
    raw_url = env.get(CLICKHOUSE_URL_ENV)
    if raw_url is None or not raw_url.strip():
        raise StageError(f"{CLICKHOUSE_URL_ENV} is required for ClickHouse mode")
    url, host, port = validate_clickhouse_loopback_url(raw_url)
    raw_database = env.get(CLICKHOUSE_DATABASE_ENV)
    if raw_database is None or not raw_database.strip():
        raise StageError(f"{CLICKHOUSE_DATABASE_ENV} is required for ClickHouse mode")
    admin_database = validate_clickhouse_identifier(
        raw_database.strip(), CLICKHOUSE_DATABASE_ENV
    )
    user = validate_clickhouse_header_value(
        env.get(CLICKHOUSE_USER_ENV), CLICKHOUSE_USER_ENV
    )
    password = validate_clickhouse_header_value(
        env.get(CLICKHOUSE_PASSWORD_ENV), CLICKHOUSE_PASSWORD_ENV
    )
    test_database = f"netqmon_quality_e2e_{os.getpid()}_{unix_ms()}_{random_hex(6)}"
    test_database = validate_clickhouse_identifier(
        test_database, "generated ClickHouse test database"
    )
    if test_database == admin_database:
        raise StageError("generated ClickHouse test database must be distinct")
    return ClickHouseTestConfig(
        url=url,
        host=host,
        port=port,
        admin_database=admin_database,
        test_database=test_database,
        user=user,
        password=password,
    )


_FORBIDDEN_CLICKHOUSE_SQL = re.compile(
    r"\b(?:ALTER|DELETE|DETACH|DROP|KILL|RENAME|TRUNCATE)\b", re.IGNORECASE
)


def validate_clickhouse_sql(sql: str) -> str:
    stripped = sql.strip().rstrip(";").strip()
    if not stripped:
        raise ClickHouseRequestError("empty ClickHouse statement")
    if _FORBIDDEN_CLICKHOUSE_SQL.search(stripped):
        raise ClickHouseRequestError(
            "refusing destructive or mutating ClickHouse statement in test"
        )
    return stripped


def clickhouse_quote(value: str) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise StageError("invalid value for ClickHouse string literal")
    escaped = (
        value.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f"'{escaped}'"


def parse_clickhouse_int(value: object) -> int:
    if isinstance(value, bool):
        raise ClickHouseRequestError("unexpected boolean ClickHouse integer value")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 10)
        except ValueError as exc:
            raise ClickHouseRequestError(
                "unexpected ClickHouse integer value"
            ) from exc
    raise ClickHouseRequestError("unexpected ClickHouse integer value")


def clickhouse_traffic_fingerprint(snapshot: dict) -> dict:
    keys = (
        "batches",
        "gateways",
        "total_bytes",
        "upload_bytes",
        "download_bytes",
        "packets",
        "flow_count",
        "max_migration",
        "quality_tables",
    )
    return {key: snapshot[key] for key in keys}


def decode_varint(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated varint")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 70:
            raise ValueError("varint overflow")


def decode_fields(data: bytes) -> list[tuple[int, int, object]]:
    fields: list[tuple[int, int, object]] = []
    offset = 0
    while offset < len(data):
        tag, offset = decode_varint(data, offset)
        field = tag >> 3
        wire = tag & 7
        if field == 0:
            raise ValueError("invalid protobuf field zero")
        if wire == 0:
            value, offset = decode_varint(data, offset)
        elif wire == 1:
            if offset + 8 > len(data):
                raise ValueError("truncated fixed64")
            value = data[offset : offset + 8]
            offset += 8
        elif wire == 2:
            length, offset = decode_varint(data, offset)
            if offset + length > len(data):
                raise ValueError("truncated length-delimited field")
            value = data[offset : offset + length]
            offset += length
        elif wire == 5:
            if offset + 4 > len(data):
                raise ValueError("truncated fixed32")
            value = data[offset : offset + 4]
            offset += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
        fields.append((field, wire, value))
    return fields


def decode_quality_batch_identity(body: bytes) -> tuple[str, str, int]:
    gateway = ""
    stream = ""
    sequence = 0
    for field, wire, value in decode_fields(body):
        if field == 1 and wire == 2:
            gateway = bytes(value).decode("utf-8")
        elif field == 3 and wire == 2:
            stream = bytes(value).decode("utf-8")
        elif field == 4 and wire == 0:
            sequence = int(value)
    return gateway, stream, sequence


def decode_quality_ack_identity(body: bytes) -> tuple[str, str, int, int]:
    gateway = ""
    stream = ""
    sequence = 0
    version = 0
    for field, wire, value in decode_fields(body):
        if field == 1 and wire == 2:
            gateway = bytes(value).decode("utf-8")
        elif field == 2 and wire == 2:
            stream = bytes(value).decode("utf-8")
        elif field == 3 and wire == 0:
            sequence = int(value)
        elif field == 4 and wire == 0:
            version = int(value)
    return gateway, stream, sequence, version


def build_dns_query(qname: str, txid: int | None = None) -> tuple[int, bytes]:
    if txid is None:
        txid = int.from_bytes(os.urandom(2), "big")
    encoded = bytearray()
    for label in qname.rstrip(".").split("."):
        if not label or len(label) > 63:
            raise ValueError("invalid DNS label")
        encoded.append(len(label))
        encoded.extend(label.encode("ascii"))
    encoded.append(0)
    packet = (
        txid.to_bytes(2, "big")
        + (0x0100).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + bytes(encoded)
        + (1).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
    )
    return txid, packet


def build_dns_response(query: bytes) -> bytes | None:
    if len(query) < 17:
        return None
    qdcount = int.from_bytes(query[4:6], "big")
    if qdcount != 1:
        return None
    offset = 12
    while True:
        if offset >= len(query):
            return None
        length = query[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0 or offset + length > len(query):
            return None
        offset += length
    end = offset + 4
    if end > len(query):
        return None
    question = query[12:end]
    header = bytearray(query[:12])
    header[2:4] = (0x8180).to_bytes(2, "big")
    header[4:6] = (1).to_bytes(2, "big")
    header[6:8] = (0).to_bytes(2, "big")
    header[8:10] = (0).to_bytes(2, "big")
    header[10:12] = (0).to_bytes(2, "big")
    return bytes(header) + question


def desired_settings() -> dict:
    return {
        "enabled": True,
        "passive_enabled": True,
        "active_enabled": True,
        "deep_enabled": False,
        "retransmission_enabled": False,
        "congestion_enabled": False,
        "upload_bps": 0,
        "download_bps": 0,
        "targets": [
            {
                "id": TARGET_TCP,
                "label": "Local TCP probe",
                "host": SERVER_IP,
                "family": "ipv4",
                "method": "tcp",
                "port": TCP_PROBE_PORT,
                "path": WAN_IF,
                "interval_seconds": 10,
                "timeout_ms": 2000,
                "enabled": True,
                "confirmed": True,
            },
            {
                "id": TARGET_DNS,
                "label": "Local DNS probe",
                "host": SERVER_IP,
                "family": "ipv4",
                "method": "dns",
                "port": DNS_PORT,
                "path": WAN_IF,
                "interval_seconds": 10,
                "timeout_ms": 2000,
                "enabled": True,
                "confirmed": True,
            },
            {
                "id": TARGET_ICMP,
                "label": "Local ICMP probe",
                "host": SERVER_IP,
                "family": "ipv4",
                "method": "icmp",
                "port": 0,
                "path": WAN_IF,
                "interval_seconds": 2,
                "timeout_ms": 2000,
                "enabled": True,
                "confirmed": True,
            },
        ],
    }


def internal_netns_server(
    bind_ip: str, tcp_ports: list[int], dns_port: int, ready_path: str
) -> int:
    stop = threading.Event()
    tcp_sockets: list[socket.socket] = []
    udp_socket: socket.socket | None = None
    try:
        for port in tcp_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind_ip, port))
            sock.listen(16)
            sock.settimeout(0.25)
            tcp_sockets.append(sock)
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp_socket.bind((bind_ip, dns_port))
        udp_socket.settimeout(0.25)
    except OSError as exc:
        for sock in tcp_sockets:
            try:
                sock.close()
            except OSError:
                pass
        if udp_socket is not None:
            udp_socket.close()
        print(f"server bind failed: {exc}", file=sys.stderr, flush=True)
        return 1

    def tcp_loop(sock: socket.socket) -> None:
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                # The handshake has already completed when accept() returns;
                # probes and passive clients send no application payload.
                conn.close()
            except OSError:
                pass

    def dns_loop() -> None:
        assert udp_socket is not None
        while not stop.is_set():
            try:
                data, peer = udp_socket.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            response = build_dns_response(data)
            if response:
                try:
                    udp_socket.sendto(response, peer)
                except OSError:
                    pass

    threads = [
        threading.Thread(target=tcp_loop, args=(sock,), daemon=True)
        for sock in tcp_sockets
    ]
    threads.append(threading.Thread(target=dns_loop, daemon=True))
    for thread in threads:
        thread.start()
    ready = Path(ready_path)
    temporary = ready.with_name(ready.name + f".{os.getpid()}.tmp")
    temporary.write_text("ready\n", encoding="ascii")
    fsync_path(temporary)
    os.replace(temporary, ready)
    try:
        while not stop.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        for sock in tcp_sockets:
            try:
                sock.close()
            except OSError:
                pass
        if udp_socket is not None:
            udp_socket.close()
    return 0


def fsync_path(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def internal_tcp_client(host: str, port: int, count: int = 1) -> int:
    for _ in range(max(1, count)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        try:
            sock.connect((host, port))
            time.sleep(0.02)
        finally:
            sock.close()
    return 0


def internal_dns_client(host: str, port: int) -> int:
    txid, query = build_dns_query("netqmon-e2e.test")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    try:
        sock.sendto(query, (host, port))
        data, _ = sock.recvfrom(4096)
        if len(data) < 12:
            raise RuntimeError("short DNS response")
        if int.from_bytes(data[:2], "big") != txid:
            raise RuntimeError("DNS response transaction mismatch")
        if not (data[2] & 0x80):
            raise RuntimeError("DNS response missing QR flag")
        if data[3] & 0x0F != 0:
            raise RuntimeError("DNS response returned non-zero rcode")
    finally:
        sock.close()
    return 0


def run_cmd(args: list[str], *, timeout: float = 20.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"command timed out: {' '.join(args)}") from exc
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-1200:]
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(args)}: {detail}"
        )
    return proc


def http_request(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        request_headers = dict(headers or {})
        request_headers.setdefault("Connection", "close")
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        data = response.read()
        normalized = {key.lower(): value for key, value in response.getheaders()}
        return response.status, normalized, data
    finally:
        conn.close()


class ClickHouseTestClient:
    """Strict read/create-only ClickHouse HTTP client for the disposable test DB.

    The client never sends destructive statements, never logs request headers or
    credentials, and is only constructed from a validated loopback configuration.
    """

    def __init__(
        self, config: ClickHouseTestConfig, secrets: set[str]
    ) -> None:
        self.config = config
        self.secrets = secrets

    def _sanitize(self, text: str) -> str:
        sanitized = sanitize_text(text, self.secrets)
        if self.config.password:
            sanitized = sanitized.replace(self.config.password, "<redacted>")
        return sanitized

    def _request(
        self,
        sql: str,
        *,
        database: str,
        timeout: float = CLICKHOUSE_QUERY_TIMEOUT,
    ) -> str:
        statement = validate_clickhouse_sql(sql)
        target = validate_clickhouse_identifier(database, "ClickHouse query database")
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Connection": "close",
        }
        if self.config.user is not None:
            headers["X-ClickHouse-User"] = self.config.user
        if self.config.password is not None:
            headers["X-ClickHouse-Key"] = self.config.password
        path = "/?database=" + urllib.parse.quote(target, safe="")
        connection = http.client.HTTPConnection(
            self.config.host, self.config.port, timeout=timeout
        )
        try:
            try:
                connection.request(
                    "POST", path, body=statement.encode("utf-8"), headers=headers
                )
                response = connection.getresponse()
                body = response.read()
                status = response.status
            except (OSError, http.client.HTTPException, ValueError) as exc:
                raise ClickHouseRequestError(
                    "ClickHouse request failed: "
                    f"{type(exc).__name__}: {self._sanitize(str(exc))}"
                ) from exc
        finally:
            connection.close()
        text = body.decode("utf-8", "replace")
        if status != 200:
            detail = self._sanitize(text.strip()[-1200:])
            raise ClickHouseRequestError(
                f"ClickHouse request returned HTTP {status}: {detail}"
            )
        return text

    def query_json(
        self,
        sql: str,
        *,
        database: str | None = None,
        timeout: float = CLICKHOUSE_QUERY_TIMEOUT,
    ) -> list[dict]:
        target = (
            self.config.test_database if database is None else database
        )
        statement = validate_clickhouse_sql(sql)
        if not re.search(r"\bFORMAT\s+[A-Za-z0-9_]+\s*$", statement, re.IGNORECASE):
            statement += " FORMAT JSON"
        text = self._request(statement, database=target, timeout=timeout)
        try:
            payload = json.loads(text) if text.strip() else {}
        except json.JSONDecodeError as exc:
            raise ClickHouseRequestError(
                "ClickHouse returned invalid JSON"
            ) from exc
        rows = payload.get("data")
        if not isinstance(rows, list) or not all(
            isinstance(row, dict) for row in rows
        ):
            raise ClickHouseRequestError(
                "ClickHouse JSON response missing data rows"
            )
        return rows

    def query_int(
        self,
        sql: str,
        *,
        database: str | None = None,
        timeout: float = CLICKHOUSE_QUERY_TIMEOUT,
    ) -> int:
        rows = self.query_json(sql, database=database, timeout=timeout)
        if len(rows) != 1 or len(rows[0]) != 1:
            raise ClickHouseRequestError(
                "expected a single ClickHouse integer result"
            )
        return parse_clickhouse_int(next(iter(rows[0].values())))

    def ping(self, *, database: str) -> None:
        if self.query_int("SELECT 1 AS value", database=database) != 1:
            raise ClickHouseRequestError("ClickHouse ping returned unexpected result")

    def create_fresh_database(
        self, name: str, *, admin_database: str | None = None
    ) -> None:
        validated = validate_clickhouse_identifier(name, "ClickHouse test database")
        admin = (
            self.config.admin_database if admin_database is None else admin_database
        )
        admin = validate_clickhouse_identifier(admin, "ClickHouse admin database")
        if validated == admin:
            raise StageError(
                "refusing to use the shared admin database as the test database"
            )
        exists_sql = (
            "SELECT count() AS value FROM system.databases WHERE name = "
            + clickhouse_quote(validated)
        )
        if self.query_int(exists_sql, database=admin) != 0:
            raise StageError(
                "refusing existing ClickHouse database; a fresh one-time test "
                "database is required"
            )
        # Deliberately no IF NOT EXISTS and no DROP: creating once fails if the
        # database appeared concurrently, and the test never deletes databases.
        self._request(f"CREATE DATABASE {validated}", database=admin)
        if self.query_int(exists_sql, database=admin) != 1:
            raise StageError("ClickHouse test database was not created")
        tables_sql = (
            "SELECT count() AS value FROM system.tables WHERE database = "
            + clickhouse_quote(validated)
        )
        if self.query_int(tables_sql, database=admin) != 0:
            raise StageError("new ClickHouse test database is not empty")


def base_process_env(home: str, tmpdir: str) -> dict[str, str]:
    return {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": home,
        "TMPDIR": tmpdir,
        "LANG": "C",
        "LC_ALL": "C",
    }


class CollectorManager:
    def __init__(self, e2e: "QualityAgentE2E", binary: Path) -> None:
        self.e2e = e2e
        self.binary = binary
        self.workdir = e2e.workdir
        assert self.workdir is not None
        self.public_port = e2e.free_port()
        self.internal_port = e2e.free_port()
        self.log_path = self.workdir / "collector.log"
        self.process: subprocess.Popen[bytes] | None = None

    def env(self) -> dict[str, str]:
        env = base_process_env(str(self.workdir), str(self.workdir))
        dead = "http://127.0.0.1:1"
        rust_log = os.environ.get("NETQMON_E2E_RUST_LOG", "info")
        env.update(
            {
                "NETQMON_UI_ADDR": "off",
                "NETQMON_STORAGE_BACKEND": self.e2e.args.storage_backend,
                "NETQMON_DPI_ENABLED": "false",
                "NETQMON_FLOW_SAMPLE_MATCHING_ENABLED": "false",
                "NETQMON_COLLECTOR_PUBLIC_ADDR": f"127.0.0.1:{self.public_port}",
                "NETQMON_COLLECTOR_INTERNAL_ADDR": f"127.0.0.1:{self.internal_port}",
                "NETQMON_COLLECTOR_ENROLLMENT_TOKEN": self.e2e.enrollment_token,
                "NETQMON_COLLECTOR_DATABASE_PATH": str(self.workdir / "netqmon.db"),
                "NETQMON_COLLECTOR_POLICY_DB_PATH": str(self.workdir / "policies.db"),
                "NETQMON_QUALITY_DB_PATH": str(self.workdir / "quality.sqlite3"),
                "NETQMON_COLLECTOR_GEO_DIR": str(self.workdir / "geo"),
                "NETQMON_COLLECTOR_MAC_DATASET_PATH": str(
                    self.workdir / "mac-prefixes.json"
                ),
                "NETQMON_COLLECTOR_MAC_DATASET_SOURCE_URL": dead,
                "NETQMON_GEO_CITY_URL": dead + "/city",
                "NETQMON_GEO_ASN_URL": dead + "/asn",
                "NETQMON_CLOUD_API_URL": dead,
                "NETQMON_LICENSE_STATE_PATH": str(self.workdir / "license.json"),
                "NETQMON_CLASSIFIER_SOCKET": str(self.workdir / "classifierd.sock"),
                "NETQMON_ICON_CACHE_PATH": str(self.workdir / "icons.sqlite3"),
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
                "RUST_LOG": rust_log,
            }
        )
        if self.e2e.args.storage_backend == "clickhouse":
            config = self.e2e.clickhouse_config
            if config is None:
                raise StageError("ClickHouse configuration was not validated")
            env["NETQMON_CLICKHOUSE_URL"] = config.url
            env["NETQMON_CLICKHOUSE_DATABASE"] = config.test_database
            if config.user is not None:
                env["NETQMON_CLICKHOUSE_USER"] = config.user
            if config.password is not None:
                env["NETQMON_CLICKHOUSE_PASSWORD"] = config.password
        return env

    def start(self, timeout: float) -> None:
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError("collector already running")
        handle = open(self.log_path, "ab", buffering=0)
        try:
            self.process = subprocess.Popen(
                [str(self.binary)],
                cwd=str(self.workdir),
                env=self.env(),
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
            )
        finally:
            handle.close()
        started = time.monotonic()
        deadline = started + timeout
        last_error = "health endpoint did not answer"
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise StageError(
                    "collector exited during startup with code "
                    f"{self.process.returncode}; log tail:\n{self.e2e.sanitized_tail(self.log_path)}"
                )
            try:
                public_status, _, _ = http_request(
                    self.public_port, "GET", "/health", timeout=0.5
                )
                internal_status, _, _ = http_request(
                    self.internal_port, "GET", "/internal/health", timeout=0.5
                )
                if public_status == 200 and internal_status == 200:
                    return
                last_error = f"health returned {public_status}/{internal_status}"
            except (OSError, http.client.HTTPException) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            time.sleep(0.05)
        self.kill()
        raise StageError(
            f"collector startup timed out ({last_error}); log tail:\n"
            f"{self.e2e.sanitized_tail(self.log_path)}"
        )

    def stop(self, timeout: float) -> dict:
        if self.process is None:
            return {"stopped": True, "already_stopped": True}
        process = self.process
        forced = False
        if process.poll() is None:
            try:
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                forced = True
                process.kill()
                process.wait(timeout=5.0)
        code = process.returncode
        self.process = None
        return {"stopped": True, "forced": forced, "exit_code": code}

    def kill(self) -> None:
        if self.process is not None and self.process.poll() is None:
            try:
                self.process.kill()
                self.process.wait(timeout=5.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        self.process = None


class ProxyState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.path_counts: collections.Counter[tuple[str, int]] = collections.Counter()
        self.quality_requests = 0
        self.captured: list[dict] = []
        self.capture_count = 0
        self.errors = 0
        self.active = 0

    def begin_request(self) -> None:
        with self.lock:
            self.active += 1

    def end_request(self) -> None:
        with self.lock:
            self.active = max(0, self.active - 1)

    def active_count(self) -> int:
        with self.lock:
            return self.active

    def captured_count(self) -> int:
        with self.lock:
            return self.capture_count

    def record_path(self, path: str, status: int) -> None:
        with self.lock:
            self.path_counts[(path, status)] += 1

    def record_error(self) -> None:
        with self.lock:
            self.errors += 1

    def record_quality_batch(
        self, path: str, body: bytes, headers: dict[str, str]
    ) -> None:
        with self.lock:
            self.quality_requests += 1
            self.capture_count += 1
            self.captured.append(
                {
                    "index": self.capture_count,
                    "path": path,
                    "body": bytes(body),
                    "headers": dict(headers),
                }
            )
            if len(self.captured) > 32:
                self.captured.pop(0)

    def count_path(self, path: str, status: int | None = None) -> int:
        with self.lock:
            return sum(
                count
                for (recorded_path, recorded_status), count in self.path_counts.items()
                if recorded_path == path
                and (status is None or recorded_status == status)
            )

    def stats(self) -> dict:
        with self.lock:
            by_path: dict[str, dict[str, int]] = {}
            for (path, status), count in self.path_counts.items():
                by_path.setdefault(path, {})[str(status)] = count
            return {
                "quality_requests": self.quality_requests,
                "capture_count": self.capture_count,
                "errors": self.errors,
                "active": self.active,
                "paths": by_path,
            }


class ProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: "_ProxyServer"

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        self._forward()

    def do_POST(self) -> None:
        self._forward()

    def do_PUT(self) -> None:
        self._forward()

    def _forward(self) -> None:
        state = self.server.proxy_state
        state.begin_request()
        try:
            self._forward_inner(state)
        finally:
            state.end_request()

    def _forward_inner(self, state: ProxyState) -> None:
        if self.headers.get("Transfer-Encoding"):
            self._short_reply(502, b"chunked request unsupported")
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            self._short_reply(400, b"bad content length")
            return
        if length < 0 or length > MAX_BODY:
            self._short_reply(413, b"body too large")
            return
        body = self.rfile.read(length) if length else b""
        skip = {
            "host",
            "connection",
            "proxy-connection",
            "transfer-encoding",
            "content-length",
            "expect",
            "keep-alive",
            "upgrade",
        }
        forward: dict[str, str] = {}
        for key, value in self.headers.items():
            if key.lower() in skip:
                continue
            forward[key] = value
        request_body = body if self.command in ("POST", "PUT", "PATCH") else None
        try:
            conn = http.client.HTTPConnection(
                "127.0.0.1", self.server.target_port, timeout=30.0
            )
            try:
                conn.request(self.command, self.path, body=request_body, headers=forward)
                response = conn.getresponse()
                response_body = response.read()
                status = response.status
                reason = response.reason
                response_headers = response.getheaders()
            finally:
                conn.close()
        except Exception:
            state.record_error()
            self._short_reply(502, b"upstream unavailable")
            return
        path_only = self.path.split("?", 1)[0]
        state.record_path(path_only, status)
        if path_only == "/v1/ingest/quality" and status == 200 and body:
            state.record_quality_batch(path_only, body, forward)
        self.send_response(status, reason)
        for key, value in response_headers:
            if key.lower() in {
                "connection",
                "keep-alive",
                "transfer-encoding",
                "content-length",
                "date",
                "server",
            }:
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(response_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and response_body:
            try:
                self.wfile.write(response_body)
            except (BrokenPipeError, ConnectionResetError):
                pass
        self.close_connection = True

    def _short_reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True


class _ProxyServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    proxy_state: ProxyState
    target_port: int


class TinyProxy:
    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.state = ProxyState()
        self.server: _ProxyServer | None = None
        self.thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> None:
        self.server = _ProxyServer(("127.0.0.1", 0), ProxyHandler)
        self.server.proxy_state = self.state
        self.server.target_port = self.target_port
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def stop(self) -> None:
        if self.server is not None:
            try:
                self.server.shutdown()
            except Exception:
                pass
            try:
                self.server.server_close()
            except Exception:
                pass
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=3.0)
            self.thread = None


class InternalApi:
    def __init__(
        self, port: int, username: str, password: str, secrets: set[str]
    ) -> None:
        self.port = port
        self.username = username
        self.password = password
        self.secrets = secrets
        self.token: str | None = None

    def authenticate(self) -> None:
        body = json.dumps(
            {"username": self.username, "password": self.password}
        ).encode()
        status, _, data = http_request(
            self.port,
            "POST",
            "/internal/auth/setup",
            body,
            {"Content-Type": "application/json"},
            timeout=5.0,
        )
        if status == 200:
            self.token = json.loads(data)["data"]["session_token"]
            self.secrets.add(self.token)
            return
        if status == 409:
            self.login()
            return
        raise StageError(f"internal auth setup failed: HTTP {status}")

    def login(self) -> None:
        body = json.dumps(
            {"username": self.username, "password": self.password}
        ).encode()
        status, _, data = http_request(
            self.port,
            "POST",
            "/internal/auth/login",
            body,
            {"Content-Type": "application/json"},
            timeout=5.0,
        )
        if status != 200:
            raise StageError(f"internal auth login failed: HTTP {status}")
        self.token = json.loads(data)["data"]["session_token"]
        self.secrets.add(self.token)

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 8.0,
        retry_auth: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        if self.token is None:
            self.authenticate()
        merged = {"Authorization": f"Bearer {self.token}"}
        if headers:
            merged.update(headers)
        status, response_headers, data = http_request(
            self.port, method, path, body, merged, timeout
        )
        if status == 401 and retry_auth:
            self.login()
            merged["Authorization"] = f"Bearer {self.token}"
            status, response_headers, data = http_request(
                self.port, method, path, body, merged, timeout
            )
        return status, response_headers, data

    def quality(self, resource: str, query: str = "") -> dict:
        path = f"/internal/quality/{resource}"
        if query:
            path += "?" + query
        status, _, data = self.request("GET", path)
        if status != 200:
            raise StageError(f"GET {path} returned HTTP {status}")
        try:
            payload = json.loads(data)
        except json.JSONDecodeError as exc:
            raise StageError(f"GET {path} returned invalid JSON") from exc
        if payload.get("schema_version") != 1:
            raise StageError(f"GET {path} returned unexpected schema envelope")
        return payload["data"]

    def config(self) -> dict:
        return self.quality("config")

    def put_config(self, desired: dict, revision: int) -> dict:
        body = json.dumps(desired).encode()
        status, _, data = self.request(
            "PUT",
            "/internal/quality/config",
            body=body,
            headers={
                "Content-Type": "application/json",
                "If-Match": str(revision),
                "X-Expected-Quality-Revision": str(revision),
            },
            timeout=8.0,
        )
        if status != 200:
            raise StageError(f"PUT quality config returned HTTP {status}")
        try:
            payload = json.loads(data)
        except json.JSONDecodeError as exc:
            raise StageError("PUT quality config returned invalid JSON") from exc
        if payload.get("schema_version") != 1:
            raise StageError("PUT quality config returned unexpected schema envelope")
        return payload["data"]


def aggregate_buckets(
    buckets: list[dict],
    width_ms: int,
    *,
    dimension: str,
    id: str | None = None,
    method: str | None = None,
) -> dict:
    result = {
        "windows": 0,
        "attempts": 0,
        "successes": 0,
        "timeouts": 0,
        "latency_count": 0,
        "eligible": 0,
        "observed": 0,
        "excluded": 0,
        "results": {},
        "phases": {},
        "row_count": 0,
    }
    for bucket in buckets:
        if bucket["width_ms"] != width_ms or bucket["dimension"] != dimension:
            continue
        if id is not None and bucket["id"] != id:
            continue
        if method is not None and bucket["method"] != method:
            continue
        result["row_count"] += 1
        stats = bucket["stats"]
        for key in (
            "windows",
            "attempts",
            "successes",
            "timeouts",
            "latency_count",
            "eligible",
            "observed",
            "excluded",
        ):
            result[key] += int(stats.get(key, 0))
        for key, value in (stats.get("results") or {}).items():
            result["results"][key] = result["results"].get(key, 0) + int(value)
        for key, value in (stats.get("phases") or {}).items():
            if isinstance(value, list) and len(value) == 2:
                entry = result["phases"].setdefault(key, [0, 0])
                entry[0] += int(value[0])
                entry[1] += int(value[1])
    return result


def quality_db_snapshot(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(str(path))
    uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        quick_check = conn.execute("PRAGMA quick_check").fetchone()[0]
        schema_rows = conn.execute(
            "SELECT version FROM quality_schema_migrations ORDER BY version"
        ).fetchall()
        schema_versions = [int(row[0]) for row in schema_rows]
        tables = [
            "quality_streams",
            "quality_receipts",
            "quality_bucket",
            "quality_config_desired",
            "quality_config_ack",
            "quality_config_audit",
            "quality_flow_links",
            "quality_attribution_pending",
            "quality_agent_health",
        ]
        existing = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        table_counts = {
            table: int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            if table in existing
            else None
            for table in tables
        }
        streams = []
        for row in conn.execute(
            "SELECT gateway_id, stream_id, highwater, ingested_at "
            "FROM quality_streams ORDER BY gateway_id, stream_id"
        ):
            try:
                highwater = int.from_bytes(bytes(row["highwater"]), "big")
            except Exception:
                highwater = None
            streams.append(
                {
                    "gateway_id": row["gateway_id"],
                    "stream_id": row["stream_id"],
                    "highwater": highwater,
                    "ingested_at": int(row["ingested_at"]),
                }
            )
        receipts = []
        for row in conn.execute(
            "SELECT gateway_id, stream_id, sequence, digest, license_filtered, ingested_at "
            "FROM quality_receipts "
            "ORDER BY gateway_id, stream_id, sequence"
        ):
            receipts.append(
                {
                    "gateway_id": row["gateway_id"],
                    "stream_id": row["stream_id"],
                    "sequence": bytes(row["sequence"]).hex(),
                    "digest": bytes(row["digest"]).hex(),
                    "license_filtered": int(row["license_filtered"]),
                    "ingested_at": int(row["ingested_at"]),
                }
            )
        desired_rows = []
        if "quality_config_desired" in existing:
            for row in conn.execute(
                "SELECT gateway, epoch, revision, length(settings) AS settings_len "
                "FROM quality_config_desired ORDER BY gateway"
            ):
                desired_rows.append(
                    {
                        "gateway": row["gateway"],
                        "epoch": row["epoch"],
                        "revision": int(row["revision"]),
                        "settings_len": int(row["settings_len"]),
                    }
                )
        ack_rows = []
        if "quality_config_ack" in existing:
            for row in conn.execute(
                "SELECT gateway, stream, length(ack) AS ack_len, seen "
                "FROM quality_config_ack ORDER BY gateway"
            ):
                ack_rows.append(
                    {
                        "gateway": row["gateway"],
                        "stream": row["stream"],
                        "ack_len": int(row["ack_len"]),
                        "seen": int(row["seen"]),
                    }
                )
        health_rows = []
        if "quality_agent_health" in existing:
            for row in conn.execute(
                "SELECT gateway, stream, seen, length(health) AS health_len "
                "FROM quality_agent_health ORDER BY gateway"
            ):
                health_rows.append(
                    {
                        "gateway": row["gateway"],
                        "stream": row["stream"],
                        "seen": int(row["seen"]),
                        "health_len": int(row["health_len"]),
                    }
                )
        buckets = []
        for row in conn.execute(
            "SELECT gateway_id, dimension, deep, width_ms, at_ms, id, method, "
            "family, path, config_revision, stats, latest_observed_at, ingested_at "
            "FROM quality_bucket "
            "ORDER BY gateway_id, dimension, deep, width_ms, at_ms, id, method, "
            "family, path, config_revision"
        ):
            try:
                stats = json.loads(row["stats"])
            except json.JSONDecodeError:
                stats = {}
            buckets.append(
                {
                    "gateway_id": row["gateway_id"],
                    "dimension": row["dimension"],
                    "deep": int(row["deep"]),
                    "width_ms": int(row["width_ms"]),
                    "at_ms": int(row["at_ms"]),
                    "id": row["id"],
                    "method": row["method"],
                    "family": row["family"],
                    "path": row["path"],
                    "config_revision": row["config_revision"],
                    "stats": stats,
                    "latest_observed_at": int(row["latest_observed_at"]),
                    "ingested_at": int(row["ingested_at"]),
                }
            )
        buckets_digest = hashlib.sha256(
            json.dumps(buckets, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        dimensions = collections.Counter(b["dimension"] for b in buckets)
        return {
            "quick_check": quick_check,
            "schema_versions": schema_versions,
            "tables": table_counts,
            "streams": streams,
            "receipts": receipts,
            "desired": desired_rows,
            "ack": ack_rows,
            "health": health_rows,
            "buckets_digest": buckets_digest,
            "bucket_count": len(buckets),
            "dimensions": dict(dimensions),
            "targets_width_10s": {
                "tcp": aggregate_buckets(
                    buckets, 10_000, dimension="target", id=TARGET_TCP, method="tcp"
                ),
                "dns": aggregate_buckets(
                    buckets, 10_000, dimension="target", id=TARGET_DNS, method="dns"
                ),
                "icmp": aggregate_buckets(
                    buckets, 10_000, dimension="target", id=TARGET_ICMP, method="icmp"
                ),
            },
            "gateway_width_10s": {
                "passive_tcp": aggregate_buckets(
                    buckets, 10_000, dimension="gateway", method="passive_tcp"
                ),
                "passive_dns": aggregate_buckets(
                    buckets, 10_000, dimension="gateway", method="passive_dns"
                ),
            },
            "client_width_60s": {
                "passive_tcp": aggregate_buckets(
                    buckets,
                    60_000,
                    dimension="client",
                    id=CLIENT_IP,
                    method="passive_tcp",
                ),
                "passive_dns": aggregate_buckets(
                    buckets,
                    60_000,
                    dimension="client",
                    id=CLIENT_IP,
                    method="passive_dns",
                ),
            },
        }
    finally:
        conn.close()


def dedup_fingerprint(snapshot: dict) -> dict:
    return {
        "schema_versions": snapshot["schema_versions"],
        "tables": snapshot["tables"],
        "streams": snapshot["streams"],
        "receipts": snapshot["receipts"],
        "desired": snapshot["desired"],
        "ack": snapshot["ack"],
        "health": snapshot["health"],
        "buckets_digest": snapshot["buckets_digest"],
        "bucket_count": snapshot["bucket_count"],
        "dimensions": snapshot["dimensions"],
    }


class QualityAgentE2E:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.stage = "preflight"
        self.workdir: Path | None = None
        self.jail: Path | None = None
        self.mounts: list[str] = []
        self.helper_procs: list[subprocess.Popen] = []
        self.netns_pids: dict[str, int] = {}
        self.server_proc: subprocess.Popen | None = None
        self.server_log: Path | None = None
        self.agent: subprocess.Popen | None = None
        self.agent_logs: list[Path] = []
        self.agent_start_count = 0
        self.collector: CollectorManager | None = None
        self.proxy: TinyProxy | None = None
        self.api: InternalApi | None = None
        self.clickhouse_config: ClickHouseTestConfig | None = None
        self.clickhouse: ClickHouseTestClient | None = None
        self.enrollment_token = random_hex(16)
        self.admin_user = "e2e-admin"
        self.admin_password = random_hex(16)
        self.secrets: set[str] = {self.enrollment_token, self.admin_password}
        self.gateway_id = ""
        self.original_ip_forward: str | None = None
        self.network_attempted = False
        self.cleanup_errors: list[str] = []
        self.cleaned_up = False
        self.summary: dict = {}
        self.agent_binary: Path | None = None
        self.collector_binary: Path | None = None
        self.mock_classifier_binary: Path | None = None
        self.mock_classifier: subprocess.Popen | None = None
        self.mock_classifier_log: Path | None = None
        self.chroot_cmd: str | None = None
        self.mount_cmd: str | None = None
        self.umount_cmd: str | None = None
        self.unshare_cmd: str | None = None
        self.nsenter_cmd: str | None = None


    def note(self, message: str) -> None:
        print(f"[quality-agent-e2e] {message}", file=sys.stderr, flush=True)

    def sanitized_tail(self, path: Path, limit: int = 4000) -> str:
        return sanitize_text(read_text_tail(path, limit), self.secrets)

    def wait_for(
        self,
        description: str,
        predicate,
        timeout: float,
        interval: float = 0.5,
    ):
        deadline = time.monotonic() + timeout
        last_error = "condition not met"
        while time.monotonic() < deadline:
            try:
                result = predicate()
                if result:
                    return result
                last_error = "condition not met"
            except StageError:
                raise
            except (OSError, sqlite3.Error, http.client.HTTPException, ValueError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            except ClickHouseRequestError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            time.sleep(interval)
        raise StageError(
            f"timed out after {timeout:.1f}s waiting for {description} ({last_error})"
        )

    def free_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def run_phase(self, name: str, func) -> None:
        self.stage = name
        self.note(f"stage={name}")
        try:
            func()
        except StageError:
            raise
        except Exception as exc:
            raise StageError(f"{type(exc).__name__}: {exc}") from exc


    def resolve_binary(self, value: str, label: str) -> Path:
        candidate = Path(value).expanduser()
        if not candidate.is_absolute() and "/" not in value:
            found = shutil.which(value)
            if found:
                candidate = Path(found)
        candidate = candidate.resolve()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise StageError(f"{label} binary not found or not executable: {value}")
        return candidate

    def preflight(self) -> None:
        if platform.system() != "Linux":
            raise StageError(
                "this integration test requires Linux and must run in a disposable Debian VM"
            )
        if os.geteuid() != 0:
            raise StageError("must run as root inside an isolated network/mount namespace")
        for path in (
            Path("/proc/self/ns/net"),
            Path("/proc/self/ns/mnt"),
            Path("/proc/1/ns/net"),
            Path("/proc/1/ns/mnt"),
        ):
            if not path.exists():
                raise StageError(f"required namespace link missing: {path}")
        self_net = os.stat("/proc/self/ns/net").st_ino
        self_mnt = os.stat("/proc/self/ns/mnt").st_ino
        pid1_net = os.stat("/proc/1/ns/net").st_ino
        pid1_mnt = os.stat("/proc/1/ns/mnt").st_ino
        if self_net == pid1_net or self_mnt == pid1_mnt:
            raise StageError(
                "refusing host network or mount namespace; run inside "
                "unshare --net --mount --mount-proc"
            )
        needed = ["ip", "unshare", "nsenter", "mount", "umount", "chroot"]
        found: dict[str, str] = {}
        for command in needed:
            path = shutil.which(command)
            if not path:
                raise StageError(f"required command not found: {command}")
            found[command] = path
        self.mount_cmd = found["mount"]
        self.umount_cmd = found["umount"]
        self.unshare_cmd = found["unshare"]
        self.nsenter_cmd = found["nsenter"]
        self.chroot_cmd = found["chroot"]
        self.agent_binary = self.resolve_binary(self.args.agent, "agent")
        self.collector_binary = self.resolve_binary(
            self.args.collector, "collector"
        )
        if self.args.storage_backend == "clickhouse":
            config = load_clickhouse_test_config()
            if config.password is not None:
                self.secrets.add(config.password)
            self.clickhouse_config = config
            self.mock_classifier_binary = self.resolve_binary(
                self.args.mock_classifierd, "mock-classifierd"
            )
        links = parse_link_names(run_cmd(["ip", "-o", "link", "show"]).stdout)
        if links != {"lo"}:
            raise StageError(
                "refusing non-empty network namespace; expected only lo, found "
                f"{sorted(links)}"
            )
        routes_v4 = run_cmd(["ip", "-o", "-4", "route", "show", "table", "main"]).stdout.strip()
        routes_v6 = run_cmd(
            ["ip", "-o", "-6", "route", "show", "table", "main"], check=False
        ).stdout.strip()
        if routes_v4 or routes_v6:
            raise StageError(
                "refusing network namespace with pre-existing main routes"
            )
        run_cmd([self.mount_cmd, "--make-rprivate", "/"])

    def create_workdir(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="netqmon-quality-agent-e2e-")).resolve()
        os.chmod(root, 0o700)
        self.workdir = root
        self.jail = root / "rootfs"
        self.jail.mkdir(mode=0o755)

    def nsenter_cmdline(self, pid: int, args: list[str]) -> list[str]:
        assert self.nsenter_cmd is not None
        return [self.nsenter_cmd, "-t", str(pid), "-n", "--", *args]

    def spawn_netns_holder(self, label: str) -> int:
        assert self.workdir is not None
        assert self.unshare_cmd is not None
        log_path = self.workdir / f"{label}-holder.log"
        handle = open(log_path, "ab", buffering=0)
        try:
            proc = subprocess.Popen(
                [
                    self.unshare_cmd,
                    "--net",
                    "--",
                    sys.executable,
                    "-c",
                    "import time; time.sleep(86400)",
                ],
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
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
                    f"{self.sanitized_tail(log_path)}"
                )
            try:
                if os.stat(f"/proc/{proc.pid}/ns/net").st_ino != self_net:
                    result = run_cmd(
                        self.nsenter_cmdline(proc.pid, ["ip", "-o", "link", "show"]),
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
        assert self.workdir is not None
        self.network_attempted = True
        client_pid = self.spawn_netns_holder("client")
        server_pid = self.spawn_netns_holder("server")
        self.netns_pids = {"client": client_pid, "server": server_pid}
        run_cmd(["ip", "link", "add", LAN_IF, "type", "veth", "peer", "name", CLIENT_IF])
        run_cmd(["ip", "link", "add", WAN_IF, "type", "veth", "peer", "name", SERVER_IF])
        run_cmd(["ip", "link", "set", "dev", CLIENT_IF, "netns", str(client_pid)])
        run_cmd(["ip", "link", "set", "dev", SERVER_IF, "netns", str(server_pid)])
        run_cmd(["ip", "link", "set", "dev", "lo", "up"])
        run_cmd(
            ["ip", "addr", "add", f"{GATEWAY_LAN_IP}/{CLIENT_PREFIX}", "dev", LAN_IF]
        )
        run_cmd(["ip", "addr", "add", f"{GATEWAY_WAN_IP}/24", "dev", WAN_IF])
        run_cmd(["ip", "link", "set", "dev", LAN_IF, "up"])
        run_cmd(["ip", "link", "set", "dev", WAN_IF, "up"])
        run_cmd(
            ["ip", "route", "add", "default", "via", SERVER_IP, "dev", WAN_IF]
        )
        client_commands = [
            ["ip", "link", "set", "dev", "lo", "up"],
            ["ip", "addr", "add", f"{CLIENT_IP}/{CLIENT_PREFIX}", "dev", CLIENT_IF],
            ["ip", "link", "set", "dev", CLIENT_IF, "up"],
            ["ip", "route", "add", "default", "via", GATEWAY_LAN_IP],
        ]
        server_commands = [
            ["ip", "link", "set", "dev", "lo", "up"],
            ["ip", "addr", "add", f"{SERVER_IP}/24", "dev", SERVER_IF],
            ["ip", "link", "set", "dev", SERVER_IF, "up"],
            ["ip", "route", "add", "default", "via", GATEWAY_WAN_IP],
        ]
        for args in client_commands:
            run_cmd(self.nsenter_cmdline(client_pid, args))
        for args in server_commands:
            run_cmd(self.nsenter_cmdline(server_pid, args))
        forward_path = Path("/proc/sys/net/ipv4/ip_forward")
        try:
            original = forward_path.read_text(encoding="ascii").strip()
        except OSError as exc:
            raise StageError(f"could not read ip_forward in isolated namespace: {exc}") from exc
        self.original_ip_forward = original
        forward_path.write_text("1\n", encoding="ascii")
        if forward_path.read_text(encoding="ascii").strip() != "1":
            raise StageError("could not enable IPv4 forwarding in isolated namespace")
        self.start_helper_server()

    def start_helper_server(self) -> None:
        assert self.workdir is not None
        server_pid = self.netns_pids["server"]
        ready_path = self.workdir / "server.ready"
        self.server_log = self.workdir / "server.log"
        handle = open(self.server_log, "ab", buffering=0)
        try:
            self.server_proc = subprocess.Popen(
                self.nsenter_cmdline(
                    server_pid,
                    [
                        sys.executable,
                        str(Path(__file__).resolve()),
                        "--_netns_server",
                        SERVER_IP,
                        f"{TCP_PROBE_PORT},{TCP_PASSIVE_PORT}",
                        str(DNS_PORT),
                        str(ready_path),
                    ],
                ),
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
            )
        finally:
            handle.close()

        def ready() -> bool:
            if self.server_proc is not None and self.server_proc.poll() is not None:
                raise StageError(
                    "helper server exited during startup; log tail:\n"
                    f"{self.sanitized_tail(self.server_log)}"
                )
            return ready_path.exists()

        self.wait_for(
            "isolated helper TCP/DNS server readiness",
            ready,
            timeout=self.args.startup_timeout,
            interval=0.1,
        )

    def mount_bind(self, source: str, target: Path, readonly: bool = True) -> None:
        assert self.mount_cmd is not None
        if not target.exists():
            raise StageError(f"mount target does not exist: {target}")
        run_cmd([self.mount_cmd, "--bind", source, str(target)])
        self.mounts.append(str(target))
        if readonly:
            run_cmd([self.mount_cmd, "-o", "remount,bind,ro", str(target)])

    def setup_jail(self) -> None:
        assert self.jail is not None and self.collector_binary is not None
        assert self.agent_binary is not None
        jail = self.jail
        for directory in (
            jail / "proc",
            jail / "sys",
            jail / "dev",
            jail / "tmp",
            jail / "etc",
            jail / "etc" / "config",
            jail / "etc" / "netqmon",
            jail / "var" / "run",
        ):
            directory.mkdir(parents=True, exist_ok=True)
        os.chmod(jail / "tmp", 0o1777)
        os.chmod(jail / "etc" / "netqmon", 0o700)
        (jail / "etc" / "resolv.conf").write_text(
            "# isolated test jail: numeric targets only\n", encoding="ascii"
        )
        (jail / "etc" / "hosts").write_text(
            "127.0.0.1 localhost\n", encoding="ascii"
        )
        (jail / "etc" / "config" / "firewall").write_text(
            "config defaults\n\toption flow_offloading '0'\n"
            "\toption flow_offloading_hw '0'\n",
            encoding="ascii",
        )
        for source_name in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
            source = Path(source_name)
            if not source.exists():
                continue
            target = jail / source_name.lstrip("/")
            if source.is_symlink():
                if target.exists() or target.is_symlink():
                    if target.is_dir() and not target.is_symlink():
                        shutil.rmtree(target)
                    else:
                        target.unlink()
                target.symlink_to(os.readlink(source))
            else:
                target.mkdir(parents=True, exist_ok=True)
                self.mount_bind(str(source), target, readonly=True)
        for optional_file in ("/etc/ld.so.cache",):
            source = Path(optional_file)
            if source.is_file():
                target = jail / optional_file.lstrip("/")
                target.touch()
                self.mount_bind(str(source), target, readonly=True)
        for device in ("/dev/null", "/dev/urandom", "/dev/random"):
            source = Path(device)
            if source.exists():
                target = jail / device.lstrip("/")
                target.touch()
                self.mount_bind(
                    str(source), target, readonly=(device != "/dev/null")
                )
        binary_target = jail / "netqmon-agent"
        binary_target.touch()
        self.mount_bind(str(self.agent_binary), binary_target, readonly=True)
        assert self.mount_cmd is not None
        sysfs_mount = run_cmd(
            [
                self.mount_cmd,
                "-t",
                "sysfs",
                "-o",
                "ro",
                "sysfs",
                str(jail / "sys"),
            ],
            check=False,
        )
        if sysfs_mount.returncode != 0:
            run_cmd(
                [self.mount_cmd, "-t", "sysfs", "sysfs", str(jail / "sys")]
            )
        self.mounts.append(str(jail / "sys"))
        run_cmd([self.mount_cmd, "-t", "proc", "proc", str(jail / "proc")])
        self.mounts.append(str(jail / "proc"))

    def start_mock_classifierd(self) -> None:
        assert self.workdir is not None and self.mock_classifier_binary is not None
        socket_path = self.workdir / "classifierd.sock"
        try:
            socket_path.unlink()
        except FileNotFoundError:
            pass
        self.mock_classifier_log = self.workdir / "mock-classifierd.log"
        handle = open(self.mock_classifier_log, "ab", buffering=0)
        try:
            self.mock_classifier = subprocess.Popen(
                [str(self.mock_classifier_binary), "--socket", str(socket_path)],
                cwd=str(self.workdir),
                env=base_process_env(str(self.workdir), str(self.workdir)),
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
            )
        finally:
            handle.close()
        deadline = time.monotonic() + self.args.startup_timeout
        while time.monotonic() < deadline:
            proc = self.mock_classifier
            if proc is not None and proc.poll() is not None:
                raise StageError(
                    "mock-classifierd exited during startup with code "
                    f"{proc.returncode}; log tail:\n"
                    f"{self.sanitized_tail(self.mock_classifier_log)}"
                )
            try:
                if stat.S_ISSOCK(socket_path.stat().st_mode):
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise StageError(
            "timed out waiting for mock-classifierd Unix socket; log tail:\n"
            f"{self.sanitized_tail(self.mock_classifier_log)}"
        )

    def start_services(self) -> None:
        assert self.collector_binary is not None
        if self.args.storage_backend == "clickhouse":
            self.start_mock_classifierd()
        self.collector = CollectorManager(self, self.collector_binary)
        self.collector.start(self.args.startup_timeout)
        self.proxy = TinyProxy(self.collector.public_port)
        self.proxy.start()
        self.api = InternalApi(
            self.collector.internal_port,
            self.admin_user,
            self.admin_password,
            self.secrets,
        )
        self.api.authenticate()

    def prepare_clickhouse(self) -> None:
        assert self.clickhouse_config is not None
        config = self.clickhouse_config
        client = ClickHouseTestClient(config, self.secrets)
        client.ping(database=config.admin_database)
        client.create_fresh_database(config.test_database)
        self.clickhouse = client
        self.note(
            f"storage_backend=clickhouse test_database={config.test_database} "
            "(created fresh; no database is dropped)"
        )


    def agent_env(self) -> dict[str, str]:
        assert self.collector is not None and self.proxy is not None
        env = base_process_env("/tmp", "/tmp")
        env.update(
            {
                "NETQMON_CONTROLLER_URL": f"http://127.0.0.1:{self.proxy.port}",
                "NETQMON_TOKEN": self.enrollment_token,
                "NETQMON_POLICY_WS_URL": (
                    f"ws://127.0.0.1:{self.collector.public_port}"
                    "/v1/agent/policies/stream"
                ),
                "NETQMON_ALLOW_INSECURE_POLICY_WS": "1",
                "NETQMON_POLICY_STATE_PATH": "/var/run/netqmon-policy-state.json",
                "NETQMON_POLICY_DISABLED_PATH": "/var/run/netqmon-policies-disabled",
                "NETQMON_INTERFACES": f"{LAN_IF},{WAN_IF}",
                "NETQMON_POLL_INTERVAL_MS": "100",
                "NETQMON_BATCH_INTERVAL_MS": "500",
                "NETQMON_TCP_IDLE_TIMEOUT_SECONDS": "30",
                "NETQMON_SAMPLE_ENABLED": "false",
                "NETQMON_LOG_LEVEL": "info",
                "NETQMON_DIAGNOSTICS_ENABLED": "false",
                "NETQMON_SOCKET_PATH": "/var/run/netqmon-agent.sock",
                "NETQMON_PUBLIC_ADDRESS_URL": "",
                "NETQMON_QUALITY_ALLOWLIST": json.dumps([SERVER_IP]),
                "NETQMON_QUALITY_TIMEOUT_MS": "2000",
                "NETQMON_QUALITY_INTERFACE_INTERVAL_SECONDS": "5",
            }
        )
        return env

    def start_agent(self, label: str) -> subprocess.Popen:
        assert self.workdir is not None and self.jail is not None
        assert self.chroot_cmd is not None
        self.agent_start_count += 1
        log_path = self.workdir / f"agent-{self.agent_start_count}-{label}.log"
        self.agent_logs.append(log_path)
        handle = open(log_path, "ab", buffering=0)
        try:
            proc = subprocess.Popen(
                [self.chroot_cmd, str(self.jail), "/netqmon-agent"],
                env=self.agent_env(),
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
            )
        finally:
            handle.close()
        self.agent = proc
        deadline = time.monotonic() + self.args.startup_timeout
        pattern = re.compile(
            r"attached (?:tcx|netlink) ingress and egress hooks"
        )
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise StageError(
                    f"agent {label} exited during startup with code {proc.returncode}; "
                    f"log tail:\n{self.sanitized_tail(log_path)}"
                )
            if pattern.search(read_text_tail(log_path, 20000)):
                return proc
            time.sleep(0.1)
        raise StageError(
            f"timed out waiting for agent {label} TC hooks; log tail:\n"
            f"{self.sanitized_tail(log_path)}"
        )

    def stop_agent(self, timeout: float | None = None, require_graceful: bool = True) -> None:
        if self.agent is None:
            return
        proc = self.agent
        self.agent = None
        if proc.poll() is None:
            try:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=timeout or self.args.shutdown_timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
                if require_graceful:
                    raise StageError("agent did not stop gracefully within timeout")
        if self.proxy is not None:
            self.wait_for(
                "proxy requests to quiesce after Agent stop",
                lambda: self.proxy is not None
                and self.proxy.state.active_count() == 0,
                timeout=5.0,
                interval=0.05,
            )
            time.sleep(0.15)

    def credentials_path(self) -> Path:
        assert self.jail is not None
        return self.jail / "etc" / "netqmon" / "credentials.toml"

    def refresh_secrets_from_credentials(self) -> None:
        credentials = parse_credentials_file(self.credentials_path())
        for key in ("gateway_id", "agent_token"):
            value = credentials.get(key)
            if value:
                self.secrets.add(value)


    def generate_client_tcp(self, port: int, count: int = 1) -> None:
        client_pid = self.netns_pids["client"]
        run_cmd(
            self.nsenter_cmdline(
                client_pid,
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--_tcp_client",
                    SERVER_IP,
                    str(port),
                    str(count),
                ],
            ),
            timeout=10.0,
        )

    def generate_client_dns(self) -> None:
        client_pid = self.netns_pids["client"]
        run_cmd(
            self.nsenter_cmdline(
                client_pid,
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--_dns_client",
                    SERVER_IP,
                    str(DNS_PORT),
                ],
            ),
            timeout=10.0,
        )

    def wait_for_passive_tcp(
        self, port: int, baseline_successes: int, description: str
    ) -> dict:
        deadline = time.monotonic() + self.args.observation_timeout
        last_error = "condition not met"
        while time.monotonic() < deadline:
            self.generate_client_tcp(port, 24)
            poll_until = min(deadline, time.monotonic() + 2.5)
            while time.monotonic() < poll_until:
                try:
                    snapshot = self.quality_snapshot()
                    client = snapshot["client_width_60s"]["passive_tcp"]
                    if client["successes"] > baseline_successes:
                        return snapshot
                    last_error = "condition not met"
                except (OSError, sqlite3.Error, ValueError) as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                time.sleep(0.25)
        raise StageError(
            f"timed out after {self.args.observation_timeout:.1f}s waiting for "
            f"{description} ({last_error})"
        )


    def register_and_configure(self) -> None:
        assert self.api is not None and self.proxy is not None and self.workdir is not None
        self.stage = "agent-enroll"
        self.start_agent("enroll")
        self.gateway_id = self.wait_for(
            "gateway enrollment",
            self.current_gateway_id,
            timeout=self.args.startup_timeout,
            interval=0.2,
        )
        self.secrets.add(self.gateway_id)
        self.wait_for(
            "credentials file written by Agent",
            lambda: self.credentials_path().is_file()
            and self.credentials_path().stat().st_size > 0,
            timeout=self.args.startup_timeout,
            interval=0.1,
        )
        creds = parse_credentials_file(self.credentials_path())
        self.refresh_secrets_from_credentials()
        if creds.get("gateway_id") != self.gateway_id:
            raise StageError("persisted credentials gateway_id does not match enrolled gateway")
        mode = self.credentials_path().stat().st_mode & 0o777
        if mode != 0o600:
            raise StageError(f"credential file mode is {oct(mode)}, expected 0600")
        self.stop_agent(require_graceful=True)
        if self.proxy.state.count_path("/v1/ingest/enroll", 200) != 1:
            raise StageError("expected exactly one successful Agent enrollment request")

        self.stage = "target-config-sync"
        initial = self.api.config()
        initial_revision = int(initial["revision"])
        if initial_revision != 0:
            raise StageError(f"expected initial config revision 0, got {initial_revision}")
        desired = desired_settings()
        result = self.api.put_config(desired, initial_revision)
        revision = int(result["revision"])
        if revision != initial_revision + 1:
            raise StageError(
                f"config PUT did not advance revision to {initial_revision + 1}: {revision}"
            )
        self.note("active target revision saved; starting Agent with persisted credentials")

        self.start_agent("active")
        if self.current_gateway_id() != self.gateway_id:
            raise StageError("gateway identity changed across Agent restart")
        if self.proxy.state.count_path("/v1/ingest/enroll", 200) != 1:
            raise StageError("Agent re-registered despite persisted credentials")

        self.stage = "active-probes"
        def active_targets_observed() -> bool:
            snapshot = self.quality_snapshot()
            tcp = snapshot["targets_width_10s"]["tcp"]
            dns = snapshot["targets_width_10s"]["dns"]
            return (
                tcp["successes"] >= 1
                and tcp["results"].get("success", 0) >= 1
                and dns["successes"] >= 1
                and dns["results"].get("success", 0) >= 1
                and dns["results"].get("rcode_0", 0) >= 1
            )

        self.wait_for(
            "real TCP and DNS active probe observations",
            active_targets_observed,
            timeout=self.args.observation_timeout,
            interval=0.5,
        )

        self.stage = "passive-handshake"
        self.generate_client_dns()
        self.wait_for_passive_tcp(
            TCP_PROBE_PORT, 0, "passive TCP handshake observation"
        )

        def config_applied() -> dict | None:
            config = self.api.config()
            if (
                int(config.get("revision", -1)) == revision
                and config.get("ack_status") == "applied"
                and not config.get("reasons")
            ):
                return config
            return None

        self.stage = "config-sync-ack"
        self.wait_for(
            "Collector config ACK applied",
            config_applied,
            timeout=self.args.config_timeout,
            interval=0.5,
        )
        self.stage = "verify-api-db"
        self.verify_api_and_db()
        self.summary["initial_phase"] = "observations and config verified"

    def current_gateway_id(self) -> str:
        assert self.api is not None
        try:
            status = self.api.quality("status")
            return str(status.get("gateway_id") or "")
        except StageError:
            return ""

    def quality_snapshot(self) -> dict:
        assert self.workdir is not None
        return quality_db_snapshot(self.workdir / "quality.sqlite3")

    def clickhouse_traffic_snapshot(self) -> dict:
        assert self.clickhouse is not None and self.clickhouse_config is not None
        assert self.gateway_id
        database = self.clickhouse_config.test_database
        gateway = clickhouse_quote(self.gateway_id)
        batches = self.clickhouse.query_int(
            "SELECT uniqExact(boot_id, sequence) AS value FROM ingest_batches "
            f"WHERE gateway_id = {gateway}",
            database=database,
        )
        gateways = self.clickhouse.query_int(
            f"SELECT uniqExact(id) AS value FROM gateways WHERE id = {gateway}",
            database=database,
        )
        rows = self.clickhouse.query_json(
            "SELECT coalesce(sum(upload_bytes), 0) AS upload_bytes, "
            "coalesce(sum(download_bytes), 0) AS download_bytes, "
            "coalesce(sum(packets), 0) AS packets, "
            "coalesce(sum(flow_count), 0) AS flow_count, "
            "count() AS traffic_rows "
            f"FROM traffic_total_minute WHERE gateway_id = {gateway}",
            database=database,
        )
        if len(rows) != 1:
            raise ClickHouseRequestError(
                "expected a single ClickHouse traffic aggregate row"
            )
        row = rows[0]
        required = (
            "upload_bytes",
            "download_bytes",
            "packets",
            "flow_count",
            "traffic_rows",
        )
        missing = [key for key in required if key not in row]
        if missing:
            raise ClickHouseRequestError(
                f"ClickHouse traffic aggregate missing fields: {missing}"
            )
        upload_bytes = parse_clickhouse_int(row["upload_bytes"])
        download_bytes = parse_clickhouse_int(row["download_bytes"])
        packets = parse_clickhouse_int(row["packets"])
        flow_count = parse_clickhouse_int(row["flow_count"])
        traffic_rows = parse_clickhouse_int(row["traffic_rows"])
        max_migration = self.clickhouse.query_int(
            "SELECT coalesce(max(version), 0) AS value FROM schema_migrations",
            database=database,
        )
        quality_tables = self.clickhouse.query_int(
            "SELECT count() AS value FROM system.tables WHERE database = "
            f"{clickhouse_quote(database)} AND name LIKE 'quality%'",
            database=database,
        )
        return {
            "batches": batches,
            "gateways": gateways,
            "upload_bytes": upload_bytes,
            "download_bytes": download_bytes,
            "total_bytes": upload_bytes + download_bytes,
            "packets": packets,
            "flow_count": flow_count,
            "traffic_rows": traffic_rows,
            "max_migration": max_migration,
            "quality_tables": quality_tables,
        }

    def verify_clickhouse_traffic(self) -> None:
        assert self.clickhouse is not None and self.clickhouse_config is not None

        def traffic_committed() -> bool:
            snapshot = self.clickhouse_traffic_snapshot()
            return (
                snapshot["batches"] >= 1
                and snapshot["gateways"] >= 1
                and snapshot["traffic_rows"] >= 1
                and snapshot["flow_count"] >= 1
                and snapshot["packets"] >= 1
                and snapshot["total_bytes"] >= 1
            )

        self.wait_for(
            "real traffic committed to ClickHouse",
            traffic_committed,
            timeout=self.args.observation_timeout,
            interval=0.5,
        )
        snapshot = self.clickhouse_traffic_snapshot()
        if snapshot["quality_tables"] != 0:
            raise StageError(
                "ClickHouse test database contains quality tables; quality must "
                "remain in the independent quality.sqlite3 database"
            )
        if snapshot["max_migration"] < 1:
            raise StageError("ClickHouse migrations were not applied")
        quality = self.quality_snapshot()
        if quality["quick_check"] != "ok" or not quality["tables"].get(
            "quality_bucket"
        ):
            raise StageError(
                "quality.sqlite3 is not independently populated alongside ClickHouse"
            )
        self.summary["clickhouse"] = {
            "test_database": self.clickhouse_config.test_database,
            "batches": snapshot["batches"],
            "gateways": snapshot["gateways"],
            "total_bytes": snapshot["total_bytes"],
            "packets": snapshot["packets"],
            "flow_count": snapshot["flow_count"],
            "max_migration": snapshot["max_migration"],
            "quality_tables_in_clickhouse": snapshot["quality_tables"],
            "database_dropped": False,
        }

    def verify_api_and_db(self) -> None:
        assert self.api is not None and self.workdir is not None
        assert self.collector is not None
        revision = 1
        config = self.api.config()
        if int(config.get("revision", -1)) != revision:
            raise StageError(f"config revision mismatch: {config.get('revision')}")
        if config.get("ack_status") != "applied":
            raise StageError(f"config ack_status is {config.get('ack_status')!r}, expected applied")
        if config.get("reasons"):
            raise StageError(f"config ACK reasons not empty: {config.get('reasons')!r}")
        desired = desired_settings()
        effective = config.get("effective") or {}
        if not effective.get("enabled") or not effective.get("passive_enabled"):
            raise StageError("effective config did not enable passive monitoring")
        if not effective.get("active_enabled"):
            raise StageError("effective config did not enable active probes")
        desired_ids = {t["id"] for t in desired["targets"]}
        effective_by_id = {t.get("id"): t for t in effective.get("targets", [])}
        if desired_ids - set(effective_by_id):
            raise StageError(
                "effective config missing active targets: "
                f"{sorted(desired_ids - set(effective_by_id))}"
            )
        for target in effective.get("targets", []):
            if target.get("id") in desired_ids and not (
                target.get("enabled") and target.get("confirmed")
            ):
                raise StageError(f"effective target not enabled/confirmed: {target.get('id')}")
        for target in desired["targets"]:
            actual = effective_by_id[target["id"]]
            for key in (
                "host",
                "family",
                "method",
                "port",
                "path",
                "interval_seconds",
                "timeout_ms",
                "enabled",
                "confirmed",
            ):
                if actual.get(key) != target[key]:
                    raise StageError(
                        f"effective target {target['id']} field {key} mismatch"
                    )

        status = self.api.quality("status")
        if status.get("gateway_id") != self.gateway_id:
            raise StageError("quality status gateway mismatch")
        if status.get("status") != "healthy":
            raise StageError(
                f"quality status is {status.get('status')!r} reasons={status.get('reason_codes')!r}"
            )
        if status.get("pro") is not False:
            raise StageError("expected basic tier (pro=false)")
        if status.get("dropped_windows") not in (0, None):
            raise StageError(f"unexpected dropped_windows: {status.get('dropped_windows')}")
        if not status.get("last_report_ms"):
            raise StageError("status missing last_report_ms")
        if not status.get("storage_bytes"):
            raise StageError("status missing storage_bytes")

        now = unix_ms()
        bounds = {"from_ms": now - 3_600_000, "to_ms": now + 2_000}
        query = urllib.parse.urlencode(bounds)
        targets = self.api.quality("targets", query)
        items = targets.get("items") or []
        by_id = {}
        for item in items:
            by_id[item.get("id")] = item
        for target_id, method in ((TARGET_TCP, "tcp"), (TARGET_DNS, "dns")):
            item = by_id.get(target_id)
            if not item:
                raise StageError(f"quality targets API missing {target_id}")
            if item.get("method") != method:
                raise StageError(f"target {target_id} method mismatch")
            if item.get("config_revision") != str(revision):
                raise StageError(f"target {target_id} revision mismatch")
            successes = item.get("successes")
            results = item.get("results") or {}
            if not successes or int(successes) < 1 or int(results.get("success", 0)) < 1:
                raise StageError(
                    f"target {target_id} has no successful active observation: {item!r}"
                )
            if method == "dns" and int(results.get("rcode_0", 0)) < 1:
                raise StageError("DNS target observation missing rcode_0 result")
            phase_ms = item.get("phase_ms") or {}
            if not phase_ms.get("total"):
                raise StageError(f"target {target_id} missing total phase timing")
        icmp_item = by_id.get(TARGET_ICMP)
        icmp_results = (icmp_item or {}).get("results") or {}
        icmp_success = int(icmp_results.get("success", 0))
        icmp_local_error = int(icmp_results.get("local_error", 0))
        self.summary["icmp_results"] = {
            "success": icmp_success,
            "local_error": icmp_local_error,
            "present": icmp_item is not None,
        }
        if icmp_item is None:
            self.note("ICMP target observation not present (soft check)")
        elif icmp_success < 1:
            self.note(
                "ICMP active probe did not succeed in this kernel "
                f"(results={icmp_results}); TCP and DNS succeeded"
            )

        clients = self.api.quality("clients", query)
        client_items = clients.get("items") or []
        passive_tcp = [
            item
            for item in client_items
            if item.get("id") == CLIENT_IP and item.get("method") == "passive_tcp"
        ]
        if not passive_tcp:
            raise StageError("clients API missing passive TCP row for isolated client")
        if not any(
            (item.get("successes") or 0) >= 1 or (item.get("sample_count") or 0) >= 1
            for item in passive_tcp
        ):
            raise StageError("passive TCP client row has no successful handshake sample")
        passive_dns_items = [
            item
            for item in client_items
            if item.get("id") == CLIENT_IP and item.get("method") == "passive_dns"
        ]
        self.summary["passive_dns_rows"] = len(passive_dns_items)
        if passive_dns_items:
            if not any(
                int((item.get("results") or {}).get("rcode_0", 0)) >= 1
                for item in passive_dns_items
            ):
                self.note("passive DNS row present without rcode_0 (soft check)")
        else:
            self.note("passive DNS observation not present (soft check)")

        interfaces = self.api.quality("interfaces", query)
        interface_items = interfaces.get("items") or []
        self.summary["interface_rows"] = len(interface_items)
        self.summary["interface_paths"] = sorted(
            {str(item.get("path")) for item in interface_items if item.get("path")}
        )

        overview = self.api.quality("overview", query)
        if not overview.get("attempts") or int(overview.get("attempts", 0)) < 1:
            raise StageError("overview API returned no active attempts")
        if not overview.get("successes") or int(overview.get("successes", 0)) < 1:
            raise StageError("overview API returned no successes")

        series = self.api.quality("series", urllib.parse.urlencode({**bounds, "points": 60}))
        points = series.get("points") or []
        if not points or not series.get("step_ms"):
            raise StageError("series API returned no points or step_ms")

        anon_status, _, _ = http_request(
            self.collector.internal_port, "GET", "/internal/quality/status", timeout=3.0
        )
        if anon_status != 401:
            raise StageError(
                f"unauthenticated quality status returned HTTP {anon_status}, expected 401"
            )
        wrong_gateway = urllib.parse.urlencode({"gateway_id": "not-the-enrolled-gateway"})
        status_code, _, _ = self.api.request(
            "GET", f"/internal/quality/status?{wrong_gateway}"
        )
        if status_code != 403:
            raise StageError(
                f"quality status with mismatched gateway returned HTTP {status_code}, expected 403"
            )

        snapshot = self.quality_snapshot()
        if snapshot["quick_check"] != "ok":
            raise StageError(f"quality DB quick_check failed: {snapshot['quick_check']}")
        if snapshot["schema_versions"] != [1]:
            raise StageError(f"unexpected quality schema versions: {snapshot['schema_versions']}")
        required_tables = (
            "quality_streams",
            "quality_receipts",
            "quality_bucket",
            "quality_config_desired",
            "quality_config_ack",
            "quality_config_audit",
        )
        missing = [t for t in required_tables if not snapshot["tables"].get(t)]
        if missing:
            raise StageError(f"quality DB missing/empty required tables: {missing}")
        desired_rows = [
            row for row in snapshot["desired"] if row["gateway"] == self.gateway_id
        ]
        if not desired_rows or desired_rows[0]["revision"] != revision:
            raise StageError("quality DB desired revision mismatch")
        if not snapshot["streams"] or not snapshot["receipts"]:
            raise StageError("quality DB has no stream/receipt dedup state")
        if any(
            row["highwater"] is None or row["highwater"] < 1
            for row in snapshot["streams"]
        ):
            raise StageError("quality DB stream highwater missing")
        tcp = snapshot["targets_width_10s"]["tcp"]
        dns = snapshot["targets_width_10s"]["dns"]
        if tcp["successes"] < 1 or dns["successes"] < 1:
            raise StageError("quality DB target buckets missing active successes")
        if dns["results"].get("rcode_0", 0) < 1:
            raise StageError("quality DB DNS target bucket missing rcode_0")
        passive = snapshot["client_width_60s"]["passive_tcp"]
        if passive["successes"] < 1 and passive["latency_count"] < 1:
            raise StageError("quality DB client buckets missing passive TCP handshake")
        if "target" not in snapshot["dimensions"] or "client" not in snapshot["dimensions"]:
            raise StageError("quality DB bucket dimensions incomplete")
        self.summary["api"] = {
            "status": status.get("status"),
            "config_ack": config.get("ack_status"),
            "targets": len(items),
            "clients": len(client_items),
            "interfaces": len(interface_items),
            "series_points": len(points),
            "auth_unauthenticated": anon_status,
            "auth_wrong_gateway": status_code,
        }
        self.summary["db"] = {
            "schema_versions": snapshot["schema_versions"],
            "tables": snapshot["tables"],
            "dimensions": snapshot["dimensions"],
            "streams": len(snapshot["streams"]),
            "receipts": len(snapshot["receipts"]),
            "passive_tcp_successes": passive["successes"],
            "passive_dns_results": snapshot["client_width_60s"]["passive_dns"][
                "results"
            ],
        }
        if self.args.storage_backend == "clickhouse":
            self.verify_clickhouse_traffic()

    def restart_and_dedup(self) -> None:
        assert self.api is not None and self.proxy is not None
        assert self.collector is not None and self.workdir is not None
        self.stage = "agent-restart"
        self.stop_agent(require_graceful=True)
        before_restart_agent = self.quality_snapshot()
        old_streams = {
            row["stream_id"]: row["highwater"]
            for row in before_restart_agent["streams"]
            if row["gateway_id"] == self.gateway_id
        }
        old_receipts = [
            row
            for row in before_restart_agent["receipts"]
            if row["gateway_id"] == self.gateway_id
        ]
        if not old_streams:
            raise StageError("no Agent quality stream found before restart")
        old_tcp_successes = before_restart_agent["targets_width_10s"]["tcp"]["successes"]
        old_passive_successes = before_restart_agent["client_width_60s"][
            "passive_tcp"
        ]["successes"]
        capture_baseline = self.proxy.state.captured_count()

        self.start_agent("restart")
        if self.proxy.state.count_path("/v1/ingest/enroll", 200) != 1:
            raise StageError("restarted Agent re-enrolled instead of reusing credentials")

        def new_stream_and_targets() -> bool:
            snapshot = self.quality_snapshot()
            new_streams = [
                row
                for row in snapshot["streams"]
                if row["gateway_id"] == self.gateway_id
                and row["stream_id"] not in old_streams
                and row["highwater"] is not None
                and row["highwater"] >= 1
            ]
            return bool(new_streams) and (
                snapshot["targets_width_10s"]["tcp"]["successes"] > old_tcp_successes
            )

        self.wait_for(
            "new Agent stream and continued active observations after restart",
            new_stream_and_targets,
            timeout=self.args.observation_timeout,
            interval=0.5,
        )
        self.wait_for_passive_tcp(
            TCP_PASSIVE_PORT,
            old_passive_successes,
            "passive TCP handshake after Agent restart",
        )

        def fresh_plain_batch() -> dict | None:
            with self.proxy.state.lock:
                candidates = [
                    batch
                    for batch in self.proxy.state.captured
                    if batch["index"] > capture_baseline
                    and not any(
                        key.lower() == "content-encoding"
                        and str(value).strip().lower() not in ("", "identity")
                        for key, value in batch["headers"].items()
                    )
                ]
            return candidates[-1] if candidates else None

        batch = self.wait_for(
            "real plain quality batch after Agent restart",
            fresh_plain_batch,
            timeout=self.args.observation_timeout,
            interval=0.2,
        )
        self.stop_agent(require_graceful=True)
        after_restart_agent = self.quality_snapshot()
        clickhouse_before_restart = None
        if self.args.storage_backend == "clickhouse":
            clickhouse_before_restart = clickhouse_traffic_fingerprint(
                self.clickhouse_traffic_snapshot()
            )

        after_streams = {
            row["stream_id"]: row["highwater"]
            for row in after_restart_agent["streams"]
            if row["gateway_id"] == self.gateway_id
        }
        for stream_id, highwater in old_streams.items():
            if stream_id not in after_streams or after_streams[stream_id] != highwater:
                raise StageError("old Agent stream/highwater changed across restarts")
        new_stream_ids = set(after_streams) - set(old_streams)
        if not new_stream_ids:
            raise StageError("Agent restart did not create a new random stream")
        after_receipts = [
            row
            for row in after_restart_agent["receipts"]
            if row["gateway_id"] == self.gateway_id
        ]
        for receipt in old_receipts:
            if receipt not in after_receipts:
                raise StageError("old quality receipt was lost across Agent restart")
        if after_restart_agent["client_width_60s"]["passive_tcp"]["successes"] <= old_passive_successes:
            raise StageError("passive TCP totals did not increase after Agent restart")

        try:
            batch_gateway, batch_stream, batch_sequence = decode_quality_batch_identity(
                batch["body"]
            )
        except Exception as exc:
            raise StageError(f"could not decode captured quality batch identity: {exc}") from exc
        if batch_gateway != self.gateway_id:
            raise StageError("captured quality batch gateway mismatch")
        if len(batch_stream) != 32 or batch_sequence < 1:
            raise StageError("captured quality batch has invalid stream/sequence")
        seq_hex = batch_sequence.to_bytes(8, "big").hex()
        pre_restart_receipts = [
            row
            for row in after_restart_agent["receipts"]
            if row["gateway_id"] == self.gateway_id
            and row["stream_id"] == batch_stream
            and row["sequence"] == seq_hex
        ]
        if not pre_restart_receipts:
            raise StageError("captured real batch has no persisted receipt before replay")
        config_before = self.api.config()
        config_epoch = config_before.get("config_epoch")

        stopped = self.collector.stop(self.args.shutdown_timeout)
        if stopped.get("forced"):
            raise StageError("collector required forced kill during restart")
        self.stage = "collector-restart"
        self.collector.start(self.args.startup_timeout)
        config_after = self.api.config()
        if (
            config_after.get("config_epoch") != config_epoch
            or int(config_after.get("revision", -1)) != 1
            or config_after.get("desired") != desired_settings()
        ):
            raise StageError("quality desired config did not survive Collector restart")
        after_collector = self.quality_snapshot()
        before_fp = dedup_fingerprint(after_restart_agent)
        after_fp = dedup_fingerprint(after_collector)
        if before_fp != after_fp:
            raise StageError("quality dedup state changed across Collector restart")
        if clickhouse_before_restart is not None:
            after_restart_clickhouse = clickhouse_traffic_fingerprint(
                self.clickhouse_traffic_snapshot()
            )
            if after_restart_clickhouse != clickhouse_before_restart:
                raise StageError(
                    "ClickHouse traffic state changed across Collector restart"
                )
            if after_restart_clickhouse["quality_tables"] != 0:
                raise StageError(
                    "Collector restart moved quality state into ClickHouse"
                )

        self.stage = "dedup-replay"
        replay_headers = {
            key: value
            for key, value in batch["headers"].items()
            if key.lower() not in {"connection", "content-length", "host"}
        }
        replay_headers.setdefault("Content-Type", QUALITY_MIME)
        status, headers, body = http_request(
            self.collector.public_port,
            "POST",
            "/v1/ingest/quality",
            body=batch["body"],
            headers=replay_headers,
            timeout=10.0,
        )
        if status != 200:
            raise StageError(f"idempotent replay returned HTTP {status}, expected 200")
        if headers.get("x-netqmon-quality-ack") != "1":
            raise StageError("idempotent replay missing x-netqmon-quality-ack header")
        try:
            ack_gateway, ack_stream, ack_sequence, ack_version = decode_quality_ack_identity(
                body
            )
        except Exception as exc:
            raise StageError(f"could not decode replay quality ACK: {exc}") from exc
        if (
            ack_gateway != batch_gateway
            or ack_stream != batch_stream
            or ack_sequence != batch_sequence
            or ack_version != PROTOCOL_VERSION
        ):
            raise StageError("idempotent replay ACK identity/sequence mismatch")
        after_replay = self.quality_snapshot()
        if dedup_fingerprint(after_replay) != after_fp:
            raise StageError(
                "idempotent replay changed buckets, receipts, streams or health state"
            )
        if clickhouse_before_restart is not None:
            after_replay_clickhouse = clickhouse_traffic_fingerprint(
                self.clickhouse_traffic_snapshot()
            )
            if after_replay_clickhouse != clickhouse_before_restart:
                raise StageError(
                    "idempotent quality replay changed ClickHouse traffic state"
                )
            if after_replay_clickhouse["quality_tables"] != 0:
                raise StageError(
                    "idempotent quality replay leaked quality tables into ClickHouse"
                )
        self.summary["restart_dedup"] = {
            "old_streams_preserved": len(old_streams),
            "new_streams": len(new_stream_ids),
            "old_receipts_preserved": len(old_receipts),
            "collector_restart_preserved": True,
            "replay_status": status,
            "replay_ack": True,
            "replay_bucket_changes": 0,
            "replay_bucket_digest": after_replay["buckets_digest"][:12],
            "replayed_sequence": batch_sequence,
        }
        if clickhouse_before_restart is not None:
            self.summary["restart_dedup"]["clickhouse_traffic_preserved"] = True
            self.summary["restart_dedup"]["clickhouse_batches"] = (
                clickhouse_before_restart["batches"]
            )
            self.summary["restart_dedup"]["clickhouse_total_bytes"] = (
                clickhouse_before_restart["total_bytes"]
            )


    def dump_diagnostics(self) -> None:
        lines = [f"workdir={self.workdir}"]
        if self.proxy is not None:
            lines.append(
                "proxy=" + json.dumps(self.proxy.state.stats(), sort_keys=True)
            )
        if self.collector is not None:
            lines.append(
                "collector_log_tail:\n"
                + self.sanitized_tail(self.collector.log_path)
            )
        for log_path in self.agent_logs[-3:]:
            lines.append(
                f"agent_log_tail[{log_path.name}]:\n" + self.sanitized_tail(log_path)
            )
        if self.server_log is not None:
            lines.append(
                "helper_server_log_tail:\n" + self.sanitized_tail(self.server_log)
            )
        if self.mock_classifier_log is not None and self.mock_classifier_log.exists():
            lines.append(
                "mock_classifier_log_tail:\n"
                + self.sanitized_tail(self.mock_classifier_log)
            )
        if self.workdir is not None:
            db_path = self.workdir / "quality.sqlite3"
            if db_path.exists():
                try:
                    snapshot = quality_db_snapshot(db_path)
                    compact = {
                        "tables": snapshot["tables"],
                        "schema_versions": snapshot["schema_versions"],
                        "dimensions": snapshot["dimensions"],
                        "streams": len(snapshot["streams"]),
                        "receipts": len(snapshot["receipts"]),
                        "targets_width_10s": snapshot["targets_width_10s"],
                        "client_width_60s": snapshot["client_width_60s"],
                    }
                    lines.append(
                        "quality_db="
                        + sanitize_text(
                            json.dumps(compact, sort_keys=True), self.secrets
                        )
                    )
                except Exception as exc:
                    lines.append(f"quality_db_error={exc}")
        if (
            self.args.storage_backend == "clickhouse"
            and self.clickhouse is not None
            and self.clickhouse_config is not None
        ):
            try:
                snapshot = clickhouse_traffic_fingerprint(
                    self.clickhouse_traffic_snapshot()
                )
                compact = {
                    "database": self.clickhouse_config.test_database,
                    "database_dropped": False,
                    **snapshot,
                }
                lines.append(
                    "clickhouse="
                    + sanitize_text(json.dumps(compact, sort_keys=True), self.secrets)
                )
            except Exception as exc:
                lines.append(
                    "clickhouse_error="
                    + sanitize_text(f"{type(exc).__name__}: {exc}", self.secrets)
                )
        message = sanitize_text("\n".join(lines), self.secrets)
        print(f"[quality-agent-e2e] diagnostics:\n{message}", file=sys.stderr)
        if not isinstance(self._last_exc, (StageError, KeyboardInterrupt)) and self._last_exc is not None:
            sanitized_tb = sanitize_text(
                "".join(
                    traceback.format_exception(
                        type(self._last_exc),
                        self._last_exc,
                        self._last_exc.__traceback__,
                    )
                ),
                self.secrets,
            )
            print(sanitized_tb, file=sys.stderr)

    _last_exc: BaseException | None = None

    def stop_process(self, proc: subprocess.Popen | None, name: str, timeout: float = 5.0) -> None:
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=3.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            except OSError:
                pass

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
        try:
            if self.agent is not None and self.agent.poll() is None:
                self.stop_process(self.agent, "agent", self.args.shutdown_timeout)
            self.agent = None
        except Exception as exc:
            errors.append(f"stop agent: {exc}")
        if self.collector is not None:
            try:
                result = self.collector.stop(self.args.shutdown_timeout)
                if result.get("forced"):
                    errors.append("collector required forced kill during cleanup")
            except Exception as exc:
                errors.append(f"stop collector: {exc}")
            self.collector = None
        if self.proxy is not None:
            try:
                self.proxy.stop()
            except Exception as exc:
                errors.append(f"stop proxy: {exc}")
            self.proxy = None
        self.stop_process(self.mock_classifier, "mock classifierd", 3.0)
        self.mock_classifier = None
        self.stop_process(self.server_proc, "helper server", 3.0)
        self.server_proc = None
        for proc in reversed(self.helper_procs):
            self.stop_process(proc, "netns holder", 3.0)
        self.helper_procs.clear()
        if self.network_attempted and shutil.which("ip"):
            try:
                for link in (LAN_IF, WAN_IF):
                    result = run_cmd(
                        ["ip", "link", "delete", "dev", link], check=False
                    )
                    stderr = result.stderr or ""
                    if (
                        result.returncode != 0
                        and "Cannot find device" not in stderr
                        and "does not exist" not in stderr
                    ):
                        self.note(
                            f"cleanup note: ip link delete {link} returned "
                            f"{result.returncode}"
                        )
            except Exception as exc:
                errors.append(f"delete test links: {exc}")
            try:
                remaining = parse_link_names(
                    run_cmd(["ip", "-o", "link", "show"]).stdout
                )
                unexpected = remaining - {"lo"}
                if unexpected:
                    errors.append(f"leftover interfaces: {sorted(unexpected)}")
            except Exception as exc:
                errors.append(f"verify interfaces: {exc}")
        if self.original_ip_forward is not None:
            try:
                Path("/proc/sys/net/ipv4/ip_forward").write_text(
                    self.original_ip_forward + "\n", encoding="ascii"
                )
            except OSError as exc:
                errors.append(f"restore ip_forward: {exc}")
        # Unmount all jail mounts in reverse order. Never recursively delete a
        # workdir that still contains a mount: deleting through a bind mount
        # could touch host paths.
        all_unmounted = True
        if self.mounts and self.umount_cmd is None:
            errors.append("umount command unavailable for jail cleanup")
            all_unmounted = False
        else:
            for target in reversed(self.mounts):
                try:
                    result = run_cmd(
                        [self.umount_cmd, target], check=False, timeout=10.0
                    )
                    if result.returncode != 0:
                        lazy = run_cmd(
                            [self.umount_cmd, "-l", target],
                            check=False,
                            timeout=10.0,
                        )
                        if lazy.returncode != 0:
                            all_unmounted = False
                            errors.append(
                                f"umount {target} failed: "
                                f"{(result.stderr or '').strip()[-200:]}"
                            )
                except Exception as exc:
                    all_unmounted = False
                    errors.append(f"umount {target}: {exc}")
        if all_unmounted and self.workdir is not None:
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
                            all_unmounted = False
                            errors.append(
                                f"workdir mount still present: {fields[4]}"
                            )
                            break
            except OSError as exc:
                all_unmounted = False
                errors.append(f"verify mounts: {exc}")
        self.mounts.clear()
        if self.workdir is not None and self.workdir.exists():
            if not all_unmounted:
                errors.append(
                    "temporary workdir retained because mounts could not be "
                    f"verified clean: {self.workdir}"
                )
            else:
                try:
                    shutil.rmtree(self.workdir)
                except OSError as exc:
                    errors.append(f"remove workdir: {exc}")
                if self.workdir.exists():
                    errors.append("temporary workdir still exists after cleanup")
                else:
                    self.workdir = None
                    self.jail = None
        else:
            self.workdir = None
            self.jail = None
        self.cleanup_errors = errors
        return errors

    def run(self) -> None:
        self.run_phase("preflight", self.preflight)
        self.run_phase("workdir", self.create_workdir)
        self.run_phase("network", self.setup_network)
        if self.args.storage_backend == "clickhouse":
            self.run_phase("clickhouse", self.prepare_clickhouse)
        self.run_phase("jail-mounts", self.setup_jail)
        self.run_phase("collector", self.start_services)
        self.run_phase("register-and-configure", self.register_and_configure)
        self.run_phase("restart-and-dedup", self.restart_and_dedup)
        self.summary["result"] = "NETQMON_QUALITY_AGENT_E2E_OK"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Real built Agent + Collector quality integration test; must run as "
            "root inside an isolated Linux network and mount namespace."
        ),
        epilog=(
            "Example: unshare --net --mount --mount-proc sh -ec "
            "'exec python3 tests/integration/quality_agent_e2e.py "
            "--agent target/debug/netqmon-agent "
            "--collector target/debug/netqmon-collector' "
            "Add --storage-backend clickhouse with "
            "NETQMON_TEST_CLICKHOUSE_URL=http://127.0.0.1:8123 and "
            "NETQMON_TEST_CLICKHOUSE_DATABASE=default for a disposable loopback "
            "ClickHouse server."
        ),
    )
    parser.add_argument(
        "--storage-backend",
        choices=("local", "clickhouse"),
        default="local",
        help=(
            "Collector traffic storage backend (default: local). The opt-in "
            "clickhouse mode reads only NETQMON_TEST_CLICKHOUSE_* variables, "
            "requires an IPv4 loopback URL, creates and retains a fresh "
            "one-time test database, and never drops databases."
        ),
    )
    parser.add_argument(
        "--agent",
        default=os.environ.get("NETQMON_AGENT_BIN", "target/debug/netqmon-agent"),
        help="path to the built netqmon-agent binary",
    )
    parser.add_argument(
        "--collector",
        default=os.environ.get(
            "NETQMON_COLLECTOR_BIN", "target/debug/netqmon-collector"
        ),
        help="path to the built netqmon-collector binary",
    )
    parser.add_argument(
        "--mock-classifierd",
        default="target/debug/examples/mock-classifierd",
        help=(
            "path to the built mock-classifierd example binary; required only for "
            "ClickHouse mode so real traffic batches are classified and committed"
        ),
    )
    parser.add_argument(
        "--startup-timeout",
        type=float,
        default=25.0,
        help="startup/hook/readiness timeout in seconds",
    )
    parser.add_argument(
        "--observation-timeout",
        type=float,
        default=35.0,
        help="observation and restart timeout in seconds",
    )
    parser.add_argument(
        "--config-timeout",
        type=float,
        default=75.0,
        help="timeout waiting for the Agent config sync ACK in seconds",
    )
    parser.add_argument(
        "--shutdown-timeout",
        type=float,
        default=10.0,
        help="graceful shutdown timeout for Agent/Collector in seconds",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    if raw:
        if raw[0] == "--_netns_server" and len(raw) == 5:
            try:
                ports = [int(part) for part in raw[2].split(",") if part]
                return internal_netns_server(raw[1], ports, int(raw[3]), raw[4])
            except Exception as exc:
                print(f"internal server error: {exc}", file=sys.stderr)
                return 1
        if raw[0] == "--_tcp_client" and len(raw) in (3, 4):
            try:
                count = int(raw[3]) if len(raw) == 4 else 1
                return internal_tcp_client(raw[1], int(raw[2]), count)
            except Exception as exc:
                print(f"internal tcp client error: {exc}", file=sys.stderr)
                return 1
        if raw[0] == "--_dns_client" and len(raw) == 3:
            try:
                return internal_dns_client(raw[1], int(raw[2]))
            except Exception as exc:
                print(f"internal dns client error: {exc}", file=sys.stderr)
                return 1

    os.umask(0o077)
    parser = build_parser()
    args = parser.parse_args(raw)
    e2e = QualityAgentE2E(args)

    def handle_signal(signum: int, _frame) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, handle_signal)
        except (ValueError, OSError):
            pass

    exit_code = 0
    succeeded = False
    try:
        e2e.run()
        succeeded = True
    except KeyboardInterrupt as exc:
        e2e._last_exc = exc
        print(
            f"[quality-agent-e2e] ERROR stage={e2e.stage}: interrupted: {exc}",
            file=sys.stderr,
        )
        e2e.dump_diagnostics()
        exit_code = 130
    except StageError as exc:
        e2e._last_exc = exc
        print(
            f"[quality-agent-e2e] ERROR stage={e2e.stage}: "
            f"{sanitize_text(str(exc), e2e.secrets)}",
            file=sys.stderr,
        )
        e2e.dump_diagnostics()
        exit_code = 1
    except Exception as exc:
        e2e._last_exc = exc
        print(
            f"[quality-agent-e2e] ERROR stage={e2e.stage}: "
            f"{type(exc).__name__}: {sanitize_text(str(exc), e2e.secrets)}",
            file=sys.stderr,
        )
        e2e.dump_diagnostics()
        exit_code = 1
    finally:
        cleanup_errors = e2e.cleanup()
        if cleanup_errors:
            print(
                "[quality-agent-e2e] ERROR stage=cleanup: "
                + sanitize_text("; ".join(cleanup_errors), e2e.secrets),
                file=sys.stderr,
            )
            exit_code = 1
        if exit_code == 0 and succeeded:
            try:
                print(json.dumps(e2e.summary, indent=2, sort_keys=True))
            except BrokenPipeError:
                pass
            print(
                f"[quality-agent-e2e] cleanup=ok workdir_removed={e2e.workdir is None}",
                file=sys.stderr,
            )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
