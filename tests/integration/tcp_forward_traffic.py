#!/usr/bin/env python3
"""Drive one real TCP connection through a forwarding namespace."""
import argparse
import socket
import time


def serve(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen(1)
        server.settimeout(15)
        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            try:
                while connection.recv(4096):
                    pass
            except OSError:
                pass
    print("served", flush=True)


def connect(host: str, port: int, payload: bytes, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection((host, port), timeout=2) as connection:
                connection.sendall(payload)
                time.sleep(0.2)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def main() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    serve_parser = subparsers.add_parser("serve")
    serve_parser.add_argument("--port", type=int, required=True)
    connect_parser = subparsers.add_parser("connect")
    connect_parser.add_argument("--host", required=True)
    connect_parser.add_argument("--port", type=int, required=True)
    connect_parser.add_argument("--payload", default="netqmon-forward")
    connect_parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()
    if args.command == "serve":
        serve(args.port)
    else:
        connect(args.host, args.port, args.payload.encode(), args.timeout)


if __name__ == "__main__":
    main()
