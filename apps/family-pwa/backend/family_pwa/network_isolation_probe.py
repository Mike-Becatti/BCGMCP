from __future__ import annotations

import argparse
import json
import os
import socket
from typing import Iterable


def _target(value: str) -> tuple[str, int]:
    host, separator, port_text = value.rpartition(":")
    if not separator or not host or not port_text.isdecimal():
        raise SystemExit("Network drill target is invalid.")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise SystemExit("Network drill target is invalid.")
    return host, port


def assert_blocked(value: str) -> None:
    host, port = _target(value)
    try:
        connection = socket.create_connection((host, port), timeout=1)
    except OSError:
        return
    connection.close()
    raise SystemExit(f"Isolation failure: blocked target was reachable: {value}")


def assert_agentmail_proxy(value: str) -> None:
    host, port = _target(value)
    with socket.create_connection((host, port), timeout=5) as connection:
        connection.sendall(
            b"CONNECT api.agentmail.to:443 HTTP/1.1\r\n"
            b"Host: api.agentmail.to:443\r\n\r\n"
        )
        response = connection.recv(256)
    if not response.startswith(b"HTTP/1.1 200"):
        raise SystemExit("AgentMail egress proxy path is unavailable.")


def main(arguments: Iterable[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Synthetic-only Docker network isolation probe."
    )
    parser.add_argument("--blocked", action="append", default=[])
    parser.add_argument("--agentmail-proxy")
    parsed = parser.parse_args(arguments)
    if (
        os.getenv("HOME_PWA_ENV") != "test"
        or os.getenv("HOME_PWA_NETWORK_DRILL") != "1"
    ):
        raise SystemExit("Network isolation probe is restricted to explicit tests.")
    if not parsed.blocked:
        raise SystemExit("Network isolation probe requires blocked targets.")
    for value in parsed.blocked:
        assert_blocked(value)
    if parsed.agentmail_proxy:
        if os.getenv("HOME_PWA_NETWORK_DRILL_ALLOW_EXTERNAL") != "1":
            raise SystemExit("External AgentMail connectivity was not approved.")
        assert_agentmail_proxy(parsed.agentmail_proxy)


if __name__ == "__main__":
    main()
