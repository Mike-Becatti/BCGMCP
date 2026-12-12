import socket

import pytest

from family_pwa import network_isolation_probe


def test_probe_is_test_only(monkeypatch):
    monkeypatch.setenv("HOME_PWA_ENV", "production")
    monkeypatch.setenv("HOME_PWA_NETWORK_DRILL", "1")
    with pytest.raises(SystemExit, match="explicit tests"):
        network_isolation_probe.main(["--blocked", "app:8080"])


def test_external_path_requires_separate_gate(monkeypatch):
    monkeypatch.setenv("HOME_PWA_ENV", "test")
    monkeypatch.setenv("HOME_PWA_NETWORK_DRILL", "1")
    monkeypatch.delenv("HOME_PWA_NETWORK_DRILL_ALLOW_EXTERNAL", raising=False)
    monkeypatch.setattr(network_isolation_probe, "assert_blocked", lambda value: None)
    with pytest.raises(SystemExit, match="not approved"):
        network_isolation_probe.main(
            [
                "--blocked",
                "app:8080",
                "--agentmail-proxy",
                "email-egress-proxy:3128",
            ]
        )


def test_successful_connection_to_blocked_target_fails(monkeypatch):
    class Connection:
        def close(self):
            return None

    monkeypatch.setattr(socket, "create_connection", lambda *args, **kwargs: Connection())
    with pytest.raises(SystemExit, match="blocked target was reachable"):
        network_isolation_probe.assert_blocked("app:8080")


def test_connection_failure_proves_target_is_blocked(monkeypatch):
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("blocked")),
    )
    network_isolation_probe.assert_blocked("app:8080")
