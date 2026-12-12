from pathlib import Path
import sys

import pytest
import yaml

from family_pwa import verified_start


@pytest.mark.parametrize("role,module", [
    ("email-worker", "home_mcp_server.security.email_worker"),
    ("delivery-reconciler", "home_mcp_server.security.delivery_reconciler"),
])
def test_verified_start_passes_one_batch_flag_only_after_publication(monkeypatch, role, module):
    calls = []
    monkeypatch.setattr(sys, "argv", ["verified_start", role, "--once"])
    monkeypatch.setattr(verified_start, "apply_active_publication", lambda selected: calls.append(selected))
    monkeypatch.setattr(module + ".main", lambda: calls.append(tuple(sys.argv[1:])))
    verified_start.main()
    assert calls == [role, ("--once",)]


def test_one_shot_delivery_compose_is_credential_and_network_scoped():
    path = Path(__file__).resolve().parents[2] / "deploy/compose.delivery.yaml"
    config = yaml.safe_load(path.read_text())
    assert set(config["services"]) == {"email-worker", "email-egress-proxy", "delivery-reconciler"}
    worker = config["services"]["email-worker"]
    reconciler = config["services"]["delivery-reconciler"]
    assert worker["restart"] == reconciler["restart"] == "no"
    assert worker["command"][-1] == reconciler["command"][-1] == "--once"
    assert worker["networks"] == ["email-worker-private"]
    assert config["networks"]["email-worker-private"]["internal"] is True
    assert reconciler["network_mode"] == "none"
    assert "security_context_key" not in repr(worker)
    assert "family_security_data" not in repr(worker)
    assert "security-policy.json" not in repr(worker)
    assert "AGENTMAIL" not in repr(reconciler)
    assert "OPENAI" not in repr(config) and "TODOIST" not in repr(config)
    assert "ports" not in repr(config)
    assert {"source": "first-login-recipient", "target": "home-mcp-delivery-recipients.json"} in worker["secrets"]


@pytest.mark.parametrize("role,module", [
    ("email-worker", "home_mcp_server.security.email_worker"),
    ("delivery-reconciler", "home_mcp_server.security.delivery_reconciler"),
])
def test_verified_start_enters_continuous_canonical_service_after_publication(monkeypatch, role, module):
    calls = []
    monkeypatch.setattr(sys, "argv", ["verified_start", role])
    monkeypatch.setattr(verified_start, "apply_active_publication", lambda selected: calls.append(selected))
    monkeypatch.setattr(module + ".main", lambda: calls.append(tuple(sys.argv[1:])))
    verified_start.main()
    assert calls == [role, ()]


def test_automatic_delivery_overlay_overrides_once_and_disabled_health_and_recipient_scope():
    path = Path(__file__).resolve().parents[2] / "deploy/compose.delivery-auto.yaml"
    config = yaml.safe_load(path.read_text())
    assert set(config["services"]) == {"email-worker", "delivery-reconciler"}
    for role, service in config["services"].items():
        assert service["command"] == ["python", "-m", "family_pwa.verified_start", role]
        assert service["restart"] == "unless-stopped"
        assert service["healthcheck"]["disable"] is False
        assert service["healthcheck"]["test"][-2:] == ["verify", role]
        assert service["image"] == "home-family-pwa-chat-readonly:local"
        assert not any(name in service for name in ("ports", "networks", "volumes", "secrets"))
    assert config["services"]["email-worker"]["environment"]["HOME_MCP_SECURITY_EMAIL_WORKER_CONCURRENCY"] == "1"
    assert config["secrets"]["first-login-recipient"]["file"] == "../config/home-mcp-delivery-recipients.json"
