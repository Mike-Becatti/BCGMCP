from __future__ import annotations

from pathlib import Path
import stat

import pytest

from family_pwa.bootstrap_activation import main as bootstrap_main
from family_pwa.publication import resolve_active_publication
from tests.security.test_durable_security import KEY
from tests.security.test_email_outbox import DELIVERY_KEY

from test_canonical_integration import _write_policy


def test_activation_bootstrap_is_default_off(monkeypatch):
    monkeypatch.delenv("HOME_PWA_ACTIVATION_BOOTSTRAP", raising=False)

    with pytest.raises(SystemExit, match="disabled"):
        bootstrap_main()


def test_explicit_fresh_bootstrap_creates_one_signed_active_generation(
    tmp_path,
    monkeypatch,
):
    data = tmp_path / "data"
    security = tmp_path / "security"
    delivery = tmp_path / "delivery"
    activation = tmp_path / "activation"
    for directory in (data, security, delivery, activation):
        directory.mkdir()
    policy = tmp_path / "policy.json"
    context_key = tmp_path / "context.key"
    delivery_key = tmp_path / "delivery.key"
    _write_policy(policy)
    context_key.write_bytes(KEY)
    delivery_key.write_bytes(DELIVERY_KEY)
    delivery_key.chmod(stat.S_IREAD)
    marker = activation / "current.json"
    monkeypatch.setenv("HOME_PWA_ACTIVATION_BOOTSTRAP", "1")
    monkeypatch.setenv("HOME_PWA_ACTIVATION_MARKER", str(marker))
    monkeypatch.setenv("HOME_PWA_DATA_DIR", str(data))
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_DATABASE", str(security / "security.sqlite3")
    )
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_DELIVERY_DATABASE", str(delivery / "delivery.sqlite3")
    )
    monkeypatch.setenv("HOME_MCP_SECURITY_POLICY_FILE", str(policy))
    monkeypatch.setenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", str(context_key))
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", str(delivery_key))

    try:
        bootstrap_main()
        first_marker = marker.read_bytes()
        bootstrap_main()
        assert marker.read_bytes() == first_marker
        active = resolve_active_publication(
            "app",
            marker,
            {
                "family_pwa": data / "family-pwa.sqlite3",
                "canonical_security": security / "security.sqlite3",
                "email_delivery": delivery / "delivery.sqlite3",
            },
            context_key=KEY,
            delivery_key=DELIVERY_KEY,
        )
        assert active.generation is not None
        assert all(Path(path).is_file() for path in active.paths.values())
    finally:
        delivery_key.chmod(stat.S_IWRITE)
