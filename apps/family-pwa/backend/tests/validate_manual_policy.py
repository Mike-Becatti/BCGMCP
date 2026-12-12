"""Validate an ignored canonical policy through the synthetic login/session flow."""
from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.factories import create_pwa_security_gateway
from home_mcp_server.security.email_worker import create_email_delivery_worker


async def _validate(
    policy: Path,
    key: Path,
    database: Path,
    delivery_database: Path,
    delivery_key: Path,
    delivery_recipients: Path,
) -> None:
    os.environ["HOME_MCP_SECURITY_POLICY_FILE"] = str(policy)
    os.environ["HOME_MCP_SECURITY_CONTEXT_KEY_FILE"] = str(key)
    os.environ["HOME_MCP_SECURITY_EMAIL_PROVIDER"] = (
        "synthetic_email_provider:create_provider"
    )
    os.environ["HOME_MCP_SECURITY_DELIVERY_DATABASE"] = str(delivery_database)
    os.environ["HOME_MCP_SECURITY_DELIVERY_KEY_FILE"] = str(delivery_key)
    os.environ["HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE"] = str(
        delivery_recipients
    )
    config = load_factory_config(policy)
    settings = SimpleNamespace(environment="test", security_database=database)
    gateway = create_pwa_security_gateway(settings)
    worker_environment = {
        name: os.environ[name]
        for name in (
            "HOME_MCP_SECURITY_DELIVERY_DATABASE",
            "HOME_MCP_SECURITY_DELIVERY_KEY_FILE",
            "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE",
            "HOME_MCP_SECURITY_EMAIL_PROVIDER",
        )
    }
    with patch.dict(os.environ, worker_environment, clear=True):
        worker = create_email_delivery_worker(
            SimpleNamespace(delivery_database=delivery_database, environment="test")
        )
    import synthetic_email_provider

    request = SimpleNamespace(
        headers={}, cookies={}, client=SimpleNamespace(host="127.0.0.1")
    )
    actual_roles: list[str] = []
    for member in config.members:
        receipt = await gateway.begin_login(request, member.login)
        outcomes = await worker.process_once()
        if len(outcomes) != 1:
            raise RuntimeError("Synthetic email delivery was not processed.")
        code = synthetic_email_provider.provider.last_code_for(member.login)
        session = await gateway.complete_login(request, receipt.challenge_id, code)
        actor = gateway.authenticate(
            SimpleNamespace(
                headers={},
                cookies={"home_mcp_session": session.token},
                client=SimpleNamespace(host="127.0.0.1"),
            )
        )
        if actor.role != member.role.value:
            raise RuntimeError("Canonical role mapping did not match the policy.")
        actual_roles.append(actor.role)
    print(f"validated_members={len(actual_roles)} roles={','.join(actual_roles)}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("policy", type=Path)
    parser.add_argument("key", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("delivery_database", type=Path)
    parser.add_argument("delivery_key", type=Path)
    parser.add_argument("delivery_recipients", type=Path)
    args = parser.parse_args()
    asyncio.run(
        _validate(
            args.policy.resolve(),
            args.key.resolve(),
            args.database.resolve(),
            args.delivery_database.resolve(),
            args.delivery_key.resolve(),
            args.delivery_recipients.resolve(),
        )
    )


if __name__ == "__main__":
    main()
