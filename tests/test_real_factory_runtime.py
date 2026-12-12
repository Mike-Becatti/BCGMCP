from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from uuid import UUID, uuid5

from home_mcp_server.security import (
    HmacContextEnvelopeCodec,
    PolicyEngine,
    PolicySecurityKernel,
)
from home_mcp_server.security.factories import DISPATCHER_AUDIENCE
from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.sqlite_store import SqliteSecurityStore


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FACTORY = "home_mcp_server.security.factories:create_mcp_security_runtime"
HOUSEHOLD_ID = UUID("11111111-1111-4111-8111-111111111111")
PRINCIPAL_ID = UUID("22222222-2222-4222-8222-222222222222")
MEMBERSHIP_ID = UUID("33333333-3333-4333-8333-333333333333")
KEY = b"real-factory-test-key-material-at-least-32-bytes"
TRELLO_BOARD = "board-synthetic"
TODOIST_PROJECT = "project-synthetic"


class FamilyProcess:
    def __init__(self, environment: dict[str, str]) -> None:
        child_environment = os.environ.copy()
        child_environment.update(environment)
        child_environment["HOME_MCP_PROFILE"] = "family"
        child_environment["HOME_MCP_SKIP_LOCAL_ENV_FILE"] = "1"
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-m", "tests.real_security_subprocess_server"],
            cwd=PROJECT_ROOT,
            env=child_environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def request(
        self,
        request_id: int,
        method: str,
        params: dict[str, object] | None = None,
    ) -> dict[str, object]:
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        message: dict[str, object] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
        }
        if params is not None:
            message["params"] = params
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            stderr = self.process.stderr.read() if self.process.stderr else ""
            raise AssertionError(stderr.strip())
        return json.loads(line)

    def close(self) -> None:
        if self.process.stdin and not self.process.stdin.closed:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=2)
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.stderr:
            self.process.stderr.close()


def _descriptor(
    name: str,
    action: str,
    operation: str,
    resource_type: str,
    resource_id: str,
    audience: str,
) -> dict[str, object]:
    descriptor = {
        "descriptor_id": f"home-mcp.{name}",
        "descriptor_version": 1,
        "tool_name": name,
        "action": action,
        "operation": operation,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "connector_audience": audience,
        "risk_class": "standard",
    }
    if name == "todoist_list_daily_routines":
        descriptor.update(
            target_scope="self_collection", collection_id=resource_id,
            resource_id=f"collection:{resource_id}",
        )
    return descriptor


def _rule(
    label: str,
    action: str,
    operation: str,
    resource_type: str,
    resource_id: str,
) -> dict[str, object]:
    rule = {
        "id": str(uuid5(HOUSEHOLD_ID, label)),
        "effect": "allow",
        "action": action,
        "operation": operation,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "role": "adult_member",
    }
    if operation == "todoist.task.list":
        rule.update(collection_id=TODOIST_PROJECT, ownership_scope="self")
    return rule


def _policy() -> dict[str, object]:
    return {
        "household": {
            "id": str(HOUSEHOLD_ID),
            "name": "Synthetic household",
            "policy_version": 1,
        },
        "members": [
            {
                "principal_id": str(PRINCIPAL_ID),
                "membership_id": str(MEMBERSHIP_ID),
                "login": "peer@example.com",
                "display_name": "Synthetic Peer",
                "role": "adult_member",
                "session_version": 1,
                "active": True,
                "tailscale_subject": "synthetic-peer-subject",
                "tailscale_login": "peer@example.com",
            }
        ],
        "person_labels": [
            {"label": "Peer", "principal_id": str(PRINCIPAL_ID)},
            {"label": "Unbound", "principal_id": None},
        ],
        "descriptors": [
            _descriptor(
                "trello_list_home_cards", "view", "trello.card.list",
                "trello.card", TRELLO_BOARD, "trello",
            ),
            _descriptor(
                "todoist_list_daily_routines", "view", "todoist.task.list",
                "todoist.task", TODOIST_PROJECT, "todoist",
            ),
            _descriptor(
                "todoist_create_daily_routine", "create", "todoist.task.create",
                "todoist.project", TODOIST_PROJECT, "todoist",
            ),
        ],
        "rules": [
            _rule("trello-catalog", "view", "trello.card.list", "trello.card", TRELLO_BOARD),
            _rule("trello-item", "view", "trello.card.list", "trello.card", "trello-allowed"),
            _rule("todoist-catalog", "view", "todoist.task.list", "todoist.task", f"collection:{TODOIST_PROJECT}"),
            _rule("todoist-item", "view", "todoist.task.list", "todoist.task", "todoist-allowed"),
            _rule("todoist-create", "create", "todoist.task.create", "todoist.project", TODOIST_PROJECT),
        ],
    }


class RealFactoryRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.policy_path = self.directory / "policy.json"
        self.key_path = self.directory / "context.key"
        self.database_path = self.directory / "security.sqlite3"
        self.policy_path.write_text(json.dumps(_policy()), encoding="utf-8")
        self.key_path.write_bytes(KEY)
        self.environment = {
            "HOME_MCP_SECURITY_FACTORY": FACTORY,
            "HOME_MCP_SECURITY_DATABASE": str(self.database_path),
            "HOME_MCP_SECURITY_POLICY_FILE": str(self.policy_path),
            "HOME_MCP_SECURITY_CONTEXT_KEY_FILE": str(self.key_path),
            "SYNTHETIC_TRELLO_BOARD_ID": TRELLO_BOARD,
            "SYNTHETIC_TODOIST_PROJECT_ID": TODOIST_PROJECT,
        }
        self.process: FamilyProcess | None = None

    def tearDown(self) -> None:
        if self.process is not None:
            self.process.close()
        self.temporary.cleanup()

    def _context_and_store(self):
        config = load_factory_config(self.policy_path)
        store = SqliteSecurityStore(
            self.database_path,
            config,
            KEY,
            session_lifetime=timedelta(days=30),
            idle_lifetime=timedelta(days=7),
        )
        now = datetime.now(timezone.utc)
        context = store.context_for_login("peer@example.com", now=now)
        envelope = HmacContextEnvelopeCodec(KEY).mint(
            context,
            audience=DISPATCHER_AUDIENCE,
            now=now,
            lifetime=timedelta(minutes=5),
        )
        return config, store, context, envelope

    @staticmethod
    def _meta(envelope: str, proposal: str | None = None) -> dict[str, object]:
        metadata = {"com.becatti.bcgmcp/request-context": envelope}
        if proposal is not None:
            metadata["com.becatti.bcgmcp/proposal"] = proposal
        return {"_meta": metadata}

    def test_real_factory_subprocess_verifies_context_filters_inventory_and_excludes_ynab(self):
        _, _, context, envelope = self._context_and_store()
        self.process = FamilyProcess(self.environment)

        missing = self.process.request(1, "tools/list")
        self.assertEqual(missing["error"]["code"], -32602)

        wrong_audience = HmacContextEnvelopeCodec(KEY).mint(
            context,
            audience="not-home-mcp-dispatcher",
            now=datetime.now(timezone.utc),
            lifetime=timedelta(minutes=5),
        )
        denied = self.process.request(2, "tools/list", self._meta(wrong_audience))
        self.assertEqual(denied["error"]["code"], -32602)

        catalog = self.process.request(3, "tools/list", self._meta(envelope))["result"]["tools"]
        names = {tool["name"] for tool in catalog}
        self.assertEqual(names, {
            "trello_list_home_cards",
            "todoist_list_daily_routines",
            "todoist_create_daily_routine",
        })
        self.assertFalse(any(name.startswith("ynab_") for name in names))

        for request_id, tool_name, key, allowed_id, private_text in (
            (4, "trello_list_home_cards", "cards", "trello-allowed", "Private card"),
            (5, "todoist_list_daily_routines", "tasks", "todoist-allowed", "Private task"),
        ):
            result = self.process.request(request_id, "tools/call", {
                "name": tool_name,
                "arguments": {},
                **self._meta(envelope),
            })["result"]
            self.assertEqual([item["id"] for item in result["structuredContent"][key]], [allowed_id])
            self.assertNotIn(private_text, result["content"][0]["text"])

        forged = self.process.request(6, "tools/call", {
            "name": "ynab_list_plans",
            "arguments": {},
            **self._meta(envelope),
        })["result"]
        self.assertTrue(forged["isError"])

    def test_real_factory_proposal_is_claimed_once_and_finished_by_dispatcher(self):
        config, store, context, envelope = self._context_and_store()
        arguments = {"content": "Synthetic routine", "due_string": "every day"}
        descriptor = config.descriptors.require("todoist_create_daily_routine")
        now = datetime.now(timezone.utc)
        authorization = PolicySecurityKernel(
            config.descriptors, PolicyEngine(config.policy)
        ).authorize_tool(context, descriptor.tool_name, arguments, now)
        self.assertIsNotNone(authorization.authorized_call)
        proposal_id, _ = store.create_proposal(
            context,
            descriptor,
            authorization.authorized_call.resource,
            arguments,
            expires_at=now + timedelta(minutes=5),
            now=now,
        )
        evidence, _, _, _ = store.confirm_proposal(proposal_id, context, now=now)
        self.process = FamilyProcess(self.environment)

        without_confirmation = self.process.request(1, "tools/call", {
            "name": descriptor.tool_name,
            "arguments": arguments,
            **self._meta(envelope),
        })["result"]
        self.assertTrue(without_confirmation["isError"])

        params = {
            "name": descriptor.tool_name,
            "arguments": arguments,
            **self._meta(envelope, evidence),
        }
        succeeded = self.process.request(2, "tools/call", params)["result"]
        self.assertFalse(succeeded["isError"])
        replay = self.process.request(3, "tools/call", params)["result"]
        self.assertTrue(replay["isError"])

        self.process.close()
        self.process = None

        with closing(sqlite3.connect(self.database_path)) as connection:
            state = connection.execute(
                "SELECT state FROM mutation_proposals WHERE id=?", (str(proposal_id),)
            ).fetchone()[0]
        self.assertEqual(state, "succeeded")

    def test_real_factory_startup_configuration_fails_closed(self):
        malformed_policy = self.directory / "malformed-policy.json"
        malformed_policy.write_text("not-json", encoding="utf-8")
        short_key = self.directory / "short.key"
        short_key.write_bytes(b"too-short")
        mismatch_policy = self.directory / "mismatch-policy.json"
        mismatch = _policy()
        mismatch["descriptors"] = mismatch["descriptors"][:-1]
        mismatch_policy.write_text(json.dumps(mismatch), encoding="utf-8")

        cases = (
            ("factory", "HOME_MCP_SECURITY_FACTORY", None, "HOME_MCP_SECURITY_FACTORY is required"),
            ("database", "HOME_MCP_SECURITY_DATABASE", None, "HOME_MCP_SECURITY_DATABASE is required"),
            ("policy", "HOME_MCP_SECURITY_POLICY_FILE", None, "requires HOME_MCP_SECURITY_POLICY_FILE"),
            ("key", "HOME_MCP_SECURITY_CONTEXT_KEY_FILE", None, "requires HOME_MCP_SECURITY_POLICY_FILE"),
            ("malformed policy", "HOME_MCP_SECURITY_POLICY_FILE", str(malformed_policy), "missing or invalid"),
            ("short key", "HOME_MCP_SECURITY_CONTEXT_KEY_FILE", str(short_key), "at least 32 bytes"),
            ("relative database", "HOME_MCP_SECURITY_DATABASE", "relative.sqlite3", "must be an absolute path"),
            ("registry mismatch", "HOME_MCP_SECURITY_POLICY_FILE", str(mismatch_policy), "does not match canonical policy"),
        )
        for label, key, value, expected in cases:
            with self.subTest(label=label):
                environment = dict(self.environment)
                if value is None:
                    environment.pop(key)
                else:
                    environment[key] = value
                process = FamilyProcess(environment)
                try:
                    with self.assertRaisesRegex(AssertionError, expected):
                        process.request(1, "tools/list")
                finally:
                    process.close()


if __name__ == "__main__":
    unittest.main()
