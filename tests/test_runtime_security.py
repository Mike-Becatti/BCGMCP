from __future__ import annotations

from dataclasses import dataclass
from io import StringIO
import json
import os
import unittest
from unittest.mock import patch

from home_mcp_server.runtime import (
    DISPATCHER_AUDIENCE,
    PROPOSAL_META_KEY,
    REQUEST_CONTEXT_META_KEY,
    FamilySecurityDependencies,
    ServerRuntime,
    ToolBinding,
)
from home_mcp_server.security import (
    Action,
    AuthorizationDecision,
    AuthorizedToolCall,
    DescriptorRegistry,
    ResourceRef,
    StartupProfile,
    ToolAuthorizationResult,
)
from home_mcp_server.server import serve, startup_profile_from_env
from tests.security.helpers import NOW, make_context


@dataclass(frozen=True)
class FakeDescriptor:
    descriptor_id: str
    descriptor_version: int
    tool_name: str
    action: Action
    operation: str
    resource_type: str = "test.resource"
    connector_audience: str = "test"
    risk_class: str = "standard"


class FakeVerifier:
    def __init__(self, context):
        self.context = context
        self.calls = []

    def verify(self, envelope, *, expected_profile, audience, now):
        self.calls.append((envelope, expected_profile, audience, now))
        if envelope != "valid-context":
            raise ValueError("synthetic verifier detail")
        return self.context


class FakeKernel:
    def __init__(self, registry, allowed=None):
        self.registry = registry
        self.allowed = set(allowed or ())
        self.calls = []

    def authorize_tool(self, context, tool_name, arguments, now):
        self.calls.append((context, tool_name, dict(arguments), now))
        descriptor = self.registry.get(tool_name)
        if descriptor is None:
            return ToolAuthorizationResult(
                AuthorizationDecision(False, "tool.descriptor_missing", 1)
            )
        if tool_name not in self.allowed:
            return ToolAuthorizationResult(
                AuthorizationDecision(False, "policy.no_matching_allow", 1)
            )
        resource = ResourceRef(context.household_id, descriptor.resource_type, "stable-resource")
        decision = AuthorizationDecision(
            True,
            "policy.explicit_allow",
            1,
            operation=descriptor.operation,
            risk_class=descriptor.risk_class,
        )
        return ToolAuthorizationResult(
            decision,
            AuthorizedToolCall(context, descriptor, resource, arguments, decision),
        )

    def list_authorized_resources(self, context, tool_name, resources, now):
        self.calls.append((context, tool_name + ":batch", {}, now))
        return tuple(resource for resource in resources if resource.resource_id != "denied-id")


class FakeAudit:
    def __init__(self):
        self.authorizations = []
        self.outcomes = []
        self.fail_authorization = False

    def record_authorization(self, context, tool_name, result, *, now):
        if self.fail_authorization:
            raise OSError("synthetic audit failure")
        self.authorizations.append((context, tool_name, result.decision.reason_code, now))

    def record_outcome(self, call, result, outcome, *, now):
        self.outcomes.append((call.descriptor.operation, outcome, result, now))


class FakeProposals:
    def __init__(self):
        self.claimed = set()
        self.states = []
        self.fail_mark_executing = False

    def claim(self, evidence, call, *, now):
        if evidence != "valid-proposal" or evidence in self.claimed:
            raise ValueError("proposal invalid")
        self.claimed.add(evidence)
        self.states.append(("claimed", call.descriptor.operation))
        return evidence

    def mark_executing(self, lease, *, now):
        if self.fail_mark_executing:
            raise OSError("synthetic proposal persistence failure")
        self.states.append(("executing", lease))

    def record_result(self, lease, result, *, now):
        outcome = "ambiguous_after_dispatch" if result.get("isError") else "succeeded"
        self.states.append((outcome, lease))
        return outcome

    def mark_ambiguous_after_dispatch(self, lease, *, now):
        self.states.append(("ambiguous_after_dispatch", lease))

    def mark_failed_before_effect(self, lease, *, now):
        self.states.append(("failed_before_effect", lease))


def tool(name, *, required=False):
    schema = {
        "type": "object",
        "properties": {"value": {"type": "string"}},
        "additionalProperties": False,
    }
    if required:
        schema["required"] = ["value"]
    return {"name": name, "inputSchema": schema, "annotations": {"readOnlyHint": False}}


class RuntimeFixture:
    def __init__(self, *, handler_error=False):
        self.context = make_context(profile=StartupProfile.FAMILY)
        self.calls = []
        view = FakeDescriptor("test.view", 1, "test_view", Action.VIEW, "test.item.view")
        write = FakeDescriptor("test.write", 1, "test_write", Action.UPDATE, "test.item.update")
        inventory = FakeDescriptor(
            "test.inventory", 1, "test_inventory", Action.VIEW,
            "test.item.list", resource_type="test.item",
        )

        def invoke(call):
            self.calls.append((call.descriptor.operation, dict(call.arguments)))
            if handler_error:
                raise TimeoutError("synthetic post-dispatch timeout")
            if call.descriptor.tool_name == "test_inventory":
                payload = {
                    "items": [
                        {"id": "allowed-id", "name": "Allowed"},
                        {"id": "denied-id", "name": "Private"},
                    ]
                }
                return {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "structuredContent": payload,
                    "isError": False,
                }
            return {"content": [], "structuredContent": {"ok": True}, "isError": False}

        bindings = {
            "test_view": ToolBinding(tool("test_view"), view, invoke),
            "test_write": ToolBinding(tool("test_write", required=True), write, invoke),
            "test_inventory": ToolBinding(
                tool("test_inventory"), inventory, invoke, "items"
            ),
        }
        registry = DescriptorRegistry(binding.descriptor for binding in bindings.values())
        self.verifier = FakeVerifier(self.context)
        self.kernel = FakeKernel(registry, allowed=bindings)
        self.audit = FakeAudit()
        self.proposals = FakeProposals()
        security = FamilySecurityDependencies(
            self.verifier, self.kernel, self.audit, self.proposals
        )
        self.runtime = ServerRuntime(StartupProfile.FAMILY, bindings, registry, security)

    def request(self, method, params=None, request_id=1):
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        output = StringIO()
        serve(StringIO(json.dumps(message) + "\n"), output, self.runtime)
        return json.loads(output.getvalue())

    @staticmethod
    def meta(*, proposal=None):
        metadata = {REQUEST_CONTEXT_META_KEY: "valid-context"}
        if proposal is not None:
            metadata[PROPOSAL_META_KEY] = proposal
        return {"_meta": metadata}


class SecureRuntimeTests(unittest.TestCase):
    def test_direct_python_profile_is_explicit_and_strict(self):
        for environment in ({}, {"HOME_MCP_PROFILE": ""}, {"HOME_MCP_PROFILE": "familly"}):
            with patch.dict(os.environ, environment, clear=True):
                with self.assertRaises(ValueError):
                    startup_profile_from_env()
        with patch.dict(os.environ, {"HOME_MCP_PROFILE": "owner"}, clear=True):
            self.assertIs(startup_profile_from_env(), StartupProfile.OWNER)

    def test_list_requires_verified_string_context_before_catalog(self):
        fixture = RuntimeFixture()
        response = fixture.request("tools/list", {"_meta": {REQUEST_CONTEXT_META_KEY: {"forged": True}}})
        self.assertEqual(response["error"]["code"], -32602)
        self.assertEqual(response["error"]["message"], "Canonical request context is missing or invalid.")
        self.assertEqual(fixture.kernel.calls, [])

        response = fixture.request("tools/list", fixture.meta())
        self.assertEqual(
            [item["name"] for item in response["result"]["tools"]],
            ["test_inventory", "test_view", "test_write"],
        )
        envelope, profile, audience, observed = fixture.verifier.calls[-1]
        self.assertEqual(envelope, "valid-context")
        self.assertIs(profile, StartupProfile.FAMILY)
        self.assertEqual(audience, DISPATCHER_AUDIENCE)
        self.assertIsNotNone(observed.tzinfo)

    def test_direct_call_without_context_denies_before_kernel_or_connector(self):
        fixture = RuntimeFixture()
        response = fixture.request("tools/call", {"name": "test_view", "arguments": {}})
        self.assertEqual(response["error"]["code"], -32602)
        self.assertEqual(fixture.kernel.calls, [])
        self.assertEqual(fixture.calls, [])

    def test_unknown_descriptor_and_schema_failure_deny_before_connector(self):
        fixture = RuntimeFixture()
        params = {"name": "forged_cached_tool", "arguments": {}, **fixture.meta()}
        response = fixture.request("tools/call", params)
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(fixture.calls, [])

        params = {"name": "test_view", "arguments": {"is_write": False}, **fixture.meta()}
        response = fixture.request("tools/call", params)
        self.assertEqual(response["error"]["code"], -32602)
        self.assertEqual(fixture.calls, [])

    def test_write_requires_one_use_proposal_and_preserves_operation(self):
        fixture = RuntimeFixture()
        params = {"name": "test_write", "arguments": {"value": "x"}, **fixture.meta()}
        first = fixture.request("tools/call", params)
        self.assertTrue(first["result"]["isError"])
        self.assertEqual(fixture.calls, [])

        params = {
            "name": "test_write",
            "arguments": {"value": "x"},
            **fixture.meta(proposal="valid-proposal"),
        }
        success = fixture.request("tools/call", params)
        self.assertFalse(success["result"]["isError"])
        replay = fixture.request("tools/call", params, request_id=2)
        self.assertTrue(replay["result"]["isError"])
        self.assertEqual(fixture.calls, [("test.item.update", {"value": "x"})])
        self.assertEqual(
            fixture.proposals.states,
            [
                ("claimed", "test.item.update"),
                ("executing", "valid-proposal"),
                ("succeeded", "valid-proposal"),
            ],
        )
        self.assertEqual(fixture.audit.outcomes[0][0], "test.item.update")

    def test_pre_execution_audit_failure_blocks_network(self):
        fixture = RuntimeFixture()
        fixture.audit.fail_authorization = True
        params = {"name": "test_view", "arguments": {}, **fixture.meta()}
        response = fixture.request("tools/call", params)
        self.assertEqual(response["error"]["code"], -32603)
        self.assertEqual(fixture.calls, [])

    def test_mark_executing_failure_is_failed_before_effect_and_blocks_network(self):
        fixture = RuntimeFixture()
        fixture.proposals.fail_mark_executing = True
        params = {
            "name": "test_write",
            "arguments": {"value": "x"},
            **fixture.meta(proposal="valid-proposal"),
        }
        response = fixture.request("tools/call", params)
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(fixture.calls, [])
        self.assertEqual(
            fixture.proposals.states,
            [
                ("claimed", "test.item.update"),
                ("failed_before_effect", "valid-proposal"),
            ],
        )

    def test_inventory_uses_canonical_batch_authorization_and_rebuilds_content(self):
        fixture = RuntimeFixture()
        params = {"name": "test_inventory", "arguments": {}, **fixture.meta()}
        response = fixture.request("tools/call", params)
        result = response["result"]
        self.assertEqual(result["structuredContent"]["items"], [
            {"id": "allowed-id", "name": "Allowed"}
        ])
        self.assertNotIn("Private", result["content"][0]["text"])
        self.assertTrue(any(call[1] == "test_inventory:batch" for call in fixture.kernel.calls))

    def test_post_dispatch_exception_is_ambiguous_and_not_retried(self):
        fixture = RuntimeFixture(handler_error=True)
        params = {
            "name": "test_write",
            "arguments": {"value": "x"},
            **fixture.meta(proposal="valid-proposal"),
        }
        response = fixture.request("tools/call", params)
        self.assertTrue(response["result"]["isError"])
        self.assertIn("unknown", response["result"]["content"][0]["text"])
        self.assertIn(("ambiguous_after_dispatch", "valid-proposal"), fixture.proposals.states)
        replay = fixture.request("tools/call", params, request_id=2)
        self.assertTrue(replay["result"]["isError"])
        self.assertEqual(len(fixture.calls), 1)

    def test_missing_operation_is_rejected_at_registry_boundary(self):
        fixture = RuntimeFixture()
        descriptor = FakeDescriptor("bad", 1, "bad", Action.CONTROL, "")
        with self.assertRaises(ValueError):
            ToolBinding(tool("bad"), descriptor, lambda call: {})
        self.assertIsNotNone(fixture.runtime)


if __name__ == "__main__":
    unittest.main()
