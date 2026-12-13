"""Closed-reader fakes only. No real outbound socket, credential or HA access."""
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
import inspect
import json
import math
import ssl
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.integrations.home_assistant.client import Settings
from home_mcp_server.integrations.home_assistant.models import BindingState, EntityBinding, EntityIdentity, HAError
from home_mcp_server.integrations.home_assistant.registry_read import FixedEntityRegistryReader, _load_connect
from home_mcp_server.security.contracts import SecretValue


UTC = datetime(2026, 12, 13, tzinfo=timezone.utc)
SOURCE = UUID(int=90)


def binding(device="synthetic-device"):
    return EntityBinding(UUID(int=3), UUID(int=1), UUID(int=2),
        EntityIdentity("registry-fixture", "light.fixture", "synthetic", "unique-fixture", device),
        BindingState.APPROVED, ("entity.read_state",))


def reply(target=None):
    identity = (target or binding()).identity
    return {"id": 1, "type": "result", "success": True, "result": {
        "id": identity.registry_id, "entity_id": identity.entity_id, "platform": identity.platform,
        "unique_id": identity.unique_id, "device_id": identity.device_id,
        "disabled_by": None, "hidden_by": None, "modified_at": 123.5,
        "name": "discard-private-name", "options": {"private": "discard-private-option"}}}


class FakeSession:
    def __init__(self, owner):
        self.owner, self.closed, self.sent, self.timeouts = owner, False, [], []

    def recv(self, *, timeout):
        self.timeouts.append(timeout)
        if self.owner.on_recv:
            self.owner.on_recv(len(self.timeouts))
        value = self.owner.frames.pop(0)
        if isinstance(value, BaseException):
            raise value
        return json.dumps(value) if isinstance(value, dict) else value

    def send(self, value):
        self.sent.append(json.loads(value))

    def close(self):
        self.closed = True
        self.owner.clock += self.owner.close_delay
        if self.owner.close_error:
            raise self.owner.close_error


class RegistryReaderTests(unittest.TestCase):
    def setUp(self):
        self.outbound = self.enterContext(patch("socket.create_connection", side_effect=AssertionError("real outbound forbidden")))
        self.socket = self.enterContext(patch("socket.socket", side_effect=AssertionError("real socket forbidden")))
        self.clock, self.close_delay, self.close_error, self.on_recv = 10.0, 0.0, None, None
        self.frames = [{"type": "auth_required", "ha_version": "2026.12.2"},
                       {"type": "auth_ok", "ha_version": "2026.12.2"}, reply()]
        self.target = binding()
        self.events, self.factories, self.suppliers = [], [], []
        self.session = FakeSession(self)
        self.settings = Settings("https://192.0.2.10", enabled=True)
        self.fixed_secret = SecretValue(b"synthetic-registry-token")

    def tearDown(self):
        self.outbound.assert_not_called()
        self.socket.assert_not_called()

    def factory(self, settings, remaining, connect):
        self.factories.append((settings, remaining(), connect))
        self.events.append("opened")
        return self.session

    def supplier(self):
        self.suppliers.append(1)
        return self.fixed_secret

    def gate(self, target, *, stage):
        self.assertEqual(target, self.target)
        self.events.append(stage)

    def reader(self, **kwargs):
        values = dict(settings=self.settings, approved_binding=self.target,
            source_connection_id=SOURCE, fixed_secret_supplier=self.supplier,
            before_read=self.gate, enabled=True, session_factory=self.factory,
            monotonic=lambda: self.clock, utcnow=lambda: UTC)
        values.update(kwargs)
        return FixedEntityRegistryReader(**values)

    def test_exact_one_get_and_three_gates_clean_close_and_private_projection(self):
        value = self.reader().read_current()
        self.assertEqual(self.events, ["open", "opened", "auth", "command"])
        self.assertEqual(self.session.sent, [{"type": "auth", "access_token": "synthetic-registry-token"},
            {"id": 1, "type": "config/entity_registry/get", "entity_id": "light.fixture"}])
        self.assertEqual(value.identity, self.target.identity)
        self.assertEqual(value.observed_at, UTC)
        self.assertEqual(value.observed_monotonic, 10)
        self.assertEqual(len(value.facts_sha256), 64)
        self.assertNotIn("discard-private", repr(value))
        self.assertTrue(self.session.closed)
        self.assertEqual(self.suppliers, [1])
        self.assertEqual(self.session.timeouts, [5, 5, 5])
        with self.assertRaises(FrozenInstanceError):
            value.observed_monotonic = 12

    def test_disabled_and_unapproved_scope_before_callback_secret_or_ports(self):
        for flag in (False, "true", "false", 1, None):
            with self.subTest(flag=flag), self.assertRaises(HAError):
                self.reader(enabled=flag).read_current()
        for target in (replace(self.target, status=BindingState.PENDING),
                       replace(self.target, status=BindingState.QUARANTINED),
                       replace(self.target, operations=()),
                       replace(self.target, identity=replace(self.target.identity, platform="group"))):
            with self.assertRaises(HAError):
                self.reader(approved_binding=target).read_current()
        self.assertEqual((self.events, self.suppliers, self.factories), ([], [], []))

    def test_default_constructor_is_off(self):
        reader = FixedEntityRegistryReader(self.settings, self.target, SOURCE, self.supplier, self.gate)
        with self.assertRaisesRegex(HAError, "ha.registry_disabled"):
            reader.read_current()
        self.assertEqual(self.events, [])

    def test_runtime_guard_precedes_optional_import_secret_and_factory(self):
        with patch("home_mcp_server.integrations.home_assistant.registry_read.sys.version_info", (3, 10)), \
             patch("home_mcp_server.integrations.home_assistant.registry_read._load_connect") as load:
            with self.assertRaisesRegex(HAError, "ha.registry_runtime_unsupported"):
                self.reader(session_factory=None).read_current()
            load.assert_not_called()
        self.assertEqual((self.events, self.suppliers, self.factories), ([], [], []))

    def test_missing_or_wrong_dependency_before_secret_or_network(self):
        for package_version in ("16.0", "17.3"):
            with patch("home_mcp_server.integrations.home_assistant.registry_read.importlib.metadata.version", return_value=package_version):
                with self.assertRaisesRegex(HAError, "ha.registry_dependency_unavailable"):
                    self.reader(session_factory=None).read_current()
        self.assertEqual((self.suppliers, self.factories), ([], []))
        import importlib.metadata
        with patch("home_mcp_server.integrations.home_assistant.registry_read.importlib.metadata.version",
                   side_effect=importlib.metadata.PackageNotFoundError):
            with self.assertRaisesRegex(HAError, "ha.registry_dependency_unavailable"):
                self.reader(session_factory=None).read_current()
        self.assertEqual((self.suppliers, self.factories), ([], []))

    def test_each_stage_auth_or_audit_failure_propagates_even_when_cleanup_fails(self):
        for stage in ("open", "auth", "command"):
            for failure in (PermissionError("synthetic-revoked"), RuntimeError("synthetic-audit-failed")):
                with self.subTest(stage=stage, failure=type(failure)):
                    self.setUpState()
                    self.close_error = RuntimeError("cleanup must not mask gate")
                    def gate(target, *, stage: str):
                        if stage == expected_stage:
                            raise failure
                    expected_stage = stage
                    with self.assertRaises(type(failure)) as caught:
                        self.reader(before_read=gate).read_current()
                    self.assertIs(caught.exception, failure)
                    self.assertEqual(len(self.session.sent), {"open": 0, "auth": 0, "command": 1}[stage])
                    if stage == "open":
                        self.assertEqual(self.factories, [])
                    else:
                        self.assertTrue(self.session.closed)

    def setUpState(self):
        self.frames = [{"type": "auth_required", "ha_version": "2026.12.2"},
                       {"type": "auth_ok", "ha_version": "2026.12.2"}, reply()]
        self.events, self.factories, self.suppliers = [], [], []
        self.close_error, self.close_delay, self.on_recv = None, 0.0, None
        self.session = FakeSession(self)

    def test_non_none_or_awaitable_hook_never_authorizes(self):
        async def async_gate(*_args, **_kwargs):
            self.fail("async gate body ran")
        coroutines = []
        def wrapper(*args, **kwargs):
            value = async_gate(*args, **kwargs)
            coroutines.append(value)
            return value
        for callback in (None, async_gate, wrapper, lambda *_a, **_k: True, lambda *_a, **_k: False,
                         lambda *_a, **_k: 0, lambda *_a, **_k: "allowed"):
            with self.subTest(callback=callback), self.assertRaisesRegex(HAError, "ha.invalid_registry_gate"):
                self.reader(before_read=callback).read_current()
        self.assertTrue(all(inspect.getcoroutinestate(c) == inspect.CORO_CLOSED for c in coroutines))
        self.assertEqual((self.factories, self.suppliers), ([], []))

    def test_slow_handshake_and_auth_ok_gate_before_secret_frame_and_command(self):
        def slow(number):
            self.clock += 1
        self.on_recv = slow
        self.reader().read_current()
        self.assertEqual(self.events, ["open", "opened", "auth", "command"])
        self.assertEqual(self.session.timeouts, [5, 4, 3])

    def test_unsupported_or_invalid_hello_never_sends_token(self):
        for hello in ({"type": "auth_required", "ha_version": "2026.12.1"},
                      {"type": "auth_required", "ha_version": "2026.12.2", "extra": True},
                      {"type": "auth_ok", "ha_version": "2026.12.2"}, b"binary", "[{}]", "{" ):
            self.setUpState()
            self.frames[0] = hello
            with self.subTest(hello=hello), self.assertRaises(HAError):
                self.reader().read_current()
            self.assertEqual(self.session.sent, [])
            self.assertTrue(self.session.closed)

    def test_bad_auth_ok_never_sends_registry_command(self):
        for hello in ({"type": "auth_invalid", "message": "discard-private-error"},
                      {"type": "auth_ok", "ha_version": "unknown"}):
            self.setUpState()
            self.frames[1] = hello
            with self.assertRaises(HAError):
                self.reader().read_current()
            self.assertEqual(len(self.session.sent), 1)

    def test_closed_envelope_and_typed_identity_drift_fail_closed(self):
        cases = []
        for key, value in (("id", True), ("id", 2), ("success", 1), ("success", False),
                           ("result", None), ("type", "event")):
            message = reply()
            message[key] = value
            cases.append(message)
        message = reply(); message["extra"] = True; cases.append(message)
        for key in ("id", "entity_id", "platform", "unique_id", "device_id"):
            for drift in ("different", None, 1, True):
                message = reply(); message["result"][key] = drift; cases.append(message)
        for key in ("disabled_by", "hidden_by", "modified_at", "device_id"):
            message = reply(); del message["result"][key]; cases.append(message)
        for key, value in (("disabled_by", "user"), ("hidden_by", "integration"), ("modified_at", True),
                           ("modified_at", "123"), ("modified_at", math.inf), ("modified_at", math.nan)):
            message = reply(); message["result"][key] = value; cases.append(message)
        for message in cases:
            self.setUpState(); self.frames[2] = message
            with self.subTest(message=message), self.assertRaises(HAError):
                self.reader().read_current()
            self.assertTrue(self.session.closed)

    def test_device_null_only_for_approved_null_binding(self):
        self.target = binding(None)
        self.frames[2] = reply(self.target)
        self.assertIsNone(self.reader().read_current().identity.device_id)

    def test_duplicate_nonfinite_binary_and_oversized_json_denied(self):
        for text in ('{"id":1,"id":1,"type":"result","success":true,"result":{}}',
                     '{"id":1,"type":"result","success":true,"result":{"extra":NaN}}',
                     '{"id":1,"type":"result","success":true,"result":{"extra":Infinity}}',
                     '{"id":1,"type":"result","success":true,"result":{"extra":1e999}}',
                     ' ' * 65537, b"{}", '[{}]'):
            self.setUpState(); self.frames[2] = text
            with self.assertRaisesRegex(HAError, "ha.registry_unavailable"):
                self.reader().read_current()

    def test_drop_before_reply_and_cleanup_failure_never_return_observation(self):
        for stage in (0, 1, 2):
            self.setUpState(); self.frames[stage] = ConnectionError("discard-private-error")
            with self.assertRaisesRegex(HAError, "ha.registry_unavailable") as caught:
                self.reader().read_current()
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(self.session.closed)
        self.setUpState(); self.close_error = RuntimeError("private-cleanup")
        with self.assertRaisesRegex(HAError, "ha.registry_cleanup_failed"):
            self.reader().read_current()

    def test_clean_close_lifetime_is_finite_nonnegative_two_seconds_without_reset(self):
        value = self.reader().read_current()
        for age in (0, 2):
            self.assertIs(value.require_fresh(self.target, SOURCE, now_monotonic=10+age), value)
        for current in (9.99, 12.001, math.inf, math.nan, True):
            with self.assertRaises(HAError):
                value.require_fresh(self.target, SOURCE, now_monotonic=current)
        with self.assertRaises(HAError):
            value.require_fresh(self.target, UUID(int=91), now_monotonic=10)
        with self.assertRaises(HAError):
            value.require_fresh(replace(self.target, status=BindingState.PENDING), SOURCE, now_monotonic=10)
        self.assertEqual(value.observed_monotonic, 10)

    def test_slow_cleanup_does_not_refresh_observation_age(self):
        self.close_delay = 2.01
        with self.assertRaisesRegex(HAError, "ha.registry_observation_stale"):
            self.reader().read_current()

    def test_deadline_during_handshake_denies_before_auth(self):
        self.on_recv = lambda _: setattr(self, "clock", self.clock+6)
        with self.assertRaises(HAError):
            self.reader().read_current()
        self.assertEqual(self.session.sent, [])


class ActualDependencyRedirectTests(unittest.TestCase):
    def test_174_preconnected_socket_blocks_redirect_and_no_auth_or_second_outbound(self):
        # Exercise installed 17.4 redirect decision with an entirely fake opening
        # handshake/socket. Internal socketpairs are allowed but no real one used.
        connect = _load_connect()
        from websockets.datastructures import Headers
        from websockets.exceptions import InvalidStatus
        from websockets.http11 import Response as WSResponse
        class FakeSocket:
            closed = False
            def close(self):
                self.closed = True
        for status in (301, 302, 307, 308):
            sock, opens = FakeSocket(), []
            def opening(manager, deadline):
                opens.append(manager)
                raise InvalidStatus(WSResponse(status, "redirect", Headers({"Location": "wss://198.51.100.10/other"})))
            reader = FixedEntityRegistryReader(Settings("https://192.0.2.10", enabled=True), binding(), SOURCE,
                lambda: SecretValue(b"synthetic-fixed"), lambda *_a, **_k: None, enabled=True)
            with patch("socket.create_connection", return_value=sock) as outbound, \
                 patch("socket.socket", side_effect=AssertionError("real socket forbidden")), \
                 patch("websockets.sync.client.reconnect.open_connection", new=opening), \
                 patch("home_mcp_server.integrations.home_assistant.registry_read._load_connect", return_value=connect):
                with self.assertRaisesRegex(HAError, "ha.registry_unavailable"):
                    reader.read_current()
                outbound.assert_called_once()
                self.assertEqual(outbound.call_args.args, (("192.0.2.10", 443),))
                self.assertEqual(len(opens), 1)
                self.assertIs(opens[0].sock, sock)
                self.assertIsNone(opens[0].proxy)
                self.assertTrue(opens[0].logger.disabled)
                self.assertFalse(opens[0].logger.propagate)
                self.assertEqual(opens[0].ssl.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(opens[0].ssl.check_hostname)
                self.assertNotIn("synthetic-fixed", repr(opens[0].additional_headers))
                self.assertTrue(sock.closed)

    def test_default_factory_fixed_options_with_fake_socket_and_complete_exchange(self):
        class FakeSocket:
            def close(self):
                pass
        class Connection:
            def __init__(self):
                self.frames = [json.dumps({"type": "auth_required", "ha_version": "2026.12.2"}),
                    json.dumps({"type": "auth_ok", "ha_version": "2026.12.2"}), json.dumps(reply())]
                self.sent = []
            def recv(self, *, timeout):
                return self.frames.pop(0)
            def send(self, frame):
                self.sent.append(json.loads(frame))
        connection, calls, closed = Connection(), [], []
        class Manager:
            def __enter__(self):
                return connection
            def __exit__(self, *_args):
                closed.append(True)
        def connect(uri, **kwargs):
            calls.append((uri, kwargs))
            return Manager()
        sock = FakeSocket()
        with patch("socket.create_connection", return_value=sock) as outbound, \
             patch("socket.socket", side_effect=AssertionError("real socket forbidden")), \
             patch("home_mcp_server.integrations.home_assistant.registry_read._load_connect", return_value=connect):
            reader = FixedEntityRegistryReader(Settings("https://192.0.2.10:8443", enabled=True), binding(), SOURCE,
                lambda: SecretValue(b"synthetic-fixed"), lambda *_a, **_k: None, enabled=True)
            reader.read_current()
        outbound.assert_called_once()
        self.assertEqual(outbound.call_args.args, (("192.0.2.10", 8443),))
        self.assertEqual(len(calls), 1)
        uri, options = calls[0]
        self.assertEqual(uri, "wss://192.0.2.10:8443/api/websocket")
        self.assertIs(options["sock"], sock)
        self.assertIs(options["legacy"], False)
        for key in ("proxy", "compression", "ping_interval", "additional_headers", "origin", "user_agent_header"):
            self.assertIsNone(options[key])
        self.assertEqual(options["max_size"], 65536)
        self.assertEqual(options["max_queue"], 1)
        self.assertTrue(options["logger"].disabled)
        self.assertFalse(options["logger"].propagate)
        self.assertEqual(options["ssl"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(options["ssl"].check_hostname)
        self.assertEqual(len(connection.sent), 2)
        self.assertEqual(closed, [True])


if __name__ == "__main__":
    unittest.main()
