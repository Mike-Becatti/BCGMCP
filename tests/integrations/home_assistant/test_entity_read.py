"""Two exact registry reads and one REST read with public synthetic fakes only."""
from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timedelta, timezone
import inspect
import io
import json
import math
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.integrations.home_assistant.client import HttpsReadTransport, ReadClient, Settings
from home_mcp_server.integrations.home_assistant.entity_read import ExactEntityStateReader
from home_mcp_server.integrations.home_assistant.models import BindingState, EntityBinding, EntityIdentity, HAError
from home_mcp_server.integrations.home_assistant.registry_read import FixedEntityRegistryReader
from home_mcp_server.security.contracts import SecretValue


SOURCE = UUID(int=90)
UTC = datetime(2026, 12, 13, tzinfo=timezone.utc)


def binding(device="synthetic-device"):
    return EntityBinding(UUID(int=3), UUID(int=1), UUID(int=2),
        EntityIdentity("registry-fixture", "light.fixture", "synthetic", "unique-fixture", device),
        BindingState.APPROVED, ("entity.read_state",))


def registry_payload(target):
    identity = target.identity
    return {"id": identity.registry_id, "entity_id": identity.entity_id, "platform": identity.platform,
            "unique_id": identity.unique_id, "device_id": identity.device_id, "disabled_by": None,
            "hidden_by": None, "modified_at": 123, "name": "private-registry-name"}


class FakeRegistrySession:
    def __init__(self, owner, number):
        self.owner, self.number, self.closed, self.sent = owner, number, False, []
        self.frames = [{"type": "auth_required", "ha_version": "2026.12.2"},
            {"type": "auth_ok", "ha_version": "2026.12.2"},
            {"id": 1, "type": "result", "success": True, "result": owner.registry_payloads[number]}]

    def recv(self, *, timeout):
        return json.dumps(self.frames.pop(0))

    def send(self, value):
        self.sent.append(json.loads(value))

    def close(self):
        self.closed = True
        if self.number in self.owner.cleanup_failures:
            raise RuntimeError("private-cleanup-error")


class FakeRest:
    def __init__(self, owner):
        self.owner = owner

    def get(self, path):
        self.owner.rest_calls.append(path)
        self.owner.clock += self.owner.rest_delay
        if self.owner.rest_error:
            raise self.owner.rest_error
        return self.owner.state_payload


class EntityReadTests(unittest.TestCase):
    def setUp(self):
        self.sockets = self.enterContext(patch("socket.socket", side_effect=AssertionError("real socket forbidden")))
        self.outbound = self.enterContext(patch("socket.create_connection", side_effect=AssertionError("real outbound forbidden")))
        self.clock = 10.0
        self.target = binding()
        self.settings = Settings("https://192.0.2.10:8443", enabled=True)
        self.sessions, self.rest_calls, self.stages = [], [], []
        self.registry_delays, self.rest_delay = [0, 0], 0
        self.cleanup_failures, self.rest_error, self.failure_stage, self.failure = set(), None, None, None
        self.stage_occurrence = 1
        self.registry_payloads = [registry_payload(self.target), registry_payload(self.target)]
        self.state_payload = {"entity_id": "light.fixture", "state": "on", "last_updated": UTC.isoformat(),
            "attributes": {"friendly_name": "private-state-name", "unit_of_measurement": "private-unit"}}
        self.fixed_secret = SecretValue(b"synthetic-fixed-secret")
        self.registry = FixedEntityRegistryReader(self.settings, self.target, SOURCE,
            lambda: self.fixed_secret, self.gate, enabled=True, session_factory=self.factory,
            monotonic=lambda: self.clock, utcnow=self.utcnow)
        self.client = ReadClient(FakeRest(self))

    def tearDown(self):
        self.sockets.assert_not_called()
        self.outbound.assert_not_called()

    def utcnow(self):
        return UTC + timedelta(seconds=self.clock)

    def gate(self, target, *, stage):
        self.assertEqual(target, self.target)
        self.stages.append(stage)
        if stage == self.failure_stage and self.stages.count(stage) == self.stage_occurrence:
            raise self.failure

    def factory(self, settings, remaining, connect):
        self.assertEqual(settings, self.settings)
        self.assertIsNone(connect)
        remaining()
        number = len(self.sessions)
        self.clock += self.registry_delays[number]
        value = FakeRegistrySession(self, number)
        self.sessions.append(value)
        return value

    def reader(self, **kwargs):
        values = dict(approved_binding=self.target, source_connection_id=SOURCE,
            registry_reader=self.registry, state_client=self.client, before_read=self.gate,
            enabled=True, monotonic=lambda: self.clock, utcnow=self.utcnow)
        values.update(kwargs)
        return ExactEntityStateReader(**values)

    def test_exact_two_registry_one_state_and_shared_gate_stages(self):
        value = self.reader().read_candidate()
        self.assertEqual(len(self.sessions), 2)
        self.assertEqual(self.rest_calls, ["/api/states/light.fixture"])
        self.assertEqual(self.stages, ["registry_before", "open", "auth", "command", "state",
                                       "registry_after", "open", "auth", "command"])
        self.assertTrue(all(s.closed for s in self.sessions))
        for session in self.sessions:
            self.assertEqual(session.sent[1], {"id": 1, "type": "config/entity_registry/get", "entity_id": "light.fixture"})
        self.assertEqual(value.id, self.target.id)
        self.assertEqual(value.reported_state, "on")
        self.assertEqual(value.provider_last_updated, UTC)
        self.assertEqual(value.observed_monotonic, 10)
        self.assertNotIn("private-state-name", repr(value))
        self.assertFalse(hasattr(value, "attributes"))
        self.assertFalse(hasattr(value, "display_label"))
        self.assertFalse(hasattr(value, "to_json"))
        self.assertEqual({f.name for f in fields(value)}, {"binding", "source_connection_id", "reported_state",
            "provider_last_updated", "observed_at", "observed_monotonic", "read_completed_at",
            "read_completed_monotonic", "registry_before", "registry_after"})
        with self.assertRaises(FrozenInstanceError):
            value.reported_state = "off"

    def test_default_and_nonbool_flags_before_any_callback_or_io(self):
        default = ExactEntityStateReader(self.target, SOURCE, self.registry, self.client, self.gate)
        with self.assertRaisesRegex(HAError, "ha.entity_read_disabled"):
            default.read_candidate()
        for flag in (False, "false", "true", 1, None):
            with self.assertRaisesRegex(HAError, "ha.entity_read_disabled"):
                self.reader(enabled=flag).read_candidate()
        self.assertEqual((self.stages, self.sessions, self.rest_calls), ([], [], []))

    def test_scope_reader_binding_and_source_validation_before_ports(self):
        for values in (dict(approved_binding=replace(self.target, status=BindingState.PENDING)),
                       dict(approved_binding=replace(self.target, operations=())),
                       dict(source_connection_id=UUID(int=99)),
                       dict(approved_binding=replace(self.target, identity=replace(self.target.identity, unique_id="different"))),
                       dict(registry_reader=lambda: "whole-instance snapshot forbidden"), dict(state_client=None)):
            with self.subTest(values=values), self.assertRaisesRegex(HAError, "ha.entity_read_scope_denied"):
                self.reader(**values).read_candidate()
        self.assertEqual((self.stages, self.sessions, self.rest_calls), ([], [], []))

    def test_runtime_guard_before_callbacks_or_dependency_io(self):
        with patch("home_mcp_server.integrations.home_assistant.entity_read.sys.version_info", (3, 10)):
            with self.assertRaisesRegex(HAError, "ha.entity_runtime_unsupported"):
                self.reader().read_candidate()
        self.assertEqual((self.stages, self.sessions, self.rest_calls), ([], [], []))

    def test_every_adapter_and_registry_stage_denial_stops_later_io_and_preserves_error(self):
        cases = [("registry_before", 1, 0, 0), ("open", 1, 0, 0), ("auth", 1, 1, 0),
                 ("command", 1, 1, 0), ("state", 1, 1, 0), ("registry_after", 1, 1, 1),
                 ("open", 2, 1, 1), ("auth", 2, 2, 1), ("command", 2, 2, 1)]
        for stage, occurrence, registry_count, rest_count in cases:
            for failure in (PermissionError("synthetic-revocation"), RuntimeError("synthetic-audit-denied")):
                with self.subTest(stage=stage, occurrence=occurrence, failure=type(failure)):
                    self.sessions, self.rest_calls, self.stages = [], [], []
                    self.failure_stage, self.stage_occurrence, self.failure = stage, occurrence, failure
                    self.cleanup_failures = {0, 1} if stage in {"auth", "command"} and occurrence == 1 else ({1} if stage in {"auth", "command"} else set())
                    with self.assertRaises(type(failure)) as caught:
                        self.reader().read_candidate()
                    self.assertIs(caught.exception, failure)
                    self.assertEqual((len(self.sessions), len(self.rest_calls)), (registry_count, rest_count))
                    self.assertTrue(all(s.closed for s in self.sessions))

    def test_adapter_gate_rejects_non_none_and_coroutine_without_running(self):
        async def async_gate(*_args, **_kwargs):
            self.fail("coroutine body must not run")
        coroutines = []
        def wrapped(*args, **kwargs):
            value = async_gate(*args, **kwargs)
            coroutines.append(value)
            return value
        for callback in (None, async_gate, wrapped, lambda *_a, **_k: False, lambda *_a, **_k: True,
                         lambda *_a, **_k: 1):
            with self.assertRaisesRegex(HAError, "ha.invalid_registry_gate"):
                self.reader(before_read=callback).read_candidate()
        self.assertTrue(all(inspect.getcoroutinestate(c) == inspect.CORO_CLOSED for c in coroutines))
        self.assertEqual((self.sessions, self.rest_calls), ([], []))

    def test_after_identity_disabled_hidden_or_device_drift_discards_state(self):
        for key, drift in (("id", "replacement"), ("platform", "group"), ("unique_id", "replacement"),
                           ("entity_id", "light.renamed"), ("device_id", None),
                           ("disabled_by", "user"), ("hidden_by", "integration")):
            self.sessions, self.rest_calls, self.stages = [], [], []
            self.registry_payloads[1] = registry_payload(self.target)
            self.registry_payloads[1][key] = drift
            with self.subTest(key=key), self.assertRaises(HAError):
                self.reader().read_candidate()
            self.assertEqual(len(self.rest_calls), 1)
            self.assertEqual(len(self.sessions), 2)

    def test_modified_registry_commitment_change_discards_without_retry(self):
        self.registry_payloads[1]["modified_at"] = 124
        with self.assertRaisesRegex(HAError, "ha.state_registry_changed"):
            self.reader().read_candidate()
        self.assertEqual((len(self.sessions), len(self.rest_calls)), (2, 1))

    def test_nullable_device_only_approved_none_survives_both_registry_reads(self):
        self.target = binding(None)
        self.registry.binding = self.target
        self.registry_payloads = [registry_payload(self.target), registry_payload(self.target)]
        value = self.reader().read_candidate()
        self.assertIsNone(value.registry_before.identity.device_id)
        self.assertIsNone(value.registry_after.identity.device_id)

    def test_invalid_state_and_provider_errors_are_private_and_skip_after_read(self):
        cases = [{"entity_id": "light.other", "state": "on", "last_updated": UTC.isoformat()},
                 {"entity_id": "light.fixture", "state": 1, "last_updated": UTC.isoformat()},
                 {"entity_id": "light.fixture", "state": "x"*256, "last_updated": UTC.isoformat()},
                 {"entity_id": "light.fixture", "state": "bad\ncontrol", "last_updated": UTC.isoformat()},
                 {"entity_id": "light.fixture", "state": "on", "last_updated": "2026-12-13T00:00:00"}, {}]
        for payload in cases:
            self.sessions, self.rest_calls = [], []
            self.state_payload = payload
            with self.assertRaisesRegex(HAError, "^ha.entity_state_unavailable$") as caught:
                self.reader().read_candidate()
            self.assertIsNone(caught.exception.__cause__)
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual((len(self.sessions), len(self.rest_calls)), (1, 1))
        self.rest_error = RuntimeError("private-token/provider-details")
        with self.assertRaisesRegex(HAError, "^ha.entity_state_unavailable$"):
            self.reader().read_candidate()

    def test_state_interval_begins_before_slow_get_not_after_it(self):
        self.rest_delay = 1.5
        value = self.reader().read_candidate()
        self.assertEqual(value.observed_monotonic, 10)
        self.assertEqual(value.read_completed_monotonic, 11.5)
        self.assertEqual(value.observed_at, UTC+timedelta(seconds=10))
        self.assertEqual(value.read_completed_at, UTC+timedelta(seconds=11.5))
        self.assertIs(value.require_fresh(self.target, SOURCE, now_monotonic=12), value)
        with self.assertRaises(HAError):
            value.require_fresh(self.target, SOURCE, now_monotonic=12.001)

    def test_slow_state_or_registry_after_cannot_rejuvenate_candidate(self):
        self.rest_delay = 2.01
        with self.assertRaises(HAError):
            self.reader().read_candidate()
        self.assertEqual(len(self.sessions), 1)
        self.sessions, self.rest_calls = [], []
        self.clock, self.rest_delay, self.registry_delays = 10, 1.5, [0, 0.6]
        with self.assertRaises(HAError):
            self.reader().read_candidate()
        self.assertEqual((len(self.sessions), len(self.rest_calls)), (2, 1))

    def test_stale_first_observation_after_gate_stops_get(self):
        original = self.gate
        def slow_gate(target, *, stage):
            original(target, stage=stage)
            if stage == "state":
                self.clock += 2.01
        with self.assertRaises(HAError):
            self.reader(before_read=slow_gate).read_candidate()
        self.assertEqual(self.rest_calls, [])

    def test_candidate_age_source_binding_and_clock_invalidity(self):
        value = self.reader().read_candidate()
        for now in (9, 12.01, math.inf, math.nan, True):
            with self.assertRaises(HAError):
                value.require_fresh(self.target, SOURCE, now_monotonic=now)
        with self.assertRaises(HAError):
            value.require_fresh(self.target, UUID(int=91), now_monotonic=10)
        with self.assertRaises(HAError):
            value.require_fresh(replace(self.target, status=BindingState.QUARANTINED), SOURCE, now_monotonic=10)
        self.clock = math.nan
        with self.assertRaises(HAError):
            self.reader().read_candidate()

    def test_unavailable_and_future_provider_timestamp_are_reports_not_security_clock(self):
        self.state_payload["state"] = "unavailable"
        self.state_payload["last_updated"] = "2099-01-01T00:00:00+00:00"
        value = self.reader().read_candidate()
        self.assertEqual(value.reported_state, "unavailable")
        self.assertEqual(value.observed_monotonic, 10)

    def test_invalid_local_utc_before_get_and_clock_rollback_skip_later_io(self):
        with self.assertRaisesRegex(HAError, "ha.entity_clock_invalid"):
            self.reader(utcnow=lambda: UTC.replace(tzinfo=None)).read_candidate()
        self.assertEqual((len(self.sessions), len(self.rest_calls)), (1, 0))
        self.sessions, self.rest_calls = [], []
        self.rest_delay = -0.1
        with self.assertRaisesRegex(HAError, "ha.entity_clock_invalid"):
            self.reader().read_candidate()
        self.assertEqual((len(self.sessions), len(self.rest_calls)), (1, 1))

    def test_fixed_https_port_and_exact_get_no_attributes(self):
        class Response(io.BytesIO):
            status = 200
        self.client = ReadClient(HttpsReadTransport(self.settings, lambda: self.fixed_secret))
        with patch("home_mcp_server.integrations.home_assistant.client.build_opener") as opener:
            opener.return_value.open.return_value = Response(json.dumps(self.state_payload).encode())
            value = self.reader().read_candidate()
            opener.return_value.open.assert_called_once()
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url, "https://192.0.2.10:8443/api/states/light.fixture")
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.data)
            self.assertNotIn("private-state-name", repr(value))
            self.assertEqual(len(self.sessions), 2)


if __name__ == "__main__":
    unittest.main()
