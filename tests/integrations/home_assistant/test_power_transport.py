"""Offline-only fixed POST contract tests; socket creation is always forbidden."""
from dataclasses import replace
from http.client import HTTPException
import io
import json
import ssl
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler
from uuid import UUID

from home_mcp_server.integrations.home_assistant.client import Settings, _NoRedirect
from home_mcp_server.integrations.home_assistant.models import BindingState, EntityBinding, EntityIdentity, HAError
from home_mcp_server.integrations.home_assistant.power_transport import HttpsPowerTransport
from home_mcp_server.security.contracts import SecretValue


class Response(io.BytesIO):
    def __init__(self, data=b"[]", *, status=200):
        super().__init__(data)
        self.status = status
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


def binding(domain="light"):
    return EntityBinding(UUID(int=3), UUID(int=1), UUID(int=2),
        EntityIdentity("synthetic-registry", f"{domain}.fixture", "synthetic", "synthetic-unique", "synthetic-device"),
        BindingState.APPROVED, ("entity.read_state", f"{domain}.turn_on", f"{domain}.turn_off"))


class PowerTransportTests(unittest.TestCase):
    def setUp(self):
        self.socket = self.enterContext(patch("socket.socket", side_effect=AssertionError("live socket forbidden")))
        self.opener = self.enterContext(patch("home_mcp_server.integrations.home_assistant.power_transport.build_opener"))
        self.opener.return_value.open.return_value = Response()
        self.tokens = []
        self.settings = Settings("https://192.0.2.10", enabled=True)

    def tearDown(self):
        self.socket.assert_not_called()

    def token(self):
        self.tokens.append("synthetic-only")
        return SecretValue(b"synthetic-power-token")

    def transport(self, *, target=None, settings=None, controls_enabled=True, token=None):
        return HttpsPowerTransport(settings or self.settings, target or binding(), token or self.token,
                                   controls_enabled=controls_enabled)

    def test_four_fixed_routes_and_exact_scalar_body(self):
        for domain in ("light", "switch"):
            for desired in ("on", "off"):
                with self.subTest(domain=domain, desired=desired):
                    self.opener.reset_mock()
                    self.opener.return_value.open.return_value = Response()
                    self.assertIsNone(self.transport(target=binding(domain)).set_power(domain, f"{domain}.fixture", desired))
                    self.opener.return_value.open.assert_called_once()
                    request = self.opener.return_value.open.call_args.args[0]
                    self.assertEqual(request.full_url, f"https://192.0.2.10/api/services/{domain}/turn_{desired}")
                    self.assertEqual(request.get_method(), "POST")
                    self.assertEqual(json.loads(request.data), {"entity_id": f"{domain}.fixture"})
                    self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-power-token")
                    self.assertEqual(request.get_header("Content-type"), "application/json")
                    self.assertEqual(self.opener.return_value.open.call_args.kwargs, {"timeout": 5})
                    handlers = self.opener.call_args.args
                    self.assertEqual(next(h for h in handlers if isinstance(h, ProxyHandler)).proxies, {})
                    self.assertTrue(any(isinstance(h, _NoRedirect) for h in handlers))
                    tls = next(h for h in handlers if isinstance(h, HTTPSHandler))._context
                    self.assertEqual(tls.verify_mode, ssl.CERT_REQUIRED)
                    self.assertTrue(tls.check_hostname)

    def test_default_and_nonboolean_flags_never_resolve_token_or_open(self):
        transport = HttpsPowerTransport(self.settings, binding(), self.token)
        with self.assertRaisesRegex(HAError, "ha.controls_disabled"):
            transport.set_power("light", "light.fixture", "on")
        for flag in (False, None, 1, "true", "false"):
            with self.assertRaisesRegex(HAError, "ha.controls_disabled"):
                self.transport(controls_enabled=flag).set_power("light", "light.fixture", "on")
        with self.assertRaisesRegex(HAError, "ha.controls_disabled"):
            self.transport(settings=Settings()).set_power("light", "light.fixture", "on")
        self.assertEqual(self.tokens, [])
        self.opener.assert_not_called()

    def test_invalid_fanout_service_body_or_target_denied_before_credentials(self):
        cases = [
            ("light", "light.other", "on"), ("light", "all", "on"),
            ("light", "light.fixture,light.other", "on"), ("light", ["light.fixture"], "on"),
            ("light", {"entity_id": "light.fixture"}, "on"), ("light", "group.fixture", "on"),
            ("light", "area.fixture", "on"), ("light", "device.fixture", "on"),
            ("light", "light.*", "on"), ("light", "light.fixture?x=y", "on"),
            ("light", "light.fixture", "toggle"), ("homeassistant", "light.fixture", "on"),
            ("lock", "lock.fixture", "off"), (["light"], "light.fixture", "on"),
            ("light", "light.fixture", {"service": "turn_on"}),
        ]
        for args in cases:
            with self.subTest(args=args), self.assertRaisesRegex(HAError, "ha.power_target_denied"):
                self.transport().set_power(*args)
        self.assertEqual(self.tokens, [])
        self.opener.assert_not_called()

    def test_unapproved_or_ungranted_binding_denied(self):
        for target in (replace(binding(), status=BindingState.PENDING),
                       replace(binding(), status=BindingState.QUARANTINED),
                       replace(binding(), operations=("entity.read_state",)),
                       replace(binding(), identity=replace(binding().identity, platform="group"), operations=("entity.read_state",))):
            with self.assertRaisesRegex(HAError, "ha.power_target_denied"):
                self.transport(target=target).set_power("light", "light.fixture", "on")
        self.assertEqual(self.tokens, [])
        self.opener.assert_not_called()

    def test_empty_and_single_matching_response_never_return_attributes(self):
        for payload in ([], [{"entity_id": "light.fixture", "attributes": {"private": "synthetic-private-detail"}}]):
            self.opener.return_value.open.return_value = Response(json.dumps(payload).encode())
            self.assertIsNone(self.transport().set_power("light", "light.fixture", "on"))

    def test_response_byte_bound_and_socket_timeout(self):
        for configured, expected in ((128, 128), (1_048_576, 65536)):
            response = Response(b" " * (expected - 2) + b"[]")
            self.opener.return_value.open.return_value = response
            self.transport(settings=replace(self.settings, max_response_bytes=configured, timeout_seconds=2)).set_power("light", "light.fixture", "on")
            self.assertEqual(response.read_sizes, [expected + 1])
            self.assertEqual(self.opener.return_value.open.call_args.kwargs["timeout"], 2)
            self.opener.return_value.open.return_value = Response(b" " * (expected + 1))
            with self.assertRaisesRegex(HAError, "^ha.power_outcome_unknown$"):
                self.transport(settings=replace(self.settings, max_response_bytes=configured)).set_power("light", "light.fixture", "on")

    def test_bad_status_shape_json_or_response_fanout_is_unknown_without_retry(self):
        cases = [Response(status=201), Response(status=302), Response(status=401), Response(status=500),
                 Response(b"private malformed data"), Response(b"{}"), Response(b"[null]"),
                 Response(b'[{"entity_id":"light.other"}]'),
                 Response(b'[{"entity_id":"light.fixture"},{"entity_id":"light.other"}]')]
        for response in cases:
            with self.subTest(response=response):
                self.opener.reset_mock()
                self.opener.return_value.open.return_value = response
                with self.assertRaisesRegex(HAError, "^ha.power_outcome_unknown$"):
                    self.transport().set_power("light", "light.fixture", "on")
                self.opener.return_value.open.assert_called_once()

    def test_network_and_http_errors_are_redacted_and_never_retried(self):
        for error in (TimeoutError("synthetic-power-token"), URLError("synthetic-private-detail"),
                      HTTPError("https://192.0.2.10/private", 401, "synthetic-power-token", {}, io.BytesIO(b"private")),
                      HTTPException("synthetic-power-token private protocol detail"),
                      ssl.SSLCertVerificationError("synthetic-certificate-error")):
            with self.subTest(error=type(error)):
                self.opener.reset_mock()
                self.opener.return_value.open.side_effect = error
                with self.assertRaisesRegex(HAError, "^ha.power_outcome_unknown$") as caught:
                    self.transport().set_power("light", "light.fixture", "on")
                self.assertIsNone(caught.exception.__cause__)
                self.assertIsNone(caught.exception.__context__)
                self.opener.return_value.open.assert_called_once()

    def test_redirect_hook_denies_target_and_never_replays_post(self):
        def redirected(*_args, **_kwargs):
            _NoRedirect().redirect_request(None, None, 307, "private", {}, "https://other.invalid")
        self.opener.return_value.open.side_effect = redirected
        with self.assertRaisesRegex(HAError, "^ha.power_outcome_unknown$"):
            self.transport().set_power("light", "light.fixture", "on")
        self.opener.return_value.open.assert_called_once()

    def test_invalid_secret_redacts_before_network(self):
        class Impostor(SecretValue):
            pass
        for secret in (SecretValue(b"synthetic\r\nheader"), SecretValue(b"\xff"), SecretValue(b"x" * 8193),
                       SecretValue(b"synthetic space"), SecretValue(b"synthetic;malformed"), SecretValue(b"bad=padding"),
                       Impostor(b"synthetic-subclass"), "synthetic-not-secret-container"):
            with self.assertRaisesRegex(HAError, "^ha.invalid_power_credential$") as caught:
                self.transport(token=lambda secret=secret: secret).set_power("light", "light.fixture", "on")
            self.assertIsNone(caught.exception.__cause__)
            self.assertIsNone(caught.exception.__context__)
        self.opener.assert_not_called()

    def test_key_callback_error_propagates_outside_transport_availability_catch(self):
        failure = PermissionError("synthetic-key-access-denied")
        def denied():
            raise failure
        with self.assertRaises(PermissionError) as caught:
            self.transport(token=denied).set_power("light", "light.fixture", "on")
        self.assertIs(caught.exception, failure)
        self.opener.assert_not_called()

    def test_padding_only_bearer_rejected_before_opener(self):
        for raw in (b"=", b"==="):
            with self.subTest(padding_length=len(raw)):
                self.opener.reset_mock()
                self.opener.return_value.open.return_value = Response()
                calls = []
                resolved = SecretValue(raw)
                def supplied():
                    calls.append("fixed-supplier")
                    return resolved
                with self.assertRaisesRegex(HAError, "^ha.invalid_power_credential$") as caught:
                    self.transport(token=supplied).set_power("light", "light.fixture", "on")
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
                self.assertEqual(calls, ["fixed-supplier"])
                self.opener.assert_not_called()

    def test_base_character_with_optional_padding_and_callback_ordering(self):
        for raw in (b"A", b"A=", b"A===", b"Az09-._~+/=="):
            with self.subTest(grammar_case=raw):
                events = []
                resolved = SecretValue(raw)
                def supplied():
                    events.append("fixed-supplier")
                    return resolved
                def fake_open(request, **_kwargs):
                    events.append("open")
                    self.assertEqual(request.get_header("Authorization"), "Bearer " + raw.decode("ascii"))
                    return Response()
                self.opener.reset_mock()
                self.opener.return_value.open.side_effect = fake_open
                transport = self.transport(token=supplied)
                with self.assertRaisesRegex(HAError, "ha.power_target_denied"):
                    transport.set_power("light", "light.other", "on")
                self.assertEqual(events, [])
                self.opener.assert_not_called()
                self.assertIsNone(transport.set_power("light", "light.fixture", "on"))
                self.assertEqual(events, ["fixed-supplier", "open"])
                self.opener.return_value.open.assert_called_once()


if __name__ == "__main__":
    unittest.main()
