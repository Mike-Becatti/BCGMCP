from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import replace
import io
import logging
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

from home_mcp_server.integrations.calendar import google_setup_callback as module
from home_mcp_server.integrations.calendar.google_oauth_contracts import OAuthClientProfile, OAuthFlow
from home_mcp_server.integrations.calendar.models import CalendarError
from . import test_google_setup_flow as fixtures


class CallbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.FlowTests.setUpClass()  # real SDK and ephemeral synthetic RSA/X509

    @classmethod
    def tearDownClass(cls):
        fixtures.FlowTests.tearDownClass()

    def setUp(self):
        self.fx = fixtures.FlowTests(methodName="runTest")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fixture_port()
        self.receiver_created = False
        self.real_connect = socket.socket.connect
        def local_only(sock, address):
            if address != ("127.0.0.1", self.port):
                raise AssertionError("non-fixture socket forbidden")
            return self.real_connect(sock, address)
        guard = patch.object(socket.socket, "connect", local_only)
        guard.start(); self.addCleanup(guard.stop)

    def fixture_port(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.fx.profile = replace(self.fx.profile, redirect_uri=f"http://127.0.0.1:{self.port}/oauth/callback")

    def receiver(self, **kwargs):
        # Linux keeps the previous closed socket in TIME_WAIT across subtests.
        # Pick a fresh fixture port rather than relaxing production bind rules.
        if self.receiver_created:
            self.fixture_port()
        self.receiver_created = True
        receiver = module.LocalGoogleSetupCallback(self.fx.profile, self.fx.flow(), enabled=True, **kwargs)
        self.addCleanup(receiver.close)
        return receiver

    def begin(self, receiver):
        receiver.bind()
        return {k: v[0] for k, v in parse_qs(urlsplit(receiver.begin().url).query).items()}

    def request(self, params):
        query = urlencode({"state": params["state"], "code": "PRIVATE-synthetic-code",
                           "iss": "https://accounts.google.com"})
        return f"GET /oauth/callback?{query} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nUser-Agent: synthetic\r\n\r\n".encode()

    def exchange(self, receiver, raw):
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(receiver.receive)
            with socket.socket() as client:
                client.settimeout(3)
                client.connect(("127.0.0.1", self.port))
                client.sendall(raw)
                response = bytearray()
                while True:
                    try: chunk = client.recv(4096)
                    except ConnectionResetError: break
                    if not chunk: break
                    response.extend(chunk)
                    self.assertLess(len(response), 4096)
            error = future.exception(timeout=3)
            return (None if error else future.result()), error, bytes(response)

    def closed(self):
        with socket.socket() as probe:
            probe.settimeout(.2)
            with self.assertRaises(OSError): probe.connect(("127.0.0.1", self.port))

    def safe_error(self, error):
        self.assertIsInstance(error, CalendarError)
        self.assertTrue(str(error).startswith("calendar.callback_"))
        self.assertIsNone(error.__cause__); self.assertIsNone(error.__context__)
        self.assertNotIn("PRIVATE", str(error))

    def test_real_loopback_actual_flow_crypto_complete_private_result_and_headers(self):
        receiver = self.receiver()
        params = self.begin(receiver); self.fx.replies(params)
        result, error, page = self.exchange(receiver, self.request(params))
        self.assertIsNone(error)
        self.assertIn(b"Google account verified",page)
        self.assertEqual(result.grant.account.provider_account_key, "synthetic-sub")
        self.assertEqual(len(self.fx.connections), 3)
        self.assertEqual(result.choices.choices, ())
        for value in (b"200 OK", b"Cache-Control: no-store", b"Referrer-Policy: no-referrer",
                      b"Content-Security-Policy: default-src 'none'", b"Connection: close"):
            self.assertIn(value, page)
        for value in (params["state"].encode(), b"PRIVATE", b"synthetic-access", b"synthetic-sub"):
            self.assertNotIn(value, page)
        self.closed()
        with self.assertRaises(CalendarError): receiver.receive()
        self.assertEqual(len(self.fx.connections), 3)

    def test_default_off_strict_modes_profiles_and_caps_no_bind_or_begin(self):
        flow = self.fx.flow()
        variants = [{}, {"enabled": 1}, {"enabled": True, "mode": "host_loopback"},
                    {"enabled": True, "wait_seconds": True}, {"enabled": True, "wait_seconds": 301},
                    {"enabled": True, "request_timeout_seconds": 6},
                    {"enabled": True, "request_timeout_seconds": float("nan")}]
        with patch.object(socket, "socket", side_effect=AssertionError("constructor IO")):
            for kwargs in variants:
                with self.subTest(kwargs=kwargs), self.assertRaises(CalendarError):
                    module.LocalGoogleSetupCallback(self.fx.profile, flow, **kwargs)
            for uri in ("http://[::1]:49152/oauth/callback", "https://calendar.example.com/oauth/callback"):
                profile = OAuthClientProfile(OAuthFlow.WEB_BACKEND if uri.startswith("https") else OAuthFlow.DESKTOP_LOOPBACK,
                                             self.fx.profile.client_id, uri, self.fx.profile.scopes)
                with self.assertRaises(CalendarError): module.LocalGoogleSetupCallback(profile, flow, enabled=True)
        receiver = self.receiver()
        with self.assertRaises(CalendarError): receiver.begin()
        with self.assertRaises(CalendarError): receiver.receive()

    def test_port_busy_never_begin_fallback_or_leaked_listener(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", self.port)); occupied.listen(1)
            receiver = self.receiver()
            with self.assertRaises(CalendarError) as caught: receiver.bind()
            self.safe_error(caught.exception)
            with self.assertRaises(CalendarError): receiver.begin()
        self.assertEqual(self.fx.connections, [])
        self.closed()

    def test_invalid_http_envelopes_zero_provider_abort_whole_receiver(self):
        mutations = [lambda r:r.replace(b"GET ", b"POST ", 1),
                     lambda r:r.replace(b"HTTP/1.1", b"HTTP/1.0"),
                     lambda r:r.replace(b"/oauth/callback?", b"/other?"),
                     lambda r:r.replace(b"Host: 127.0.0.1", b"Host: localhost"),
                     lambda r:r.replace(b"\r\n\r\n", b"\r\nHost: duplicate\r\n\r\n"),
                     lambda r:r.replace(b"\r\n\r\n", b"\r\nContent-Length: 1\r\n\r\nx"),
                     lambda r:r.replace(b"\r\n\r\n", b"\r\nTransfer-Encoding: chunked\r\n\r\n"),
                     lambda r:r.replace(b"\r\n\r\n", b"\r\nExpect: 100-continue\r\n\r\n"),
                     lambda r:r.replace(b"\r\n\r\n", b"\r\nUpgrade: websocket\r\n\r\n"),
                     lambda r:r.replace(b"User-Agent: synthetic", b"User-Agent: a\nb"),
                     lambda r:r+b"GET /second HTTP/1.1\r\n\r\n",
                     lambda r:r.replace(b"\r\n\r\n", b"\r\n"+b"X: x\r\n"*33+b"\r\n")]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                receiver = self.receiver(); params = self.begin(receiver)
                result, error, page = self.exchange(receiver, mutate(self.request(params)))
                self.assertIsNone(result); self.safe_error(error)
                self.assertIn(b"400 Bad Request", page)
                self.assertNotIn(params["state"].encode(), page)
                self.assertNotIn(b"PRIVATE", page)
                self.closed()
        self.assertEqual(self.fx.connections, [])

    def test_oversized_query_and_header_have_no_provider(self):
        for oversize_query in (True,False):
            receiver = self.receiver(); self.begin(receiver)
            raw = (b"GET /oauth/callback?x="+b"a"*8192+f" HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n\r\n".encode()
                   if oversize_query else b"GET /oauth/callback?x=x HTTP/1.1\r\nX: "+b"a"*13000+b"\r\n\r\n")
            _, error, _ = self.exchange(receiver, raw)
            self.safe_error(error); self.closed()
        self.assertEqual(self.fx.connections, [])

    def test_state_denial_and_provider_failure_redacted_no_second_attempt(self):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            for provider_failure in (False, True):
                receiver = self.receiver(); params = self.begin(receiver)
                if provider_failure:
                    self.fx.responses = [fixtures.Response({"PRIVATE":"secret"}, status=500)]
                else:
                    params["state"] = "PRIVATE-wrong-state"
                _, error, page = self.exchange(receiver, self.request(params))
                self.safe_error(error)
                self.assertNotIn(b"PRIVATE", page)
                self.assertIn(b"400 Bad Request", page)
                self.assertIn(b"could not complete",page)
                self.assertEqual(module.LOCAL_CODES[str(error)],
                                 "EXCHANGE_REJECTED" if provider_failure else "INVALID_CALLBACK")
                with self.assertRaises(CalendarError): receiver.receive()
        self.assertEqual(output.getvalue(), ""); self.assertEqual(errors.getvalue(), "")
        self.assertEqual(len(self.fx.connections), 1)

    def test_distinct_sanitized_connection_stages(self):
        for code in ("MISSING_REFRESH", "INVALID_IDENTITY", "CALENDARS_RESPONSE", "CALENDARS_REJECTED"):
            with self.subTest(code=code):
                receiver = self.receiver()
                params = self.begin(receiver)
                self.fx.replies(params, claims={"nonce":"PRIVATE"} if code=="INVALID_IDENTITY" else None)
                if code=="MISSING_REFRESH":
                    self.fx.responses[0]=fixtures.Response({"access_token":"PRIVATE","expires_in":3600,
                        "id_token":"PRIVATE","token_type":"Bearer","scope":params["scope"]})
                elif code.startswith("CALENDARS"):
                    self.fx.responses[-1]=fixtures.Response({"PRIVATE":"reply"},
                        status=403 if code=="CALENDARS_REJECTED" else 200)
                _, error, page = self.exchange(receiver,self.request(params))
                self.safe_error(error)
                self.assertEqual(module.LOCAL_CODES[str(error)],code)
                self.assertNotIn(b"PRIVATE",page)
                self.assertNotIn(code.encode(),page)
                self.closed()

    def test_wait_and_request_timeout_close_and_bound_single_attempt(self):
        receiver = self.receiver(wait_seconds=.03); self.begin(receiver)
        with self.assertRaises(CalendarError) as caught: receiver.receive()
        self.safe_error(caught.exception); self.closed()
        receiver = self.receiver(request_timeout_seconds=.03); self.begin(receiver)
        _, error, _ = self.exchange(receiver, b"GET /oauth/callback?x=x HTTP/1.1\r\n")
        self.safe_error(error); self.closed()
        self.assertEqual(self.fx.connections, [])

    def test_context_closes_without_receive_and_profile_mismatch_never_launches(self):
        with self.receiver() as receiver:
            receiver.begin()
        self.closed()
        other = replace(self.fx.profile, client_id="other-client.apps.googleusercontent.com")
        receiver = module.LocalGoogleSetupCallback(other, self.fx.flow(), enabled=True)
        self.addCleanup(receiver.close); receiver.bind()
        with self.assertRaises(CalendarError) as caught: receiver.begin()
        self.safe_error(caught.exception); self.closed()
        self.assertEqual(self.fx.connections, [])

    def test_docker_closed_mode_fixed_bind_policy_without_real_wildcard_listener(self):
        receiver = self.receiver(mode=module.CallbackMode.DOCKER_HOST_LOOPBACK)
        listener = Mock()
        listener.getsockname.return_value = ("0.0.0.0", self.port)
        with patch.object(module.socket, "socket", return_value=listener):
            receiver.bind()
        listener.bind.assert_called_once_with(("0.0.0.0", self.port))
        receiver.close(); listener.close.assert_called_once()
        self.closed()  # no real wildcard or container publication performed

    def test_concurrent_receive_admits_only_one_actual_callback(self):
        receiver = self.receiver(); params = self.begin(receiver); self.fx.replies(params)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(receiver.receive)
            # The first accept blocks while the second is denied atomically.
            # Either worker may win; exactly one valid callback can return.
            second = pool.submit(receiver.receive)
            with socket.socket() as client:
                client.settimeout(3); client.connect(("127.0.0.1", self.port))
                client.sendall(self.request(params))
                while client.recv(4096): pass
            outcomes = []
            for future in (first, second):
                try: outcomes.append(future.result(timeout=3))
                except CalendarError as error: self.safe_error(error)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(len(self.fx.connections), 3)
        self.closed()

    def test_queued_extra_bytes_and_zero_body_browser_headers(self):
        receiver = self.receiver(); params = self.begin(receiver); self.fx.replies(params)
        raw = self.request(params).replace(b"\r\n\r\n", b"\r\nContent-Length: 0\r\nConnection: keep-alive\r\nAccept: text/html\r\n\r\n")
        result, error, page = self.exchange(receiver, raw)
        self.assertIsNone(error); self.assertIsNotNone(result)
        self.assertIn(b"Connection: close", page); self.closed()

    def test_logging_guard_and_source_origin(self):
        self.assertEqual(Path(module.__file__).resolve(), Path(__file__).resolve().parents[3]/
                         "home_mcp_server/integrations/calendar/google_setup_callback.py")
        logging.disable(0)
        try:
            with self.assertRaises(CalendarError): self.receiver()
        finally: logging.disable(sys.maxsize)


if __name__ == "__main__":
    unittest.main()
