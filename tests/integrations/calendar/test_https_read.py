from dataclasses import replace
from http.client import HTTPException, IncompleteRead
import io
import math
import socket
import ssl
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import quote, urlencode

from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.integrations.calendar import https_read as module
from home_mcp_server.integrations.calendar.https_read import GoogleHttpsReadTransport
from home_mcp_server.integrations.calendar.models import CalendarError
from home_mcp_server.integrations.calendar.window_read import GoogleWindowReadAdapter, WindowReadBudget
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from home_mcp_server.integrations.calendar.models import QueryWindow
from .test_google import source


class Secret(SecretValue):
    def __init__(self, value=b"synthetic-token_1=="):
        super().__init__(value)
        self.reveals = 0

    def reveal(self):
        self.reveals += 1
        return super().reveal()


class Response:
    def __init__(self, body=b"{}", status=200, headers=()):
        self.body, self.status, self.headers = body, status, list(headers)
        self.reads, self.closed = [], 0
        self.error = self.close_error = None
        self.on_read = lambda: None

    def getheaders(self):
        return self.headers

    def read1(self, size):
        self.reads.append(size)
        self.on_read()
        if self.error:
            raise self.error
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk

    def close(self):
        self.closed += 1
        if self.close_error:
            raise self.close_error


class Connection:
    def __init__(self, response=None, error=None):
        self.response = response if response is not None else Response()
        self.error, self.calls, self.closed = error, [], 0
        self.close_error = None

    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error:
            raise self.error

    def getresponse(self):
        return self.response

    def close(self):
        self.closed += 1
        if self.close_error:
            raise self.close_error


def url(bound=None, **changes):
    bound = source() if bound is None else bound
    params = {"singleEvents": "true", "showDeleted": "false", "orderBy": "startTime",
              "timeMin": "2026-03-07T00:00:00+00:00", "timeMax": "2026-03-10T00:00:00+00:00",
              "timeZone": bound.timezone_name, "maxResults": "250"}
    params.update(changes)
    return "https://www.googleapis.com/calendar/v3/calendars/" + quote(bound.provider_calendar_id, safe="") + "/events?" + urlencode(params)


class HttpsReadTests(unittest.TestCase):
    def setUp(self):
        self.socket_guard = patch.object(socket, "create_connection", side_effect=AssertionError("real network forbidden"))
        self.socket_guard.start()
        self.addCleanup(self.socket_guard.stop)
        self.secret = Secret()
        self.bound = source()

    def transport(self, **kwargs):
        return GoogleHttpsReadTransport(self.bound, self.secret, enabled=True, **kwargs)

    def request(self, transport=None, **kwargs):
        params = dict(method="GET", url=url(self.bound), headers={"Accept": "application/json"},
                      body=None, timeout_seconds=2.0, max_response_bytes=1048576)
        params.update(kwargs)
        return (transport or self.transport()).request(**params)

    def test_default_off_and_constructor_no_reveal_or_connection(self):
        with patch.object(module, "_connect") as connect:
            transport = GoogleHttpsReadTransport(self.bound, self.secret)
            with self.assertRaises(CalendarError):
                self.request(transport)
            connect.assert_not_called()
        self.assertEqual(self.secret.reveals, 0)
        for enabled in (1, "true", None, object()):
            with self.assertRaises(CalendarError):
                GoogleHttpsReadTransport(self.bound, self.secret, enabled=enabled)

    def test_aliases_provider_and_actual_secret_required(self):
        for alias in ("primary", "PRIMARY", "default", "last-used"):
            with self.assertRaises(CalendarError):
                GoogleHttpsReadTransport(replace(self.bound, provider_calendar_id=alias), self.secret)
        with self.assertRaises(CalendarError):
            GoogleHttpsReadTransport(self.bound, "synthetic-token")

    def test_get_exact_request_and_bounded_identity_body(self):
        response = Response(b'{"items":[]}', headers=[("Content-Length", "12"), ("ETag", '"v1"')])
        connection = Connection(response)
        with patch.object(module, "_connect", return_value=connection) as connect:
            result = self.request()
        self.assertEqual(result.body, b'{"items":[]}')
        self.assertEqual(result.etag, '"v1"')
        self.assertEqual(result.url, url())
        self.assertEqual(len(connection.calls), 1)
        args, kwargs = connection.calls[0]
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].startswith("/calendar/v3/calendars/"))
        self.assertIsNone(kwargs["body"])
        self.assertEqual(kwargs["headers"]["Accept-Encoding"], "identity")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer synthetic-token_1==")
        self.assertEqual(kwargs["headers"]["Connection"], "close")
        self.assertLessEqual(connect.call_args.args[0], 2)
        self.assertEqual((response.closed, connection.closed, self.secret.reveals), (1, 1, 1))

    def test_local_denials_precede_reveal_and_connect(self):
        variations = [{"method": "POST"}, {"method": "get"}, {"body": b""},
                      {"headers": {"Accept": "application/json", "Authorization": "Bearer other"}},
                      {"headers": {"Accept": "application/json", "Cookie": "x"}},
                      {"headers": {"Accept": "text/html"}}, {"headers": {}},
                      {"timeout_seconds": True}, {"timeout_seconds": 0}, {"timeout_seconds": 2.01},
                      {"timeout_seconds": math.nan}, {"timeout_seconds": math.inf},
                      {"max_response_bytes": True}, {"max_response_bytes": 0}, {"max_response_bytes": 1048577}]
        with patch.object(module, "_connect") as connect:
            for change in variations:
                with self.subTest(change=change), self.assertRaises(CalendarError):
                    self.request(**change)
            connect.assert_not_called()
        self.assertEqual(self.secret.reveals, 0)

    def test_url_denials_precede_secret(self):
        original = url()
        bad = [original.replace("https:", "http:"), original.replace("www.googleapis.com", "evil.example"),
               original.replace("www.googleapis.com", "www.googleapis.com:443"),
               original.replace("www.googleapis.com", "user@www.googleapis.com"),
               original.replace("www.googleapis.com", "WWW.GOOGLEAPIS.COM"),
               original.replace("/events?", "/events/other?"), original + "#", original + "#fragment",
               original.replace("/calendars/", "/calendars/other"), original + "&x=%GG", original + "\n",
               original.replace("/events?", "/events\\?"), "file:///synthetic", original + "&", original + "&pageToken=%FF"]
        with patch.object(module, "_connect") as connect:
            for value in bad:
                with self.subTest(url=value), self.assertRaises(CalendarError):
                    self.request(url=value)
            connect.assert_not_called()
        self.assertEqual(self.secret.reveals, 0)

    def test_query_whitelist_and_window_bounds_before_reveal(self):
        bad = [url(singleEvents="True"), url(showDeleted="true"), url(orderBy="updated"),
               url(syncToken="x"), url(access_token="x"), url(q="x"), url(timeZone="UTC"),
               url(maxResults="251"), url(maxResults="01"), url(maxResults="-1"),
               url(timeMin="2026-03-07T00:00:00.1+00:00"), url(timeMin="2026-03-07"),
               url(timeMax="2025-03-07T00:00:00+00:00"), url(timeMax="2028-03-07T00:00:00+00:00"),
               url(pageToken=""), url(pageToken="x" * 4097), url(pageToken="a\nb"),
               url() + "&maxResults=1", url().replace("singleEvents=true&", "")]
        with patch.object(module, "_connect") as connect:
            for value in bad:
                with self.subTest(url=value[:140]), self.assertRaises(CalendarError):
                    self.request(url=value)
            connect.assert_not_called()
        self.assertEqual(self.secret.reveals, 0)

    def test_opaque_page_token_is_encoded_data_never_followed(self):
        connection = Connection()
        with patch.object(module, "_connect", return_value=connection):
            self.request(url=url(pageToken="https://other.example/x?y=z"))
        self.assertEqual(len(connection.calls), 1)
        self.assertIn("pageToken=https%3A%2F%2Fother.example", connection.calls[0][0][1])

    def test_z_and_offset_bounds_pass_python310_shaped_parser_boundary(self):
        seen=[]
        class Python310ShapedDatetime:
            @staticmethod
            def fromisoformat(value):
                seen.append(value)
                if value.endswith("Z"):
                    raise ValueError("Python 3.10 does not accept terminal Z")
                return datetime.fromisoformat(value)
        for suffix in ("Z","+00:00"):
            connection=Connection()
            with patch.object(module,"datetime",Python310ShapedDatetime),patch.object(module,"_connect",return_value=connection):
                self.request(url=url(timeMin="2026-03-07T00:00:00"+suffix,
                                     timeMax="2026-03-10T00:00:00"+suffix))
            self.assertEqual(len(connection.calls),1)
        self.assertEqual(seen,["2026-03-07T00:00:00+00:00","2026-03-10T00:00:00+00:00"]*2)

    def test_z_normalization_does_not_admit_unvalidated_timestamp_shapes(self):
        with patch.object(module,"_connect") as connect:
            for value in ("2026-03-07T00:00:00z","2026-03-07T00:00:00ZZ",
                          "2026-03-07T00:00:00Z+00:00","2026-03-07T00:00:00.1Z"):
                with self.subTest(value=value),self.assertRaises(CalendarError):
                    self.request(url=url(timeMin=value))
            connect.assert_not_called()
        self.assertEqual(self.secret.reveals,0)

    def test_rfc6750_base_character_required_and_ascii_token_bounded(self):
        for value in (b"=", b"===", b"a=b", b"a b", b"a\r\nX: y", b"\xff", b"a" * 8193):
            with self.subTest(value=value[:10]), patch.object(module, "_connect") as connect:
                with self.assertRaises(CalendarError) as caught:
                    self.request(GoogleHttpsReadTransport(self.bound, Secret(value), enabled=True))
                connect.assert_not_called()
                self.assertEqual(str(caught.exception), "calendar.invalid_https_bearer")
                self.assertIsNone(caught.exception.__context__)
        for value in (b"a", b"a=", b"a==", b"A-z_./+~09", b"a" * 8192):
            with patch.object(module, "_connect", return_value=Connection()):
                self.request(GoogleHttpsReadTransport(self.bound, Secret(value), enabled=True))

    def test_verified_tls_direct_host_no_proxy_or_redirect_opener(self):
        with patch.object(module, "HTTPSConnection") as factory:
            module._connect(0.5)
        args, kwargs = factory.call_args
        self.assertEqual(args, ("www.googleapis.com",))
        self.assertEqual((kwargs["port"], kwargs["timeout"]), (443, 0.5))
        self.assertTrue(kwargs["context"].check_hostname)
        self.assertEqual(kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        factory.return_value.set_debuglevel.assert_called_once_with(0)

    def test_all_redirect_statuses_close_without_body_or_second_request(self):
        for status in range(300, 400):
            response = Response(b"PRIVATE BODY", status, [("Location", "https://other.example")])
            connection = Connection(response)
            with patch.object(module, "_connect", return_value=connection) as connect:
                with self.assertRaisesRegex(CalendarError, "calendar.https_redirect_denied"):
                    self.request()
            self.assertEqual((connect.call_count, len(connection.calls), response.closed, connection.closed), (1, 1, 1, 1))
            self.assertEqual(response.reads, [])

    def test_provider_errors_expose_only_status_no_body_headers(self):
        for status in (401, 403, 404, 429, 500, 503):
            response = Response(b"PRIVATE ERROR synthetic-token", status)
            with patch.object(module, "_connect", return_value=Connection(response)):
                result = self.request()
            self.assertEqual((result.status, result.body, result.etag), (status, b"", None))
            self.assertEqual(response.reads, [])

    def test_response_byte_cap_exact_and_overflow_sentinel(self):
        for body, succeeds in ((b"1234", True), (b"12345", False)):
            response = Response(body)
            with patch.object(module, "_connect", return_value=Connection(response)):
                if succeeds:
                    self.assertEqual(self.request(max_response_bytes=4).body, body)
                else:
                    with self.assertRaisesRegex(CalendarError, "too_large"):
                        self.request(max_response_bytes=4)
            self.assertLessEqual(sum(response.reads), 6)
            self.assertTrue(all(0 < n <= 5 for n in response.reads))

    def test_chunk_reads_never_exceed_65536(self):
        response = Response(b"x" * 140000)
        with patch.object(module, "_connect", return_value=Connection(response)):
            self.assertEqual(len(self.request().body), 140000)
        self.assertLessEqual(max(response.reads), 65536)

    def test_compression_ambiguous_headers_and_truncated_lengths_rejected(self):
        cases = [[("Content-Encoding", "gzip")], [("Content-Encoding", "br")],
                 [("Content-Length", "2"), ("Content-Length", "2")], [("Content-Length", "-1")],
                 [("Content-Length", "1048577")], [("Content-Length", "3")],
                 [("Content-Length", "2"), ("Transfer-Encoding", "chunked")],
                 [("Transfer-Encoding", "other")], [("ETag", '"a"'), ("ETag", '"b"')]]
        for headers in cases:
            response = Response(b"{}", headers=headers)
            with self.subTest(headers=headers), patch.object(module, "_connect", return_value=Connection(response)):
                with self.assertRaises(CalendarError):
                    self.request()
            self.assertEqual(response.closed, 1)

    def test_http_exceptions_timeouts_and_cleanup_errors_are_causeless_redacted(self):
        for error in (HTTPException("PRIVATE synthetic-token"), TimeoutError("PRIVATE"),
                      ssl.SSLError("PRIVATE"), OSError("PRIVATE"), IncompleteRead(b"PRIVATE", 10)):
            connection = Connection(error=error)
            with patch.object(module, "_connect", return_value=connection):
                with self.assertRaises(CalendarError) as caught:
                    self.request()
            self.assertEqual(str(caught.exception), "calendar.https_unavailable")
            self.assertIsNone(caught.exception.__cause__)
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(connection.closed, 1)
        response = Response()
        response.close_error = OSError("PRIVATE close")
        connection = Connection(response)
        connection.close_error = OSError("PRIVATE close")
        with patch.object(module, "_connect", return_value=connection):
            with self.assertRaises(CalendarError) as caught:
                self.request()
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual((response.closed, connection.closed), (1, 1))

    def test_read_error_closes_response_and_connection(self):
        response = Response()
        response.error = HTTPException("PRIVATE body")
        connection = Connection(response)
        with patch.object(module, "_connect", return_value=connection):
            with self.assertRaises(CalendarError) as caught:
                self.request()
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual((response.closed, connection.closed), (1, 1))

    def test_http_error_stream_disposed_without_read_or_exception_chain(self):
        stream = io.BytesIO(b"PRIVATE BODY synthetic-token")
        error = HTTPError("https://private.example", 302, "PRIVATE", {}, stream)
        connection = Connection(error=error)
        with patch.object(module, "_connect", return_value=connection):
            with self.assertRaises(CalendarError) as caught:
                self.request()
        self.assertTrue(stream.closed)
        self.assertEqual(connection.closed, 1)
        self.assertEqual(str(caught.exception), "calendar.https_unavailable")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)

    def test_secret_failure_is_redacted_and_zero_connections(self):
        with patch.object(self.secret, "reveal", side_effect=RuntimeError("PRIVATE token")), patch.object(module, "_connect") as connect:
            with self.assertRaises(CalendarError) as caught:
                self.request()
            connect.assert_not_called()
        self.assertEqual(str(caught.exception), "calendar.https_unavailable")
        self.assertIsNone(caught.exception.__context__)

    def test_actual_window_adapter_requests_pass_policy_and_gate_before_reveal(self):
        sequence = []
        original = self.secret.reveal
        def reveal():
            sequence.append("reveal")
            return original()
        responses = [Response(b'{"kind":"calendar#events","items":[],"nextPageToken":"page-two"}'),
                     Response(b'{"kind":"calendar#events","items":[]}')]
        connections = [Connection(value) for value in responses]
        window = QueryWindow(datetime(2026, 3, 7, tzinfo=timezone.utc), datetime(2026, 3, 10, tzinfo=timezone.utc))
        with patch.object(module, "_connect", side_effect=connections), patch.object(self.secret, "reveal", side_effect=reveal):
            result = GoogleWindowReadAdapter(self.bound, self.transport(), ZoneInfo).read_window(
                window, budget=WindowReadBudget(), before_read=lambda: sequence.append("gate"))
        self.assertEqual(sequence, ["gate", "reveal", "gate", "reveal"])
        self.assertEqual(result.events, ())
        self.assertEqual(result.usage.gets, 2)
        self.assertTrue(all(len(value.calls) == 1 for value in connections))

    def test_deadline_rechecked_after_secret_and_after_body_read(self):
        now = [0.0]
        clock = lambda: now[0]
        original = self.secret.reveal
        def reveal():
            now[0] = 0.75
            return original()
        with patch.object(self.secret, "reveal", side_effect=reveal), patch.object(module, "_connect", return_value=Connection()) as connect:
            self.request(self.transport(clock=clock))
        self.assertEqual(connect.call_args.args[0], 1.25)
        response = Response()
        response.on_read = lambda: now.__setitem__(0, 3.0)
        now[0] = 0
        with patch.object(module, "_connect", return_value=Connection(response)):
            with self.assertRaisesRegex(CalendarError, "deadline_exhausted"):
                self.request(self.transport(clock=clock))
        self.assertEqual(response.closed, 1)

    def test_invalid_clock_denied_before_secret_or_connection(self):
        for value in (math.nan, math.inf, True, "0"):
            with patch.object(module, "_connect") as connect:
                with self.assertRaisesRegex(CalendarError, "invalid_https_clock"):
                    self.request(self.transport(clock=lambda: value))
                connect.assert_not_called()
        self.assertEqual(self.secret.reveals, 0)

    def test_clock_rollback_and_post_header_timeout_close(self):
        for values in ([0, -1], [0, 0, 0, 0, 3]):
            times = iter(values)
            connection = Connection()
            with patch.object(module, "_connect", return_value=connection):
                with self.assertRaises(CalendarError):
                    self.request(self.transport(clock=lambda: next(times)))
            if connection.calls:
                self.assertEqual((connection.closed, connection.response.closed), (1, 1))

    def test_repr_redacts_source_secret_and_provider_ids(self):
        self.assertNotIn("synthetic-token", repr(self.transport()))
        self.assertNotIn(self.bound.provider_calendar_id, repr(self.transport()))


if __name__ == "__main__":
    unittest.main()
