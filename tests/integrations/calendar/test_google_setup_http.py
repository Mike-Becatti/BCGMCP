from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import io
import json
import logging
from pathlib import Path
import socket
import ssl
import sys
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from uuid import UUID
from http.client import HTTPException, IncompleteRead

from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.integrations.calendar import google_setup_http as module
from home_mcp_server.integrations.calendar.google_setup_http import FixedGoogleSetupHttp, SetupBudget, SetupLimits, SetupOperation
from home_mcp_server.integrations.calendar.google_oauth_contracts import GoogleAccountMetadata, GoogleReadScope, OAuthClientProfile, OAuthFlow
from home_mcp_server.integrations.calendar.models import CalendarError


class Clock:
    now=0.0
    def __call__(self): return self.now


class Response:
    def __init__(self,value=None,*,body=None,status=200,headers=()):
        self.body=body if body is not None else json.dumps(value).encode()
        self.status,self.headers=status,list(headers)
        self.reads=[]
        self.closed=0
        self.error=self.close_error=None
        self.on_read=lambda:None
    def getheaders(self): return self.headers
    def read1(self,size):
        self.reads.append(size)
        self.on_read()
        if self.error: raise self.error
        result,self.body=self.body[:size],self.body[size:]
        return result
    def close(self):
        self.closed+=1
        if self.close_error: raise self.close_error


class Connection:
    def __init__(self,response):
        self.response=response
        self.calls=[]
        self.closed=0
        self.close_error=None
        self.debug=None
    def set_debuglevel(self,level): self.debug=level
    def request(self,*args,**kwargs):
        self.calls.append((args,kwargs))
        if isinstance(self.response,Exception): raise self.response
    def getresponse(self): return self.response
    def close(self):
        self.closed+=1
        if self.close_error: raise self.close_error


def token(**changes):
    result={"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600}
    result.update(changes)
    return result


def row(identifier="synthetic-calendar",**changes):
    result={"id":identifier,"summary":"Synthetic calendar","timeZone":"America/New_York","accessRole":"reader"}
    result.update(changes)
    return result


def page(*rows,**changes):
    return {"kind":"calendar#calendarList","items":list(rows),**changes}


PEM="-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n"  # synthetic ASN.1, NOT a cryptographically valid certificate


class SetupHttpTests(unittest.TestCase):
    def setUp(self):
        self.responses=[]
        self.connections=[]
        self.options=[]
        self.clock=Clock()
        self.http=FixedGoogleSetupHttp(enabled=True)
        self.profile=OAuthClientProfile(OAuthFlow.DESKTOP_LOOPBACK,"synthetic-client.apps.googleusercontent.com",
            "http://127.0.0.1:49152/oauth/callback",tuple(GoogleReadScope))
        self.account=GoogleAccountMetadata(UUID(int=101),UUID(int=102),"synthetic-sub",1)
        self.secret=SecretValue(b"synthetic-client-secret")
        self.access=SecretValue(b"synthetic-access")
        for name in ("create_connection","getaddrinfo"):
            guard=patch.object(socket,name,side_effect=AssertionError("real network forbidden"))
            guard.start();self.addCleanup(guard.stop)
        guard=patch.object(module,"HTTPSConnection",side_effect=self.connect)
        guard.start();self.addCleanup(guard.stop)

    def connect(self,host,**options):
        self.options.append((host,options))
        connection=Connection(self.responses.pop(0))
        self.connections.append(connection)
        return connection

    def budget(self,operation=SetupOperation.INITIAL,**limits):
        return SetupBudget(operation,SetupLimits(**limits),clock=self.clock)

    def code(self,*,budget=None,profile=None,**changes):
        args=dict(client_secret=self.secret,code=SecretValue(b"synthetic-code/+=&"),verifier=SecretValue(b"v"*43),
                  budget=self.budget() if budget is None else budget)
        args.update(changes)
        return self.http.exchange_code(self.profile if profile is None else profile,**args)

    def listed(self,*,budget=None,account=None,access=None):
        return self.http.calendar_choices(self.account if account is None else account,self.access if access is None else access,
                                         budget=self.budget() if budget is None else budget)

    def assert_redacted(self,action):
        with self.assertRaises(CalendarError) as caught: action()
        error=caught.exception
        self.assertTrue(str(error).startswith("calendar.setup_"))
        self.assertNotIn("PRIVATE",str(error))
        self.assertNotIn("synthetic",str(error))
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        return error

    def test_origin_no_oauth_packages_and_default_off_no_constructor_io(self):
        root=Path(__file__).resolve().parents[3]
        self.assertEqual(Path(module.__file__).resolve(),root/"home_mcp_server/integrations/calendar/google_setup_http.py")
        self.assertFalse(any(name.startswith(("google_auth_oauthlib","google.auth","oauthlib","requests")) for name in sys.modules))
        disabled=FixedGoogleSetupHttp()
        with patch.object(SecretValue,"reveal",side_effect=AssertionError("must not reveal")) as reveal:
            self.assert_redacted(lambda:disabled.certificates(budget=self.budget()))
            reveal.assert_not_called()
        self.assertEqual(self.connections,[])
        for enabled in (True,False): FixedGoogleSetupHttp(enabled=enabled)
        for enabled in (1,"true",None):
            with self.assertRaises(CalendarError): FixedGoogleSetupHttp(enabled=enabled)

    def test_positive_real_tls_context_and_exact_token_post(self):
        self.responses=[Response(token(refresh_token="synthetic-refresh",id_token="synthetic-id-token",scope="openid"))]
        result=self.code()
        host,options=self.options[0]
        self.assertEqual((host,options["port"]),("oauth2.googleapis.com",443))
        self.assertTrue(options["context"].check_hostname)
        self.assertEqual(options["context"].verify_mode,ssl.CERT_REQUIRED)
        self.assertEqual(self.connections[0].debug,0)
        args,kwargs=self.connections[0].calls[0]
        self.assertEqual(args,("POST","/token"))
        form=parse_qs(kwargs["body"].decode())
        self.assertEqual(form["grant_type"],["authorization_code"])
        self.assertEqual(form["code"],["synthetic-code/+=&"])
        self.assertEqual(form["code_verifier"],["v"*43])
        self.assertEqual(form["redirect_uri"],[self.profile.redirect_uri])
        self.assertEqual(set(form),{"grant_type","client_id","client_secret","code","code_verifier","redirect_uri"})
        self.assertNotIn("Authorization",kwargs["headers"])
        self.assertEqual(kwargs["headers"]["Accept-Encoding"],"identity")
        self.assertIs(type(result.access_token),SecretValue)
        self.assertIs(type(result.refresh_token),SecretValue)
        self.assertIs(type(result.id_token),SecretValue)
        self.assertEqual(result.scopes,(GoogleReadScope.OPENID,))  # partial metadata, not verified grant
        self.assertEqual(result.expires_in,3600)
        self.assertEqual(repr(result),"<GoogleSetupTokenResponse redacted>")
        self.assertFalse(hasattr(result,"__dict__"))
        with self.assertRaises(TypeError): json.dumps(result)

    def test_local_denials_before_reveal_and_connection(self):
        bad_profile=replace(self.profile,flow=OAuthFlow.WEB_BACKEND,redirect_uri="https://app.example/oauth/callback")
        with patch.object(SecretValue,"reveal",side_effect=AssertionError("must not reveal")) as reveal:
            for action in (lambda:self.code(profile=bad_profile),lambda:self.code(profile=OAuthClientProfile()),
                           lambda:self.code(client_secret="not-container"),lambda:self.listed(account=object()),
                           lambda:self.listed(access="not-container"),lambda:self.code(budget=self.budget(SetupOperation.REFRESH)),
                           lambda:self.listed(budget=self.budget(SetupOperation.REFRESH))):
                self.assert_redacted(action)
            reveal.assert_not_called()
        self.assertEqual(self.connections,[])
        for kwargs in ({"url":"https://other.example"},{"headers":{}},{"proxies":{}},{"certs_url":"https://other.example"}):
            with self.assertRaises(TypeError): self.http.certificates(budget=self.budget(),**kwargs)

    def test_secret_ascii_bearer_verifier_and_form_bounds(self):
        for raw in (b"bad\nsecret",b"\xff",b"x"*8193):
            self.assert_redacted(lambda:self.code(client_secret=SecretValue(raw)))
        for raw in (b"v"*42,b"v"*129,b"v"*42+b"+",b"v"*42+b" "):
            self.assert_redacted(lambda:self.code(verifier=SecretValue(raw)))
        for raw in (b"=",b"===",b"bad token",b"\r\nX:y",b"\xff"):
            self.assert_redacted(lambda:self.listed(access=SecretValue(raw)))
        self.assert_redacted(lambda:self.code(client_secret=SecretValue(b"&"*8192),code=SecretValue(b"&"*8192)))
        self.assertEqual(self.connections,[])

    def test_refresh_one_post_and_absent_replacement_scope_idtoken_preserved(self):
        self.responses=[Response(token())]
        budget=self.budget(SetupOperation.REFRESH)
        result=self.http.refresh(self.profile,client_secret=self.secret,refresh_token=SecretValue(b"synthetic-old-refresh"),budget=budget)
        self.assertIsNone(result.refresh_token)
        self.assertIsNone(result.id_token)
        self.assertIsNone(result.scopes)
        form=parse_qs(self.connections[0].calls[0][1]["body"].decode())
        self.assertEqual(form["grant_type"],["refresh_token"])
        self.assertEqual(set(form),{"grant_type","client_id","client_secret","refresh_token"})
        self.assert_redacted(lambda:self.http.refresh(self.profile,client_secret=self.secret,refresh_token=self.secret,budget=budget))
        self.assertEqual(len(self.connections),1)

    def test_token_access_expiry_type_and_optional_metadata_fail_closed(self):
        bad=[{},token(access_token=""),token(access_token="="),token(access_token=None),token(token_type="DPoP"),
             token(expires_in=True),token(expires_in=0),token(expires_in=86401),token(expires_in="3600"),
             token(expires_in=1.0),token(scope=None),token(scope="openid openid"),token(scope="write"),
             token(refresh_token=None),token(id_token="PRIVATE\n"),token(refresh_token_expires_in=False),token(unexpected=True)]
        for value in bad:
            self.responses=[Response(value)]
            error=self.assert_redacted(self.code)
            self.assertEqual(str(error),"calendar.setup_invalid_response")
        self.responses=[Response(token(refresh_token="synthetic-new-refresh",refresh_token_expires_in=86400))]
        result=self.code()
        self.assertEqual(result.refresh_token_expires_in,86400)

    def test_exact_public_certificate_get_envelope_and_immutable_mapping(self):
        self.responses=[Response({"synthetic-key":PEM})]
        budget=self.budget()
        result=self.http.certificates(budget=budget)
        self.assertEqual(dict(result),{"synthetic-key":PEM})
        self.assertEqual(self.options[0][0],"www.googleapis.com")
        args,kwargs=self.connections[0].calls[0]
        self.assertEqual(args,("GET","/oauth2/v1/certs"))
        self.assertIsNone(kwargs["body"])
        self.assertNotIn("Authorization",kwargs["headers"])
        with self.assertRaises(TypeError): result["other"]=PEM
        self.assert_redacted(lambda:self.http.certificates(budget=budget))
        self.assertEqual(len(self.connections),1)

    def test_jwks_and_bad_certificate_maps_never_reach_any_other_endpoint(self):
        for value in ({"keys":[]},{},{"key":"https://other.example/cert"},{"key":123},
                      {"key":"-----BEGIN CERTIFICATE-----\nA==\n-----END CERTIFICATE-----\n"},
                      {"key\n":PEM},{f"key-{i}":PEM for i in range(17)}):
            self.responses=[Response(value)]
            self.assert_redacted(lambda:self.http.certificates(budget=self.budget()))
        self.assertTrue(all(host=="www.googleapis.com" for host,_ in self.options))

    def test_complete_calendar_list_fixed_query_and_same_account_token(self):
        self.responses=[Response(page(row(),nextPageToken="https://other.example/a?x=y")),Response(page(row("second",accessRole="owner")))]
        budget=self.budget()
        result=self.listed(budget=budget)
        self.assertEqual(len(result.choices),2)
        self.assertEqual(result.account,self.account)
        for connection in self.connections:
            args,kwargs=connection.calls[0]
            self.assertEqual(args[0],"GET")
            parsed=urlsplit(args[1]);params=parse_qs(parsed.query)
            self.assertEqual(parsed.path,"/calendar/v3/users/me/calendarList")
            self.assertEqual(params["maxResults"],["64"])
            self.assertEqual(params["minAccessRole"],["writer"])
            self.assertEqual(params["showDeleted"],["false"])
            self.assertEqual(params["fields"],["kind,items(id,summary,timeZone,accessRole,deleted),nextPageToken"])
            self.assertEqual(kwargs["headers"]["Authorization"],"Bearer synthetic-access")
        self.assertEqual(parse_qs(urlsplit(self.connections[1].calls[0][0][1]).query)["pageToken"],["https://other.example/a?x=y"])
        self.assertEqual((budget.usage.requests,budget.usage.calendar_rows),(2,2))

    def test_initial_six_request_bound_four_zero_yield_pages(self):
        self.responses=[Response(token()),Response({"key":PEM}),Response(page(nextPageToken="a")),
                        Response(page(nextPageToken="b")),Response(page(nextPageToken="c")),Response(page())]
        budget=self.budget()
        self.code(budget=budget)
        self.http.certificates(budget=budget)
        self.assertEqual(self.listed(budget=budget).choices,())
        self.assertEqual((budget.usage.requests,budget.usage.token_posts,budget.usage.certificate_gets,budget.usage.list_pages),(6,1,1,4))
        self.assert_redacted(lambda:self.listed(budget=budget))
        self.assertEqual(len(self.connections),6)

    def test_four_pages_still_have_cursor_fail_without_prefix_or_fifth_get(self):
        self.responses=[Response(page(row(f"row-{i}"),nextPageToken=f"page-{i}")) for i in range(4)]
        budget=self.budget()
        self.assert_redacted(lambda:self.listed(budget=budget))
        self.assertEqual((len(self.connections),budget.usage.list_pages,budget.usage.calendar_rows),(4,4,4))

    def test_raw_rows_charge_before_bad_kind_entry_deleted_or_overquota(self):
        for payload in (page(None,False,kind="wrong"),page(None,False),page({"id":"deleted","deleted":True},row())):
            budget=self.budget(calendar_rows=1)
            self.responses=[Response(payload)]
            self.assert_redacted(lambda:self.listed(budget=budget))
            self.assertEqual(budget.usage.calendar_rows,2)
            count=len(self.connections)
            self.assert_redacted(lambda:self.listed(budget=budget))
            self.assertEqual(len(self.connections),count)
        budget=self.budget()
        self.responses=[Response(page(*(row(str(i)) for i in range(65))))]
        self.assert_redacted(lambda:self.listed(budget=budget))
        self.assertEqual(budget.usage.calendar_rows,65)

    def test_exact_64_rows_and_deleted_filter_charge_without_truncation(self):
        budget=self.budget()
        self.responses=[Response(page(*(row(str(i)) for i in range(63)),{"id":"deleted","deleted":True}))]
        self.assertEqual(len(self.listed(budget=budget).choices),63)
        self.assertEqual(budget.usage.calendar_rows,64)
        self.assertEqual(len(self.connections),1)

    def test_duplicate_ids_cyclic_cursor_schema_roles_aliases_and_labels_fail_whole(self):
        cases=[(page(row(),nextPageToken="x"),page(row())),(page(nextPageToken="x"),page(nextPageToken="x")),
               (page(row("primary")),),(page(row(accessRole="unknown")),),(page(row(summary="<script>"*100)),),
               (page(row(timeZone="../UTC")),),(page(row(deleted="false")),),(page(row(),nextPageToken=None),),
               (page(row(),nextPageToken=""),),({"kind":"calendar#calendarList"},),
               (page(row(extra="PRIVATE")),),(page(row(),unexpected="PRIVATE"),)]
        for values in cases:
            self.responses=[Response(value) for value in values]
            self.assert_redacted(self.listed)

    def test_strict_utf8_duplicate_keys_nonfinite_truncation_and_no_list_rows_invented(self):
        for body in (b'{"items":[',b'{"kind":"x","items":[],"items":[]}',b'{"x":NaN}',b'\xff',
                     '{"items":[]}'.encode("utf-16"),b'[]'):
            self.responses=[Response(body=body)]
            budget=self.budget()
            self.assert_redacted(lambda:self.listed(budget=budget))
            self.assertEqual(budget.usage.calendar_rows,0)
            self.assertGreater(budget.usage.body_bytes,0)

    def test_overflow_probe_byte_is_charged_even_past_aggregate_limit(self):
        self.responses=[Response(body=b"12345")]
        budget=self.budget(total_bytes=4)
        self.assert_redacted(lambda:self.code(budget=budget))
        self.assertEqual(budget.usage.body_bytes,5)
        self.assertEqual(self.connections[-1].response.reads,[5])
        count=len(self.connections)
        self.assert_redacted(lambda:self.http.certificates(budget=budget))
        self.assertEqual(len(self.connections),count)

    def test_per_endpoint_and_aggregate_list_byte_limits(self):
        for limit in ("token_bytes","certificate_bytes","list_page_bytes","list_total_bytes"):
            self.responses=[Response(body=b"x"*9)]
            budget=self.budget(**{limit:8})
            if limit=="token_bytes": action=lambda:self.code(budget=budget)
            elif limit=="certificate_bytes": action=lambda:self.http.certificates(budget=budget)
            else: action=lambda:self.listed(budget=budget)
            self.assert_redacted(action)
            self.assertEqual(budget.usage.body_bytes,9)
        first=page(nextPageToken="x")
        size=len(json.dumps(first).encode())
        self.responses=[Response(first),Response(page())]
        budget=self.budget(list_total_bytes=size+2)
        self.assert_redacted(lambda:self.listed(budget=budget))
        self.assertEqual(budget.usage.list_bytes,size+3)

    def test_read1_maximum_65536(self):
        self.responses=[Response(body=b" "*140000+b"{}")]
        self.assert_redacted(self.listed)  # body fits byte cap, invalid root schema
        self.assertLessEqual(max(self.connections[-1].response.reads),65536)

    def test_status_redirect_no_read_no_retry_and_causeless_errors(self):
        for status in (201,204,301,302,303,304,307,308,400,401,403,429,500):
            response=Response(body=b"PRIVATE secret error",status=status)
            self.responses=[response]
            before=len(self.connections)
            self.assert_redacted(self.code)
            self.assertEqual(len(self.connections),before+1)
            self.assertEqual(response.reads,[])
            self.assertEqual(response.closed,1)

    def test_framing_compression_truncation_and_content_length_limit(self):
        cases=[[("Content-Encoding","gzip")],[("Content-Encoding","br")],[("Transfer-Encoding","other")],
               [("Content-Length","2"),("Content-Length","2")],[("Content-Length","2"),("Transfer-Encoding","chunked")],
               [("Content-Length","-1")],[("Content-Length","32769")],[("Content-Length","3")]]
        for headers in cases:
            self.responses=[Response(body=b"{}",headers=headers)]
            self.assert_redacted(self.code)
            self.assertEqual(self.connections[-1].response.closed,1)
        self.responses=[Response(token(),headers=[("Content-Encoding","identity")])]
        self.code()

    def test_network_read_partial_and_cleanup_exceptions_never_expose_causes(self):
        for error in (HTTPException("PRIVATE code"),TimeoutError("PRIVATE token"),ssl.SSLError("PRIVATE token")):
            self.responses=[error]
            self.assert_redacted(self.code)
            self.assertEqual(self.connections[-1].closed,1)
        response=Response(token());response.error=IncompleteRead(b"abc",10)
        budget=self.budget();self.responses=[response]
        self.assert_redacted(lambda:self.code(budget=budget))
        self.assertEqual(budget.usage.body_bytes,3)
        response=Response(token());response.close_error=OSError("PRIVATE cleanup")
        self.responses=[response]
        self.assert_redacted(self.code)
        self.assertEqual((response.closed,self.connections[-1].closed),(1,1))

    def test_httperror_instrumentation_stream_and_acquired_response_both_closed(self):
        stream=io.BytesIO(b"PRIVATE token")
        error=HTTPError("https://private.example",302,"PRIVATE",{},stream)
        response=Response(token());response.error=error
        self.responses=[response]
        self.assert_redacted(self.code)
        self.assertTrue(stream.closed)
        self.assertEqual((response.closed,self.connections[-1].closed),(1,1))

    def test_request10s_and_aggregate60s_are_narrowable_and_remeasured_after_reveal(self):
        budget=self.budget()
        self.clock.now=54
        original=SecretValue.reveal
        def delayed(value):
            self.clock.now=55
            return original(value)
        self.responses=[Response(token())]
        with patch.object(SecretValue,"reveal",delayed): self.code(budget=budget)
        self.assertEqual(self.options[-1][1]["timeout"],5)
        self.assertEqual(self.connections[-1].timeout,5)
        response=Response(token());response.on_read=lambda:setattr(self.clock,"now",60)
        self.clock.now=0;budget=self.budget();self.responses=[response]
        self.assert_redacted(lambda:self.code(budget=budget))
        self.assertGreater(budget.usage.body_bytes,0)
        self.assertEqual(response.closed,1)

    def test_per_request_deadline_independent_of_aggregate60(self):
        budget=self.budget()
        original=SecretValue.reveal
        def delayed(value):
            self.clock.now=11
            return original(value)
        with patch.object(SecretValue,"reveal",delayed):
            self.assert_redacted(lambda:self.code(budget=budget))
        self.assertEqual(self.connections,[])
        self.clock.now=0;budget=self.budget()
        response=Response(token());response.on_read=lambda:setattr(self.clock,"now",10)
        self.responses=[response]
        self.assert_redacted(lambda:self.code(budget=budget))
        self.assertGreater(budget.usage.body_bytes,0)
        self.assertEqual(response.closed,1)

    def test_refresh_two_request_bound_and_partial_scope_is_not_merged(self):
        budget=self.budget(SetupOperation.REFRESH)
        self.responses=[Response(token(scope=GoogleReadScope.EVENTS.value)),Response({"key":PEM})]
        result=self.http.refresh(self.profile,client_secret=self.secret,refresh_token=self.secret,budget=budget)
        self.assertEqual(result.scopes,(GoogleReadScope.EVENTS,))
        self.assertIsNone(result.refresh_token)
        self.http.certificates(budget=budget)
        self.assertEqual((budget.usage.requests,budget.usage.token_posts,budget.usage.certificate_gets),(2,1,1))
        self.assert_redacted(lambda:self.http.certificates(budget=budget))
        self.assert_redacted(lambda:self.listed(budget=budget))
        self.assertEqual(len(self.connections),2)

    def test_invalid_kind_raw_rows_charge_before_clock_failure_and_exact_unfinished_quota_fails(self):
        budget=self.budget()
        original=module._json
        def delayed(body):
            value=original(body)
            self.clock.now=60
            return value
        self.responses=[Response(page(None,False,kind="wrong"))]
        with patch.object(module,"_json",side_effect=delayed):
            self.assert_redacted(lambda:self.listed(budget=budget))
        self.assertEqual(budget.usage.calendar_rows,2)
        self.clock.now=0;budget=self.budget(calendar_rows=1)
        self.responses=[Response(page(row(),nextPageToken="more"))]
        before=len(self.connections)
        self.assert_redacted(lambda:self.listed(budget=budget))
        self.assertEqual(len(self.connections),before+1)

    def test_limits_clock_and_atomic_single_post(self):
        for params in ({"request_seconds":11},{"aggregate_seconds":61},{"calendar_rows":65},{"list_pages":5},
                       {"total_bytes":2097153},{"token_bytes":True},{"request_seconds":float("nan")}):
            with self.assertRaises(CalendarError): SetupLimits(**params)
        for value in (float("nan"),True,"0"):
            with self.assertRaises(CalendarError): SetupBudget(clock=lambda:value)
        budget=self.budget();self.clock.now=-1
        self.assert_redacted(lambda:self.code(budget=budget))
        self.assertEqual(self.connections,[])
        self.clock.now=0;budget=self.budget();self.responses=[Response(token())]
        def attempt(_):
            try: self.code(budget=budget);return True
            except CalendarError: return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,range(2))),1)
        self.assertEqual((budget.usage.token_posts,len(self.connections)),(1,1))

    def test_debug_logging_and_secret_reveal_exception_are_redacted(self):
        output=io.StringIO();handler=logging.StreamHandler(output)
        logger=logging.getLogger();old=logger.level
        logger.addHandler(handler);logger.setLevel(logging.DEBUG)
        try:
            self.responses=[Response(token())];self.code()
            with patch.object(SecretValue,"reveal",side_effect=RuntimeError("PRIVATE synthetic-client-secret")):
                self.assert_redacted(self.code)
        finally:
            logger.removeHandler(handler);logger.setLevel(old)
        self.assertEqual(output.getvalue(),"")


if __name__ == "__main__": unittest.main()
