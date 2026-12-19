from dataclasses import FrozenInstanceError, replace
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import importlib.metadata
import io
import json
import logging
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import UUID

from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.integrations.calendar import google_setup_http as wire
from home_mcp_server.integrations.calendar import google_setup_flow as module
from home_mcp_server.integrations.calendar.google_oauth_contracts import GoogleReadScope, OAuthClientProfile, OAuthFlow
from home_mcp_server.integrations.calendar.models import CalendarError


class Response:
    def __init__(self,value,status=200,on_read=lambda:None):
        self.body=json.dumps(value).encode();self.status=status;self.closed=0;self.on_read=on_read
    def getheaders(self): return []
    def read1(self,size):
        self.on_read()
        chunk,self.body=self.body[:size],self.body[size:]
        return chunk
    def close(self): self.closed+=1


class Connection:
    def __init__(self,response): self.response=response;self.calls=[];self.closed=0
    def set_debuglevel(self,value): self.debug=value
    def request(self,*args,**kwargs): self.calls.append((args,kwargs))
    def getresponse(self): return self.response
    def close(self): self.closed+=1


class FlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_disable=logging.root.manager.disable
        logging.disable(sys.maxsize)  # this isolated test process is the operator prototype
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from google.auth import crypt, jwt
        cls.jwt=jwt
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"synthetic-calendar-test")])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
              .sign(key,hashes.SHA256()))
        cls.pem=cert.public_bytes(serialization.Encoding.PEM).decode()
        private=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        cls.signer=crypt.RSASigner.from_string(private,key_id="synthetic-key")

    @classmethod
    def tearDownClass(cls): logging.disable(cls.old_disable)

    def setUp(self):
        logging.disable(sys.maxsize)
        self.elapsed=0.0;self.utc=datetime.now(timezone.utc)
        self.responses=[];self.connections=[]
        self.profile=OAuthClientProfile(OAuthFlow.DESKTOP_LOOPBACK,"synthetic-client.apps.googleusercontent.com",
                                       "http://127.0.0.1:49152/oauth/callback",tuple(GoogleReadScope))
        for name in ("create_connection","getaddrinfo"):
            guard=patch.object(socket,name,side_effect=AssertionError("real network forbidden"));guard.start();self.addCleanup(guard.stop)
        guard=patch.object(wire,"HTTPSConnection",side_effect=self.connect);guard.start();self.addCleanup(guard.stop)

    def connect(self,host,**kwargs):
        self.assertTrue(kwargs["context"].check_hostname)
        connection=Connection(self.responses.pop(0));connection.host=host
        self.connections.append(connection);return connection

    def flow(self,**kwargs):
        return module.GoogleSetupFlow(self.profile,SecretValue(b"synthetic-client-secret"),account_id=UUID(int=101),
            household_id=UUID(int=102),account_version=1,http=wire.FixedGoogleSetupHttp(enabled=True),
            clock=lambda:self.elapsed,now=lambda:self.utc+timedelta(seconds=self.elapsed),**kwargs)

    def begin(self,flow=None):
        flow=self.flow() if flow is None else flow
        url=flow.begin().url
        return flow,{key:values[0] for key,values in parse_qs(urlsplit(url).query).items()}

    def identity(self,params,**changes):
        stamp=int(self.utc.timestamp())
        claims={"iss":"https://accounts.google.com","aud":self.profile.client_id,"sub":"synthetic-sub",
                "iat":stamp-1,"exp":stamp+3600,"nonce":params["nonce"],
                "at_hash":base64.urlsafe_b64encode(hashlib.sha256(b"synthetic-access").digest()[:16]).rstrip(b"=").decode()}
        claims.update(changes)
        return self.jwt.encode(self.signer,claims,header={"alg":"RS256","typ":"JWT","kid":"synthetic-key"}).decode()

    def replies(self,params,*,claims=None,token_changes=None,pages=None):
        body={"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,
              "refresh_token":"synthetic-refresh","id_token":self.identity(params,**(claims or {})),
              "scope":" ".join(s.value for s in GoogleReadScope)}
        body.update(token_changes or {})
        self.responses=[Response(body),Response({"synthetic-key":self.pem})]
        self.responses.extend(Response(page) for page in (pages or [{"kind":"calendar#calendarList","items":[]}]))

    def finish(self,flow,params,**changes):
        values={"state":params["state"],"code":"synthetic-code","iss":"https://accounts.google.com"}
        values.update(changes.pop("values",{}))
        args=dict(method="GET",host="127.0.0.1:49152",path="/oauth/callback",query=urlencode(values).encode())
        args.update(changes)
        return flow.finish_callback(**args)

    def denied(self,call):
        with self.assertRaises(CalendarError) as caught: call()
        self.assertTrue(str(caught.exception).startswith("calendar.flow_"))
        self.assertNotIn("synthetic",str(caught.exception));self.assertNotIn("PRIVATE",str(caught.exception))
        self.assertIsNone(caught.exception.__cause__);self.assertIsNone(caught.exception.__context__)
        return str(caught.exception)

    def test_actual_library_versions_module_origins_and_lazy_logging_guard(self):
        root=Path(__file__).resolve().parents[3]
        self.assertEqual(Path(module.__file__).resolve(),root/"home_mcp_server/integrations/calendar/google_setup_flow.py")
        self.assertEqual(importlib.metadata.version("google-auth-oauthlib"),"1.5.0")
        self.assertEqual(importlib.metadata.version("google-auth"),"2.63.5")
        flow=self.flow()
        self.assertEqual(flow._libraries[0].__module__,"google_auth_oauthlib.flow")
        origin=Path(sys.modules["google_auth_oauthlib.flow"].__file__).resolve()
        if root == Path("/app") and sys.platform=="linux":
            self.assertEqual(origin, Path("/usr/local/lib/python3.12/site-packages/google_auth_oauthlib/flow.py"))
        else:
            self.assertIn("google-oauth-operator-test-env",str(origin))
        logging.disable(0)
        try: self.denied(self.flow)
        finally: logging.disable(sys.maxsize)
        code="""import sys
from home_mcp_server.integrations.calendar.google_setup_flow import GoogleSetupFlow
from home_mcp_server.integrations.calendar.models import CalendarError
assert 'google_auth_oauthlib' not in sys.modules
try: GoogleSetupFlow(None,None,account_id=None,household_id=None,account_version=1,http=None)
except CalendarError as e: assert str(e)=='calendar.flow_private_process_required'
else: raise AssertionError
assert 'google_auth_oauthlib' not in sys.modules
"""
        result=subprocess.run([sys.executable,"-B","-W","error","-c",code],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout,"")

    def test_real_flow_pkce_s256_complete_crypto_and_conservative_lease(self):
        flow,params=self.begin()
        self.assertEqual(params["code_challenge_method"],"S256")
        self.assertGreaterEqual(len(params["state"]),43);self.assertGreaterEqual(len(params["nonce"]),43)
        self.assertEqual(params["access_type"],"offline")
        self.assertEqual(params["redirect_uri"],self.profile.redirect_uri)
        self.assertIsInstance(flow._pending.session,flow._libraries[1])
        self.assertEqual(flow._pending.session.adapters,{})
        self.assertFalse(flow._pending.session.trust_env)
        self.replies(params)
        started=self.utc
        result=self.finish(flow,params)
        self.assertEqual(result.grant.account.provider_account_key,"synthetic-sub")
        self.assertEqual(result.grant.expires_at,started+timedelta(seconds=3540))
        self.assertEqual(result.grant.expires_monotonic,3540)
        self.assertEqual(len(self.connections),3)
        self.assertEqual(result.choices.choices,())
        self.assertNotIn("synthetic",repr(result))
        with self.assertRaises(FrozenInstanceError): result.grant.expires_monotonic=999999
        with self.assertRaises(TypeError): json.dumps(result)
        form=parse_qs(self.connections[0].calls[0][1]["body"].decode())
        expected=base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"][0].encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(expected,params["code_challenge"])

    def test_replay_consumes_before_post_and_no_second_io(self):
        flow,params=self.begin();self.replies(params)
        self.finish(flow,params)
        count=len(self.connections)
        self.denied(lambda:self.finish(flow,params))
        self.assertEqual(len(self.connections),count)
        flow,params=self.begin();self.responses=[Response({},status=500)]
        self.denied(lambda:self.finish(flow,params));count=len(self.connections)
        self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),count)

    def test_callback_type_state_host_path_issuer_duplicate_and_limits_zero_provider(self):
        cases=[{"method":"POST"},{"host":"localhost:49152"},{"path":"/other"},{"query":"not-bytes"},
               {"values":{"state":"wrong"}},{"values":{"iss":"https://other.example"}},
               {"values":{"authuser":"role-admin"}},{"query":b"x="+b"a"*8192},
               {"query":b"state=%GG&code=x"}]
        for change in cases:
            flow,params=self.begin();self.denied(lambda:self.finish(flow,params,**change))
        flow,params=self.begin()
        query=urlencode({"state":params["state"],"code":"synthetic-code"}).encode()+b"&state=duplicate"
        self.denied(lambda:self.finish(flow,params,query=query))
        self.assertEqual(self.connections,[])

    def test_expired_pending_denial_partial_callback_and_one_intent(self):
        flow,params=self.begin();self.denied(flow.begin)
        self.elapsed=300;self.denied(lambda:self.finish(flow,params));self.assertEqual(self.connections,[])
        for change in ({"error":"access_denied","code":""},{"scope":"openid"}):
            flow,params=self.begin();self.denied(lambda:self.finish(flow,params,values=change))
        self.assertEqual(self.connections,[])

    def test_actual_signature_issuer_audience_expiry_nonce_azp_sub_and_hash_failures(self):
        cases=[{"iss":"https://other.example"},{"aud":"other-client"},{"nonce":"wrong"},
               {"azp":"other-client"},{"sub":""},{"sub":"nonascii-\u00e9"},{"at_hash":"wrong"},
               {"exp":int(self.utc.timestamp())-1},{"iat":True},{"aud":[self.profile.client_id]}]
        for claims in cases:
            self.connections.clear();flow,params=self.begin();self.replies(params,claims=claims)
            self.denied(lambda:self.finish(flow,params))
            self.assertEqual(len(self.connections),2)  # token + fixed cert, no list
        self.connections.clear();flow,params=self.begin(self.flow(expected_sub="different-sub"));self.replies(params)
        self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),2)

    def test_missing_partial_initial_grant_rejected_before_certificate_or_list(self):
        for changes in ({"scope":"openid"},{"scope":None},{"refresh_token":None},{"id_token":None}):
            self.connections.clear();flow,params=self.begin();self.replies(params,token_changes=changes)
            self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),1)

    def test_bad_signature_and_unsupported_algorithm_do_not_fallback(self):
        flow,params=self.begin();self.replies(params)
        value=json.loads(self.responses[0].body);parts=value["id_token"].split(".")
        parts[2]="A"*len(parts[2]);value["id_token"]=".".join(parts)
        self.responses[0]=Response(value)
        self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),2)
        self.connections.clear();flow,params=self.begin();self.replies(params)
        value=json.loads(self.responses[0].body);parts=value["id_token"].split(".")
        parts[0]=module._b64(json.dumps({"alg":"none","kid":"synthetic-key"}).encode())
        value["id_token"]=".".join(parts);self.responses[0]=Response(value)
        self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),1)
        self.connections.clear();flow,params=self.begin();self.replies(params)
        self.responses[1]=Response({"different-key":self.pem})
        self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),2)

    def test_refresh_missing_replacements_keeps_verified_identity_and_known_grant_only(self):
        flow,params=self.begin();self.replies(params);stored=self.finish(flow,params).grant
        self.responses=[Response({"access_token":"synthetic-new-access","token_type":"Bearer","expires_in":3600})]
        count=len(self.connections);fresh=flow.refresh(stored)
        self.assertEqual(len(self.connections),count+1)
        self.assertIs(fresh.refresh_token,stored.refresh_token)
        self.assertEqual(fresh.scopes,stored.scopes)
        self.assertEqual(fresh.identity_verified_at,stored.identity_verified_at)
        self.denied(lambda:self.flow().refresh(stored))
        self.denied(lambda:flow.refresh(replace(fresh,account=replace(fresh.account,provider_account_key="forged-sub"))))
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,"scope":"openid"})]
        self.denied(lambda:flow.refresh(fresh))

    def test_refresh_optional_new_id_token_rechecks_account(self):
        flow,params=self.begin();self.replies(params);stored=self.finish(flow,params).grant
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,
                                  "id_token":self.identity(params,sub="other-sub")}),Response({"synthetic-key":self.pem})]
        count=len(self.connections);self.denied(lambda:flow.refresh(stored))
        self.assertEqual(len(self.connections),count+2)

    def test_expiry_not_resampled_after_calendar_reads(self):
        flow,params=self.begin();self.replies(params,token_changes={"expires_in":2})
        self.responses[-1].on_read=lambda:setattr(self,"elapsed",2)
        self.denied(lambda:self.finish(flow,params))
        self.assertEqual(len(self.connections),3)

    def test_lease_starts_before_token_not_after_successful_slow_list(self):
        flow,params=self.begin();self.replies(params)
        self.responses[-1].on_read=lambda:setattr(self,"elapsed",5)
        result=self.finish(flow,params)
        self.assertEqual(result.grant.expires_at,self.utc+timedelta(seconds=3540))
        self.assertEqual(result.grant.expires_monotonic,3540)

    def test_reported_lifetime_preserved_effective_lease_never_above_two_hours(self):
        flow,params=self.begin();self.replies(params,token_changes={"expires_in":86400})
        result=self.finish(flow,params)
        self.assertEqual(result.grant.provider_expires_in,86400)
        self.assertEqual(result.grant.expires_monotonic,7140)
        self.assertLess(result.grant.expires_at-self.utc,timedelta(hours=2))

    def test_mutated_sdk_hooks_proxy_and_adapters_deny_before_provider(self):
        for change in (lambda s:setattr(s,"trust_env",True),lambda s:s.hooks.update(response=[lambda r:r]),
                       lambda s:s.proxies.update(https="https://other.example"),
                       lambda s:setattr(s,"auto_refresh_url",TOKEN_FOR_TEST),
                       lambda s:s.compliance_hook["access_token_request"].add(lambda *a:a)):
            flow,params=self.begin();change(flow._pending.session)
            self.denied(lambda:self.finish(flow,params))
        self.assertEqual(self.connections,[])

    def test_atomic_callback_concurrency_one_post_and_missing_actual_fields(self):
        flow,params=self.begin();self.replies(params)
        def attempt(_):
            try: self.finish(flow,params);return True
            except CalendarError: return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,range(2))),1)
        self.assertEqual(len(self.connections),3)
        for missing in ("scope","id_token","refresh_token"):
            self.connections.clear();flow,params=self.begin();self.replies(params)
            value=json.loads(self.responses[0].body);value.pop(missing)
            self.responses[0]=Response(value)
            self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),1)

    def test_reconnect_cannot_switch_previously_verified_account(self):
        flow,params=self.begin();self.replies(params);self.finish(flow,params)
        self.connections.clear();flow,params=self.begin(flow);self.replies(params,claims={"sub":"other-sub"})
        self.denied(lambda:self.finish(flow,params));self.assertEqual(len(self.connections),2)

    def test_debug_capture_has_no_credentials_codes_or_jwt_output(self):
        stream=io.StringIO();handler=logging.StreamHandler(stream);root=logging.getLogger();root.addHandler(handler)
        old=root.level;root.setLevel(logging.DEBUG)
        stdout,stderr=io.StringIO(),io.StringIO()
        try:
            with redirect_stdout(stdout),redirect_stderr(stderr):
                flow,params=self.begin();self.replies(params);self.finish(flow,params)
                flow,params=self.begin();self.responses=[Response({"error":"PRIVATE synthetic-secret"},status=400)]
                self.denied(lambda:self.finish(flow,params))
        finally:
            root.removeHandler(handler);root.setLevel(old)
        self.assertEqual(stream.getvalue(),"")
        self.assertEqual((stdout.getvalue(),stderr.getvalue()),("",""))

    def known(self,flow=None,**changes):
        flow=self.flow(expected_sub="synthetic-sub") if flow is None else flow
        args=dict(provider_subject="synthetic-sub",approved_scopes=tuple(sorted(s.value for s in GoogleReadScope)),
                  refresh_token=SecretValue(b"synthetic-stored-refresh"))
        args.update(changes)
        return flow.refresh_known_account(**args)

    def refresh_identity(self,**changes):
        stamp=int(self.utc.timestamp())
        claims={"iss":"https://accounts.google.com","aud":self.profile.client_id,"sub":"synthetic-sub",
                "iat":stamp-1,"exp":stamp+3600,
                "at_hash":base64.urlsafe_b64encode(hashlib.sha256(b"synthetic-access").digest()[:16]).rstrip(b"=").decode()}
        claims.update(changes)
        return self.jwt.encode(self.signer,claims,header={"alg":"RS256","typ":"JWT","kid":"synthetic-key"}).decode()

    def test_known_account_fresh_instance_without_any_prior_grant_or_consent(self):
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600})]
        flow=self.flow(expected_sub="synthetic-sub")
        self.assertIsNone(flow._current_grant)
        result=self.known(flow)
        self.assertEqual(len(self.connections),1)
        self.assertEqual(result.account.provider_account_key,"synthetic-sub")
        self.assertEqual(result.client_id,self.profile.client_id)
        self.assertEqual(result.approved_scopes,tuple(sorted(s.value for s in GoogleReadScope)))
        self.assertEqual(result.issued_at,self.utc)
        self.assertEqual(result.expires_at,self.utc+timedelta(seconds=3540))
        self.assertIsNone(flow._current_grant)
        for absent in ("id_token","nonce","identity_verified_at","verified","_seal"):
            self.assertFalse(hasattr(result,absent))
        with self.assertRaises(FrozenInstanceError): result.client_id="changed"
        with self.assertRaises(TypeError): json.dumps(result)

    def test_known_account_requires_original_configured_subject_not_later_runtime_pin(self):
        flow=self.flow()
        self.denied(lambda:self.known(flow))
        self.assertEqual(self.connections,[])
        flow,params=self.begin(flow);self.replies(params);self.finish(flow,params)
        count=len(self.connections)
        self.denied(lambda:self.known(flow))
        self.assertEqual(len(self.connections),count)

    def test_known_account_identity_scope_shape_denials_before_reveal_or_post(self):
        flow=self.flow(expected_sub="synthetic-sub")
        allowed=tuple(sorted(s.value for s in GoogleReadScope))
        bad=[{"provider_subject":"other-sub"},{"provider_subject":"nonascii-\u00e9"},
             {"approved_scopes":list(allowed)},{"approved_scopes":allowed[::-1]},
             {"approved_scopes":allowed[:-1]},{"approved_scopes":allowed+("write",)},
             {"approved_scopes":tuple(GoogleReadScope(s) for s in allowed)},
             {"approved_scopes":("https://www.googleapis.com/auth/calendar.readonly","openid")},
             {"refresh_token":"not-container"}]
        with patch.object(SecretValue,"reveal",side_effect=AssertionError("unexpected reveal")) as reveal:
            for change in bad: self.denied(lambda:self.known(flow,**change))
            reveal.assert_not_called()
        self.assertEqual(self.connections,[])

    def test_known_account_refresh_credential_wire_bounds_before_post(self):
        for raw in (b"x"*8193,b"bad token",b"PRIVATE\n",b"\xff"):
            self.denied(lambda:self.known(refresh_token=SecretValue(raw)))
        self.assertEqual(self.connections,[])

    def test_known_account_actual_refresh_rotation_and_omission_merge(self):
        old=SecretValue(b"synthetic-old-refresh")
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600})]
        result=self.known(refresh_token=old)
        self.assertIs(result.refresh_token,old)
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,
                                  "refresh_token":"synthetic-rotated","scope":" ".join(s.value for s in GoogleReadScope)})]
        result=self.known(refresh_token=old)
        self.assertEqual(result.refresh_token.reveal(),b"synthetic-rotated")
        self.assertIsNot(result.refresh_token,old)
        self.assertEqual(len(self.connections),2)

    def test_known_account_nonce_free_refresh_idtoken_officially_verified(self):
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,
                                  "id_token":self.refresh_identity()}),Response({"synthetic-key":self.pem})]
        result=self.known()
        self.assertEqual(result.account.provider_account_key,"synthetic-sub")
        self.assertEqual(len(self.connections),2)
        self.assertEqual(self.connections[1].calls[0][0],("GET","/oauth2/v1/certs"))

    def test_refresh_clock_boundary_rechecks_only_local_signature(self):
        from google.auth import _helpers
        now=self.utc.replace(microsecond=0)
        for ahead in (1,20):
            self.elapsed=0.0
            count=len(self.connections)
            self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,
                                      "id_token":self.refresh_identity(iat=int(now.timestamp())+ahead)}),
                            Response({"synthetic-key":self.pem})]
            def sleep(seconds): self.elapsed+=seconds
            with patch.object(module.time,'sleep',side_effect=sleep), patch.object(_helpers,'utcnow',side_effect=lambda:(now+timedelta(seconds=self.elapsed)).replace(tzinfo=None)):
                if ahead==1:
                    grant=self.known()
                    self.assertEqual(grant.expires_at,self.utc+timedelta(seconds=3540))
                else:
                    self.assertEqual(self.denied(self.known),'calendar.flow_clock_early')
            self.assertEqual(self.elapsed,1.1)
            self.assertEqual(len(self.connections)-count,2)

    def test_known_account_any_returned_nonce_fails_after_signature_verification(self):
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,
                                  "id_token":self.refresh_identity(nonce="synthetic-uncomparable-nonce")}),
                        Response({"synthetic-key":self.pem})]
        error=self.denied(self.known)
        self.assertEqual(error,"calendar.flow_invalid_identity")
        self.assertEqual(len(self.connections),2)

    def test_known_account_new_idtoken_subject_audience_azp_and_hash_cannot_relink(self):
        for change in ({"sub":"other-sub"},{"aud":"other-client"},{"azp":"other-client"},{"at_hash":"wrong"}):
            self.connections.clear()
            self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,
                                      "id_token":self.refresh_identity(**change)}),Response({"synthetic-key":self.pem})]
            self.denied(self.known)
            self.assertEqual(len(self.connections),2)

    def test_known_account_scope_change_coarse_error_and_expiry_remain_safe(self):
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600,"scope":"openid"})]
        self.denied(self.known)
        self.responses=[Response({"error":"invalid_grant","error_description":"PRIVATE"},status=400)]
        self.assertEqual(self.denied(self.known),"calendar.flow_refresh_exchange_rejected")
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":86400})]
        result=self.known()
        self.assertEqual(result.provider_expires_in,86400)
        self.assertEqual(result.expires_at,self.utc+timedelta(seconds=7140))
        self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":1})]
        self.denied(self.known)

    def test_known_account_private_logging_guard_and_output_redaction(self):
        flow=self.flow(expected_sub="synthetic-sub")
        logging.disable(0)
        try: self.denied(lambda:self.known(flow))
        finally: logging.disable(sys.maxsize)
        self.assertEqual(self.connections,[])
        output,stdout,stderr=io.StringIO(),io.StringIO(),io.StringIO()
        handler=logging.StreamHandler(output);root=logging.getLogger();root.addHandler(handler)
        old=root.level;root.setLevel(logging.DEBUG)
        try:
            with redirect_stdout(stdout),redirect_stderr(stderr):
                self.responses=[Response({"access_token":"synthetic-access","token_type":"Bearer","expires_in":3600})]
                result=self.known()
                self.assertNotIn("synthetic",repr(result))
                self.responses=[Response({"error_description":"PRIVATE"},status=503)]
                self.denied(self.known)
        finally:
            root.removeHandler(handler);root.setLevel(old)
        self.assertEqual((output.getvalue(),stdout.getvalue(),stderr.getvalue()),("","",""))

    def test_initial_actual_grant_exposes_original_prepost_issued_at(self):
        flow,params=self.begin();self.replies(params)
        self.responses[0].on_read=lambda:setattr(self,"elapsed",2)
        self.responses[-1].on_read=lambda:setattr(self,"elapsed",5)
        grant=self.finish(flow,params).grant
        self.assertEqual(grant.issued_at,self.utc)
        self.assertEqual(grant.identity_verified_at,self.utc+timedelta(seconds=2))
        self.assertEqual(grant.expires_at,self.utc+timedelta(seconds=3540))
        self.assertLess(grant.issued_at,grant.identity_verified_at)


TOKEN_FOR_TEST="https://other.example/token"

if __name__=="__main__": unittest.main()
