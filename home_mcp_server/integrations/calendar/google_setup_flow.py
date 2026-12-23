"""Controlled operator prototype. No listener, storage, publication or Home grants."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import re
import secrets
import sys
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

from ...security.contracts import SecretValue
from .google_oauth_contracts import GoogleAccountMetadata, GoogleReadScope, MAX_VERSION, OAuthClientProfile, OAuthFlow
from .google_setup_http import FixedGoogleSetupHttp, SetupBudget, SetupOperation
from .models import CalendarError


AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN = "https://oauth2.googleapis.com/token"
CERTS = "https://www.googleapis.com/oauth2/v1/certs"
SCOPES = tuple(GoogleReadScope)


class _Failure(Exception):
    pass


def _fail(code):
    raise _Failure("calendar.flow_"+code)


def _initial_step(stage, call, *args, **kwargs):
    """Classify setup failures without forwarding SDK or provider messages."""
    try:
        return call(*args, **kwargs)
    except _Failure:
        raise
    except CalendarError as error:
        reason = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str else None
        suffix = {
            "calendar.setup_provider_rejected": "rejected",
            "calendar.setup_invalid_response": "response",
            "calendar.setup_response_too_large": "limit",
            "calendar.setup_budget_exhausted": "limit",
            "calendar.setup_unavailable": "unavailable",
            "calendar.setup_invalid_secret": "format",
        }.get(reason, "validation")
    except Exception:
        suffix = "validation"
    _fail(stage + "_" + suffix)


def _private_process():
    if logging.root.manager.disable < sys.maxsize:
        raise CalendarError("calendar.flow_private_process_required")


def _sdk():
    _private_process()
    from google_auth_oauthlib.flow import Flow
    from requests_oauthlib import OAuth2Session
    from requests import Response
    from google.auth import jwt
    from google.oauth2 import id_token
    return Flow,OAuth2Session,Response,jwt,id_token


def _b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


@dataclass(frozen=True,slots=True,repr=False)
class _AuthorizationLaunch:
    url: str


@dataclass(frozen=True,slots=True,repr=False)
class _Grant:
    account: GoogleAccountMetadata
    client_id: str
    access_token: SecretValue
    refresh_token: SecretValue
    id_token: SecretValue
    scopes: tuple[GoogleReadScope,...]
    provider_expires_in: int
    issued_at: datetime
    expires_at: datetime
    expires_monotonic: float
    identity_verified_at: datetime
    nonce: SecretValue
    _seal: object


@dataclass(frozen=True,slots=True,repr=False)
class _Result:
    grant: _Grant
    choices: object


@dataclass(frozen=True,slots=True,repr=False)
class _KnownAccountRefresh:
    account: GoogleAccountMetadata
    client_id: str
    access_token: SecretValue
    refresh_token: SecretValue
    approved_scopes: tuple[str,...]
    provider_expires_in: int
    issued_at: datetime
    expires_at: datetime
    expires_monotonic: float


class GoogleSetupFlow:
    def __init__(self,profile,client_secret,*,account_id,household_id,account_version,
                 expected_sub=None,http,clock=time.monotonic,now=lambda:datetime.now(timezone.utc)):
        _private_process()  # MUST precede SDK import or any secret reveal
        if (type(profile) is not OAuthClientProfile or profile.flow is not OAuthFlow.DESKTOP_LOOPBACK
                or set(profile.scopes) != set(SCOPES) or type(client_secret) is not SecretValue
                or type(http) is not FixedGoogleSetupHttp or type(account_id) is not UUID or not account_id.int
                or type(household_id) is not UUID or not household_id.int
                or type(account_version) is not int or not 1<=account_version<=MAX_VERSION
                or not callable(clock) or not callable(now)):
            raise CalendarError("calendar.flow_invalid_configuration")
        if expected_sub is not None and not self._subject(expected_sub):
            raise CalendarError("calendar.flow_invalid_configuration")
        self._profile,self._secret,self._http=profile,client_secret,http
        self._account_id,self._household_id,self._version=account_id,household_id,account_version
        self._expected_sub,self._clock,self._utc=expected_sub,clock,now
        self._configured_expected_sub=expected_sub  # fixed input, distinct from a later in-process subject pin
        self._lock,self._pending,self._seal=threading.RLock(),None,object()
        self._current_grant=None
        self._last=None
        self._libraries=_sdk()

    @staticmethod
    def _subject(value):
        return type(value) is str and 1<=len(value)<=255 and all(33<=ord(c)<=126 for c in value)

    def _mono(self):
        value=self._clock()
        if type(value) not in {int,float} or not 0<=value<float("inf") or self._last is not None and value<self._last:
            _fail("invalid_clock")
        self._last=value
        return value

    def _now(self):
        value=self._utc()
        if type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None:
            _fail("invalid_clock")
        return value.astimezone(timezone.utc)

    def _run(self,call):
        _private_process()
        failure=None
        try:
            with self._lock:
                return call()
        except _Failure as error:
            failure=error.args[0]
        except Exception:
            failure="calendar.flow_unavailable"  # A3 cannot distinguish invalid_grant from transient HTTP failures
        raise CalendarError(failure) from None

    def _session(self,context):
        owner=self
        Flow,OAuth2Session,_,_,_=self._libraries
        class Session(OAuth2Session):
            def request(session,method,url,**kwargs):
                _private_process()
                owner._session_locked(session)
                if method!="POST" or url!=TOKEN:
                    _fail("invalid_transport")
                if "allow_redirects" in kwargs and kwargs["allow_redirects"] is not False:
                    _fail("invalid_transport")
                kwargs["allow_redirects"]=False
                return super().request(method,url,**kwargs)
            def send(session,request,**kwargs):
                return owner._send(context,session,request,kwargs)
        session=Session(self._profile.client_id,scope=[s.value for s in SCOPES],redirect_uri=self._profile.redirect_uri)
        for adapter in session.adapters.values(): adapter.close()
        session.adapters.clear()
        session.headers.clear()
        session.hooks.clear()
        session.cookies.clear()
        session.trust_env=False
        session.proxies.clear()
        session.auth=None
        session.auto_refresh_url=None
        session.auto_refresh_kwargs.clear()
        session.token_updater=None
        return session

    @staticmethod
    def _session_locked(session):
        if (session.trust_env is not False or session.adapters or session.proxies or session.auth is not None
                or session.cookies or session.hooks or session.auto_refresh_url is not None
                or session.auto_refresh_kwargs or session.token_updater is not None or any(session.compliance_hook.values())):
            _fail("invalid_transport")

    def _send(self,context,session,request,options):
        _private_process()
        self._session_locked(session)
        if (request.method!="POST" or request.url!=TOKEN or session.trust_env is not False or session.adapters
                or session.proxies or session.auth is not None or session.cookies or session.hooks
                or session.auto_refresh_url is not None or session.auto_refresh_kwargs or session.token_updater is not None
                or any(session.compliance_hook.values()) or any(request.hooks.values())
                or set(options)-{"timeout","allow_redirects","verify","proxies","stream","cert"}
                or options.get("allow_redirects") is not False or options.get("verify") is not True
                or options.get("proxies") or options.get("cert") is not None or options.get("stream") is not False
                or type(options.get("timeout")) not in {int,float} or not 0<options["timeout"]<=10):
            _fail("invalid_transport")
        headers={key.lower():value for key,value in request.headers.items()}
        if (headers.keys()-{"accept","content-type","content-length"} or headers.get("accept")!="application/json"
                or headers.get("content-type")!="application/x-www-form-urlencoded"):
            _fail("invalid_transport")
        body=request.body
        if type(body) is bytes: body=body.decode("ascii")
        if type(body) is not str or len(body)>32768 or any(ord(c)>126 or ord(c)<32 for c in body):
            _fail("invalid_transport")
        if headers.get("content-length")!=str(len(body.encode("ascii"))):
            _fail("invalid_transport")
        pairs=parse_qsl(body,strict_parsing=True,keep_blank_values=True,max_num_fields=8)
        form=dict(pairs)
        if len(form)!=len(pairs) or form.get("client_id")!=self._profile.client_id:
            _fail("invalid_transport")
        if not hmac.compare_digest(form.get("client_secret","").encode(),self._secret.reveal()):
            _fail("invalid_transport")
        if context.kind is SetupOperation.INITIAL:
            if (set(form)!={"grant_type","client_id","client_secret","code","redirect_uri","code_verifier"}
                    or form["grant_type"]!="authorization_code" or form["redirect_uri"]!=self._profile.redirect_uri
                    or not hmac.compare_digest(form["code"].encode(),context.code.reveal())
                    or not hmac.compare_digest(form["code_verifier"].encode(),context.verifier.reveal())):
                _fail("invalid_transport")
            raw=self._http.exchange_code(self._profile,client_secret=self._secret,code=context.code,
                                          verifier=context.verifier,budget=context.budget)
        else:
            if (set(form)-{"grant_type","client_id","client_secret","refresh_token","scope"}
                    or form.get("grant_type")!="refresh_token"
                    or not hmac.compare_digest(form.get("refresh_token","").encode(),context.refresh_token.reveal())
                    or "scope" in form and set(form["scope"].split())!={s.value for s in context.approved_scopes}):
                _fail("invalid_transport")
            raw=self._http.refresh(self._profile,client_secret=self._secret,refresh_token=context.refresh_token,budget=context.budget)
        if context.kind is SetupOperation.INITIAL:
            if raw.scopes is None or set(raw.scopes) != set(SCOPES):
                _fail("incomplete_grant")
            if raw.refresh_token is None:
                _fail("missing_refresh")
            if raw.id_token is None:
                _fail("missing_identity")
        if context.kind is SetupOperation.REFRESH and raw.scopes is not None and set(raw.scopes)!=set(context.approved_scopes):
            _fail("scope_changed")
        context.raw=raw
        data={"access_token":raw.access_token.reveal().decode("ascii"),"token_type":"Bearer","expires_in":raw.expires_in}
        for name in ("refresh_token","id_token"):
            if getattr(raw,name) is not None: data[name]=getattr(raw,name).reveal().decode("ascii")
        if raw.scopes is not None: data["scope"]=" ".join(s.value for s in raw.scopes)
        Response=self._libraries[2]
        response=Response()
        response.status_code=200
        response._content=json.dumps(data).encode("utf-8")
        response.encoding="utf-8"
        response.url=TOKEN
        response.request=request
        response.headers={"Content-Type":"application/json"}
        return response

    def begin(self):
        def run():
            current=self._mono()
            if self._pending is not None and current<self._pending.deadline:
                _fail("intent_pending")
            if self._pending is not None:
                self._pending.session.close()
                self._pending=None
            state,nonce,verifier=(SecretValue(secrets.token_urlsafe(n).encode()) for n in (32,32,64))
            context=SimpleNamespace(kind=SetupOperation.INITIAL,raw=None,verifier=verifier)
            session=self._session(context)
            self._session_locked(session)
            config={"installed":{"client_id":self._profile.client_id,"client_secret":self._secret.reveal().decode("ascii"),
                                 "auth_uri":AUTH,"token_uri":TOKEN}}
            flow=self._libraries[0](session,"installed",config,redirect_uri=self._profile.redirect_uri,
                                    code_verifier=verifier.reveal().decode(),autogenerate_code_verifier=False)
            url,returned=flow.authorization_url(state=state.reveal().decode(),nonce=nonce.reveal().decode(),
                                               code_challenge_method="S256",prompt="consent select_account")
            parsed=urlsplit(url);params=dict(parse_qsl(parsed.query))
            if (parsed.scheme+"://"+parsed.netloc+parsed.path!=AUTH or returned!=state.reveal().decode()
                    or params.get("code_challenge_method")!="S256"
                    or params.get("code_challenge")!=_b64(hashlib.sha256(verifier.reveal()).digest())
                    or params.get("state")!=returned or params.get("nonce")!=nonce.reveal().decode()
                    or params.get("redirect_uri")!=self._profile.redirect_uri or params.get("client_id")!=self._profile.client_id
                    or set(params.get("scope","").split())!={s.value for s in SCOPES}):
                session.close();_fail("invalid_transport")
            self._pending=SimpleNamespace(deadline=current+300,state=state,nonce=nonce,flow=flow,session=session,context=context)
            return _AuthorizationLaunch(url)
        return self._run(run)

    def _verify(self,raw,expected_nonce,budget,*,initial,expected_sub):
        if type(raw) is not SecretValue: _fail("incomplete_grant")
        encoded=raw.reveal()
        jwt,id_token=self._libraries[3:]
        header=jwt.decode_header(encoded)  # routing/header restriction only; never account proof
        if (type(header) is not dict or header.keys()-{"alg","typ","kid"} or header.get("alg")!="RS256"
                or header.get("typ","JWT")!="JWT" or type(header.get("kid")) is not str
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",header["kid"])):
            _fail("invalid_identity")
        from google.auth.exceptions import InvalidValue
        certificates=None
        def request(url,method="GET",**kwargs):
            nonlocal certificates
            _private_process()
            if url!=CERTS or method!="GET" or kwargs: _fail("invalid_transport")
            if certificates is None:
                certificates=json.dumps(dict(self._http.certificates(budget=budget))).encode()
            return SimpleNamespace(status=200,data=certificates)
        # Docker Desktop can lag Google's whole-second iat. Never extend expiry,
        # relax verification, repeat the POST, or request a second certificate set.
        for attempt in range(2):
            try:
                claims=id_token.verify_oauth2_token(encoded,request,audience=self._profile.client_id,clock_skew_in_seconds=0)
                break
            except InvalidValue as exc:
                if not str(exc).startswith("Token used too early,"): raise
                if attempt or certificates is None: _fail("clock_early")
                time.sleep(1.1)
                budget._complete()
        now=self._now().timestamp()
        if (type(claims) is not dict or claims.get("iss") not in {"accounts.google.com","https://accounts.google.com"}
                or type(claims.get("aud")) is not str or claims["aud"]!=self._profile.client_id
                or type(claims.get("iat")) is not int or type(claims.get("exp")) is not int
                or not claims["iat"]<=now<claims["exp"] or not 0<claims["exp"]-claims["iat"]<=86400
                or not self._subject(claims.get("sub")) or expected_sub is not None and claims["sub"]!=expected_sub
                or "azp" in claims and claims["azp"]!=self._profile.client_id):
            _fail("invalid_identity")
        if initial or "nonce" in claims:
            if (type(expected_nonce) is not SecretValue or type(claims.get("nonce")) is not str
                    or not hmac.compare_digest(claims["nonce"].encode(),expected_nonce.reveal())):
                _fail("invalid_identity")
        return claims

    @staticmethod
    def _access_binding(claims,access_token):
        if "at_hash" in claims:
            expected=_b64(hashlib.sha256(access_token.reveal()).digest()[:16])
            if type(claims["at_hash"]) is not str or not hmac.compare_digest(claims["at_hash"],expected):
                _fail("invalid_identity")

    def _grant(self,context,nonce,*,stored=None):
        raw=context.raw
        if raw is None: _fail("incomplete_grant")
        bounded=min(raw.expires_in,7200)
        lifetime=bounded-min(60,max(1,bounded//10))
        if lifetime<=0: _fail("credential_expired")
        context.lease=context.started_mono+lifetime
        if raw.id_token is not None:
            claims=self._verify(raw.id_token,nonce,context.budget,initial=stored is None,
                                expected_sub=self._expected_sub if stored is None else stored.account.provider_account_key)
            self._access_binding(claims,raw.access_token)
            subject,verified_at=claims["sub"],self._now()
        elif stored is None:
            _fail("incomplete_grant")
        else:
            subject,verified_at=stored.account.provider_account_key,stored.identity_verified_at
        account=GoogleAccountMetadata(self._account_id,self._household_id,subject,self._version)
        return _Grant(account,self._profile.client_id,raw.access_token,
                      raw.refresh_token if raw.refresh_token is not None else stored.refresh_token,
                      raw.id_token if raw.id_token is not None else stored.id_token,
                      raw.scopes if raw.scopes is not None else stored.scopes,
                      raw.expires_in,
                      context.started_utc,
                      context.started_utc+timedelta(seconds=lifetime),context.lease,verified_at,nonce,self._seal)

    def _operation(self,context):
        context.started_mono,context.started_utc=self._mono(),self._now()
        context.lease=None
        def clock():
            current=self._mono()
            if context.lease is not None and current>=context.lease: _fail("credential_expired")
            return current
        context.budget=SetupBudget(context.kind,clock=clock)

    def finish_callback(self,*,method,host,path,query):
        def run():
            pending=self._pending
            expected=urlsplit(self._profile.redirect_uri)
            if (pending is None or self._mono()>=pending.deadline or type(method) is not str or method!="GET"
                    or type(host) is not str or host!=expected.netloc or type(path) is not str or path!=expected.path
                    or type(query) is not bytes or not 1<=len(query)<=8192
                    or re.search(rb"%(?![0-9A-Fa-f]{2})",query)): _fail("invalid_callback")
            pairs=parse_qsl(query.decode("ascii"),keep_blank_values=True,strict_parsing=True,max_num_fields=8,errors="strict")
            values=dict(pairs)
            if (len(values)!=len(pairs) or values.keys()-{"code","state","scope","authuser","prompt","iss","error","error_description"}
                    or "state" not in values or not hmac.compare_digest(values["state"].encode(),pending.state.reveal())
                    or any(len(value)>4096 or any(not 32<=ord(c)<=126 for c in value) for value in values.values())
                    or "authuser" in values and not re.fullmatch(r"[0-9]{1,4}",values["authuser"])
                    or "iss" in values and values["iss"] not in {"accounts.google.com","https://accounts.google.com"}
                    or "code" in values and "error" in values):
                _fail("invalid_callback")
            self._pending=None  # consume atomically BEFORE any provider exchange
            try:
                if "error" in values: _fail("consent_denied")
                if "scope" in values and set(values["scope"].split())!={s.value for s in SCOPES}: _fail("incomplete_grant")
                if "code" not in values or not values["code"] or len(values["code"])>4096 or any(not 33<=ord(c)<=126 for c in values["code"]):
                    _fail("invalid_callback")
                context=pending.context
                context.code=SecretValue(values["code"].encode())
                self._operation(context)
                self._session_locked(pending.session)
                _initial_step("exchange", pending.flow.fetch_token, code=values["code"],
                              include_client_id=True, timeout=10, verify=True, proxies={})
                grant = _initial_step("identity", self._grant, context, pending.nonce)
                choices = _initial_step("calendars", self._http.calendar_choices,
                                        grant.account, grant.access_token, budget=context.budget)
                if self._mono()>=grant.expires_monotonic or self._now()>=grant.expires_at: _fail("credential_expired")
                self._expected_sub=grant.account.provider_account_key
                self._current_grant=grant
                return _Result(grant,choices)
            finally:
                pending.session.close()
        return self._run(run)

    def refresh(self,stored):
        def run():
            if (type(stored) is not _Grant or stored is not self._current_grant or stored._seal is not self._seal or stored.client_id!=self._profile.client_id
                    or stored.account.account_id!=self._account_id or stored.account.household_id!=self._household_id
                    or set(stored.scopes)!=set(SCOPES)): _fail("invalid_stored_grant")
            context=SimpleNamespace(kind=SetupOperation.REFRESH,stored=stored,raw=None,
                                    refresh_token=stored.refresh_token,approved_scopes=stored.scopes)
            self._operation(context)
            session=self._session(context)
            try:
                self._session_locked(session)
                session.refresh_token(TOKEN,refresh_token=stored.refresh_token.reveal().decode(),client_id=self._profile.client_id,
                                      client_secret=self._secret.reveal().decode(),timeout=10,verify=True,proxies={})
                grant=self._grant(context,stored.nonce,stored=stored)
                if self._mono()>=grant.expires_monotonic or self._now()>=grant.expires_at: _fail("credential_expired")
                self._current_grant=grant
                return grant
            finally:
                session.close()
        return self._run(run)

    def refresh_known_account(self,*,provider_subject,approved_scopes,refresh_token):
        """Private Core-loader seam; argument types are NOT authenticated provenance.

        Only the actual OS operator callsite may pass freshly authenticated record
        facts after reserving its refresh operation. No record/Grant is hydrated.
        """
        def run():
            expected=tuple(sorted(s.value for s in self._profile.scopes))
            if (self._configured_expected_sub is None or not self._subject(provider_subject)
                    or provider_subject!=self._configured_expected_sub or type(approved_scopes) is not tuple
                    or any(type(scope) is not str for scope in approved_scopes)
                    or approved_scopes!=expected or type(refresh_token) is not SecretValue):
                _fail("invalid_stored_grant")
            refresh_bytes=refresh_token.reveal()
            if (type(refresh_bytes) is not bytes or not 1<=len(refresh_bytes)<=8192
                    or any(c<33 or c>126 for c in refresh_bytes)):
                _fail("invalid_stored_grant")
            context=SimpleNamespace(kind=SetupOperation.REFRESH,raw=None,refresh_token=refresh_token,
                                    approved_scopes=tuple(GoogleReadScope(scope) for scope in approved_scopes))
            self._operation(context)
            session=self._session(context)
            try:
                self._session_locked(session)
                _initial_step("refresh_exchange",session.refresh_token,TOKEN,refresh_token=refresh_bytes.decode("ascii"),client_id=self._profile.client_id,
                                      client_secret=self._secret.reveal().decode(),timeout=10,verify=True,proxies={})
                raw=context.raw
                if raw is None: _fail("incomplete_grant")
                bounded=min(raw.expires_in,7200)
                lifetime=bounded-min(60,max(1,bounded//10))
                if lifetime<=0: _fail("credential_expired")
                context.lease=context.started_mono+lifetime
                if raw.id_token is not None:
                    claims=_initial_step("refresh_identity",self._verify,raw.id_token,None,context.budget,initial=False,expected_sub=provider_subject)
                    self._access_binding(claims,raw.access_token)
                expires=context.started_utc+timedelta(seconds=lifetime)
                if self._mono()>=context.lease or self._now()>=expires: _fail("credential_expired")
                account=GoogleAccountMetadata(self._account_id,self._household_id,provider_subject,self._version)
                return _KnownAccountRefresh(account,self._profile.client_id,raw.access_token,
                    raw.refresh_token if raw.refresh_token is not None else refresh_token,
                    approved_scopes,raw.expires_in,context.started_utc,expires,context.lease)
            finally:
                session.close()
        return self._run(run)
