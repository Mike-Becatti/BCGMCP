"""Bounded fixed-route HTTPS reads. No environment loading or write transport."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import ipaddress
import json
from typing import Callable, Protocol
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from ...security.contracts import SecretValue
from .models import EntityState, HAError, ServiceFact, entity_id


@dataclass(frozen=True, slots=True)
class Settings:
    base_url: str | None = None
    enabled: bool = False
    timeout_seconds: float = 5
    max_response_bytes: int = 1_048_576

    def __post_init__(self):
        if type(self.enabled) is not bool or not 0 < self.timeout_seconds <= 30 or not 128 <= self.max_response_bytes <= 4_194_304:
            raise HAError("ha.invalid_settings")
        if self.base_url is None:
            if self.enabled:
                raise HAError("ha.unconfigured")
            return
        try:
            parsed = urlsplit(self.base_url)
            address = ipaddress.ip_address(parsed.hostname or "")
            if (parsed.scheme != "https" or parsed.username is not None or parsed.password is not None
                    or parsed.query or parsed.fragment or parsed.path or parsed.port == 0
                    or not address.is_private or address.is_loopback or address.is_link_local
                    or address.is_multicast or address.is_unspecified or address.is_reserved):
                raise ValueError
        except ValueError:
            raise HAError("ha.invalid_fixed_url") from None


class ReadTransport(Protocol):
    def get(self, path: str) -> object: ...


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HAError("ha.redirect_rejected")


class HttpsReadTransport:
    def __init__(self, settings: Settings, token: Callable[[], SecretValue]):
        self._settings, self._token = settings, token

    def get(self, path: str) -> object:
        settings = self._settings
        if not settings.enabled or settings.base_url is None:
            raise HAError("ha.disabled")
        if path not in {"/api/states", "/api/services"}:
            prefix = "/api/states/"
            if not path.startswith(prefix):
                raise HAError("ha.route_denied")
            entity_id(path[len(prefix):])
        try:
            # No ambient proxy, redirect, retries, request body, or debug logging.
            secret = self._token().reveal().decode("ascii")
            if not secret or any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in secret):
                raise ValueError
            request = Request(settings.base_url + path, method="GET",
                              headers={"Authorization": "Bearer " + secret, "Accept": "application/json"})
            with build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=settings.timeout_seconds) as response:
                if response.status != 200:
                    raise ValueError
                body = response.read(settings.max_response_bytes + 1)
                if len(body) > settings.max_response_bytes:
                    raise ValueError
                return json.loads(body)
        except Exception:
            raise HAError("ha.read_failed") from None


class ReadClient:
    def __init__(self, transport: ReadTransport):
        self._transport = transport

    @staticmethod
    def _state(payload: object, expected: str | None = None) -> EntityState:
        try:
            if not isinstance(payload, dict) or (expected is not None and payload["entity_id"] != expected):
                raise ValueError
            return EntityState(payload["entity_id"], payload["state"], datetime.fromisoformat(payload["last_updated"].replace("Z", "+00:00")))
        except (KeyError, TypeError, AttributeError, ValueError):
            raise HAError("ha.invalid_state_response") from None

    def state(self, identifier: str) -> EntityState:
        return self._state(self._transport.get("/api/states/" + entity_id(identifier)), identifier)

    def discovery_states(self) -> tuple[EntityState, ...]:
        payload = self._transport.get("/api/states")
        if not isinstance(payload, list) or len(payload) > 10000:
            raise HAError("ha.invalid_inventory")
        result = tuple(self._state(item) for item in payload)
        if len({s.entity_id for s in result}) != len(result):
            raise HAError("ha.invalid_inventory")
        return result

    def discovery_services(self) -> tuple[ServiceFact, ...]:
        payload = self._transport.get("/api/services")
        try:
            if not isinstance(payload, list) or len(payload) > 1000:
                raise ValueError
            facts = []
            for group in payload:
                if not isinstance(group["services"], dict) or len(group["services"]) > 1000:
                    raise ValueError
                for service in group["services"]:
                    entity_id(group["domain"] + "." + service)
                    facts.append(ServiceFact(group["domain"], service))
                    if len(facts) > 10000:
                        raise ValueError
            return tuple(facts)
        except (KeyError, TypeError, ValueError):
            raise HAError("ha.invalid_service_response") from None
