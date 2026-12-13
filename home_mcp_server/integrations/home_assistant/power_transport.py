"""Internal single-entity power POSTs; unregistered and disabled by default.

An instance is transport capability, never proof of canonical lease authority.
Only a future reviewed broker may construct/use one after binding revalidation.
"""
from __future__ import annotations

import json
import re
import ssl
from typing import Callable
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from ...security.contracts import SecretValue
from .client import Settings, _NoRedirect
from .models import BindingState, EntityBinding, HAError, entity_id


_ROUTES = {
    ("light", "on"): "/api/services/light/turn_on",
    ("light", "off"): "/api/services/light/turn_off",
    ("switch", "on"): "/api/services/switch/turn_on",
    ("switch", "off"): "/api/services/switch/turn_off",
}


class HttpsPowerTransport:
    """Implements OneEffectTransport without arbitrary URL/service/body inputs.

    The token supplier must capture a fixed, already-resolved SecretValue for one
    call. Slow secret and current-binding resolution must finish before the
    broker's canonical final lease gate. This callback is not lease authority.
    """

    def __init__(self, settings: Settings, binding: EntityBinding,
                 token: Callable[[], SecretValue], *, controls_enabled: bool = False):
        if not isinstance(settings, Settings) or not isinstance(binding, EntityBinding) or not callable(token):
            raise HAError("ha.invalid_power_transport")
        self._settings, self._binding, self._token = settings, binding, token
        self._controls_enabled = controls_enabled

    def set_power(self, domain: str, identifier: str, desired: str) -> None:
        settings, binding = self._settings, self._binding
        if settings.enabled is not True or self._controls_enabled is not True or settings.base_url is None:
            raise HAError("ha.controls_disabled")
        # Validate scalar values before using them as keys; no lists, comma lists,
        # area/device targets, domain-wide 'all', wildcard, or caller body survives.
        if any(type(value) is not str for value in (domain, identifier, desired)):
            raise HAError("ha.power_target_denied")
        route = _ROUTES.get((domain, desired))
        if (route is None or binding.status is not BindingState.APPROVED
                or binding.identity.platform == "group"
                or identifier != binding.identity.entity_id
                or identifier.split(".")[0] != domain
                or f"{domain}.turn_{desired}" not in binding.operations):
            raise HAError("ha.power_target_denied")
        entity_id(identifier)
        payload = json.dumps({"entity_id": identifier}, separators=(",", ":")).encode("ascii")
        # Retrieve only the already-resolved fixed value, never a live secret-store
        # or network resolver after the final gate. No auth/audit callback is added.
        value = self._token()
        if type(value) is not SecretValue:
            raise HAError("ha.invalid_power_credential")
        try:
            raw = value.reveal()
            secret = raw.decode("ascii") if len(raw) <= 8192 else None
        except (UnicodeError, ValueError):
            secret = None
        if not secret or re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", secret) is None:
            raise HAError("ha.invalid_power_credential")
        # Certificate verification and hostname checking stay enabled. Fixed IP
        # URL policy comes from Settings; no DNS/proxy/redirect fallback exists.
        limit = min(settings.max_response_bytes, 65536)
        failed = False
        try:
            context = ssl.create_default_context()
            request = Request(settings.base_url + route, data=payload, method="POST", headers={
                "Authorization": "Bearer " + secret,
                "Content-Type": "application/json", "Accept": "application/json",
            })
            with build_opener(ProxyHandler({}), _NoRedirect(), HTTPSHandler(context=context)).open(
                    request, timeout=settings.timeout_seconds) as response:
                if response.status != 200:
                    raise ValueError
                body = response.read(limit + 1)
                if len(body) > limit:
                    raise ValueError
                changed = json.loads(body)
                # HA's response lists changed state records. Empty is valid for a
                # no-op. Never return raw records/attributes; unexpected fan-out is
                # an uncertain outcome after dispatch, not permission to retry.
                if (not isinstance(changed, list) or len(changed) > 1
                        or any(not isinstance(item, dict) or item.get("entity_id") != identifier for item in changed)):
                    raise ValueError
        except Exception:
            failed = True
        # Raise after leaving the handler so the safe error has no retained raw
        # provider exception in either __context__ or __cause__.
        if failed:
            raise HAError("ha.power_outcome_unknown")
        return None  # Accepted only; Provider still requires its state readback.
