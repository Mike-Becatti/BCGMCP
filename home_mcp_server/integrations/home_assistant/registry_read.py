"""Closed per-binding WS read. Optional dependency stays lazy; no registration."""
from __future__ import annotations

from datetime import datetime, timezone
import importlib.metadata
import inspect
import json
import logging
import re
import socket
import ssl
import sys
import time
from typing import Callable, Protocol
from urllib.parse import urlsplit
from uuid import UUID

from ...security.contracts import SecretValue
from .client import Settings
from .models import BindingState, EntityBinding, EntityIdentity, HAError, entity_id
from .registry_models import EntityRegistryObservation, finite_number


class BeforeRead(Protocol):
    # Trusted Core factory closes over canonical SOURCE + ENTITY authority. Never
    # a wire callable/boolean, and never a second policy matcher in this package.
    def __call__(self, binding: EntityBinding, *, stage: str) -> None: ...


def _gate(callback, binding, stage):
    if not callable(callback) or inspect.iscoroutinefunction(callback):
        raise HAError("ha.invalid_registry_gate")
    result = callback(binding, stage=stage)
    if inspect.isawaitable(result):
        if inspect.iscoroutine(result):
            result.close()
        raise HAError("ha.invalid_registry_gate")
    if result is not None:
        raise HAError("ha.invalid_registry_gate")


def _io(operation):
    failed = False
    try:
        value = operation()
    except Exception:
        failed = True
    if failed:
        raise HAError("ha.registry_unavailable")
    return value


def _load_connect():
    failed = False
    try:
        if importlib.metadata.version("websockets") != "17.4":
            raise ValueError
        from websockets.sync.client import connect
    except (ImportError, importlib.metadata.PackageNotFoundError, ValueError):
        failed = True
    if failed:
        raise HAError("ha.registry_dependency_unavailable")
    return connect


def _json_text(value):
    def number(text, convert):
        result = convert(text)
        if not finite_number(result):
            raise ValueError
        return result
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError
            result[key] = item
        return result
    def constant(_):
        raise ValueError
    if type(value) is not str or len(value.encode("utf-8")) > 65536:
        raise ValueError
    result = json.loads(value, object_pairs_hook=pairs, parse_constant=constant,
                        parse_float=lambda text: number(text, float), parse_int=lambda text: number(text, int))
    if type(result) is not dict:
        raise ValueError
    return result


class _Session:
    def __init__(self, manager, connection):
        self.manager, self.connection = manager, connection

    def recv(self, *, timeout):
        return self.connection.recv(timeout=timeout)

    def send(self, value):
        return self.connection.send(value)

    def close(self):
        self.manager.__exit__(None, None, None)


def _open_session(settings, remaining, connect):
    parsed = urlsplit(settings.base_url)
    # Internal preconnected socket is mandatory: 17.4 process_redirect refuses
    # redirects with this socket. No caller sock/host/headers or retry iterator.
    sock = socket.create_connection((parsed.hostname, parsed.port or 443), timeout=remaining())
    try:
        logger = logging.Logger("ha.registry.private")
        logger.disabled, logger.propagate = True, False
        manager = connect("wss://" + parsed.netloc + "/api/websocket", sock=sock,
            ssl=ssl.create_default_context(), legacy=False, proxy=None, compression=None,
            ping_interval=None, open_timeout=remaining(), close_timeout=min(1, remaining()),
            max_size=65536, max_queue=1, additional_headers=None, origin=None,
            user_agent_header=None, logger=logger)
        connection = manager.__enter__()
        return _Session(manager, connection)
    except BaseException:
        try:
            sock.close()
        except Exception:
            pass
        raise


class FixedEntityRegistryReader:
    def __init__(self, settings: Settings, approved_binding: EntityBinding,
                 source_connection_id: UUID, fixed_secret_supplier: Callable[[], SecretValue],
                 before_read: BeforeRead, *, enabled: bool = False, session_factory=None,
                 monotonic=time.monotonic, utcnow=lambda: datetime.now(timezone.utc)):
        self.settings, self.binding, self.source = settings, approved_binding, source_connection_id
        self.supplier, self.before_read, self.enabled = fixed_secret_supplier, before_read, enabled
        self._factory, self._monotonic, self._utcnow = session_factory, monotonic, utcnow

    def read_current(self) -> EntityRegistryObservation:
        if self.enabled is not True or not isinstance(self.settings, Settings) or self.settings.enabled is not True:
            raise HAError("ha.registry_disabled")
        if sys.version_info[:2] < (3, 11):
            raise HAError("ha.registry_runtime_unsupported")
        binding = self.binding
        if (not isinstance(binding, EntityBinding) or binding.status is not BindingState.APPROVED
                or not isinstance(self.source, UUID) or "entity.read_state" not in binding.operations
                or not isinstance(binding.identity, EntityIdentity)
                or binding.identity.platform == "group" or binding.identity.entity_id.startswith("group.")):
            raise HAError("ha.registry_scope_denied")
        entity_id(binding.identity.entity_id)
        if not callable(self.supplier):
            raise HAError("ha.invalid_registry_credential")
        _gate(self.before_read, binding, "open")
        connect = _load_connect() if self._factory is None else None
        # Supplier must capture a fixed already-resolved value. Never a live
        # SecretStore/network lookup here; that ordering belongs to future Core.
        secret = self.supplier()
        if type(secret) is not SecretValue:
            raise HAError("ha.invalid_registry_credential")
        raw = secret.reveal()
        token = _io(lambda: raw.decode("ascii"))
        if len(raw) > 8192 or re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token) is None:
            raise HAError("ha.invalid_registry_credential")
        started = self._monotonic()
        if not finite_number(started):
            raise HAError("ha.registry_clock_invalid")
        deadline = started + self.settings.timeout_seconds
        def remaining():
            current = self._monotonic()
            if not finite_number(current) or current < started or current >= deadline:
                raise HAError("ha.registry_deadline")
            return deadline - current
        factory = self._factory or _open_session
        session = _io(lambda: factory(self.settings, remaining, connect))
        try:
            hello = _io(lambda: _json_text(session.recv(timeout=remaining())))
            self._hello(hello, "auth_required")
            _gate(self.before_read, binding, "auth")
            _io(lambda: remaining())
            _io(lambda: session.send(json.dumps({"type": "auth", "access_token": token}, separators=(",", ":"))))
            hello = _io(lambda: _json_text(session.recv(timeout=remaining())))
            self._hello(hello, "auth_ok")
            _gate(self.before_read, binding, "command")
            _io(lambda: remaining())
            _io(lambda: session.send(json.dumps({"id": 1, "type": "config/entity_registry/get",
                "entity_id": binding.identity.entity_id}, separators=(",", ":"))))
            text = _io(lambda: session.recv(timeout=remaining()))
            observed_monotonic, observed_at = self._monotonic(), self._utcnow()
            result = _io(lambda: self._result(_json_text(text), binding))
            observation = EntityRegistryObservation(binding, self.source, binding.identity,
                result["modified_at"], observed_at, observed_monotonic, "2026.12.2")
        finally:
            # Clean intentional close preserves validated facts for <=2s. Cleanup
            # failure denies a result, but can never mask an active auth/audit error.
            active = sys.exc_info()[0] is not None
            cleaned = True
            try:
                session.close()
            except Exception:
                cleaned = False
            if not cleaned and not active:
                raise HAError("ha.registry_cleanup_failed")
        return observation.require_fresh(binding, self.source, now_monotonic=self._monotonic())

    @staticmethod
    def _hello(value, expected):
        if set(value) != {"type", "ha_version"} or value["type"] != expected or value["ha_version"] != "2026.12.2":
            raise HAError("ha.registry_protocol_denied")

    @staticmethod
    def _result(value, binding):
        if (set(value) != {"id", "type", "success", "result"} or type(value["id"]) is not int
                or value["id"] != 1 or value["type"] != "result" or value["success"] is not True
                or type(value["result"]) is not dict):
            raise ValueError
        result, identity = value["result"], binding.identity
        expected = {"id": identity.registry_id, "entity_id": identity.entity_id,
                    "platform": identity.platform, "unique_id": identity.unique_id, "device_id": identity.device_id}
        for key, expected_value in expected.items():
            if key not in result or type(result[key]) is not type(expected_value) or result[key] != expected_value:
                raise ValueError
            if expected_value is not None and (type(result[key]) is not str or not result[key].strip() or len(result[key]) > 512):
                raise ValueError
        if ("disabled_by" not in result or result["disabled_by"] is not None
                or "hidden_by" not in result or result["hidden_by"] is not None
                or "modified_at" not in result or not finite_number(result["modified_at"])):
            raise ValueError
        return {"modified_at": result["modified_at"]}
