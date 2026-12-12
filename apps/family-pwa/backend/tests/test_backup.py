import asyncio
from datetime import timedelta
import json
import os
import sqlite3
import sys
from uuid import uuid4

import pytest

from family_pwa.backup import main as backup_main
from family_pwa.database import Database
from family_pwa.publication import resolve_active_publication
from family_pwa.restore import _crash_drill_hook, main as restore_main
from home_mcp_server.security import DeliveryRecipientDirectory, EmailDeliveryState
from home_mcp_server.security.delivery_store import SqliteEmailDeliveryStore
from home_mcp_server.security.email_codes import SyntheticEmailCodeDelivery
from home_mcp_server.security.email_worker import CanonicalEmailDeliveryWorker
from tests.security.helpers import NOW
from tests.security.test_durable_security import KEY, make_config, make_store
from tests.security.test_email_outbox import DELIVERY_KEY


INGRESS_SUBJECT_HASH = b"synthetic-ingress-subject-hash!!"


def _empty_security_databases(security_path, delivery_path):
    config = make_config()
    make_store(security_path, config)
    SqliteEmailDeliveryStore(delivery_path, DELIVERY_KEY)
    return config


def _restorable_security_state(security_path, delivery_path):
    config = make_config()
    member = config.members[0]
    canonical = make_store(security_path, config)
    delivery = SqliteEmailDeliveryStore(delivery_path, DELIVERY_KEY)
    worker_delivery = SqliteEmailDeliveryStore(
        delivery_path,
        DELIVERY_KEY,
        recipients=DeliveryRecipientDirectory((member.login,), DELIVERY_KEY),
    )
    provider = SyntheticEmailCodeDelivery(frozenset({member.login}))

    def deliver(challenge_id, recipient, expires_at, now):
        delivery.enqueue(challenge_id, recipient, expires_at=expires_at, now=now)
        worker = CanonicalEmailDeliveryWorker(
            worker_delivery,
            provider,
            concurrency=1,
            poll_seconds=1,
            stale_after=timedelta(minutes=2),
            clock=lambda: now,
        )
        assert asyncio.run(worker.process_once()) == (EmailDeliveryState.SUCCEEDED,)

    session_challenge, session_expiry, session_code, recipient = (
        canonical.begin_email_challenge(
            member.login,
            "backup-restore-fixture",
            now=NOW,
            code_factory=delivery.code_for,
            ingress_principal_id=member.principal_id,
            ingress_subject_hash=INGRESS_SUBJECT_HASH,
        )
    )
    deliver(session_challenge, recipient, session_expiry, NOW)
    outcome = delivery.unacknowledged_outcomes()[0]
    canonical.record_email_delivery_outcome(
        outcome.delivery_id,
        outcome.challenge_id,
        outcome.state,
        now=NOW,
    )
    delivery.acknowledge_outcome(outcome, now=NOW)
    token, _ = canonical.complete_email_challenge(
        session_challenge,
        session_code,
        delivery_state=EmailDeliveryState.SUCCEEDED,
        ingress_subject_hash=INGRESS_SUBJECT_HASH,
        now=NOW + timedelta(seconds=1),
    )

    unconsumed_now = NOW + timedelta(minutes=2)
    unconsumed_id, unconsumed_expiry, unconsumed_code, recipient = (
        canonical.begin_email_challenge(
            member.login,
            "backup-restore-fixture",
            now=unconsumed_now,
            code_factory=delivery.code_for,
            ingress_principal_id=member.principal_id,
            ingress_subject_hash=INGRESS_SUBJECT_HASH,
        )
    )
    deliver(unconsumed_id, recipient, unconsumed_expiry, unconsumed_now)

    claimed_id, executing_id, pending_id = uuid4(), uuid4(), uuid4()
    for offset, challenge_id in enumerate(
        (claimed_id, executing_id, pending_id),
        start=1,
    ):
        delivery.enqueue(
            challenge_id,
            member.login,
            expires_at=unconsumed_now + timedelta(minutes=10),
            now=unconsumed_now + timedelta(seconds=offset),
        )
    claimed = worker_delivery.claim(now=unconsumed_now + timedelta(seconds=10))
    assert claimed.challenge_id == claimed_id
    executing = worker_delivery.claim(now=unconsumed_now + timedelta(seconds=11))
    assert executing.challenge_id == executing_id
    worker_delivery.mark_executing(
        executing,
        now=unconsumed_now + timedelta(seconds=11),
    )
    return {
        "config": config,
        "member": member,
        "token": token,
        "unconsumed_id": unconsumed_id,
        "unconsumed_code": unconsumed_code,
        "cancelled_ids": (claimed_id, executing_id, pending_id),
    }


def _backup_environment(monkeypatch, pwa, security, delivery, backup_directory, key):
    monkeypatch.setenv("HOME_PWA_DATABASE", str(pwa))
    monkeypatch.setenv("HOME_MCP_SECURITY_DATABASE", str(security))
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_DATABASE", str(delivery))
    monkeypatch.setenv("HOME_PWA_BACKUP_DIR", str(backup_directory))
    monkeypatch.setenv("HOME_PWA_BACKUP_HMAC_KEY_FILE", str(key))
    monkeypatch.setenv("HOME_PWA_BACKUP_RETENTION", "2")


def _publication_files(tmp_path):
    context_key = tmp_path / "context.key"
    delivery_key = tmp_path / "delivery.key"
    marker = tmp_path / "activation" / "current.json"
    marker.parent.mkdir(exist_ok=True)
    context_key.write_bytes(KEY)
    delivery_key.write_bytes(DELIVERY_KEY)
    return context_key, delivery_key, marker


def _restore_arguments(
    recovery_set,
    destinations,
    reason,
    backup_key,
    context_key,
    delivery_key,
    marker,
):
    return [
        "restore",
        str(recovery_set),
        *(str(path) for path in destinations),
        "--reason",
        reason,
        "--hmac-key-file",
        str(backup_key),
        "--context-key-file",
        str(context_key),
        "--delivery-key-file",
        str(delivery_key),
        "--activation-marker",
        str(marker),
    ]


def test_signed_recovery_set_is_sanitized_before_publication(tmp_path, monkeypatch):
    pwa_source = tmp_path / "source-pwa.sqlite3"
    security_source = tmp_path / "source-security.sqlite3"
    delivery_source = tmp_path / "source-delivery.sqlite3"
    Database(pwa_source).create_conversation("family@example.test", "Synthetic backup check")
    state = _restorable_security_state(security_source, delivery_source)
    backup_directory = tmp_path / "backups"
    key = tmp_path / "backup-signing.key"
    key.write_bytes(b"synthetic-backup-signing-key-at-least-32-bytes")
    _backup_environment(
        monkeypatch,
        pwa_source,
        security_source,
        delivery_source,
        backup_directory,
        key,
    )

    backup_main()
    recovery_set = next(backup_directory.glob("recovery-*"))
    manifest = json.loads((recovery_set / "manifest.json").read_text(encoding="utf-8"))
    assert set(manifest["files"]) == {
        "family_pwa",
        "canonical_security",
        "email_delivery",
    }
    assert len((recovery_set / "manifest.hmac").read_text(encoding="ascii").strip()) == 64
    if os.name != "nt":
        assert recovery_set.stat().st_mode & 0o077 == 0
        for item in recovery_set.iterdir():
            assert item.stat().st_mode & 0o077 == 0

    restored = tmp_path / "restored"
    restored.mkdir()
    pwa_restored = restored / "family-pwa.sqlite3"
    security_restored = restored / "security.sqlite3"
    delivery_restored = restored / "delivery.sqlite3"
    context_key, delivery_key, marker = _publication_files(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        _restore_arguments(
            recovery_set,
            (pwa_restored, security_restored, delivery_restored),
            "synthetic recovery drill",
            key,
            context_key,
            delivery_key,
            marker,
        ),
    )
    restore_main()

    active = resolve_active_publication(
        "app",
        marker,
        {
            "family_pwa": pwa_restored,
            "canonical_security": security_restored,
            "email_delivery": delivery_restored,
        },
        context_key=KEY,
        delivery_key=DELIVERY_KEY,
    )
    with sqlite3.connect(active.paths["family_pwa"]) as database:
        assert database.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert database.execute("SELECT COUNT(*) FROM conversations").fetchone()[0] == 1
    restored_canonical = make_store(active.paths["canonical_security"], state["config"])
    with pytest.raises(PermissionError):
        restored_canonical.context_for_session_token(
            state["token"],
            ingress_subject_hash=INGRESS_SUBJECT_HASH,
            now=NOW + timedelta(minutes=4),
        )
    with pytest.raises(PermissionError):
        restored_canonical.complete_email_challenge(
            state["unconsumed_id"],
            state["unconsumed_code"],
            delivery_state=EmailDeliveryState.SUCCEEDED,
            ingress_subject_hash=INGRESS_SUBJECT_HASH,
            now=NOW + timedelta(minutes=4),
        )
    with sqlite3.connect(active.paths["canonical_security"]) as database:
        marker, reason = database.execute(
            "SELECT marker,reason FROM restore_sanitizations"
        ).fetchone()
        invalidated = database.execute(
            "SELECT invalidated_at FROM login_challenges WHERE id=?",
            (str(state["unconsumed_id"]),),
        ).fetchone()[0]
        assert invalidated is not None
        assert reason == "synthetic recovery drill"
        assert database.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type='security.restore_sanitized'"
        ).fetchone()[0] == 1
    with sqlite3.connect(active.paths["email_delivery"]) as database:
        states = dict(database.execute("SELECT challenge_id,state FROM email_deliveries"))
        delivery_marker = database.execute(
            "SELECT marker,reason FROM delivery_restore_sanitizations"
        ).fetchone()
    assert delivery_marker == (marker, "synthetic recovery drill")
    for challenge_id in state["cancelled_ids"]:
        assert states[str(challenge_id)] == EmailDeliveryState.CANCELLED.value
    assert states[str(state["unconsumed_id"])] == EmailDeliveryState.SUCCEEDED.value


def test_restore_rejects_tampered_manifest_without_publication(tmp_path, monkeypatch):
    pwa_source = tmp_path / "source-pwa.sqlite3"
    security_source = tmp_path / "source-security.sqlite3"
    delivery_source = tmp_path / "source-delivery.sqlite3"
    Database(pwa_source)
    _empty_security_databases(security_source, delivery_source)
    backup_directory = tmp_path / "backups"
    key = tmp_path / "backup-signing.key"
    key.write_bytes(b"synthetic-backup-signing-key-at-least-32-bytes")
    _backup_environment(
        monkeypatch,
        pwa_source,
        security_source,
        delivery_source,
        backup_directory,
        key,
    )
    backup_main()
    recovery_set = next(backup_directory.glob("recovery-*"))
    manifest = recovery_set / "manifest.json"
    manifest.write_text(manifest.read_text(encoding="utf-8") + " ", encoding="utf-8")
    destinations = [tmp_path / name for name in ("pwa.sqlite3", "security.sqlite3", "delivery.sqlite3")]
    context_key, delivery_key, marker = _publication_files(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        _restore_arguments(
            recovery_set,
            destinations,
            "tamper rejection drill",
            key,
            context_key,
            delivery_key,
            marker,
        ),
    )
    with pytest.raises(SystemExit, match="authentication failed"):
        restore_main()
    assert not any(path.exists() for path in destinations)


def test_restore_sanitation_failure_publishes_nothing(tmp_path, monkeypatch):
    pwa_source = tmp_path / "source-pwa.sqlite3"
    security_source = tmp_path / "source-security.sqlite3"
    delivery_source = tmp_path / "source-delivery.sqlite3"
    Database(pwa_source)
    _empty_security_databases(security_source, delivery_source)
    backup_directory = tmp_path / "backups"
    key = tmp_path / "backup-signing.key"
    key.write_bytes(b"synthetic-backup-signing-key-at-least-32-bytes")
    _backup_environment(
        monkeypatch,
        pwa_source,
        security_source,
        delivery_source,
        backup_directory,
        key,
    )
    backup_main()
    recovery_set = next(backup_directory.glob("recovery-*"))
    destinations = [tmp_path / name for name in ("pwa.sqlite3", "security.sqlite3", "delivery.sqlite3")]
    context_key, delivery_key, marker = _publication_files(tmp_path)
    monkeypatch.setattr(
        "family_pwa.restore.sanitize_restored_security_state",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("synthetic sanitation failure")),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        _restore_arguments(
            recovery_set,
            destinations,
            "rollback drill",
            key,
            context_key,
            delivery_key,
            marker,
        ),
    )
    with pytest.raises(RuntimeError, match="sanitation failure"):
        restore_main()
    assert not any(path.exists() for path in destinations)


def test_backup_key_must_be_outside_backup_storage(tmp_path, monkeypatch):
    pwa_source = tmp_path / "source-pwa.sqlite3"
    security_source = tmp_path / "source-security.sqlite3"
    delivery_source = tmp_path / "source-delivery.sqlite3"
    Database(pwa_source)
    _empty_security_databases(security_source, delivery_source)
    backup_directory = tmp_path / "backups"
    backup_directory.mkdir()
    key = backup_directory / "forbidden.key"
    key.write_bytes(b"synthetic-backup-signing-key-at-least-32-bytes")
    _backup_environment(
        monkeypatch,
        pwa_source,
        security_source,
        delivery_source,
        backup_directory,
        key,
    )
    with pytest.raises(SystemExit, match="outside backup storage"):
        backup_main()


def test_crash_injection_requires_explicit_test_drill(monkeypatch):
    monkeypatch.setenv("HOME_PWA_TEST_CRASH_BOUNDARY", "after_activation_rename")
    monkeypatch.setenv("HOME_PWA_ENV", "production")
    monkeypatch.delenv("HOME_PWA_CRASH_DRILL_ENABLED", raising=False)
    with pytest.raises(SystemExit, match="restricted"):
        _crash_drill_hook()

    monkeypatch.setenv("HOME_PWA_ENV", "test")
    monkeypatch.setenv("HOME_PWA_CRASH_DRILL_ENABLED", "1")
    exits = []
    monkeypatch.setattr(
        "family_pwa.restore.os._exit",
        lambda code: exits.append(code),
    )
    hook = _crash_drill_hook()
    hook("after_activation_temp")
    assert exits == []
    hook("after_activation_rename")
    assert exits == [97]
