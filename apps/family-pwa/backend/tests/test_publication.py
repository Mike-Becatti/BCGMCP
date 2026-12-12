from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3

import pytest

import family_pwa.publication as publication_module
from family_pwa.publication import (
    apply_active_publication,
    publish_or_resume_generation,
    resolve_active_publication,
)


CONTEXT_KEY = b"publication-context-key-000000000000000000000"
DELIVERY_KEY = b"publication-delivery-key-0000000000000000000"
OLD_GENERATION = "1" * 32
NEW_GENERATION = "2" * 32
BOUNDARIES = (
    "after_generation_directory_family_pwa",
    "after_origin_family_pwa",
    "after_active_family_pwa",
    "after_generation_directory_canonical_security",
    "after_origin_canonical_security",
    "after_active_canonical_security",
    "after_generation_directory_email_delivery",
    "after_origin_email_delivery",
    "after_active_email_delivery",
    "after_activation_generations_directory",
    "after_generation_marker",
    "after_activation_temp",
    "after_activation_rename",
    "after_activation",
)


class SimulatedPowerLoss(BaseException):
    pass


def _database(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as database:
        database.execute("CREATE TABLE generation_fixture(value TEXT NOT NULL)")
        database.execute("INSERT INTO generation_fixture(value) VALUES(?)", (value,))


def _sources(root: Path, value: str) -> dict[str, Path]:
    result = {
        "family_pwa": root / "family-pwa.sqlite3",
        "canonical_security": root / "security.sqlite3",
        "email_delivery": root / "delivery.sqlite3",
    }
    for path in result.values():
        _database(path, value)
    return result


def _base_paths(root: Path) -> dict[str, Path]:
    result = {
        "family_pwa": root / "pwa-volume" / "family-pwa.sqlite3",
        "canonical_security": root / "security-volume" / "security.sqlite3",
        "email_delivery": root / "delivery-volume" / "delivery.sqlite3",
    }
    for path in result.values():
        path.parent.mkdir(parents=True, exist_ok=True)
    return result


def _publish(
    sources,
    bases,
    marker,
    generation,
    value,
    hook=None,
):
    return publish_or_resume_generation(
        staged_sources=sources,
        base_paths=bases,
        marker_path=marker,
        context_key=CONTEXT_KEY,
        delivery_key=DELIVERY_KEY,
        recovery_manifest_sha256=value * 64,
        recovery_manifest_hmac_sha256=value.upper() * 64,
        reason=f"{value} generation restore",
        generation=generation,
        boundary_hook=hook,
    )


def _value(path: Path) -> str:
    with sqlite3.connect(path) as database:
        return database.execute("SELECT value FROM generation_fixture").fetchone()[0]


def _configure_role(monkeypatch, role, bases, marker, tmp_path):
    context_key = tmp_path / f"{role}-context.key"
    delivery_key = tmp_path / f"{role}-delivery.key"
    context_key.write_bytes(CONTEXT_KEY)
    delivery_key.write_bytes(DELIVERY_KEY)
    monkeypatch.setenv("HOME_PWA_ACTIVATION_MARKER", str(marker))
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", str(delivery_key))
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_DELIVERY_DATABASE", str(bases["email_delivery"])
    )
    if role in {"app", "delivery-reconciler", "backup"}:
        monkeypatch.setenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", str(context_key))
        monkeypatch.setenv(
            "HOME_MCP_SECURITY_DATABASE", str(bases["canonical_security"])
        )
    else:
        monkeypatch.delenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", raising=False)
        monkeypatch.delenv("HOME_MCP_SECURITY_DATABASE", raising=False)
    if role == "app":
        monkeypatch.delenv("HOME_PWA_DATABASE", raising=False)
        monkeypatch.setenv("HOME_PWA_DATA_DIR", str(bases["family_pwa"].parent))
    elif role == "backup":
        monkeypatch.setenv("HOME_PWA_DATABASE", str(bases["family_pwa"]))


@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_crash_at_every_publication_boundary_selects_only_old_or_new(
    tmp_path,
    boundary,
):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    marker.parent.mkdir()
    old_sources = _sources(tmp_path / "old-source", "a")
    new_sources = _sources(tmp_path / "new-source", "b")
    _publish(old_sources, bases, marker, OLD_GENERATION, "a")

    def crash(point):
        if point == boundary:
            raise SimulatedPowerLoss(point)

    with pytest.raises(SimulatedPowerLoss):
        _publish(new_sources, bases, marker, NEW_GENERATION, "b", crash)

    expected_generation = (
        NEW_GENERATION
        if boundary in {"after_activation_rename", "after_activation"}
        else OLD_GENERATION
    )
    expected_value = "b" if expected_generation == NEW_GENERATION else "a"
    app = resolve_active_publication(
        "app",
        marker,
        bases,
        context_key=CONTEXT_KEY,
        delivery_key=DELIVERY_KEY,
    )
    assert app.generation == expected_generation
    assert {_value(path) for path in app.paths.values()} == {expected_value}

    worker = resolve_active_publication(
        "email-worker",
        marker,
        {"email_delivery": bases["email_delivery"]},
        delivery_key=DELIVERY_KEY,
    )
    assert worker.generation == expected_generation
    assert _value(worker.paths["email_delivery"]) == expected_value
    assert "canonical_security" not in worker.paths

    reconciler = resolve_active_publication(
        "delivery-reconciler",
        marker,
        {
            "canonical_security": bases["canonical_security"],
            "email_delivery": bases["email_delivery"],
        },
        context_key=CONTEXT_KEY,
        delivery_key=DELIVERY_KEY,
    )
    assert reconciler.generation == expected_generation
    assert {_value(path) for path in reconciler.paths.values()} == {expected_value}

    resumed = _publish(new_sources, bases, marker, NEW_GENERATION, "b")
    assert resumed.generation == NEW_GENERATION
    assert {_value(path) for path in resumed.paths.values()} == {"b"}


def test_active_generation_accepts_mutable_working_copy_but_authenticates_origin(
    tmp_path,
):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    marker.parent.mkdir()
    sources = _sources(tmp_path / "source", "a")
    active = _publish(sources, bases, marker, OLD_GENERATION, "a")
    with sqlite3.connect(active.paths["family_pwa"]) as database:
        database.execute("UPDATE generation_fixture SET value='runtime-change'")

    restarted = resolve_active_publication(
        "app",
        marker,
        bases,
        context_key=CONTEXT_KEY,
        delivery_key=DELIVERY_KEY,
    )
    assert _value(restarted.paths["family_pwa"]) == "runtime-change"
    marker_value = json.loads(marker.read_text(encoding="utf-8"))
    assert marker_value["generation"] == OLD_GENERATION
    assert set(marker_value["files"]) == {
        "family_pwa",
        "canonical_security",
        "email_delivery",
    }


def test_tampered_activation_marker_fails_closed_for_worker_without_canonical_mount(
    tmp_path,
):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    marker.parent.mkdir()
    sources = _sources(tmp_path / "source", "a")
    _publish(sources, bases, marker, OLD_GENERATION, "a")
    value = json.loads(marker.read_text(encoding="utf-8"))
    value["restore_reason"] = "tampered"
    marker.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(SystemExit, match="authentication failed"):
        resolve_active_publication(
            "email-worker",
            marker,
            {"email_delivery": bases["email_delivery"]},
            delivery_key=DELIVERY_KEY,
        )


def test_worker_startup_selects_generation_without_canonical_environment(
    tmp_path,
    monkeypatch,
):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    marker.parent.mkdir()
    sources = _sources(tmp_path / "source", "a")
    _publish(sources, bases, marker, OLD_GENERATION, "a")
    delivery_key = tmp_path / "delivery.key"
    delivery_key.write_bytes(DELIVERY_KEY)
    monkeypatch.setenv("HOME_PWA_ACTIVATION_MARKER", str(marker))
    monkeypatch.setenv(
        "HOME_MCP_SECURITY_DELIVERY_DATABASE",
        str(bases["email_delivery"]),
    )
    monkeypatch.setenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", str(delivery_key))
    monkeypatch.delenv("HOME_MCP_SECURITY_DATABASE", raising=False)
    monkeypatch.delenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", raising=False)

    publication = apply_active_publication("email-worker")

    assert publication.generation == OLD_GENERATION
    assert Path(os.environ["HOME_MCP_SECURITY_DELIVERY_DATABASE"]) == publication.paths[
        "email_delivery"
    ]
    assert "HOME_MCP_SECURITY_DATABASE" not in os.environ


def test_new_complete_generation_can_replace_a_corrupt_old_working_database(tmp_path):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    marker.parent.mkdir()
    old_sources = _sources(tmp_path / "old-source", "a")
    new_sources = _sources(tmp_path / "new-source", "b")
    old = _publish(old_sources, bases, marker, OLD_GENERATION, "a")
    old.paths["canonical_security"].write_bytes(b"corrupt-old-working-copy")

    new = _publish(new_sources, bases, marker, NEW_GENERATION, "b")

    assert new.generation == NEW_GENERATION
    assert {_value(path) for path in new.paths.values()} == {"b"}


@pytest.mark.parametrize(
    "role",
    ("app", "email-worker", "delivery-reconciler", "backup"),
)
@pytest.mark.parametrize("health", (False, True))
@pytest.mark.parametrize("scenario", ("missing-volume", "deleted-current"))
def test_configured_missing_activation_marker_fails_closed_for_every_role(
    tmp_path,
    monkeypatch,
    role,
    health,
    scenario,
):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    if scenario == "deleted-current":
        marker.parent.mkdir()
        sources = _sources(tmp_path / "source", "a")
        _publish(sources, bases, marker, OLD_GENERATION, "a")
        marker.unlink()
    _configure_role(monkeypatch, role, bases, marker, tmp_path)

    with pytest.raises(SystemExit, match="Configured activation marker is unavailable"):
        apply_active_publication(role, health=health)


@pytest.mark.parametrize(
    "role",
    ("app", "email-worker", "delivery-reconciler", "backup"),
)
def test_unauthenticated_activation_marker_fails_closed_for_every_role(
    tmp_path,
    monkeypatch,
    role,
):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    marker.parent.mkdir()
    sources = _sources(tmp_path / "source", "a")
    _publish(sources, bases, marker, OLD_GENERATION, "a")
    value = json.loads(marker.read_text(encoding="utf-8"))
    value["restore_reason"] = "tampered"
    marker.write_text(json.dumps(value), encoding="utf-8")
    _configure_role(monkeypatch, role, bases, marker, tmp_path)

    with pytest.raises(SystemExit, match="authentication failed"):
        apply_active_publication(role)


def test_required_directory_fsync_failure_fails_closed(tmp_path, monkeypatch):
    directory = tmp_path / "directory"
    directory.mkdir()

    def fail_open(*args, **kwargs):
        del args, kwargs
        raise OSError("synthetic directory fsync failure")

    monkeypatch.setattr(publication_module.os, "open", fail_open)
    with pytest.raises(SystemExit, match="durable sync"):
        publication_module._fsync_directory(directory, required=True)


def test_publication_fsyncs_all_new_directory_ancestry(tmp_path, monkeypatch):
    bases = _base_paths(tmp_path)
    marker = (tmp_path / "activation" / "current.json").resolve()
    marker.parent.mkdir()
    sources = _sources(tmp_path / "source", "a")
    synced = []
    monkeypatch.setattr(
        publication_module,
        "_fsync_directory",
        lambda path, **kwargs: synced.append(Path(path).resolve()),
    )

    _publish(sources, bases, marker, OLD_GENERATION, "a")

    for base in bases.values():
        root = base.parent.resolve()
        generations = (root / "generations").resolve()
        generation = (generations / OLD_GENERATION).resolve()
        assert root in synced
        assert generations in synced
        assert generation in synced
    activation_root = marker.parent.resolve()
    assert activation_root in synced
    assert (activation_root / "generations").resolve() in synced
