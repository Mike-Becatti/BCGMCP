from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
from typing import Callable, Mapping

from .backup import DATABASES, _protect


PUBLICATION_FORMAT_VERSION = 1
_GENERATION_PATTERN = re.compile(r"^[a-f0-9]{32}$")
_ROLE_DATABASES = {
    "app": frozenset(DATABASES),
    "email-worker": frozenset({"email_delivery"}),
    "delivery-reconciler": frozenset({"canonical_security", "email_delivery"}),
    "backup": frozenset(DATABASES),
}
_BASE_PATH_ENVIRONMENT = {
    "family_pwa": "HOME_PWA_PUBLICATION_BASE_DATABASE",
    "canonical_security": "HOME_MCP_PUBLICATION_BASE_SECURITY_DATABASE",
    "email_delivery": "HOME_MCP_PUBLICATION_BASE_DELIVERY_DATABASE",
}


@dataclass(frozen=True)
class ActivePublication:
    generation: str | None
    paths: Mapping[str, Path]


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")


def read_publication_key(path: Path, label: str) -> bytes:
    try:
        value = path.read_bytes().strip()
    except OSError as exc:
        raise SystemExit(f"{label} key file is unavailable.") from exc
    if len(value) < 32:
        raise SystemExit(f"{label} key must contain at least 32 bytes.")
    return value


def deterministic_generation(manifest_bytes: bytes, reason: str) -> str:
    selected_reason = _reason(reason)
    return hashlib.sha256(
        b"home-pwa-restore-generation-v1\0"
        + manifest_bytes
        + b"\0"
        + selected_reason.encode("utf-8")
    ).hexdigest()[:32]


def resolve_active_publication(
    role: str,
    marker_path: Path,
    base_paths: Mapping[str, Path],
    *,
    context_key: bytes | None = None,
    delivery_key: bytes | None = None,
    health: bool = False,
) -> ActivePublication:
    required = _ROLE_DATABASES.get(role)
    if required is None:
        raise ValueError(f"Unknown publication role: {role}")
    if set(base_paths) != set(required):
        raise ValueError(f"Publication role {role} received the wrong database paths.")
    if not marker_path.exists():
        if health:
            for path in base_paths.values():
                _verify_database(path)
        return ActivePublication(None, dict(base_paths))

    marker_bytes = _read_marker(marker_path)
    marker = _validate_marker(marker_bytes, context_key, delivery_key)
    generation = marker["generation"]
    history = marker_path.parent / "generations" / f"{generation}.json"
    if _read_marker(history) != marker_bytes:
        raise SystemExit("Active publication marker does not match its durable generation.")

    resolved: dict[str, Path] = {}
    for name in required:
        base = base_paths[name].resolve()
        entry = marker["files"][name]
        active, origin = _entry_paths(base, generation, name, entry)
        _verify_origin(origin, entry)
        _verify_database(active)
        resolved[name] = active
    return ActivePublication(generation, resolved)


def apply_active_publication(role: str, *, health: bool = False) -> ActivePublication:
    marker_value = os.getenv("HOME_PWA_ACTIVATION_MARKER", "").strip()
    base_paths = _environment_paths(role)
    if not health:
        for name, path in base_paths.items():
            os.environ[_BASE_PATH_ENVIRONMENT[name]] = str(path)
    if not marker_value:
        if health:
            for path in base_paths.values():
                _verify_database(path)
        return ActivePublication(None, base_paths)
    marker_path = Path(marker_value)
    if not marker_path.is_absolute():
        raise SystemExit("HOME_PWA_ACTIVATION_MARKER must be an absolute path.")
    if not marker_path.is_file():
        raise SystemExit("Configured activation marker is unavailable.")

    context_key = None
    if role in {"app", "delivery-reconciler", "backup"}:
        value = os.getenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", "").strip()
        if not value:
            raise SystemExit("Publication verification requires the canonical context key.")
        context_key = read_publication_key(Path(value), "Canonical context")
    value = os.getenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", "").strip()
    if not value:
        raise SystemExit("Publication verification requires the delivery key.")
    delivery_key = read_publication_key(Path(value), "Delivery")

    publication = resolve_active_publication(
        role,
        marker_path,
        base_paths,
        context_key=context_key,
        delivery_key=delivery_key,
        health=health,
    )
    if not health:
        if "family_pwa" in publication.paths:
            os.environ["HOME_PWA_DATABASE"] = str(publication.paths["family_pwa"])
            os.environ["HOME_PWA_DATA_DIR"] = str(
                publication.paths["family_pwa"].parent
            )
        if "canonical_security" in publication.paths:
            os.environ["HOME_MCP_SECURITY_DATABASE"] = str(
                publication.paths["canonical_security"]
            )
        if "email_delivery" in publication.paths:
            os.environ["HOME_MCP_SECURITY_DELIVERY_DATABASE"] = str(
                publication.paths["email_delivery"]
            )
    return publication


def publish_or_resume_generation(
    *,
    staged_sources: Mapping[str, Path],
    base_paths: Mapping[str, Path],
    marker_path: Path,
    context_key: bytes,
    delivery_key: bytes,
    recovery_manifest_sha256: str,
    recovery_manifest_hmac_sha256: str,
    reason: str,
    generation: str,
    boundary_hook: Callable[[str], None] | None = None,
) -> ActivePublication:
    if set(staged_sources) != set(DATABASES) or set(base_paths) != set(DATABASES):
        raise ValueError("Publication requires all three coordinated databases.")
    _generation(generation)
    selected_reason = _reason(reason)
    if context_key == delivery_key:
        raise SystemExit("Canonical context and delivery keys must be distinct.")
    if not marker_path.is_absolute():
        raise SystemExit("Activation marker path must be absolute.")
    hook = boundary_hook or (lambda _: None)

    if marker_path.exists():
        current_bytes = _read_marker(marker_path)
        marker = _validate_marker(current_bytes, context_key, delivery_key)
        current_generation = str(marker["generation"])
        current_history = marker_path.parent / "generations" / f"{current_generation}.json"
        if _read_marker(current_history) != current_bytes:
            raise SystemExit(
                "Active publication marker does not match its durable generation."
            )
        if current_generation == generation:
            active = resolve_active_publication(
                "app",
                marker_path,
                base_paths,
                context_key=context_key,
                delivery_key=delivery_key,
            )
            _matching_operation(
                marker,
                recovery_manifest_sha256,
                recovery_manifest_hmac_sha256,
                selected_reason,
            )
            return active

    history = marker_path.parent / "generations" / f"{generation}.json"
    if history.exists():
        marker_bytes = _read_marker(history)
        marker = _validate_marker(marker_bytes, context_key, delivery_key)
        _matching_operation(
            marker,
            recovery_manifest_sha256,
            recovery_manifest_hmac_sha256,
            selected_reason,
        )
        _verify_pristine_generation(marker, base_paths)
        _activate(marker_path, marker_bytes, generation, hook)
        return resolve_active_publication(
            "app",
            marker_path,
            base_paths,
            context_key=context_key,
            delivery_key=delivery_key,
        )

    cleanup_incomplete_generation(base_paths, marker_path, generation)
    files: dict[str, dict[str, object]] = {}
    for name, filename in DATABASES.items():
        source = staged_sources[name]
        volume_root = base_paths[name].parent
        generations_directory = volume_root / "generations"
        _ensure_durable_directory(
            generations_directory,
            expected_parent=volume_root,
            mode=0o700,
        )
        generation_directory = generations_directory / generation
        _ensure_durable_directory(
            generation_directory,
            expected_parent=generations_directory,
            mode=0o700,
        )
        hook(f"after_generation_directory_{name}")
        origin = generation_directory / f"{filename}.origin"
        active = generation_directory / filename
        _durable_copy(source, origin, 0o400)
        hook(f"after_origin_{name}")
        _durable_copy(origin, active, 0o600)
        hook(f"after_active_{name}")
        digest = _sha256(origin)
        if _sha256(active) != digest:
            raise SystemExit(f"Published database copy changed unexpectedly: {filename}")
        files[name] = {
            "active_path": active.relative_to(base_paths[name].parent).as_posix(),
            "origin_path": origin.relative_to(base_paths[name].parent).as_posix(),
            "sha256": digest,
            "size": origin.stat().st_size,
        }

    payload: dict[str, object] = {
        "format_version": PUBLICATION_FORMAT_VERSION,
        "generation": generation,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "recovery_manifest_sha256": recovery_manifest_sha256,
        "recovery_manifest_hmac_sha256": recovery_manifest_hmac_sha256,
        "restore_reason": selected_reason,
        "files": files,
    }
    payload_bytes = canonical_json(payload)
    marker = dict(payload)
    marker["authentication"] = {
        "context_hmac_sha256": _mac(context_key, b"context\0", payload_bytes),
        "delivery_hmac_sha256": _mac(delivery_key, b"delivery\0", payload_bytes),
    }
    marker_bytes = canonical_json(marker)
    _ensure_durable_directory(
        history.parent,
        expected_parent=marker_path.parent,
        mode=0o700,
    )
    hook("after_activation_generations_directory")
    _durable_write(history, marker_bytes, 0o600)
    hook("after_generation_marker")
    _activate(marker_path, marker_bytes, generation, hook)
    return resolve_active_publication(
        "app",
        marker_path,
        base_paths,
        context_key=context_key,
        delivery_key=delivery_key,
    )


def cleanup_incomplete_generation(
    base_paths: Mapping[str, Path],
    marker_path: Path,
    generation: str,
) -> None:
    _generation(generation)
    if marker_path.exists():
        try:
            current = json.loads(marker_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            current = {}
        if current.get("generation") == generation:
            return
    history = marker_path.parent / "generations" / f"{generation}.json"
    if history.exists():
        return
    for base in base_paths.values():
        directory = (base.parent / "generations" / generation).resolve()
        expected_parent = (base.parent / "generations").resolve()
        if directory.parent != expected_parent:
            raise SystemExit("Unsafe generation cleanup path.")
        if directory.exists():
            for child in directory.rglob("*"):
                try:
                    child.chmod(0o700 if child.is_dir() else 0o600)
                except OSError:
                    pass
            shutil.rmtree(directory)
    temporary = marker_path.parent / f".current.{generation}.tmp"
    temporary.unlink(missing_ok=True)


def _environment_paths(role: str) -> dict[str, Path]:
    if role not in _ROLE_DATABASES:
        raise ValueError(f"Unknown publication role: {role}")
    result: dict[str, Path] = {}
    if "family_pwa" in _ROLE_DATABASES[role]:
        explicit = os.getenv("HOME_PWA_DATABASE", "").strip()
        if explicit:
            current = Path(explicit)
        else:
            current = (
                Path(os.getenv("HOME_PWA_DATA_DIR", "/data")) / DATABASES["family_pwa"]
            )
        result["family_pwa"] = _selected_base_path("family_pwa", current)
    if "canonical_security" in _ROLE_DATABASES[role]:
        value = os.getenv("HOME_MCP_SECURITY_DATABASE", "").strip()
        if not value:
            raise SystemExit("HOME_MCP_SECURITY_DATABASE is required.")
        result["canonical_security"] = _selected_base_path(
            "canonical_security", Path(value)
        )
    if "email_delivery" in _ROLE_DATABASES[role]:
        value = os.getenv("HOME_MCP_SECURITY_DELIVERY_DATABASE", "").strip()
        if not value:
            raise SystemExit("HOME_MCP_SECURITY_DELIVERY_DATABASE is required.")
        result["email_delivery"] = _selected_base_path(
            "email_delivery", Path(value)
        )
    if any(not path.is_absolute() for path in result.values()):
        raise SystemExit("Publication database paths must be absolute.")
    return result


def _selected_base_path(name: str, current: Path) -> Path:
    value = os.getenv(_BASE_PATH_ENVIRONMENT[name], "").strip()
    if not value:
        return current
    base = Path(value)
    try:
        resolved_current = current.resolve()
        resolved_base = base.resolve()
        generations = (resolved_base.parent / "generations").resolve()
        if resolved_current == resolved_base or resolved_current.is_relative_to(
            generations
        ):
            return base
    except (OSError, RuntimeError):
        pass
    return current


def environment_base_paths(role: str) -> dict[str, Path]:
    return _environment_paths(role)


def _validate_marker(
    marker_bytes: bytes,
    context_key: bytes | None,
    delivery_key: bytes | None,
) -> dict[str, object]:
    try:
        marker = json.loads(marker_bytes)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SystemExit("Publication marker is invalid.") from exc
    if not isinstance(marker, dict):
        raise SystemExit("Publication marker is invalid.")
    authentication = marker.get("authentication")
    unsigned = {key: value for key, value in marker.items() if key != "authentication"}
    if (
        marker.get("format_version") != PUBLICATION_FORMAT_VERSION
        or not isinstance(authentication, dict)
        or set(marker.get("files", {})) != set(DATABASES)
    ):
        raise SystemExit("Publication marker has an unsupported structure.")
    _generation(str(marker.get("generation", "")))
    unsigned_bytes = canonical_json(unsigned)
    if context_key is not None and not hmac.compare_digest(
        str(authentication.get("context_hmac_sha256", "")),
        _mac(context_key, b"context\0", unsigned_bytes),
    ):
        raise SystemExit("Publication marker canonical authentication failed.")
    if delivery_key is not None and not hmac.compare_digest(
        str(authentication.get("delivery_hmac_sha256", "")),
        _mac(delivery_key, b"delivery\0", unsigned_bytes),
    ):
        raise SystemExit("Publication marker delivery authentication failed.")
    if context_key is None and delivery_key is None:
        raise SystemExit("Publication marker verification requires a domain key.")
    return marker


def _verify_pristine_generation(
    marker: Mapping[str, object],
    base_paths: Mapping[str, Path],
) -> None:
    generation = str(marker["generation"])
    for name in DATABASES:
        entry = marker["files"][name]
        active, origin = _entry_paths(
            base_paths[name].resolve(), generation, name, entry
        )
        _verify_origin(origin, entry)
        if _sha256(active) != entry["sha256"] or active.stat().st_size != entry["size"]:
            raise SystemExit("Unactivated generation is not pristine.")
        _verify_database(active)


def _entry_paths(
    base: Path,
    generation: str,
    name: str,
    entry: Mapping[str, object],
) -> tuple[Path, Path]:
    filename = DATABASES[name]
    expected_active = f"generations/{generation}/{filename}"
    expected_origin = f"{expected_active}.origin"
    if (
        entry.get("active_path") != expected_active
        or entry.get("origin_path") != expected_origin
        or not isinstance(entry.get("sha256"), str)
        or not isinstance(entry.get("size"), int)
    ):
        raise SystemExit("Publication marker contains an invalid database entry.")
    active = (base.parent / expected_active).resolve()
    origin = (base.parent / expected_origin).resolve()
    generation_root = (base.parent / "generations" / generation).resolve()
    if active.parent != generation_root or origin.parent != generation_root:
        raise SystemExit("Publication marker escapes its database volume.")
    return active, origin


def _verify_origin(path: Path, entry: Mapping[str, object]) -> None:
    if (
        not path.is_file()
        or path.stat().st_size != entry["size"]
        or _sha256(path) != entry["sha256"]
    ):
        raise SystemExit("Published origin database authentication failed.")


def _verify_database(path: Path) -> None:
    if not path.is_file():
        raise SystemExit(f"Published database is unavailable: {path.name}")
    try:
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
            result = database.execute("PRAGMA integrity_check").fetchone()
    except sqlite3.Error as exc:
        raise SystemExit(f"Published database cannot be opened: {path.name}") from exc
    if result is None or result[0] != "ok":
        raise SystemExit(f"Published database integrity failed: {path.name}")


def _durable_copy(source: Path, destination: Path, mode: int) -> None:
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.unlink(missing_ok=True)
    shutil.copyfile(source, temporary)
    _fsync_file(temporary)
    _protect(temporary, mode)
    temporary.replace(destination)
    _fsync_directory(destination.parent)


def _durable_write(destination: Path, value: bytes, mode: int) -> None:
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.unlink(missing_ok=True)
    with temporary.open("wb") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    _protect(temporary, mode)
    temporary.replace(destination)
    _fsync_directory(destination.parent)


def _activate(
    marker_path: Path,
    marker_bytes: bytes,
    generation: str,
    hook: Callable[[str], None],
) -> None:
    if not marker_path.parent.is_dir():
        raise SystemExit("Activation volume root is unavailable.")
    temporary = marker_path.parent / f".current.{generation}.tmp"
    temporary.unlink(missing_ok=True)
    with temporary.open("wb") as stream:
        stream.write(marker_bytes)
        stream.flush()
        os.fsync(stream.fileno())
    _protect(temporary, 0o600)
    hook("after_activation_temp")
    temporary.replace(marker_path)
    hook("after_activation_rename")
    _fsync_directory(marker_path.parent)
    hook("after_activation")


def _read_marker(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SystemExit("Publication marker is unavailable.") from exc


def _matching_operation(
    marker: Mapping[str, object],
    manifest_digest: str,
    manifest_hmac: str,
    reason: str,
) -> None:
    if (
        marker.get("recovery_manifest_sha256") != manifest_digest
        or marker.get("recovery_manifest_hmac_sha256") != manifest_hmac
        or marker.get("restore_reason") != reason
    ):
        raise SystemExit("Generation identifier conflicts with another restore operation.")


def _mac(key: bytes, domain: bytes, value: bytes) -> str:
    return hmac.new(
        key,
        b"home-pwa-publication-v1\0" + domain + value,
        hashlib.sha256,
    ).hexdigest()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_file(path: Path) -> None:
    with path.open("r+b") as stream:
        os.fsync(stream.fileno())


def _ensure_durable_directory(
    path: Path,
    *,
    expected_parent: Path,
    mode: int,
) -> None:
    expected = expected_parent.resolve()
    if not expected.is_dir():
        raise SystemExit(f"Required volume directory is unavailable: {expected.name}")
    resolved = path.resolve()
    if resolved.parent != expected:
        raise SystemExit("Unsafe publication directory path.")
    if not resolved.exists():
        resolved.mkdir()
        _protect(resolved, mode)
        _fsync_directory(expected)
    elif not resolved.is_dir():
        raise SystemExit("Publication directory path is not a directory.")
    _fsync_directory(resolved)


def _fsync_directory(path: Path, *, required: bool | None = None) -> None:
    must_succeed = os.name == "posix" if required is None else required
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError as exc:
        if must_succeed:
            raise SystemExit(f"Unable to open directory for durable sync: {path.name}") from exc
        return
    try:
        os.fsync(descriptor)
    except OSError as exc:
        if must_succeed:
            raise SystemExit(f"Unable to durably sync directory: {path.name}") from exc
    finally:
        os.close(descriptor)


def _generation(value: str) -> str:
    if not _GENERATION_PATTERN.fullmatch(value):
        raise SystemExit("Publication generation must be 32 lowercase hexadecimal characters.")
    return value


def _reason(value: str) -> str:
    reason = " ".join(value.split())
    if not 1 <= len(reason) <= 200 or any(ord(character) < 32 for character in reason):
        raise SystemExit("Restore reason must be 1-200 printable characters.")
    return reason
