"""Offline initialization for the canonical and email-delivery stores.

This module deliberately has no dependency on the PWA gateway, trusted-ingress
keys, email providers, HTTP adapters, or network clients.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3

from .delivery_store import SqliteEmailDeliveryStore, load_delivery_key
from .factory_config import load_factory_config
from .sqlite_store import SqliteSecurityStore


@dataclass(frozen=True, slots=True)
class SecurityStoreBootstrapResult:
    canonical_schema_version: int
    delivery_schema_version: int
    policy_version: int


def initialize_security_stores(
    *,
    canonical_database: Path,
    delivery_database: Path,
    policy_file: Path,
    context_key_file: Path,
    delivery_key_file: Path,
) -> SecurityStoreBootstrapResult:
    """Migrate and seed both security stores without starting an application."""
    inputs = {
        "Canonical database": canonical_database,
        "Delivery database": delivery_database,
        "Canonical policy": policy_file,
        "Canonical context key": context_key_file,
        "Delivery key": delivery_key_file,
    }
    for name, path in inputs.items():
        if not isinstance(path, Path) or not path.is_absolute():
            raise ValueError(f"{name} path must be absolute.")
    if canonical_database.resolve() == delivery_database.resolve():
        raise ValueError("Canonical and delivery databases must be separate files.")

    config = load_factory_config(policy_file)
    context_key = _load_context_key(context_key_file)
    delivery_key = load_delivery_key(delivery_key_file)
    if context_key == delivery_key:
        raise ValueError("Canonical context and delivery keys must be distinct.")

    SqliteSecurityStore.initialize_database(
        canonical_database,
        config,
        context_key,
    )
    SqliteEmailDeliveryStore.initialize_database(delivery_database, delivery_key)
    return SecurityStoreBootstrapResult(
        _database_version(canonical_database),
        _database_version(delivery_database),
        config.policy.version,
    )


def initialize_security_stores_from_environment() -> SecurityStoreBootstrapResult:
    """Environment adapter for network-disabled activation/bootstrap processes."""
    return initialize_security_stores(
        canonical_database=_required_path("HOME_MCP_SECURITY_DATABASE"),
        delivery_database=_required_path("HOME_MCP_SECURITY_DELIVERY_DATABASE"),
        policy_file=_required_path("HOME_MCP_SECURITY_POLICY_FILE"),
        context_key_file=_required_path("HOME_MCP_SECURITY_CONTEXT_KEY_FILE"),
        delivery_key_file=_required_path("HOME_MCP_SECURITY_DELIVERY_KEY_FILE"),
    )


def _required_path(name: str) -> Path:
    value = os.getenv(name, "").strip()
    if not value:
        raise ValueError(f"{name} is required.")
    path = Path(value)
    if not path.is_absolute():
        raise ValueError(f"{name} must be an absolute path.")
    return path


def _load_context_key(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError("Canonical context key file must be an absolute regular file.")
    try:
        key = path.read_bytes().strip()
    except OSError as exc:
        raise ValueError("Canonical context key file is unavailable.") from exc
    if len(key) < 32:
        raise ValueError("Canonical context key must contain at least 32 bytes.")
    return key


def _database_version(path: Path) -> int:
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as connection:
        return int(connection.execute("PRAGMA user_version").fetchone()[0])


def main() -> None:
    try:
        result = initialize_security_stores_from_environment()
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise SystemExit(f"Security store bootstrap failed: {exc}") from exc
    print(
        "Initialized security stores "
        f"(canonical schema {result.canonical_schema_version}, "
        f"delivery schema {result.delivery_schema_version}, "
        f"policy {result.policy_version})."
    )


if __name__ == "__main__":
    main()
