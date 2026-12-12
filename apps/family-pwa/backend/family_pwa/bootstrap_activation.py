from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3

from home_mcp_server.security.bootstrap import initialize_security_stores_from_environment

from .database import Database
from .publication import (
    canonical_json,
    deterministic_generation,
    environment_base_paths,
    publish_or_resume_generation,
    read_publication_key,
)


BOOTSTRAP_REASON = "one-time fresh deployment bootstrap"


def main() -> None:
    if os.getenv("HOME_PWA_ACTIVATION_BOOTSTRAP", "").strip() != "1":
        raise SystemExit("Activation bootstrap is disabled unless explicitly set to 1.")
    marker_value = os.getenv("HOME_PWA_ACTIVATION_MARKER", "").strip()
    context_value = os.getenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE", "").strip()
    delivery_value = os.getenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", "").strip()
    policy_value = os.getenv("HOME_MCP_SECURITY_POLICY_FILE", "").strip()
    if not marker_value or not context_value or not delivery_value or not policy_value:
        raise SystemExit("Activation bootstrap requires marker, policy, and both key files.")
    marker = Path(marker_value)
    policy = Path(policy_value)
    if not marker.is_absolute() or not policy.is_absolute():
        raise SystemExit("Activation bootstrap paths must be absolute.")
    if not marker.parent.is_dir():
        raise SystemExit("Activation volume root is unavailable.")
    try:
        policy_digest = hashlib.sha256(policy.read_bytes()).hexdigest()
    except OSError as exc:
        raise SystemExit("Activation bootstrap policy is unavailable.") from exc

    base_paths = environment_base_paths("app")
    existing = {name: path.exists() for name, path in base_paths.items()}
    if any(existing.values()) and not all(existing.values()):
        raise SystemExit("Activation bootstrap found a partial legacy database set.")
    if not any(existing.values()):
        for path in base_paths.values():
            if not path.parent.is_dir():
                raise SystemExit(f"Bootstrap volume is unavailable: {path.parent.name}")
        Database(base_paths["family_pwa"])
        initialize_security_stores_from_environment()
    _verify_fresh_databases(base_paths)

    context_key = read_publication_key(Path(context_value), "Canonical context")
    delivery_key = read_publication_key(Path(delivery_value), "Delivery")
    bootstrap_manifest = canonical_json(
        {
            "format_version": 1,
            "operation": "fresh-deployment-bootstrap",
            "policy_sha256": policy_digest,
        }
    )
    generation = deterministic_generation(bootstrap_manifest, BOOTSTRAP_REASON)
    if marker.exists():
        try:
            current_generation = json.loads(marker.read_text(encoding="utf-8")).get(
                "generation"
            )
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit("Existing activation marker is invalid.") from exc
        if current_generation != generation:
            raise SystemExit("Activation marker already belongs to another generation.")
    publication = publish_or_resume_generation(
        staged_sources=base_paths,
        base_paths=base_paths,
        marker_path=marker,
        context_key=context_key,
        delivery_key=delivery_key,
        recovery_manifest_sha256=hashlib.sha256(bootstrap_manifest).hexdigest(),
        recovery_manifest_hmac_sha256=hmac.new(
            context_key,
            b"home-pwa-bootstrap-manifest-v1\0" + bootstrap_manifest,
            hashlib.sha256,
        ).hexdigest(),
        reason=BOOTSTRAP_REASON,
        generation=generation,
    )
    print(f"Activated fresh bootstrap generation {publication.generation}.")


def _verify_fresh_databases(paths: dict[str, Path]) -> None:
    checks = {
        "family_pwa": (
            ("conversations", "messages", "pending_actions"),
            paths["family_pwa"],
        ),
        "canonical_security": (
            ("sessions", "login_challenges", "mutation_proposals"),
            paths["canonical_security"],
        ),
        "email_delivery": (("email_deliveries",), paths["email_delivery"]),
    }
    for name, (tables, path) in checks.items():
        try:
            with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
                for table in tables:
                    count = database.execute(
                        f"SELECT COUNT(*) FROM {table}"
                    ).fetchone()[0]
                    if count != 0:
                        raise SystemExit(
                            f"Activation bootstrap refuses non-empty {name} state."
                        )
        except sqlite3.Error as exc:
            raise SystemExit(f"Activation bootstrap database is invalid: {name}") from exc


if __name__ == "__main__":
    main()
