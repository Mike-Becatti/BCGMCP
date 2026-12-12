"""Synthetic-only old-image backup rehearsal; never mounts production state."""
from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys

from family_pwa.backup import DATABASES
from family_pwa.publication import publish_or_resume_generation

ROOTS = {"family_pwa": Path("/data"), "canonical_security": Path("/security"), "email_delivery": Path("/delivery")}
KEYS = {
    "context.key": b"PUBLIC-synthetic-context-drill-0000000000",
    "delivery.key": b"PUBLIC-synthetic-delivery-drill-00000000",
    "backup.key": b"PUBLIC-synthetic-backup-drill-00000000000",
}


def require_synthetic():
    if os.getenv("HOME_PWA_ENV") != "test" or os.getenv("HOME_PWA_SYNTHETIC_BACKUP_DRILL") != "1":
        raise SystemExit("Explicit synthetic backup drill environment required")


def fingerprint_sources():
    return {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for root in [*ROOTS.values(), Path("/activation")]
        for path in sorted(root.rglob("*")) if path.is_file()
    }


def environment(prefix=Path("/")):
    return {
        "HOME_PWA_ACTIVATION_MARKER": str(prefix / "activation/current.json"),
        "HOME_PWA_DATABASE": str(prefix / "data/family-pwa.sqlite3"),
        "HOME_MCP_SECURITY_DATABASE": str(prefix / "security/security.sqlite3"),
        "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(prefix / "delivery/delivery.sqlite3"),
        "HOME_MCP_SECURITY_CONTEXT_KEY_FILE": "/fixtures/context.key",
        "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": "/fixtures/delivery.key",
        "HOME_PWA_BACKUP_HMAC_KEY_FILE": "/fixtures/backup.key",
        "HOME_PWA_BACKUP_DIR": "/backups",
        "HOME_PWA_BACKUP_RETENTION": "100",
    }


def prepare(with_wal):
    from family_pwa.database import Database
    from home_mcp_server.security.bootstrap import initialize_security_stores_from_environment
    for root in [*ROOTS.values(), Path("/activation"), Path("/fixtures"), Path("/scratch"), Path("/backups"), Path("/robackups")]:
        if any(root.iterdir()):
            raise SystemExit("Synthetic preparation refuses nonempty volume")
    for name, value in KEYS.items():
        path = Path("/fixtures") / name
        path.write_bytes(value)
        path.chmod(0o400)
    policy = {
        "household": {"id": "00000000-0000-4000-8000-000000000001", "name": "Synthetic Household", "policy_version": 1},
        "members": [{"principal_id": "00000000-0000-4000-8000-000000000002", "membership_id": "00000000-0000-4000-8000-000000000003", "login": "member@example.test", "display_name": "Synthetic Member", "role": "adult_member", "tailscale_subject": "synthetic-subject", "tailscale_login": "member@tailnet.example"}],
        "descriptors": [], "rules": [],
    }
    Path("/fixtures/policy.json").write_text(json.dumps(policy))
    os.environ.update(environment())
    os.environ["HOME_MCP_SECURITY_POLICY_FILE"] = "/fixtures/policy.json"
    Database(Path("/data/family-pwa.sqlite3"))
    boot = initialize_security_stores_from_environment()
    assert boot.canonical_schema_version == 6, "This drill must use the exact retained schema-6 image"
    sources = {name: root / DATABASES[name] for name, root in ROOTS.items()}
    for path in sources.values():
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE synthetic_preserved_rows(value TEXT)")
            db.execute("INSERT INTO synthetic_preserved_rows VALUES ('checkpointed')")
            db.commit()
    publication = publish_or_resume_generation(
        staged_sources=sources, base_paths=sources,
        marker_path=Path("/activation/current.json"),
        context_key=KEYS["context.key"], delivery_key=KEYS["delivery.key"],
        recovery_manifest_sha256="0" * 64, recovery_manifest_hmac_sha256="1" * 64,
        reason="synthetic-old-image-backup-rehearsal", generation="0123456789abcdef0123456789abcdef",
    )
    for path in [*sources.values(), *publication.paths.values()]:
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
        assert not Path(str(path) + "-wal").exists()
        assert not Path(str(path) + "-shm").exists()
    if with_wal:
        code = "import os,sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('PRAGMA wal_autocheckpoint=0'); c.execute(\"INSERT INTO synthetic_preserved_rows VALUES ('committed-in-wal')\"); c.commit(); os._exit(0)"
        for path in publication.paths.values():
            subprocess.run([sys.executable, "-c", code, str(path)], check=True)
            assert Path(str(path) + "-wal").stat().st_size > 0
    # Preparation alone runs as root; all consumers use the image's normal UID.
    for root in [*ROOTS.values(), Path("/activation"), Path("/fixtures"), Path("/scratch"), Path("/backups"), Path("/robackups")]:
        os.chown(root, 10001, 10001)
        root.chmod(0o700)
        for path in root.rglob("*"):
            os.chown(path, 10001, 10001)
    print(json.dumps({"prepared": True, "canonical_schema": 6, "closed_wal_header": True, "sidecars_present": with_wal, "expected_rows_per_backup": 2 if with_wal else 1}))


def scratch_backup():
    before = fingerprint_sources()
    # The source volumes are read-only AND all writers have exited. Copy each
    # complete SQLite directory, including any committed WAL/SHM; never only DB.
    for root in [*ROOTS.values(), Path("/activation")]:
        destination = Path("/scratch") / root.name
        shutil.copytree(root, destination)
    env = os.environ.copy()
    env.update(environment(Path("/scratch")))
    result = subprocess.run([sys.executable, "-m", "family_pwa.verified_start", "backup"], env=env, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit("Exact old-image scratch backup failed: " + result.stderr)
    assert fingerprint_sources() == before, "Read-only sources changed"
    print(json.dumps({"scratch_backup_succeeded": True, "readonly_sources_unchanged": True, "copied_entire_directories_including_sidecars": True}))


def verify(expected_rows):
    sets = list(Path("/backups").glob("recovery-*"))
    assert len(sets) == 1
    backup = sets[0]
    raw = (backup / "manifest.json").read_bytes()
    assert hmac.compare_digest((backup / "manifest.hmac").read_text().strip(), hmac.new(KEYS["backup.key"], raw, hashlib.sha256).hexdigest())
    manifest = json.loads(raw)
    assert set(manifest["files"]) == set(DATABASES)
    for name, entry in manifest["files"].items():
        path = backup / entry["file"]
        assert path.stat().st_size == entry["size"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"]
        with closing(sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)) as db:
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert db.execute("SELECT count(*) FROM synthetic_preserved_rows").fetchone()[0] == expected_rows
    print(json.dumps({"manifest_hmac_valid": True, "database_count": 3, "all_digests_sizes_integrity_valid": True, "preserved_rows_each": expected_rows}))


if __name__ == "__main__":
    require_synthetic()
    operation = sys.argv[1]
    if operation == "prepare":
        prepare("--with-wal" in sys.argv)
    elif operation == "scratch-backup":
        scratch_backup()
    elif operation == "verify":
        verify(int(sys.argv[2]))
    else:
        raise SystemExit("Unknown synthetic operation")
