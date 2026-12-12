"""Create only public synthetic fixtures inside a disposable Docker data volume."""
import json
import os
from pathlib import Path
from uuid import UUID

from family_pwa.backup import main as backup
from family_pwa.database import Database
from home_mcp_server.security.bootstrap import initialize_security_stores_from_environment

if os.getenv("HOME_PWA_ENV") != "test":
    raise SystemExit("Synthetic fixture preparation requires test mode")
root = Path("/data/crash-fixtures")
root.mkdir(exist_ok=False)
for name, value in {
    "context.key": b"PUBLIC-synthetic-context-fixture-00000000",
    "delivery.key": b"PUBLIC-synthetic-delivery-fixture-0000000",
    "backup.key": b"PUBLIC-synthetic-backup-fixture-000000000",
}.items():
    path = root / name
    path.write_bytes(value)
    path.chmod(0o400)
policy = {
    "household": {"id": str(UUID(int=1)), "name": "Synthetic Household", "policy_version": 1},
    "members": [{"principal_id": str(UUID(int=2)), "membership_id": str(UUID(int=3)),
                 "login": "member@example.test", "display_name": "Synthetic Member", "role": "adult_member",
                 "tailscale_subject": "synthetic-subject", "tailscale_login": "tailnet@example.test"}],
    "descriptors": [], "rules": [],
}
(root / "policy.json").write_text(json.dumps(policy))
os.environ.update({
    "HOME_PWA_DATABASE": str(root / "pwa.sqlite3"),
    "HOME_MCP_SECURITY_DATABASE": str(root / "security.sqlite3"),
    "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(root / "delivery.sqlite3"),
    "HOME_MCP_SECURITY_POLICY_FILE": str(root / "policy.json"),
    "HOME_MCP_SECURITY_CONTEXT_KEY_FILE": str(root / "context.key"),
    "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": str(root / "delivery.key"),
    "HOME_PWA_BACKUP_HMAC_KEY_FILE": str(root / "backup.key"),
    "HOME_PWA_BACKUP_DIR": str(root / "backups"),
})
database = Database(root / "pwa.sqlite3")
initialize_security_stores_from_environment()
for name in ("baseline", "candidate"):
    database.create_conversation("member@example.test", name)
    backup()
    source = next(path for path in (root / "backups").glob("recovery-*") if path.name not in {"recovery-baseline", "recovery-candidate"})
    source.rename(source.with_name("recovery-" + name))
print("Prepared public synthetic baseline/candidate recovery sets")
