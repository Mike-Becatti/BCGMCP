"""Explicit Windows-only local provisioning; never prints private material."""
import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
from uuid import uuid4


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def ignored(root, path):
    relative = str(path.relative_to(root))
    command("git", "-C", str(root), "check-ignore", "-q", "--", relative)
    tracked = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--error-unmatch", "--", relative],
        capture_output=True,
    )
    if tracked.returncode == 0:
        raise SystemExit("Provisioning refuses tracked target")
    if path.is_symlink():
        raise SystemExit("Provisioning refuses symlink target")


def powershell_executable():
    executable = shutil.which("pwsh.exe") or shutil.which("powershell.exe")
    if not executable:
        raise SystemExit("Windows PowerShell is required for verified secret ACLs")
    return executable


def safe_file_operation(operation, path):
    helper = Path(__file__).absolute().with_name("local-secret-file.ps1")
    try:
        command(powershell_executable(), "-NoProfile", "-NonInteractive", "-File", str(helper),
                "-Operation", operation, "-Path", str(path))
    except subprocess.CalledProcessError:
        raise SystemExit("Secret path/ACL validation failed; no automatic repair or overwrite") from None


def read_final(path):
    # Never adopt an unprotected existing file or inspect old staged material.
    safe_file_operation("assert-file", path)
    return path.read_bytes()


def publish_exclusive(source, destination):
    safe_file_operation("guard", destination)
    source.rename(destination)  # Windows rename refuses an existing destination.


def random_key():
    while True:
        value = secrets.token_bytes(48)
        if value.strip() == value:
            return value


def provision(root):
    if os.name != "nt":
        raise SystemExit("Verified local provisioning requires Windows")
    root = root.absolute()
    config = root / "apps/family-pwa/config"
    safe_file_operation("guard", config)
    names = (
        "security_context_key.bin", "home-mcp-delivery-key", "backup_hmac_key.bin",
        "home-mcp-ingress-keyring.json", "home-mcp-delivery-recipients.json",
    )
    targets = {name: config / name for name in names}
    for target in targets.values():
        ignored(root, target)
        safe_file_operation("guard", target)
    # A unique sibling of the legacy stage. Never read, trust or resume any
    # .local-secret-stage or earlier failed intake directory.
    stage = config / (".provision-intake-" + uuid4().hex)
    ignored(root, stage / "probe")
    policy_path = config / "security-policy.json"
    safe_file_operation("guard", policy_path)
    policy = json.loads(policy_path.read_text())
    members = policy["members"]
    if len(members) != 2 or {m["role"] for m in members} != {"super_admin", "adult_member"}:
        raise SystemExit("Expected exactly two approved household roles")
    recipients = sorted(m["login"].strip().casefold() for m in members)
    if len(set(recipients)) != 2 or any("@" not in email for email in recipients):
        raise SystemExit("Approved recipient policy is invalid")
    values = {}
    domains = []
    for name in names[:3]:
        source = targets[name]
        value = read_final(source).strip() if source.exists() else random_key()
        if len(value) < 32:
            raise SystemExit("Existing key is too short; no automatic rotation")
        domains.append(value)
        values[name] = value
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
    decode = lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    ring_path = targets["home-mcp-ingress-keyring.json"]
    ring = json.loads(read_final(ring_path)) if ring_path.exists() else {
        "active_key_id": "local-v1", "binding_key": encode(random_key()),
        "keys": {"local-v1": encode(random_key())},
    }
    if (
        not isinstance(ring, dict) or not isinstance(ring.get("keys"), dict)
        or not ring["keys"] or not isinstance(ring.get("binding_key"), str)
        or not isinstance(ring.get("active_key_id"), str)
        or ring["active_key_id"] not in ring["keys"]
        or not all(isinstance(key_id, str) and key_id and isinstance(value, str)
                   for key_id, value in ring["keys"].items())
    ):
        raise SystemExit("Existing keyring is invalid; no automatic repair")
    domains += [decode(ring["binding_key"]), *(decode(v) for v in ring["keys"].values())]
    if any(len(value) < 32 for value in domains) or len(set(domains)) != len(domains):
        raise SystemExit("Key domains must be distinct and at least 32 bytes")
    existing_agentmail = config / "home-mcp-agentmail-api-key"
    safe_file_operation("guard", existing_agentmail)
    if existing_agentmail.exists() and read_final(existing_agentmail).strip() in domains:
        raise SystemExit("Key-domain collision with existing provider credential")
    values["home-mcp-ingress-keyring.json"] = json.dumps(ring).encode()
    values["home-mcp-delivery-recipients.json"] = json.dumps({"recipients": recipients}).encode()
    # Validate every final existing file before any new secret can be written.
    validated_existing = {}
    for name, target in targets.items():
        if target.exists():
            existing = read_final(target)
            if name == "home-mcp-delivery-recipients.json" and json.loads(existing) != {"recipients": recipients}:
                raise SystemExit("Existing recipient file differs; no automatic overwrite")
            validated_existing[name] = existing
    missing = [target for target in targets.values() if not target.exists()]
    if missing:
        safe_file_operation("new-directory", stage)
    for name, target in targets.items():
        if target.exists():
            if name not in validated_existing or read_final(target) != validated_existing[name]:
                raise SystemExit("Final secret appeared or changed concurrently; refusing adoption")
            print(f"Preserved existing {name}")
            continue
        temporary = stage / name
        safe_file_operation("assert-directory", stage)
        safe_file_operation("guard", temporary)
        with temporary.open("xb") as stream:
            stream.write(values[name])
            stream.flush()
            os.fsync(stream.fileno())
        safe_file_operation("protect-file", temporary)
        publish_exclusive(temporary, target)
        safe_file_operation("assert-file", target)
        print(f"Provisioned {name}: owner/SYSTEM ACL; read-only")
    print("Validated five independent key domains; exact two approved recipients; no existing keys changed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--provision-approved-local-secrets", action="store_true")
    args = parser.parse_args()
    if not args.provision_approved_local_secrets or os.name != "nt":
        raise SystemExit("Explicit approved Windows provisioning is required")
    provision(Path(__file__).absolute().parents[3])


if __name__ == "__main__":
    main()
