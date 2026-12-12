"""Explicit reuse of the existing locked Todoist credential; never prints values."""
import argparse
import importlib.util
import os
from pathlib import Path
from uuid import uuid4


def read_env(path):
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        name, separator, value = line.strip().partition("=")
        if separator and not name.startswith("#"):
            result[name] = value.strip().strip('"').strip("'")
    return result


def prepare(root, writer=None):
    if os.name != "nt":
        raise SystemExit("Verified credential reuse requires Windows")
    root = root.absolute() # Keep lexical ancestors for junction rejection.
    spec = importlib.util.spec_from_file_location("local_secret_writer", Path(__file__).with_name("provision-local-secrets.py"))
    if writer is None:
        writer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(writer)
    target = root / "apps/family-pwa/config/todoist_api_token.txt"
    env_file = root / "apps/family-pwa/deploy/.env"
    source_file = root / ".env"
    for path in (target, env_file, source_file):
        writer.safe_file_operation("guard", path)
    writer.ignored(root, target)
    writer.ignored(root, env_file)
    from home_mcp_server.todoist import TodoistSettings
    source = read_env(source_file)
    settings = TodoistSettings(
        token=source.get("HOME_MCP_TODOIST_TOKEN", ""),
        project_id=source.get("HOME_MCP_TODOIST_PROJECT_ID", ""),
        project_name=source.get("HOME_MCP_TODOIST_PROJECT_NAME", "BCG Daily Routines"),
        access="read-only",
    )
    settings.validate()
    deployed = read_env(env_file)
    for name, expected in (("HOME_MCP_TODOIST_PROJECT_ID", settings.project_id), ("HOME_MCP_TODOIST_PROJECT_NAME", settings.project_name)):
        if deployed.get(name) and deployed[name] != expected:
            raise SystemExit("Existing deployment project differs; refusing scope change")
    if target.exists():
        if writer.read_final(target).decode("ascii").strip() != settings.token:
            raise SystemExit("Existing token differs; refusing rotation")
        print("Preserved matching existing Todoist token")
    else:
        stage = target.parent / (".provision-intake-" + uuid4().hex)
        temporary = stage / target.name
        writer.ignored(root, temporary)
        writer.safe_file_operation("new-directory", stage)
        writer.safe_file_operation("assert-directory", stage)
        writer.safe_file_operation("guard", temporary)
        with temporary.open("xb") as stream:
            stream.write(settings.token.encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        writer.safe_file_operation("protect-file", temporary)
        writer.publish_exclusive(temporary, target)
        writer.safe_file_operation("assert-file", target)
        print("Copied existing Todoist token to ignored read-only owner/SYSTEM file")
    replacements = {
        "HOME_MCP_TODOIST_PROJECT_ID": settings.project_id,
        "HOME_MCP_TODOIST_PROJECT_NAME": settings.project_name,
        "HOME_MCP_TODOIST_ACCESS": "read-only",
    }
    lines = [line for line in env_file.read_text().splitlines() if line.partition("=")[0].strip() not in replacements]
    lines.extend(f"{name}={value}" for name, value in replacements.items())
    writer.safe_file_operation("guard", env_file)
    with env_file.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(lines) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    print("Prepared same locked project/read-only deployment settings; no policy, service or external request changed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reuse-existing-locked-todoist", action="store_true")
    args = parser.parse_args()
    if not args.reuse_existing_locked_todoist or os.name != "nt":
        raise SystemExit("Explicit approved Windows credential reuse is required")
    prepare(Path(__file__).absolute().parents[3])


if __name__ == "__main__":
    main()
