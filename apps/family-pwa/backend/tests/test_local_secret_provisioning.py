"""Windows setup-helper checks against synthetic temporary roots only."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Exercises actual Windows DACLs and junctions")
DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
NAMES = ("security_context_key.bin", "home-mcp-delivery-key", "backup_hmac_key.bin", "home-mcp-ingress-keyring.json", "home-mcp-delivery-recipients.json")


@pytest.fixture
def helper(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("synthetic_local_provision", DEPLOY / "provision-local-secrets.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Only substitute Git discovery for an isolated non-repository temp root;
    # every real Windows path/reparse/ACL operation remains active.
    def ignored(root, path):
        assert path.is_relative_to(root)
    monkeypatch.setattr(module, "ignored", ignored)
    root = tmp_path / "repo"
    config = root / "apps/family-pwa/config"
    config.mkdir(parents=True)
    (config / "security-policy.json").write_text(json.dumps({"members": [
        {"role": "super_admin", "login": "alpha@example.test"},
        {"role": "adult_member", "login": "beta@example.test"},
    ]}))
    return module, root, config


def add_everyone_read(module, _tmp_path, path):
    # Inject a third explicit ACE using native tooling; Get-Acl/Set-Acl on a
    # protected DACL can itself require SeSecurityPrivilege in a child shell.
    module.command("icacls", str(path), "/grant", "*S-1-1-0:R")


def test_fresh_provision_ignores_stale_stage_and_reuses_only_protected_finals(helper):
    module, root, config = helper
    legacy = config / ".local-secret-stage"
    legacy.mkdir()
    stale = legacy / NAMES[0]
    stale.write_bytes(b"PUBLIC-stale-material-must-never-be-adopted-000000000")
    old = stale.read_bytes()
    module.provision(root)
    assert (config / NAMES[0]).read_bytes() != old
    assert stale.read_bytes() == old
    for name in NAMES:
        module.safe_file_operation("assert-file", config / name)
    before = {name: hashlib.sha256((config / name).read_bytes()).hexdigest() for name in NAMES}
    stages = set(config.glob(".provision-intake-*"))
    module.provision(root)
    assert {name: hashlib.sha256((config / name).read_bytes()).hexdigest() for name in NAMES} == before
    assert set(config.glob(".provision-intake-*")) == stages


def test_unprotected_final_is_rejected_before_its_bytes_are_read(helper, monkeypatch):
    module, root, config = helper
    target = config / NAMES[0]
    target.write_bytes(b"PUBLIC-unprotected-synthetic-existing-file-000000")
    original = Path.read_bytes
    def guarded_read(path):
        if path == target:
            raise AssertionError("Unprotected final must not be read")
        return original(path)
    monkeypatch.setattr(Path, "read_bytes", guarded_read)
    with pytest.raises(SystemExit, match="path/ACL"):
        module.provision(root)
    assert not list(config.glob(".provision-intake-*"))


def test_unexpected_explicit_stage_ace_is_rejected_before_any_write(helper, tmp_path, monkeypatch):
    module, root, config = helper
    original = module.safe_file_operation
    def injected(operation, path):
        original(operation, path)
        if operation == "new-directory":
            add_everyone_read(module, tmp_path, path)
    monkeypatch.setattr(module, "safe_file_operation", injected)
    with pytest.raises(SystemExit, match="path/ACL"):
        module.provision(root)
    assert all(not (config / name).exists() for name in NAMES)
    assert all(not list(stage.iterdir()) for stage in config.glob(".provision-intake-*"))


def test_failed_publication_is_not_resumed_on_retry(helper, monkeypatch):
    module, root, config = helper
    original = module.publish_exclusive
    def fail(_source, _destination):
        raise OSError("Synthetic publication failure")
    monkeypatch.setattr(module, "publish_exclusive", fail)
    with pytest.raises(OSError, match="Synthetic"):
        module.provision(root)
    stages = list(config.glob(".provision-intake-*"))
    assert len(stages) == 1
    old_file = stages[0] / NAMES[0]
    module.safe_file_operation("assert-file", old_file)
    old_material = old_file.read_bytes()
    monkeypatch.setattr(module, "publish_exclusive", original)
    module.provision(root)
    assert (config / NAMES[0]).read_bytes() != old_material
    assert old_file.read_bytes() == old_material
    assert len(list(config.glob(".provision-intake-*"))) == 2


def test_ancestor_junction_fails_before_policy_or_key_reads(helper, tmp_path):
    module, root, config = helper
    alias = tmp_path / "redirected-repo"
    script = tmp_path / "junction.ps1"
    script.write_text("param($AliasPath,$RealPath)\n$ErrorActionPreference='Stop'\nNew-Item -ItemType Junction -Path $AliasPath -Target $RealPath | Out-Null")
    module.command(module.powershell_executable(), "-NoProfile", "-NonInteractive", "-File", str(script), str(alias), str(root))
    with pytest.raises(SystemExit, match="path/ACL"):
        module.provision(alias)
    assert all(not (config / name).exists() for name in NAMES)


def test_racing_final_is_never_overwritten_or_adopted(helper, monkeypatch):
    module, root, config = helper
    original = module.publish_exclusive
    def race(source, destination):
        destination.write_bytes(b"PUBLIC-concurrent-final-must-remain")
        original(source, destination)
    monkeypatch.setattr(module, "publish_exclusive", race)
    with pytest.raises(FileExistsError):
        module.provision(root)
    assert (config / NAMES[0]).read_bytes() == b"PUBLIC-concurrent-final-must-remain"
    assert all(not (config / name).exists() for name in NAMES[1:])


@pytest.fixture
def chat_helper(helper):
    writer, root, config = helper
    spec = importlib.util.spec_from_file_location("synthetic_readonly_setup", DEPLOY / "prepare-readonly-chat.py")
    chat = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(chat)
    token = "PUBLICsyntheticTodoistToken1234567890123"
    (root / ".env").write_text(f"HOME_MCP_TODOIST_TOKEN={token}\nHOME_MCP_TODOIST_PROJECT_ID=project123456\nHOME_MCP_TODOIST_PROJECT_NAME=BCG Daily Routines\n")
    deployed = root / "apps/family-pwa/deploy/.env"
    deployed.parent.mkdir()
    deployed.write_text("OPENAI_MODEL=synthetic-model\n")
    return chat, writer, root, config, token, deployed


def test_readonly_copy_ignores_legacy_stage_and_preserves_matching_protected_final(chat_helper):
    chat, writer, root, config, token, deployed = chat_helper
    legacy = config / ".local-secret-stage"
    legacy.mkdir()
    stale = legacy / "todoist_api_token.txt"
    stale.write_bytes(b"PUBLICstaleTodoistTokenMustNeverBeReused000")
    old = stale.read_bytes()
    chat.prepare(root, writer)
    target = config / "todoist_api_token.txt"
    writer.safe_file_operation("assert-file", target)
    assert target.read_text() == token
    assert stale.read_bytes() == old
    stages = set(config.glob(".provision-intake-*"))
    chat.prepare(root, writer)
    assert set(config.glob(".provision-intake-*")) == stages
    assert target.read_text() == token
    assert "HOME_MCP_TODOIST_ACCESS=read-only" in deployed.read_text()


def test_readonly_copy_rejects_unprotected_final_before_read(chat_helper, monkeypatch):
    chat, writer, root, config, _token, _deployed = chat_helper
    target = config / "todoist_api_token.txt"
    target.write_bytes(b"PUBLICunprotectedTodoistToken000000000000")
    original = Path.read_bytes
    def guarded(path):
        if path == target:
            raise AssertionError("Unprotected token must not be read")
        return original(path)
    monkeypatch.setattr(Path, "read_bytes", guarded)
    with pytest.raises(SystemExit, match="path/ACL"):
        chat.prepare(root, writer)
    assert not list(config.glob(".provision-intake-*"))


def test_readonly_copy_extra_stage_ace_fails_before_token_write(chat_helper, tmp_path, monkeypatch):
    chat, writer, root, config, _token, deployed = chat_helper
    original = writer.safe_file_operation
    def injected(operation, path):
        original(operation, path)
        if operation == "new-directory":
            add_everyone_read(writer, tmp_path, path)
    monkeypatch.setattr(writer, "safe_file_operation", injected)
    with pytest.raises(SystemExit, match="path/ACL"):
        chat.prepare(root, writer)
    assert not (config / "todoist_api_token.txt").exists()
    assert deployed.read_text() == "OPENAI_MODEL=synthetic-model\n"


def test_readonly_copy_publication_failure_never_resumes_staged_token(chat_helper, monkeypatch):
    chat, writer, root, config, token, _deployed = chat_helper
    original = writer.publish_exclusive
    def fail(_source, _destination):
        raise OSError("Synthetic publication failure")
    monkeypatch.setattr(writer, "publish_exclusive", fail)
    with pytest.raises(OSError, match="Synthetic"):
        chat.prepare(root, writer)
    staged = next(config.glob(".provision-intake-*/todoist_api_token.txt"))
    writer.safe_file_operation("assert-file", staged)
    assert staged.read_text() == token
    replacement = "PUBLICdifferentSyntheticTodoistToken123456"
    source = root / ".env"
    source.write_text(source.read_text().replace(token, replacement))
    monkeypatch.setattr(writer, "publish_exclusive", original)
    chat.prepare(root, writer)
    assert (config / "todoist_api_token.txt").read_text() == replacement
    assert staged.read_text() == token


def test_readonly_copy_rejects_junction_before_source_env_read(chat_helper, tmp_path, monkeypatch):
    chat, writer, root, config, _token, _deployed = chat_helper
    alias = tmp_path / "redirected-chat-repo"
    script = tmp_path / "junction.ps1"
    script.write_text("param($AliasPath,$RealPath)\n$ErrorActionPreference='Stop'\nNew-Item -ItemType Junction -Path $AliasPath -Target $RealPath | Out-Null")
    writer.command(writer.powershell_executable(), "-NoProfile", "-NonInteractive", "-File", str(script), str(alias), str(root))
    def forbidden(_path):
        raise AssertionError("No source environment read allowed through a junction")
    monkeypatch.setattr(chat, "read_env", forbidden)
    with pytest.raises(SystemExit, match="path/ACL"):
        chat.prepare(alias, writer)
    assert not (config / "todoist_api_token.txt").exists()


def test_readonly_copy_never_overwrites_racing_final(chat_helper, monkeypatch):
    chat, writer, root, config, _token, _deployed = chat_helper
    original = writer.publish_exclusive
    def race(source, destination):
        destination.write_bytes(b"PUBLIC-concurrent-token-must-remain")
        original(source, destination)
    monkeypatch.setattr(writer, "publish_exclusive", race)
    with pytest.raises(FileExistsError):
        chat.prepare(root, writer)
    assert (config / "todoist_api_token.txt").read_bytes() == b"PUBLIC-concurrent-token-must-remain"
