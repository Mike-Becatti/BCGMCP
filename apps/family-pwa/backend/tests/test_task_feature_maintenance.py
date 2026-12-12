"""Fault guards for offline feature maintenance; no live stores or credentials."""
import copy
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys

import pytest

DEPLOY = Path(__file__).resolve().parents[2] / 'deploy'
sys.path.insert(0, str(DEPLOY))
spec = importlib.util.spec_from_file_location('task_feature_maintenance_test', DEPLOY / 'task_feature_maintenance.py')
maintenance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maintenance)


def stores(tmp_path):
    selected = {name: tmp_path / filename for name, filename in maintenance.base.DATABASES.items()}
    with sqlite3.connect(selected['family_pwa']) as db:
        db.executescript("CREATE TABLE messages(id TEXT,content TEXT);INSERT INTO messages VALUES('public-id','public WAL fixture');CREATE TABLE pending_actions(id TEXT,status TEXT);INSERT INTO pending_actions VALUES('public-pending','pending');PRAGMA user_version=2;")
    with sqlite3.connect(selected['canonical_security']) as db:
        db.executescript("CREATE TABLE households(policy_version INTEGER);INSERT INTO households VALUES(4);CREATE TABLE memberships(id TEXT,role TEXT,session_version INTEGER);CREATE TABLE sessions(id TEXT,opaque BLOB,revoked_at TEXT,revocation_reason TEXT);CREATE TABLE mutation_proposals(id TEXT,state TEXT,opaque BLOB);PRAGMA user_version=7;")
        db.executemany('INSERT INTO memberships VALUES(?,?,?)', [(str(i), 'adult_member', 4) for i in range(5)])
        db.execute('INSERT INTO sessions VALUES(?,?,NULL,NULL)', ('active-synthetic', b'public-synthetic-hash'))
        db.execute('INSERT INTO sessions VALUES(?,?,?,?)', ('revoked-synthetic', b'public-old-hash', '2026-01-01', 'logout'))
        db.executemany('INSERT INTO mutation_proposals VALUES(?,?,?)', [(state, state, b'public-old-opaque-metadata') for state in ('proposed', 'confirmed', 'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch')])
    with sqlite3.connect(selected['email_delivery']) as db:
        db.executescript("CREATE TABLE email_deliveries(id TEXT,state TEXT);INSERT INTO email_deliveries VALUES('public-delivery','succeeded');PRAGMA user_version=1;")
    return selected


def simulate_documented_changes(selected):
    # Guard tests model allowed differences only. The separate exact-image
    # Docker drill, not this fixture, exercises real migrations/seed authorities.
    with sqlite3.connect(selected['family_pwa']) as db:
        db.executescript('CREATE TABLE task_action_ui(proposal_id TEXT);PRAGMA user_version=3;')
    with sqlite3.connect(selected['canonical_security']) as db:
        db.executescript("CREATE TABLE prepared_mutation_plans(proposal_id TEXT);CREATE TABLE policy_connector_directories(directory_json TEXT);ALTER TABLE mutation_proposals ADD COLUMN proposal_kind TEXT DEFAULT 'legacy';UPDATE households SET policy_version=5;UPDATE memberships SET session_version=session_version+1;UPDATE sessions SET revoked_at='2026-12-12',revocation_reason='policy_version_changed' WHERE revoked_at IS NULL;PRAGMA user_version=8;")


def test_documented_defaults_keep_opaque_history_and_pending_terminal_truth(tmp_path):
    selected = stores(tmp_path)
    before = maintenance.snapshot(selected)
    maintenance.safe_to_capture(before)
    simulate_documented_changes(selected)
    after = maintenance.snapshot(selected, before)
    maintenance.verify_preserved(before, after)
    assert after['canonical_security']['unrevoked_sessions'] == 0
    assert after['canonical_security']['proposal_states'] == before['canonical_security']['proposal_states']


@pytest.mark.parametrize('target', ['claimed', 'executing', 'delivery', 'local_submission'])
def test_inflight_work_blocks_capture_but_ambiguous_history_does_not(tmp_path, target):
    selected = stores(tmp_path)
    if target in {'claimed', 'executing'}:
        with sqlite3.connect(selected['canonical_security']) as db: db.execute('UPDATE mutation_proposals SET state=? WHERE id=?', (target, 'proposed'))
    elif target == 'delivery':
        with sqlite3.connect(selected['email_delivery']) as db: db.execute("UPDATE email_deliveries SET state='pending'")
    else:
        with sqlite3.connect(selected['family_pwa']) as db: db.execute("UPDATE pending_actions SET status='submitted'")
    with pytest.raises(ValueError, match='in flight'): maintenance.safe_to_capture(maintenance.snapshot(selected))


@pytest.mark.parametrize('fault', ['same_count_message', 'terminal_state', 'opaque_metadata', 'deleted_proposal', 'new_column', 'new_table', 'old_session_change', 'missing_revocation', 'version_jump'])
def test_preservation_failure_guards(tmp_path, fault):
    selected = stores(tmp_path)
    before = maintenance.snapshot(selected)
    simulate_documented_changes(selected)
    target = selected['family_pwa'] if fault == 'same_count_message' else selected['canonical_security']
    with sqlite3.connect(target) as db:
        sql = {
            'same_count_message': "UPDATE messages SET content='unexpected rewrite'",
            'terminal_state': "UPDATE mutation_proposals SET state='succeeded' WHERE id='ambiguous_after_dispatch'",
            'opaque_metadata': "UPDATE mutation_proposals SET opaque=X'00' WHERE id='succeeded'",
            'deleted_proposal': "DELETE FROM mutation_proposals WHERE id='succeeded'",
            'new_column': 'ALTER TABLE mutation_proposals ADD COLUMN unexpected TEXT',
            'new_table': 'CREATE TABLE unexpected_authority(value TEXT)',
            'old_session_change': "UPDATE sessions SET revocation_reason='changed' WHERE id='revoked-synthetic'",
            'missing_revocation': "UPDATE sessions SET revoked_at=NULL WHERE id='active-synthetic'",
            'version_jump': 'UPDATE memberships SET session_version=session_version+1',
        }[fault]
        db.execute(sql)
    with pytest.raises(ValueError): maintenance.verify_preserved(before, maintenance.snapshot(selected, before))


def input_files(tmp_path, monkeypatch):
    members = [{'principal_id': str(i), 'login': f'member{i}@example.test', 'role': 'adult_member'} for i in range(5)]
    old = {'household': {'id': 'public-household', 'policy_version': 4}, 'members': members, 'person_labels': [], 'rules': []}
    candidate = copy.deepcopy(old)
    candidate['household']['policy_version'] = 5
    proof = {'image_id': 'sha256:' + 'c' * 64, 'commit': 'a' * 40, 'runtime_sha256': {'backend/family_pwa/main.py': 'b' * 64}}
    docs = {'old.json': old, 'candidate.json': candidate, 'recipients.json': {'recipients': [m['login'] for m in members]}, 'feature-runtime.json': proof}
    for name, doc in docs.items(): (tmp_path / name).write_text(json.dumps(doc))
    plan = {field: maintenance.digest((tmp_path / name).read_bytes()) for field, name in [('base_policy_sha256', 'old.json'), ('candidate_sha256', 'candidate.json'), ('recipients_sha256', 'recipients.json'), ('feature_runtime_sha256', 'feature-runtime.json')]}
    plan.update(old_image='sha256:' + 'b' * 64, feature_image=proof['image_id'], feature_commit=proof['commit'])
    (tmp_path / 'plan.json').write_text(json.dumps(plan))
    original = Path
    monkeypatch.setattr(maintenance, 'Path', lambda value: tmp_path if value == '/policy' else original(value))
    return docs, plan


def test_exact_inputs_and_image_source_are_bound(tmp_path, monkeypatch):
    input_files(tmp_path, monkeypatch)
    assert maintenance.read_inputs()[1]['feature_commit'] == 'a' * 40
    (tmp_path / 'candidate.json').write_text('{}')
    with pytest.raises(ValueError, match='input changed'): maintenance.read_inputs()


@pytest.mark.parametrize('fault', ['member', 'recipient', 'image', 'scope'])
def test_even_rehashed_unapproved_transition_is_denied(tmp_path, monkeypatch, fault):
    docs, plan = input_files(tmp_path, monkeypatch)
    if fault == 'member': docs['candidate.json']['members'][0]['role'] = 'super_admin'
    if fault == 'recipient': docs['recipients.json']['recipients'][0] = 'different@example.test'
    if fault == 'image': docs['feature-runtime.json']['image_id'] = 'sha256:' + 'd' * 64
    if fault == 'scope': docs['candidate.json']['rules'] = [{'ownership_scope': 'any'}]
    for name, doc in docs.items(): (tmp_path / name).write_text(json.dumps(doc))
    for field, name in [('base_policy_sha256', 'old.json'), ('candidate_sha256', 'candidate.json'), ('recipients_sha256', 'recipients.json'), ('feature_runtime_sha256', 'feature-runtime.json')]: plan[field] = maintenance.digest((tmp_path / name).read_bytes())
    (tmp_path / 'plan.json').write_text(json.dumps(plan))
    with pytest.raises(ValueError): maintenance.read_inputs()


def test_authenticated_recovery_configuration_tamper_and_runtime_drift(tmp_path, monkeypatch):
    key = tmp_path / 'key'
    key.write_bytes(b'PUBLIC-synthetic-task-upgrade-backup-key')
    monkeypatch.setattr(maintenance.base, 'KEY', key)
    monkeypatch.setattr(maintenance.base, 'BACKUPS', tmp_path)
    for name in maintenance.AUTHENTICATED_FILES:
        maintenance.authenticated_write(name, b'PUBLIC synthetic configuration')
        assert maintenance.authenticated_read(name) == b'PUBLIC synthetic configuration'
        (tmp_path / name).write_bytes(b'tampered')
        with pytest.raises(ValueError): maintenance.authenticated_read(name)
    root = tmp_path / 'runtime'
    path = root / 'backend/family_pwa/main.py'
    path.parent.mkdir(parents=True)
    path.write_bytes(b'PUBLIC\r\n')
    before = maintenance.runtime_fingerprint(root)
    path.write_bytes(b'PUBLIC\n')
    assert maintenance.runtime_fingerprint(root) == before
    path.write_bytes(b'CHANGED\n')
    assert maintenance.runtime_fingerprint(root) != before
