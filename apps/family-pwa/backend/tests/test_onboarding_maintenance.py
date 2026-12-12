"""Guards for the offline onboarding helper, using public fixtures only."""
import copy
import importlib.util
from pathlib import Path
import sqlite3
import sys

import pytest

DEPLOY = Path(__file__).resolve().parents[2] / 'deploy'
sys.path.insert(0, str(DEPLOY))
spec = importlib.util.spec_from_file_location('onboarding_maintenance_test', DEPLOY / 'onboarding_maintenance.py')
maintenance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maintenance)


def transition():
    members = [{'principal_id': str(index), 'membership_id': 'membership-' + str(index), 'login': f'user{index}@example.test', 'role': role, 'tailscale_subject': 'urn:home-mcp:principal:' + str(index)} for index, role in enumerate(('super_admin', 'adult_member', 'adult_member', 'adult_member', 'teen_member'))]
    old = {'household': {'id': 'synthetic-household', 'policy_version': 3}, 'members': members[:2], 'descriptors': [], 'rules': []}
    candidate = copy.deepcopy(old)
    candidate.update(household=dict(old['household'], policy_version=4), members=members)
    return old, candidate, {'recipients': [x['login'] for x in members[:2]]}, {'recipients': [x['login'] for x in members]}


def test_exact_three_additions_and_old_records_preserved():
    assert len(maintenance.validate_transition(*transition())) == 3


@pytest.mark.parametrize('mutation', ['old_role', 'old_subject', 'new_manager', 'missing_recipient', 'registry', 'write', 'any'])
def test_security_drift_denied(mutation):
    old, candidate, recipients, expanded = transition()
    if mutation == 'old_role': candidate['members'][0] = dict(candidate['members'][0], role='adult_member')
    if mutation == 'old_subject': candidate['members'][0] = dict(candidate['members'][0], tailscale_subject='different')
    if mutation == 'new_manager': candidate['members'][2]['role'] = 'super_admin'
    if mutation == 'missing_recipient': expanded['recipients'].pop()
    if mutation == 'registry': candidate['descriptors'].append({'operation': 'unexpected'})
    if mutation == 'write': candidate['rules'].append({'action': 'create', 'ownership_scope': 'self'})
    if mutation == 'any': candidate['rules'].append({'action': 'view', 'ownership_scope': 'any'})
    with pytest.raises(ValueError): maintenance.validate_transition(old, candidate, recipients, expanded)


def test_history_digest_detects_same_count_rewrite():
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE messages(content TEXT, binary BLOB)')
        db.execute('INSERT INTO messages VALUES(?,?)', ('public fixture', b'public fixture bytes'))
        before = maintenance.row_digest(db, 'messages')
        db.execute("UPDATE messages SET content='different public fixture'")
        assert maintenance.row_digest(db, 'messages') != before


def test_authenticated_old_policy_and_recipients_tampering_denied(tmp_path, monkeypatch):
    key = tmp_path / 'key'
    key.write_bytes(b'public-test-backup-key-' * 3)
    monkeypatch.setattr(maintenance.base, 'KEY', key)
    monkeypatch.setattr(maintenance.base, 'BACKUPS', tmp_path)
    for name in ('policy-v3.json', 'recipients-two.json', 'onboarding.json'):
        maintenance.authenticate_file(name, b'public fixture')
        assert maintenance.verified_file(name) == b'public fixture'
        (tmp_path / name).write_bytes(b'changed fixture')
        with pytest.raises(ValueError): maintenance.verified_file(name)
