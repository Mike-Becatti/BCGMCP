"""Public synthetic old-image fixtures and matching-old-image rollback drill."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from family_pwa.database import Database
from family_pwa.publication import publish_or_resume_generation, resolve_active_publication
from home_mcp_server.security.bootstrap import initialize_security_stores_from_environment
from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.models import ResourceRef
from home_mcp_server.security.sqlite_store import SqliteSecurityStore

import task_feature_maintenance as maintenance


KEYS = {
    'context.key': b'PUBLIC-task-feature-synthetic-context-key-0000',
    'delivery.key': b'PUBLIC-task-feature-synthetic-delivery-key-000',
    'backup_hmac_key': b'PUBLIC-task-feature-synthetic-backup-key-00000',
}


def check_synthetic():
    if os.getenv('HOME_PWA_ENV') != 'test' or os.getenv('HOME_PWA_SYNTHETIC_TASK_FEATURE_DRILL') != '1':
        raise ValueError('Explicit public synthetic drill environment required')


def prepare():
    check_synthetic()
    directories = ('data', 'security', 'delivery', 'activation', 'fixtures', 'scratch', 'backups', 'rehearsal', 'rollback')
    for name in directories:
        if any((Path('/') / name).iterdir()): raise ValueError('Refusing nonempty synthetic fixture volume')
    fixture = Path('/fixtures')
    for name, raw in KEYS.items():
        (fixture / name).write_bytes(raw)
        (fixture / name).chmod(0o400)
    members = []
    for index, role in enumerate(('super_admin', 'adult_member', 'adult_member', 'adult_member', 'teen_member'), 1):
        principal = f'00000000-0000-4000-8000-{index:012d}'
        members.append({'principal_id': principal, 'membership_id': f'00000000-0000-4000-9000-{index:012d}', 'login': f'fixture{index}@example.test', 'display_name': f'Synthetic member {index}', 'role': role, 'active': True, 'session_version': 1, 'tailscale_subject': 'urn:home-mcp:principal:' + principal, 'tailscale_login': f'fixture{index}@tailnet.example'})
    descriptor = {'descriptor_id': 'synthetic.fixture.update', 'descriptor_version': 1, 'tool_name': 'synthetic_fixture_update', 'action': 'update', 'operation': 'synthetic.fixture.update', 'resource_type': 'synthetic.task', 'resource_id': 'synthetic-task', 'connector_audience': 'synthetic', 'risk_class': 'standard'}
    labels = [{'label': f'Person {index}', 'principal_id': None if index == 2 else member['principal_id']} for index, member in enumerate(members, 1)]
    old = {'household': {'id': '10000000-0000-4000-8000-000000000001', 'name': 'Synthetic fixture household', 'policy_version': 4}, 'members': members, 'descriptors': [descriptor], 'rules': [], 'person_labels': labels}
    candidate = {**old, 'household': dict(old['household'], policy_version=5), 'descriptors': [dict(descriptor, requires_prepared_mutation=True)], 'connector_directories': [
        {'connector_audience': 'todoist', 'collection_id': 'synthetic-project', 'people': [{'kind': 'assignment_label', 'external_id': f'synthetic-label-{i}', 'principal_id': label['principal_id']} for i, label in enumerate(labels, 1)], 'visibility': [], 'categories': []},
        {'connector_audience': 'trello', 'collection_id': 'synthetic-board', 'people': [{'kind': 'assignment_label', 'external_id': f'synthetic-assignee-{i}', 'principal_id': m['principal_id']} for i, m in enumerate(members, 1)], 'visibility': [{'external_id': 'synthetic-private', 'scope': 'private'}, {'external_id': 'synthetic-shared', 'scope': 'household'}], 'categories': []},
    ]}
    proof = json.loads(Path('/feature-runtime.json').read_text())
    documents = {'old.json': old, 'candidate.json': candidate, 'recipients.json': {'recipients': [m['login'] for m in members]}, 'feature-runtime.json': proof}
    for name, value in documents.items(): (fixture / name).write_text(json.dumps(value))
    plan = {field: maintenance.digest((fixture / name).read_bytes()) for field, name in [('base_policy_sha256', 'old.json'), ('candidate_sha256', 'candidate.json'), ('recipients_sha256', 'recipients.json'), ('feature_runtime_sha256', 'feature-runtime.json')]}
    plan.update(old_image=os.environ['HOME_PWA_DRILL_OLD_IMAGE'], feature_image=proof['image_id'], feature_commit=proof['commit'])
    (fixture / 'plan.json').write_text(json.dumps(plan))
    os.environ.update({'HOME_MCP_SECURITY_DATABASE': '/security/security.sqlite3', 'HOME_MCP_SECURITY_DELIVERY_DATABASE': '/delivery/delivery.sqlite3', 'HOME_MCP_SECURITY_POLICY_FILE': '/fixtures/old.json', 'HOME_MCP_SECURITY_CONTEXT_KEY_FILE': '/fixtures/context.key', 'HOME_MCP_SECURITY_DELIVERY_KEY_FILE': '/fixtures/delivery.key'})
    local = Database(Path('/data/family-pwa.sqlite3'))
    conversation = local.create_conversation(members[0]['principal_id'], 'Public synthetic retained conversation')
    local.add_message(conversation, 'user', 'Public synthetic retained message')
    boot = initialize_security_stores_from_environment()
    assert boot.canonical_schema_version == 7 and boot.policy_version == 4
    config = load_factory_config(fixture / 'old.json')
    store = SqliteSecurityStore(Path('/security/security.sqlite3'), config, KEYS['context.key'], session_lifetime=timedelta(days=30), idle_lifetime=timedelta(days=7))
    now = datetime.now(timezone.utc)
    context = store.context_for_login(members[0]['login'], now=now)
    tool = config.descriptors.get('synthetic_fixture_update')
    resource = ResourceRef(context.household_id, 'synthetic.task', 'synthetic-task', owner_principal_id=context.principal_id)
    for state in ('proposed', 'confirmed', 'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch'):
        proposal, _ = store.create_proposal(context, tool, resource, {'content': 'Public synthetic fixture'}, expires_at=now + timedelta(minutes=30), now=now)
        # Explicit historical fixtures, not evidence of any real dispatch. No
        # connector object or operational runtime is constructed by this drill.
        with closing(sqlite3.connect('/security/security.sqlite3')) as db:
            db.execute('UPDATE mutation_proposals SET state=? WHERE id=?', (state, proposal)); db.commit()
        if state in {'proposed', 'ambiguous_after_dispatch'}:
            action = local.create_pending_action(action_id=proposal, conversation_id=conversation, principal_id=members[0]['principal_id'], tool_name=tool.tool_name, arguments={'content': 'Public synthetic fixture'}, call_id='public-call', continuation={}, expires_at=(now + timedelta(minutes=30)).isoformat())
            if state == 'ambiguous_after_dispatch':
                local.submit_action(action.id, context.principal_id.__str__())
                local.finish_submission(action.id, 'ambiguous', {'reason': 'public synthetic retained ambiguity'})
    store.append_auth_audit('synthetic.history', principal_id=context.principal_id, decision_code='synthetic.history', now=now)
    sources = maintenance.base.paths(Path('/'))
    active = publish_or_resume_generation(staged_sources=sources, base_paths=sources, marker_path=Path('/activation/current.json'), context_key=KEYS['context.key'], delivery_key=KEYS['delivery.key'], recovery_manifest_sha256='0' * 64, recovery_manifest_hmac_sha256='1' * 64, reason='synthetic-task-feature-migration', generation='0123456789abcdef0123456789abcdef')
    code = "import sqlite3,sys,os;d=sqlite3.connect(sys.argv[1]);d.execute('PRAGMA journal_mode=WAL');d.execute('PRAGMA wal_autocheckpoint=0');d.execute(\"UPDATE messages SET content='Public committed WAL history'\");d.commit();os._exit(0)"
    subprocess.run([sys.executable, '-c', code, str(active.paths['family_pwa'])], check=True)
    assert Path(str(active.paths['family_pwa']) + '-wal').stat().st_size > 0
    for name in directories:
        root = Path('/') / name
        for path in [root, *root.rglob('*')]:
            os.chown(path, 10001, 10001)
            if path.is_dir(): path.chmod(0o700)
    print(json.dumps({'old_schema': 7, 'old_pwa_schema': 2, 'policy': 4, 'public_synthetic_only': True, 'committed_WAL': True, 'active_sessions': 1, 'proposal_states': 5, 'ambiguous_terminal_history': True}))


def rollback_check():
    check_synthetic()
    verified, record = maintenance.verify_backup()
    assert maintenance.runtime_fingerprint() == record['old_runtime_sha256']
    root = Path('/rollback')
    assert not any(root.iterdir())
    for name in ('data', 'security', 'delivery', 'activation'): (root / name).mkdir(mode=0o700)
    destinations = maintenance.base.paths(root)
    recovery = next(iter(verified.values())).parent
    args = [sys.executable, '-m', 'family_pwa.restore', str(recovery), *(str(destinations[name]) for name in maintenance.base.DATABASES), '--reason', 'synthetic-task-feature-rollback-drill', '--hmac-key-file', '/run/secrets/backup_hmac_key', '--context-key-file', '/run/secrets/context.key', '--delivery-key-file', '/run/secrets/delivery.key', '--activation-marker', str(root / 'activation/current.json')]
    done = subprocess.run(args, capture_output=True)
    assert done.returncode == 0, 'Matching-old-image sanitized restore failed'
    active = resolve_active_publication('app', root / 'activation/current.json', destinations, context_key=KEYS['context.key'], delivery_key=KEYS['delivery.key'], health=True)
    assert active.generation and active.generation != record['generation']
    worker = resolve_active_publication('email-worker', root / 'activation/current.json', {'email_delivery': destinations['email_delivery']}, delivery_key=KEYS['delivery.key'], health=True)
    assert worker.generation == active.generation
    with closing(sqlite3.connect(active.paths['canonical_security'])) as db:
        assert db.execute('PRAGMA user_version').fetchone()[0] == 7
        assert db.execute('SELECT policy_version FROM households').fetchall() == [(4,)]
        assert db.execute('SELECT count(*) FROM memberships').fetchone()[0] == 5
        assert db.execute('SELECT count(*) FROM sessions WHERE revoked_at IS NULL').fetchone()[0] == 0
        assert dict(db.execute('SELECT state,count(*) FROM mutation_proposals GROUP BY state')) == record['baseline']['canonical_security']['proposal_states']
        markers = db.execute('SELECT marker,reason FROM restore_sanitizations').fetchall()
        assert len(markers) == 1
    with closing(sqlite3.connect(active.paths['email_delivery'])) as db:
        assert db.execute('SELECT marker,reason FROM delivery_restore_sanitizations').fetchall() == markers
    with closing(sqlite3.connect(active.paths['family_pwa'])) as db:
        assert db.execute('PRAGMA user_version').fetchone()[0] == 2
        assert db.execute('SELECT content FROM messages').fetchall() == [('Public committed WAL history',)]
    print(json.dumps({'matching_old_image_rollback': True, 'new_signed_generation': True, 'app_and_delivery_only_worker_verify': True, 'schema7_pwa2_policy4_restored': True, 'all_restored_sessions_revoked': True, 'proposal_terminal_and_pending_truth_preserved': True, 'committed_WAL_history_retained': True, 'restore_markers_match': True}))


if __name__ == '__main__':
    {'prepare': prepare, 'rollback-check': rollback_check}[sys.argv[1]]()
