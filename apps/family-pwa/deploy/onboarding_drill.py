"""Synthetic schema-7 fixture preparation. No production configuration is read."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from family_pwa.database import Database
from family_pwa.publication import publish_or_resume_generation
from home_mcp_server.security.bootstrap import initialize_security_stores_from_environment


def prepare():
    if os.getenv('HOME_PWA_SYNTHETIC_ONBOARDING') != '1':
        raise ValueError('Explicit synthetic fixture environment required')
    for directory in ('data', 'security', 'delivery', 'activation', 'fixtures', 'scratch', 'backups', 'rehearsal'):
        if any((Path('/') / directory).iterdir()):
            raise ValueError('Refusing nonempty synthetic fixture volume')
    root = Path('/fixtures')
    keys = {'context.key': b'PUBLIC-synthetic-onboarding-context-0000000', 'delivery.key': b'PUBLIC-synthetic-onboarding-delivery-000000', 'backup_hmac_key': b'PUBLIC-synthetic-onboarding-backup-00000000'}
    for filename, raw in keys.items():
        (root / filename).write_bytes(raw)
        (root / filename).chmod(0o400)
    members = []
    for index, role in enumerate(('super_admin', 'adult_member', 'adult_member', 'adult_member', 'teen_member'), 1):
        principal = f'00000000-0000-4000-8000-{index:012d}'
        members.append({'principal_id': principal, 'membership_id': f'00000000-0000-4000-9000-{index:012d}', 'login': f'member{index}@example.test', 'display_name': f'Synthetic Member {index}', 'role': role, 'tailscale_subject': 'urn:home-mcp:principal:' + principal, 'tailscale_login': f'member{index}@tailnet.example'})
    old = {'household': {'id': '10000000-0000-4000-8000-000000000001', 'name': 'Synthetic Household', 'policy_version': 3}, 'members': members[:2], 'descriptors': [], 'rules': []}
    candidate = dict(old, household=dict(old['household'], policy_version=4), members=members)
    files = {'old.json': old, 'candidate.json': candidate, 'old-recipients.json': {'recipients': [x['login'] for x in members[:2]]}, 'recipients.json': {'recipients': [x['login'] for x in members]}}
    import hashlib
    for name, value in files.items():
        (root / name).write_text(json.dumps(value))
    plan = {key: hashlib.sha256((root / filename).read_bytes()).hexdigest() for key, filename in [('base_policy_sha256', 'old.json'), ('candidate_sha256', 'candidate.json'), ('recipients_sha256', 'recipients.json')]}
    (root / 'plan.json').write_text(json.dumps(plan))
    os.environ.update({'HOME_MCP_SECURITY_DATABASE': '/security/security.sqlite3', 'HOME_MCP_SECURITY_DELIVERY_DATABASE': '/delivery/delivery.sqlite3', 'HOME_MCP_SECURITY_POLICY_FILE': '/fixtures/old.json', 'HOME_MCP_SECURITY_CONTEXT_KEY_FILE': '/fixtures/context.key', 'HOME_MCP_SECURITY_DELIVERY_KEY_FILE': '/fixtures/delivery.key'})
    database = Database(Path('/data/family-pwa.sqlite3'))
    conversation = database.create_conversation(members[0]['principal_id'], 'Synthetic preserved conversation')
    database.add_message(conversation, 'user', 'Public fixture message')
    result = initialize_security_stores_from_environment()
    if result.canonical_schema_version != 7:
        raise ValueError('Drill requires exact schema-7 baseline image')
    with sqlite3.connect('/security/security.sqlite3') as db:
        db.execute('INSERT INTO sessions(id,principal_id,membership_id,token_hash,client_id,authenticated_at,created_at,last_used_at,idle_expires_at,absolute_expires_at,session_version,ingress_subject_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', ('20000000-0000-4000-8000-000000000001', members[0]['principal_id'], members[0]['membership_id'], b'public-synthetic-token-hash-only', 'synthetic-drill', '2026-12-12T00:00:00Z', '2026-12-12T00:00:00Z', '2026-12-12T00:00:00Z', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 1, b'public-synthetic-ingress-binding'))
    sources = {'family_pwa': Path('/data/family-pwa.sqlite3'), 'canonical_security': Path('/security/security.sqlite3'), 'email_delivery': Path('/delivery/delivery.sqlite3')}
    active = publish_or_resume_generation(staged_sources=sources, base_paths=sources, marker_path=Path('/activation/current.json'), context_key=keys['context.key'], delivery_key=keys['delivery.key'], recovery_manifest_sha256='0' * 64, recovery_manifest_hmac_sha256='1' * 64, reason='synthetic-schema7-onboarding', generation='0123456789abcdef0123456789abcdef')
    # A committed WAL must be preserved by the complete-directory frozen copy.
    code = "import sqlite3,os,sys; d=sqlite3.connect(sys.argv[1]); d.execute('PRAGMA journal_mode=WAL'); d.execute('PRAGMA wal_autocheckpoint=0'); d.execute(\"UPDATE messages SET content='Committed public fixture WAL'\"); d.commit(); os._exit(0)"
    subprocess.run([sys.executable, '-c', code, str(active.paths['family_pwa'])], check=True)
    if not Path(str(active.paths['family_pwa']) + '-wal').stat().st_size:
        raise ValueError('Committed WAL fixture absent')
    for directory in ('data', 'security', 'delivery', 'activation', 'fixtures', 'scratch', 'backups', 'rehearsal'):
        path = Path('/') / directory
        for item in [path, *path.rglob('*')]:
            os.chown(item, 10001, 10001)
            if item.is_dir():
                item.chmod(0o700)
    print(json.dumps({'synthetic_schema7_prepared': True, 'policy': 3, 'old_members': 2, 'candidate_members': 5, 'committed_WAL_present': True, 'existing_unrevoked_synthetic_sessions': 1}))


if __name__ == '__main__':
    prepare()
