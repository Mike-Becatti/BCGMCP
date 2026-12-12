"""Offline schema-7 policy-3 to policy-4 onboarding; never opens network clients.

Run only with all app/delivery/reconciliation writers stopped. Frozen source
mounts are read-only; complete directories (including WAL) go to writable scratch.
This helper is deliberately separate from the historical schema-6 chat upgrade.
"""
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

import chat_maintenance as base


HISTORY = {
    'family_pwa': ('conversations', 'messages', 'pending_actions'),
    'canonical_security': ('login_challenges', 'mutation_proposals', 'audit_events'),
    'email_delivery': ('email_deliveries',),
}
DOMAINS = {
    'policy-v3.json': b'home-pwa-onboarding-policy-v1\0',
    'recipients-two.json': b'home-pwa-onboarding-recipients-v1\0',
    'onboarding.json': b'home-pwa-onboarding-record-v1\0',
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def authenticate_file(name, raw):
    base.private_write(base.BACKUPS / name, raw)
    base.private_write(base.BACKUPS / (name + '.hmac'), base.signature(raw, DOMAINS[name]))


def verified_file(name):
    raw = (base.BACKUPS / name).read_bytes()
    require(hmac.compare_digest((base.BACKUPS / (name + '.hmac')).read_bytes(), base.signature(raw, DOMAINS[name])), 'Authenticated maintenance input failed')
    return raw


def validate_transition(old, candidate, old_recipients, recipients):
    require(old['household']['policy_version'] == 3 and candidate['household']['policy_version'] == 4, 'Expected policy 3 to 4')
    expected_household = dict(old['household'], policy_version=4)
    require(candidate['household'] == expected_household, 'Household drift')
    require(len(old['members']) == 2 and len(candidate['members']) == 5, 'Expected exactly three additions')
    previous = {x['principal_id']: x for x in old['members']}
    current = {x['principal_id']: x for x in candidate['members']}
    require(len(current) == 5 and all(current.get(k) == v for k, v in previous.items()), 'Existing identity drift')
    additions = [x for k, x in current.items() if k not in previous]
    require(sorted(x['role'] for x in additions) == ['adult_member', 'adult_member', 'teen_member'], 'Unexpected added roles')
    require(len({x['membership_id'] for x in current.values()}) == 5, 'Duplicate membership')
    require(all(x['tailscale_subject'] == 'urn:home-mcp:principal:' + x['principal_id'] for x in additions), 'Unexpected new subject')
    require(candidate['descriptors'] == old['descriptors'], 'Registry drift')
    require(all(rule in candidate['rules'] for rule in old['rules']), 'Existing grants changed')
    for rule in candidate['rules']:
        if rule not in old['rules']:
            require(rule.get('action') == 'view' and rule.get('ownership_scope') == 'self', 'New grants must remain self VIEW')
    require(set(old_recipients) == {'recipients'} and set(recipients) == {'recipients'}, 'Recipient file shape')
    require(len(old_recipients['recipients']) == 2 and set(old_recipients['recipients']) == {x['login'] for x in old['members']}, 'Old recipients mismatch')
    require(len(recipients['recipients']) == 5 and set(recipients['recipients']) == {x['login'] for x in candidate['members']}, 'Candidate recipients mismatch')
    return additions


def inputs():
    files = {name: (Path('/policy') / name).read_bytes() for name in ('old.json', 'candidate.json', 'old-recipients.json', 'recipients.json', 'plan.json')}
    plan = json.loads(files['plan.json'])
    require(digest(files['old.json']) == plan['base_policy_sha256'], 'Base policy digest mismatch')
    require(digest(files['candidate.json']) == plan['candidate_sha256'], 'Reviewed candidate digest mismatch')
    require(digest(files['recipients.json']) == plan['recipients_sha256'], 'Reviewed recipient digest mismatch')
    additions = validate_transition(*(json.loads(files[name]) for name in ('old.json', 'candidate.json', 'old-recipients.json', 'recipients.json')))
    return files, additions


def row_digest(db, table):
    rows = [json.dumps(list(row), sort_keys=True, separators=(',', ':'), default=lambda value: {'bytes': value.hex()}) for row in db.execute('SELECT * FROM "' + table + '"')]
    return digest(json.dumps(sorted(rows), separators=(',', ':')).encode())


def metadata(selected):
    result = base.database_metadata(selected)
    for name, path in selected.items():
        with closing(sqlite3.connect(path)) as db:
            result[name]['history'] = {table: row_digest(db, table) for table in HISTORY[name]}
            if name == 'canonical_security':
                columns = [x[1] for x in db.execute('PRAGMA table_info(sessions)') if x[1] not in {'revoked_at', 'revocation_reason'}]
                result[name]['session_identity_digest'] = digest(json.dumps(sorted(db.execute('SELECT ' + ','.join(columns) + ' FROM sessions').fetchall()), default=lambda value: {'bytes': value.hex()}).encode())
    return result


def verify_backup():
    sets = list(base.BACKUPS.glob('recovery-*'))
    require(len(sets) == 1, 'Expected one coordinated recovery set')
    recovery = sets[0]
    raw = (recovery / 'manifest.json').read_bytes()
    require(hmac.compare_digest((recovery / 'manifest.hmac').read_text().strip(), hmac.new(base.KEY.read_bytes().strip(), raw, hashlib.sha256).hexdigest()), 'Recovery authentication failed')
    manifest = json.loads(raw)
    require(manifest['format_version'] == 2 and set(manifest['files']) == set(base.DATABASES), 'Recovery set incomplete')
    selected = {}
    for name, entry in manifest['files'].items():
        require(entry['file'] == base.DATABASES[name], 'Unexpected recovery path')
        path = recovery / entry['file']
        require(path.stat().st_size == entry['size'] and digest(path.read_bytes()) == entry['sha256'], 'Recovery digest mismatch')
        with closing(sqlite3.connect(f'file:{path}?mode=ro&immutable=1', uri=True)) as db:
            require(db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok', 'Recovery integrity failed')
        selected[name] = path
    verified_file('policy-v3.json')
    verified_file('recipients-two.json')
    record = json.loads(verified_file('onboarding.json'))
    return selected, record


def capture():
    from family_pwa.publication import apply_active_publication
    files, _ = inputs()
    require(not any(base.BACKUPS.iterdir()), 'Backup destination must be fresh')
    before = base.frozen_fingerprint()
    scratch = Path('/scratch')
    for name in ('data', 'security', 'delivery', 'activation'):
        shutil.copytree(Path('/source') / name, scratch / name)
        for item in [scratch / name, *(scratch / name).rglob('*')]:
            item.chmod(0o700 if item.is_dir() else 0o600)
    os.environ.update(base.env_paths(scratch))
    active = apply_active_publication('backup')
    baseline = metadata(active.paths)
    require(baseline['canonical_security']['schema'] == 7 and baseline['canonical_security']['policy_versions'] == [(3,)], 'Source schema/policy mismatch')
    require(baseline['canonical_security']['inflight_proposals'] == 0 and baseline['email_delivery']['inflight'] == 0, 'Inflight operation; stop maintenance')
    authenticate_file('policy-v3.json', files['old.json'])
    authenticate_file('recipients-two.json', files['old-recipients.json'])
    record = {'generation': active.generation, 'baseline': baseline, 'candidate_sha256': digest(files['candidate.json']), 'recipients_sha256': digest(files['recipients.json']), 'plan_sha256': digest(files['plan.json']), 'frozen_sources': before}
    authenticate_file('onboarding.json', json.dumps(record, sort_keys=True).encode())
    completed = subprocess.run([sys.executable, '-m', 'family_pwa.verified_start', 'backup'], capture_output=True)
    require(completed.returncode == 0, 'Scratch backup failed; original state retained')
    require(before == base.frozen_fingerprint(), 'Frozen sources changed')
    verify_backup()
    print(json.dumps({'backup_verified': True, 'database_count': 3, 'old_policy_and_recipients_authenticated': True, 'source_unchanged': True, 'canonical_schema': 7, 'policy_before': 3}))


def preserve(baseline, current, additions):
    for name, old in baseline.items():
        new = current[name]
        require(old['history'] == new['history'], 'Durable history changed')
        require(old['schema'] == new['schema'], 'Unexpected schema migration')
        counts = dict(old['counts'])
        if name == 'canonical_security':
            counts['principals'] += 3
            counts['memberships'] += 3
            expected = {tuple(row) for row in old['identities']}
            household_id = old['identities'][0][2]
            expected.update((m['membership_id'], m['principal_id'], household_id, m['role']) for m in additions)
            require({tuple(row) for row in new['identities']} == expected, 'Identity/role drift')
            require(new['policy_versions'] == [(4,)] and new['unrevoked_sessions'] == 0, 'Policy/session invalidation failed')
            require(old['session_identity_digest'] == new['session_identity_digest'], 'Session history changed')
        require(new['counts'] == counts, 'Unexpected row count change')


def seed(selected, record):
    files, additions = inputs()
    require(all(record[key] == digest(files[name]) for key, name in [('candidate_sha256', 'candidate.json'), ('recipients_sha256', 'recipients.json'), ('plan_sha256', 'plan.json')]), 'Reviewed input changed since backup')
    require(verified_file('policy-v3.json') == files['old.json'] and verified_file('recipients-two.json') == files['old-recipients.json'], 'Old recovery inputs changed')
    result = base.initialize(selected, Path('/policy/candidate.json'))
    require(result.canonical_schema_version == 7 and result.delivery_schema_version == 1 and result.policy_version == 4, 'Seed version mismatch')
    preserve(record['baseline'], metadata(selected), additions)


def rehearse():
    verified, record = verify_backup()
    selected = base.paths(Path('/rehearsal'))
    for name, path in selected.items():
        path.parent.mkdir(mode=0o700)
        shutil.copyfile(verified[name], path)
        path.chmod(0o600)
    seed(selected, record)
    print(json.dumps({'rehearsal_verified': True, 'schema': 7, 'policy': 4, 'added_members': 3, 'history_preserved': True, 'old_ids_preserved': True, 'sessions_revoked': True, 'unrevoked_sessions_before': record['baseline']['canonical_security']['unrevoked_sessions']}))


def upgrade():
    from family_pwa.publication import apply_active_publication
    require(os.getenv('HOME_PWA_ONBOARDING_LIVE_APPROVED') == '1', 'Live execution requires separate reviewed go-ahead')
    _, record = verify_backup()
    active = apply_active_publication('backup')
    require(active.generation == record['generation'], 'Active generation drift')
    require(json.loads(json.dumps(metadata(active.paths))) == record['baseline'], 'Live data drift since frozen backup')
    seed(active.paths, record)
    print(json.dumps({'upgrade_verified': True, 'schema': 7, 'policy': 4, 'added_members': 3, 'history_preserved': True, 'generation_preserved': True, 'sessions_revoked': True}))


if __name__ == '__main__':
    require(os.getenv('HOME_PWA_MAINTENANCE_APPROVED') == '1', 'Explicit offline maintenance required')
    {'capture': capture, 'rehearse': rehearse, 'upgrade': upgrade}[sys.argv[1]]()
