"""Explicit offline preservation/upgrade operations. No network or credential output."""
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

BACKUPS = Path('/backups')
KEY = Path('/run/secrets/backup_hmac_key')


def private_write(path, data):
    with path.open('xb') as stream:
        os.chmod(path, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def signature(raw, domain):
    return hmac.new(KEY.read_bytes().strip(), domain + raw, hashlib.sha256).hexdigest().encode()


def paths(prefix):
    return {name: prefix / directory / filename for (name, filename), directory in zip(DATABASES.items(), ('data', 'security', 'delivery'))}


def env_paths(prefix):
    selected = paths(prefix)
    return {
        'HOME_PWA_DATABASE': str(selected['family_pwa']),
        'HOME_MCP_SECURITY_DATABASE': str(selected['canonical_security']),
        'HOME_MCP_SECURITY_DELIVERY_DATABASE': str(selected['email_delivery']),
        'HOME_PWA_ACTIVATION_MARKER': str(prefix / 'activation/current.json'),
        'HOME_PWA_BACKUP_DIR': str(BACKUPS),
        'HOME_PWA_BACKUP_HMAC_KEY_FILE': str(KEY),
        'HOME_PWA_BACKUP_RETENTION': '100000',
    }


def frozen_fingerprint():
    result = {}
    for directory in ('data', 'security', 'delivery', 'activation'):
        root = Path('/source') / directory
        for path in sorted(root.rglob('*')):
            if path.is_symlink():
                raise SystemExit('Frozen source contains redirected path; stop maintenance')
            if path.is_file():
                if path.name.endswith('-journal'):
                    raise SystemExit('Frozen source has rollback journal; stop maintenance')
                result[str(path.relative_to('/source'))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def database_metadata(selected):
    result = {}
    tables = {
        'family_pwa': ('conversations', 'messages', 'pending_actions'),
        'canonical_security': ('principals', 'memberships', 'sessions', 'login_challenges', 'mutation_proposals', 'audit_events'),
        'email_delivery': ('email_deliveries',),
    }
    for name, path in selected.items():
        with closing(sqlite3.connect(f'file:{path}?mode=ro', uri=True)) as db:
            assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
            counts = {table: db.execute(f'SELECT count(*) FROM {table}').fetchone()[0] for table in tables[name]}
            result[name] = {'schema': db.execute('PRAGMA user_version').fetchone()[0], 'counts': counts}
            if name == 'email_delivery':
                result[name]['inflight'] = db.execute("SELECT count(*) FROM email_deliveries WHERE state IN ('pending','claimed','executing')").fetchone()[0]
            if name == 'canonical_security':
                result[name]['identities'] = db.execute('SELECT id,principal_id,household_id,role FROM memberships ORDER BY id').fetchall()
                result[name]['policy_versions'] = db.execute('SELECT policy_version FROM households ORDER BY id').fetchall()
                result[name]['unrevoked_sessions'] = db.execute('SELECT count(*) FROM sessions WHERE revoked_at IS NULL').fetchone()[0]
                result[name]['inflight_proposals'] = db.execute("SELECT count(*) FROM mutation_proposals WHERE state IN ('proposed','confirmed','claimed','executing')").fetchone()[0]
    return result


def verify_backup():
    sets = list(BACKUPS.glob('recovery-*'))
    assert len(sets) == 1
    recovery = sets[0]
    raw = (recovery / 'manifest.json').read_bytes()
    expected = hmac.new(KEY.read_bytes().strip(), raw, hashlib.sha256).hexdigest()
    assert hmac.compare_digest((recovery / 'manifest.hmac').read_text().strip(), expected)
    manifest = json.loads(raw)
    assert manifest['format_version'] == 2 and set(manifest['files']) == set(DATABASES)
    verified = {}
    for name, entry in manifest['files'].items():
        assert entry['file'] == DATABASES[name]
        path = recovery / entry['file']
        assert path.stat().st_size == entry['size']
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry['sha256']
        with closing(sqlite3.connect(f'file:{path}?mode=ro&immutable=1', uri=True)) as db:
            assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        verified[name] = path
    policy = (BACKUPS / 'policy-v2.json').read_bytes()
    assert hmac.compare_digest((BACKUPS / 'policy-v2.hmac').read_bytes(), signature(policy, b'home-pwa-maintenance-policy-v1\0'))
    record = (BACKUPS / 'maintenance.json').read_bytes()
    assert hmac.compare_digest((BACKUPS / 'maintenance.hmac').read_bytes(), signature(record, b'home-pwa-maintenance-record-v1\0'))
    return verified, json.loads(record)


def capture():
    from family_pwa.publication import apply_active_publication
    assert not any(BACKUPS.iterdir())
    before = frozen_fingerprint()
    scratch = Path('/scratch')
    for name in ('data', 'security', 'delivery', 'activation'):
        shutil.copytree(Path('/source') / name, scratch / name)
        for item in [scratch / name, *(scratch / name).rglob('*')]:
            if item.is_dir():
                item.chmod(0o700)
    os.environ.update(env_paths(scratch))
    active = apply_active_publication('backup')
    baseline = database_metadata(active.paths)
    assert baseline['canonical_security']['schema'] == 6
    assert baseline['canonical_security']['policy_versions'] == [[2]] or baseline['canonical_security']['policy_versions'] == [(2,)]
    assert baseline['canonical_security']['unrevoked_sessions'] == 0
    assert baseline['canonical_security']['inflight_proposals'] == 0
    assert baseline['email_delivery']['inflight'] == 0
    old_policy = Path('/policy/old.json').read_bytes()
    candidate = Path('/policy/candidate.json').read_bytes()
    private_write(BACKUPS / 'policy-v2.json', old_policy)
    private_write(BACKUPS / 'policy-v2.hmac', signature(old_policy, b'home-pwa-maintenance-policy-v1\0'))
    record = json.dumps({'generation': active.generation, 'baseline': baseline, 'candidate_sha256': hashlib.sha256(candidate).hexdigest(), 'frozen_sources': before}, sort_keys=True).encode()
    private_write(BACKUPS / 'maintenance.json', record)
    private_write(BACKUPS / 'maintenance.hmac', signature(record, b'home-pwa-maintenance-record-v1\0'))
    result = subprocess.run([sys.executable, '-m', 'family_pwa.verified_start', 'backup'], env=os.environ.copy(), capture_output=True)
    if result.returncode:
        raise SystemExit('Old-image scratch backup failed; original state retained')
    assert before == frozen_fingerprint(), 'Frozen source changed'
    verify_backup()
    print(json.dumps({'backup_verified': True, 'database_count': 3, 'old_policy_authenticated': True, 'source_files_unchanged': True, 'generation': active.generation, 'schema_before': 6}))


def preserve(baseline, current):
    for name, value in current.items():
        assert value['counts'] == baseline[name]['counts'], 'History count changed'
        if name == 'canonical_security':
            old = [tuple(x) for x in baseline[name]['identities']]
            assert [tuple(x) for x in value['identities']] == old, 'Identity or role changed'
            assert value['unrevoked_sessions'] == 0
            assert value['policy_versions'] == [(3,)]


def initialize(selected, candidate):
    from home_mcp_server.security.bootstrap import initialize_security_stores
    return initialize_security_stores(
        canonical_database=selected['canonical_security'], delivery_database=selected['email_delivery'],
        policy_file=candidate, context_key_file=Path(os.environ['HOME_MCP_SECURITY_CONTEXT_KEY_FILE']),
        delivery_key_file=Path(os.environ['HOME_MCP_SECURITY_DELIVERY_KEY_FILE']),
    )


def rehearse():
    verified, record = verify_backup()
    root = Path('/rehearsal')
    selected = paths(root)
    for name, destination in selected.items():
        destination.parent.mkdir(mode=0o700)
        shutil.copyfile(verified[name], destination)
        destination.chmod(0o600)
    candidate = Path('/policy/candidate.json')
    assert hashlib.sha256(candidate.read_bytes()).hexdigest() == record['candidate_sha256']
    result = initialize(selected, candidate)
    assert result.canonical_schema_version == 7 and result.delivery_schema_version == 1 and result.policy_version == 3
    preserve(record['baseline'], database_metadata(selected))
    print(json.dumps({'rehearsal_verified': True, 'canonical_schema': 7, 'delivery_schema': 1, 'policy_version': 3, 'history_and_identity_preserved': True, 'sessions_unrevoked': 0}))


def upgrade():
    from family_pwa.publication import apply_active_publication
    _, record = verify_backup()
    candidate = Path('/policy/candidate.json')
    assert hashlib.sha256(candidate.read_bytes()).hexdigest() == record['candidate_sha256']
    active = apply_active_publication('delivery-reconciler')
    assert active.generation == record['generation']
    result = initialize(active.paths, candidate)
    current = database_metadata(active.paths)
    preserve(record['baseline'], current)
    assert result.canonical_schema_version == 7 and result.policy_version == 3
    print(json.dumps({'upgrade_verified': True, 'canonical_schema': 7, 'delivery_schema': 1, 'policy_version': 3, 'generation_preserved': True, 'history_and_identity_preserved': True, 'sessions_unrevoked': 0}))


if __name__ == '__main__':
    if os.getenv('HOME_PWA_MAINTENANCE_APPROVED') != '1':
        raise SystemExit('Explicit approved offline maintenance is required')
    {'capture': capture, 'rehearse': rehearse, 'upgrade': upgrade}[sys.argv[1]]()
