"""Offline task-feature maintenance. Never loads operational security/providers.

The running schema-7 image captures backup; the exact reviewed feature image
rehearses/migrates copies. All source writers must be stopped by the operator.
"""
from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys

import chat_maintenance as base


OLD_SCHEMAS = {'family_pwa': 2, 'canonical_security': 7, 'email_delivery': 1}
NEW_SCHEMAS = {'family_pwa': 3, 'canonical_security': 8, 'email_delivery': 1}
NEW_TABLES = {'family_pwa': {'task_action_ui'}, 'canonical_security': {'policy_connector_directories', 'prepared_mutation_plans'}, 'email_delivery': set()}
MUTABLE_COLUMNS = {'households': {'policy_version'}, 'memberships': {'session_version'}, 'sessions': {'revoked_at', 'revocation_reason'}}
AUTHENTICATED_FILES = {
    'old-policy4.json': b'home-pwa-task-upgrade-policy-v1\0',
    'recipients-five.json': b'home-pwa-task-upgrade-recipients-v1\0',
    'task-upgrade.json': b'home-pwa-task-upgrade-record-v1\0',
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def quote(value):
    return '"' + value.replace('"', '""') + '"'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), default=lambda item: {'blob': item.hex()}).encode()


def row_digest(rows):
    return digest(canonical(sorted(canonical(list(row)).decode() for row in rows)))


def runtime_fingerprint(root=Path('/app')):
    result = {}
    for directory in ('home_mcp_server', 'backend/family_pwa', 'static'):
        for path in sorted((root / directory).rglob('*')):
            if path.is_symlink():
                raise ValueError('Runtime source contains a redirected file')
            if not path.is_file() or path.suffix not in {'.py', '.sql', '.html', '.js', '.css', '.svg', '.webmanifest'}:
                continue
            raw = path.read_bytes()
            # Git archives normalize text line endings; bind that same content.
            if path.suffix in {'.py', '.sql'}:
                raw = raw.replace(b'\r\n', b'\n')
            result[str(path.relative_to(root))] = digest(raw)
    require(bool(result), 'Runtime fingerprint is empty')
    return result


def _historical_filter(name, table):
    if name != 'canonical_security': return ''
    if table in {'permission_overrides', 'role_permissions', 'policy_person_labels'}: return ' WHERE policy_version<=4'
    if table == 'policy_versions': return ' WHERE version<=4'
    if table == 'security_schema_versions': return ' WHERE version<=7'
    return ''


def snapshot(selected, template=None):
    """Only column names/counts/digests enter the authenticated private record."""
    result = {}
    for name, path in selected.items():
        with closing(sqlite3.connect(path)) as db:
            require(db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok', 'Database integrity failed')
            table_names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            prior = template[name]['tables'] if template else None
            if prior:
                require(set(prior).issubset(table_names), 'Existing table disappeared')
                require(table_names - set(prior) == NEW_TABLES[name], 'Unexpected migration table set')
            tables = {}
            for table in sorted(prior if prior else table_names):
                actual_columns = [row[1] for row in db.execute('PRAGMA table_info(' + quote(table) + ')')]
                ignored = MUTABLE_COLUMNS.get(table, set()) if name == 'canonical_security' else set()
                columns = prior[table]['columns'] if prior else [c for c in actual_columns if c not in ignored]
                require(set(columns).issubset(actual_columns), 'Existing column disappeared')
                if prior:
                    expected_added = {'proposal_kind'} if name == 'canonical_security' and table == 'mutation_proposals' else set()
                    require(set(actual_columns) - set(columns) - ignored == expected_added, 'Undocumented migration column change')
                selection = ','.join(map(quote, columns)) if columns else '1'
                rows = db.execute('SELECT ' + selection + ' FROM ' + quote(table) + _historical_filter(name, table)).fetchall()
                tables[table] = {'columns': columns, 'count': len(rows), 'sha256': row_digest(rows)}
            value = {'schema': db.execute('PRAGMA user_version').fetchone()[0], 'tables': tables}
            if name == 'canonical_security':
                value['policy_versions'] = [row[0] for row in db.execute('SELECT policy_version FROM households')]
                value['member_count'] = db.execute('SELECT count(*) FROM memberships').fetchone()[0]
                value['member_versions'] = row_digest(db.execute('SELECT id,session_version FROM memberships').fetchall())
                value['next_member_versions'] = row_digest(db.execute('SELECT id,session_version+1 FROM memberships').fetchall())
                value['unrevoked_sessions'] = db.execute('SELECT count(*) FROM sessions WHERE revoked_at IS NULL').fetchone()[0]
                session_columns = [r[1] for r in db.execute('PRAGMA table_info(sessions)')]
                id_index = session_columns.index('id')
                revoked_index = session_columns.index('revoked_at')
                value['already_revoked'] = {digest(str(row[id_index]).encode()): row_digest([row]) for row in db.execute('SELECT * FROM sessions').fetchall() if row[revoked_index] is not None}
                value['executing_proposals'] = db.execute("SELECT count(*) FROM mutation_proposals WHERE state IN ('claimed','executing')").fetchone()[0]
                value['legacy_inflight_delivery'] = db.execute("SELECT count(*) FROM email_delivery_outbox WHERE state IN ('pending','claimed','executing')").fetchone()[0] if 'email_delivery_outbox' in table_names else 0
                value['proposal_states'] = dict(db.execute('SELECT state,count(*) FROM mutation_proposals GROUP BY state'))
                value['descriptor_ids'] = [row[0] for row in db.execute('SELECT descriptor_id FROM tool_descriptors ORDER BY descriptor_id')] if 'tool_descriptors' in table_names else []
                if prior:
                    require(db.execute("SELECT count(*) FROM mutation_proposals WHERE proposal_kind!='legacy'").fetchone()[0] == 0, 'Old proposal kind changed')
                    require(db.execute('SELECT count(*) FROM prepared_mutation_plans').fetchone()[0] == 0, 'Migration invented a prepared plan')
                    for row in db.execute('SELECT * FROM sessions').fetchall():
                        key = digest(str(row[id_index]).encode())
                        if key in template[name]['already_revoked']:
                            require(row_digest([row]) == template[name]['already_revoked'][key], 'Previously revoked session changed')
                        else:
                            require(row[revoked_index] is not None and row[session_columns.index('revocation_reason')] == 'policy_version_changed', 'Old active session was not revoked by the policy bump')
            elif name == 'email_delivery':
                value['inflight'] = db.execute("SELECT count(*) FROM email_deliveries WHERE state IN ('pending','claimed','executing')").fetchone()[0]
            elif name == 'family_pwa':
                value['submitted'] = db.execute("SELECT count(*) FROM pending_actions WHERE status='submitted'").fetchone()[0]
                if prior: require(db.execute('SELECT count(*) FROM task_action_ui').fetchone()[0] == 0, 'Migration invented a UI action')
            result[name] = value
    return result


def safe_to_capture(value):
    require({name: entry['schema'] for name, entry in value.items()} == OLD_SCHEMAS, 'Unexpected source schema')
    security = value['canonical_security']
    require(security['policy_versions'] == [4] and security['member_count'] == 5, 'Unexpected source policy/members')
    require(security['executing_proposals'] == 0 and security['legacy_inflight_delivery'] == 0 and value['email_delivery']['inflight'] == 0 and value['family_pwa']['submitted'] == 0, 'An operation is still in flight; reconcile before maintenance')


def verify_preserved(before, after):
    require({name: entry['schema'] for name, entry in after.items()} == NEW_SCHEMAS, 'Target schema mismatch')
    for name in before:
        for table, original in before[name]['tables'].items():
            if name == 'canonical_security' and table == 'tool_descriptors':
                # A current registry cache, not immutable proposal/audit history.
                # Canonical seed refreshes active flags/timestamps and definitions;
                # migrate() verifies its exact candidate projection separately.
                continue
            require(original == after[name]['tables'][table], 'Existing old-column history/count/digest changed')
    old, new = before['canonical_security'], after['canonical_security']
    require(new['policy_versions'] == [5] and new['member_count'] == 5, 'Target policy/member mismatch')
    require(new['member_versions'] == old['next_member_versions'], 'Membership session version did not increase exactly once')
    require(new['unrevoked_sessions'] == 0 and new['proposal_states'] == old['proposal_states'], 'Session invalidation or proposal truth changed')


def read_inputs():
    root = Path('/policy')
    raw = {name: (root / name).read_bytes() for name in ('old.json', 'candidate.json', 'recipients.json', 'feature-runtime.json', 'plan.json')}
    plan = json.loads(raw['plan.json'])
    for field, name in (('base_policy_sha256', 'old.json'), ('candidate_sha256', 'candidate.json'), ('recipients_sha256', 'recipients.json'), ('feature_runtime_sha256', 'feature-runtime.json')):
        require(digest(raw[name]) == plan[field], 'Reviewed maintenance input changed')
    for field in ('old_image', 'feature_image'):
        require(re.fullmatch(r'sha256:[a-f0-9]{64}', plan[field]) is not None, 'Exact local image IDs required')
    require(re.fullmatch(r'[a-f0-9]{40}', plan['feature_commit']) is not None, 'Exact committed feature source required')
    old, candidate, recipients, proof = (json.loads(raw[name]) for name in ('old.json', 'candidate.json', 'recipients.json', 'feature-runtime.json'))
    require(old['household']['policy_version'] == 4 and candidate['household'] == dict(old['household'], policy_version=5), 'Policy 4 to 5 household drift')
    require(len(old['members']) == 5 and old['members'] == candidate['members'], 'Existing five-member identity/role drift')
    require(old.get('person_labels') == candidate.get('person_labels'), 'Canonical person-label drift')
    require(set(recipients) == {'recipients'} and len(recipients['recipients']) == 5 and set(recipients['recipients']) == {m['login'] for m in old['members']}, 'Permanent recipient directory changed')
    require(all(r.get('ownership_scope') != 'any' for r in candidate['rules']), 'Task policy must not broaden to ANY')
    require(not any('snapshot' in r['operation'] or r['action'] in {'delete', 'administer'} for r in candidate['rules']), 'Forbidden grant in candidate')
    require(proof['image_id'] == plan['feature_image'] and proof['commit'] == plan['feature_commit'], 'Feature image/source proof mismatch')
    require(isinstance(proof['runtime_sha256'], dict) and bool(proof['runtime_sha256']), 'Missing feature runtime proof')
    return raw, plan, candidate, proof


def authenticated_write(name, raw):
    base.private_write(base.BACKUPS / name, raw)
    base.private_write(base.BACKUPS / (name + '.hmac'), base.signature(raw, AUTHENTICATED_FILES[name]))


def authenticated_read(name):
    raw = (base.BACKUPS / name).read_bytes()
    require(hmac.compare_digest((base.BACKUPS / (name + '.hmac')).read_bytes(), base.signature(raw, AUTHENTICATED_FILES[name])), 'Authenticated recovery input failed')
    return raw


def verify_backup():
    sets = list(base.BACKUPS.glob('recovery-*'))
    require(len(sets) == 1, 'Expected one coordinated recovery set')
    recovery = sets[0]
    raw = (recovery / 'manifest.json').read_bytes()
    expected = hmac.new(base.KEY.read_bytes().strip(), raw, hashlib.sha256).hexdigest()
    require(hmac.compare_digest((recovery / 'manifest.hmac').read_text().strip(), expected), 'Backup manifest authentication failed')
    manifest = json.loads(raw)
    require(manifest['format_version'] == 2 and set(manifest['files']) == set(base.DATABASES), 'Recovery set incomplete')
    selected = {}
    for name, entry in manifest['files'].items():
        require(entry['file'] == base.DATABASES[name], 'Unexpected recovery path')
        path = recovery / entry['file']
        require(path.stat().st_size == entry['size'] and digest(path.read_bytes()) == entry['sha256'], 'Recovery file digest failed')
        with closing(sqlite3.connect(f'file:{path}?mode=ro&immutable=1', uri=True)) as db:
            require(db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok', 'Recovery integrity failed')
        selected[name] = path
    record = json.loads(authenticated_read('task-upgrade.json'))
    require(digest(authenticated_read('old-policy4.json')) == record['inputs']['old.json'], 'Old policy recovery mismatch')
    require(digest(authenticated_read('recipients-five.json')) == record['inputs']['recipients.json'], 'Recipient recovery mismatch')
    return selected, record


def capture():
    from family_pwa.publication import apply_active_publication
    raw, plan, _, proof = read_inputs()
    require(not any(base.BACKUPS.iterdir()), 'Backup volume must be fresh')
    before = base.frozen_fingerprint()
    scratch = Path('/scratch')
    for name in ('data', 'security', 'delivery', 'activation'):
        shutil.copytree(Path('/source') / name, scratch / name)
        for path in [scratch / name, *(scratch / name).rglob('*')]: path.chmod(0o700 if path.is_dir() else 0o600)
    os.environ.update(base.env_paths(scratch))
    active = apply_active_publication('backup')
    require(active.generation is not None, 'A signed active generation is required')
    baseline = snapshot(active.paths)
    safe_to_capture(baseline)
    completed = subprocess.run([sys.executable, '-m', 'family_pwa.verified_start', 'backup'], capture_output=True)
    require(completed.returncode == 0, 'Old-image coordinated backup failed; live state untouched')
    require(before == base.frozen_fingerprint(), 'Frozen sources changed')
    require({k: digest(v) for k, v in read_inputs()[0].items()} == {k: digest(v) for k, v in raw.items()}, 'Inputs changed during capture')
    record = {'generation': active.generation, 'baseline': baseline, 'inputs': {name: digest(value) for name, value in raw.items()}, 'old_runtime_sha256': runtime_fingerprint(), 'plan': plan, 'feature_proof': proof, 'frozen_sources': before}
    authenticated_write('old-policy4.json', raw['old.json'])
    authenticated_write('recipients-five.json', raw['recipients.json'])
    authenticated_write('task-upgrade.json', canonical(record))
    verify_backup()
    print(json.dumps({'backup_verified': True, 'database_count': 3, 'old_policy4_recipient5_authenticated': True, 'source_unchanged': True, 'source_schemas': OLD_SCHEMAS, 'proposal_states_preserved': True, 'active_sessions_before': baseline['canonical_security']['unrevoked_sessions']}))


def migrate(selected, record):
    from family_pwa.database import Database
    raw, _, candidate, proof = read_inputs()
    require(record['inputs'] == {name: digest(value) for name, value in raw.items()}, 'Approved inputs changed since backup')
    require(record['feature_proof'] == proof and runtime_fingerprint() == proof['runtime_sha256'], 'Wrong feature image/runtime content')
    require(snapshot(selected) == record['baseline'], 'Source data changed since capture')
    result = base.initialize(selected, Path('/policy/candidate.json'))
    Database(selected['family_pwa'])
    require(result.canonical_schema_version == 8 and result.delivery_schema_version == 1 and result.policy_version == 5, 'Canonical migration/seed result mismatch')
    after = snapshot(selected, record['baseline'])
    verify_preserved(record['baseline'], after)
    # Read back only the target policy's exact principal grants/directories.
    with closing(sqlite3.connect(selected['canonical_security'])) as db:
        registry_fields = ('descriptor_id', 'descriptor_version', 'tool_name', 'action', 'exact_operation', 'risk_class', 'resource_type', 'static_resource_id', 'connector_audience')
        active_registry = sorted(db.execute('SELECT ' + ','.join(registry_fields) + ' FROM tool_descriptors WHERE active=1').fetchall())
        expected_registry = sorted((d['descriptor_id'], d.get('descriptor_version', 1), d['tool_name'], d['action'], d['operation'], d.get('risk_class', 'standard'), d['resource_type'], d['resource_id'], d['connector_audience']) for d in candidate['descriptors'])
        require(active_registry == expected_registry, 'Seeded active descriptor cache differs from candidate')
        require({row[0] for row in db.execute('SELECT descriptor_id FROM tool_descriptors')} == set(record['baseline']['canonical_security']['descriptor_ids']) | {d['descriptor_id'] for d in candidate['descriptors']}, 'Descriptor cache was deleted or gained an unknown entry')
        expected = sorted((r['id'], r['principal_id'], r['action'], r['operation'], r['resource_type'], r.get('resource_id'), r.get('collection_id'), r.get('ownership_scope', 'any')) for r in candidate['rules'])
        actual = sorted(db.execute('SELECT id,principal_id,action,exact_operation,resource_type,resource_id,collection_id,ownership_scope FROM permission_overrides WHERE policy_version=5').fetchall())
        require(actual == expected and db.execute('SELECT count(*) FROM role_permissions WHERE policy_version=5').fetchone()[0] == 0, 'Seeded grants differ from candidate')
        from home_mcp_server.security.factory_config import load_factory_config
        configured = load_factory_config(Path('/policy/candidate.json'))
        stored = [json.loads(row[0]) for row in db.execute('SELECT directory_json FROM policy_connector_directories WHERE policy_version=5 ORDER BY connector_audience,collection_id')]
        require(stored == configured.connector_directories.to_json(), 'Seeded connector directory differs from candidate')


def rehearse():
    verified, record = verify_backup()
    selected = base.paths(Path('/rehearsal'))
    for name, path in selected.items():
        path.parent.mkdir(mode=0o700)
        shutil.copyfile(verified[name], path)
        path.chmod(0o600)
    migrate(selected, record)
    print(json.dumps({'rehearsal_verified': True, 'target_schemas': NEW_SCHEMAS, 'policy': 5, 'five_ids_roles_preserved': True, 'old_column_history_preserved': True, 'proposal_truth_preserved': True, 'sessions_revoked': True, 'live_applied': False}))


def upgrade():
    from family_pwa.publication import apply_active_publication
    require(os.getenv('HOME_PWA_TASK_FEATURE_LIVE_APPROVED') == '1', 'Live migration requires reviewed execution go-ahead')
    _, record = verify_backup()
    active = apply_active_publication('backup')
    require(active.generation == record['generation'], 'Active generation changed')
    migrate(active.paths, record)
    print(json.dumps({'upgrade_verified': True, 'target_schemas': NEW_SCHEMAS, 'policy': 5, 'same_generation': True, 'five_ids_roles_history_preserved': True, 'sessions_revoked': True}))


if __name__ == '__main__':
    require(os.getenv('HOME_PWA_MAINTENANCE_APPROVED') == '1', 'Explicit offline maintenance required')
    {'capture': capture, 'rehearse': rehearse, 'upgrade': upgrade}[sys.argv[1]]()
