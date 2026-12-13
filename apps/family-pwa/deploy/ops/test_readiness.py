"""Public metadata fixtures only: never inspect live paths, secrets or Docker."""
from contextlib import redirect_stdout
import configparser
import io
import json
from pathlib import Path
import socket
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import readiness


class ReadinessTests(unittest.TestCase):
    def plan(self):
        value = json.loads(Path(__file__).with_name('readiness.example.json').read_text(encoding='utf-8'))
        value['source_revision'] = 'c956d002af8f0034eba889c15038b37fbafd4cba'
        value['image_digest'] = 'sha256:' + '1' * 64
        return value

    def codes(self, result):
        return {item['code'] for item in result['issues']}

    def test_valid_plan_is_never_connected_or_verified_and_reads_no_referenced_file(self):
        plan = self.plan()
        with patch.object(Path, 'lstat', side_effect=AssertionError('No stat in plan mode')), patch.object(Path, 'read_bytes', side_effect=AssertionError('No secret reads')), patch.object(socket.socket, 'connect', side_effect=AssertionError('No network')):
            result = readiness.evaluate(plan)
        self.assertEqual(result['configuration_state'], 'planned')
        self.assertEqual(result['connectivity_state'], 'not_checked')
        self.assertEqual(result['application_verification_state'], 'not_checked')
        self.assertFalse(result['automatic_schedule_installed'])
        self.assertEqual(result['backup_encryption'], 'not_configured')

    def test_complete_linux_stat_checks_only_establish_configured_not_live_success(self):
        plan = self.plan()
        plan['backup']['encrypted_offhost_configured'] = True
        with patch.object(readiness.sys, 'platform', 'linux'), patch.object(readiness, '_check_path', return_value=[]), patch.object(Path, 'read_bytes', side_effect=AssertionError('No secret reads')):
            result = readiness.evaluate(plan, check_files=True)
        self.assertEqual(result['configuration_state'], 'configured')
        self.assertEqual(result['application_verification_state'], 'not_checked')
        self.assertEqual(result['backup_encryption'], 'declared_not_verified')
        self.assertIn('encrypted_offhost_restore_drill', result['remaining_operator_checks'])

    def test_schedule_examples_cannot_silently_enable_bare_backups(self):
        folder = Path(__file__).with_name('templates')
        service, timer = configparser.ConfigParser(interpolation=None), configparser.ConfigParser(interpolation=None)
        service.read(folder / 'family-backup.service.example', encoding='utf-8')
        timer.read(folder / 'family-backup.timer.example', encoding='utf-8')
        self.assertEqual(service['Service']['ExecStart'], '/usr/bin/false')
        self.assertEqual(service['Service']['PrivateNetwork'], 'true')
        self.assertNotIn('Install', service)
        self.assertNotIn('Install', timer)
        self.assertEqual(timer['Timer']['Persistent'], 'false')
        self.assertTrue(timer['Timer']['OnCalendar'].endswith(' UTC'))

    def test_disabled_future_integrations_cannot_be_turned_on_by_metadata(self):
        for name in ('calendar', 'home_assistant', 'ynab'):
            with self.subTest(name=name):
                plan = self.plan()
                self.assertEqual(readiness.evaluate(plan)['integrations'][name], 'disabled')
                plan['integrations'][name] = True
                self.assertIn('not_in_current_release_keep_disabled', self.codes(readiness.evaluate(plan)))

    def test_worker_cannot_declare_canonical_app_or_unrelated_credentials(self):
        for domain in ('canonical', 'context_key', 'pwa', 'openai_key', 'todoist_key', 'ingress_keyring', 'docker_socket'):
            with self.subTest(domain=domain):
                plan = self.plan()
                plan['roles']['email-worker']['mount_domains'].append(domain)
                self.assertIn('role_mount_boundary_mismatch', self.codes(readiness.evaluate(plan)))

    def test_worker_and_reconciler_network_boundary_is_required(self):
        for role, network in (('email-worker', 'app-private'), ('email-worker', 'tailnet-ingress'), ('delivery-reconciler', 'email-proxy-egress')):
            with self.subTest(role=role, network=network):
                plan = self.plan()
                plan['roles'][role]['networks'].append(network)
                self.assertIn('role_network_boundary_mismatch', self.codes(readiness.evaluate(plan)))
        plan = self.plan()
        plan['roles']['delivery-reconciler']['network_mode'] = 'compose'
        self.assertIn('network_mode_mismatch', self.codes(readiness.evaluate(plan)))

    def test_unpublished_https_path_and_no_funnel_are_required(self):
        plan = self.plan()
        plan['roles']['app']['host_ports'] = ['127.0.0.1:8080:8080']
        self.assertIn('readonly_unpublished_service_required', self.codes(readiness.evaluate(plan)))
        for change in ({'funnel': True}, {'funnel': 0}, {'upstream': 'http://app:8080'}, {'https_port': 80}):
            with self.subTest(change=change):
                plan = self.plan()
                plan['ingress'].update(change)
                self.assertIn('private_https_serve_shape_required', self.codes(readiness.evaluate(plan)))

    def test_hmac_material_inside_backup_storage_is_rejected(self):
        plan = self.plan()
        plan['files']['backup_hmac_key'] = plan['directories']['backups'] + '/hmac.key'
        self.assertIn('key_must_be_outside_backup_storage', self.codes(readiness.evaluate(plan)))

    def test_old_future_or_mixed_schema_sets_and_weak_retention_are_rejected(self):
        for change in ({'canonical_security': 7}, {'canonical_security': 9}, {'family_pwa': 2}, {'email_delivery': 2}, {'canonical_security': 8.0}):
            with self.subTest(change=change):
                plan = self.plan()
                plan['schemas'].update(change)
                self.assertIn('matching_release_schema_set_required', self.codes(readiness.evaluate(plan)))
        for version, retention in ((1, 14), (2, 1), (2, True)):
            plan = self.plan()
            plan['backup'].update(format_version=version, retention=retention)
            self.assertIn('version_two_retention_configuration_required', self.codes(readiness.evaluate(plan)))

    def test_public_example_placeholders_are_not_deployment_ready(self):
        plan = json.loads(Path(__file__).with_name('readiness.example.json').read_text(encoding='utf-8'))
        self.assertEqual(readiness.evaluate(plan)['configuration_state'], 'incomplete')

    def test_cli_example_refuses_execution_readiness_without_checking_live_paths(self):
        output = io.StringIO()
        example = str(Path(__file__).with_name('readiness.example.json'))
        with patch.object(readiness.sys, 'argv', ['readiness.py', example]), patch.object(readiness, '_check_path', side_effect=AssertionError('No live paths')), redirect_stdout(output):
            status = readiness.main()
        self.assertEqual(status, 2)
        report = json.loads(output.getvalue())
        self.assertEqual(report['configuration_state'], 'incomplete')
        self.assertEqual(report['connectivity_state'], 'not_checked')

    def test_closed_metadata_never_accepts_connected_claims_or_echoes_private_values(self):
        plan = self.plan()
        plan['connected'] = 'PRIVATE-MARKER-MUST-NOT-BE-ECHOED'
        result = readiness.evaluate(plan)
        self.assertEqual(result['configuration_state'], 'incomplete')
        self.assertNotIn(plan['connected'], json.dumps(result))

    def test_windows_checks_do_not_pretend_posix_bits_are_an_acl_proof(self):
        with patch.object(readiness.sys, 'platform', 'win32'), patch.object(readiness, '_check_path', side_effect=AssertionError('Do not interpret Windows stat as Linux permissions')):
            result = readiness.evaluate(self.plan(), check_files=True)
        self.assertIn('linux_permission_check_required', self.codes(result))
        self.assertEqual(result['configuration_state'], 'incomplete')

    def test_referenced_paths_are_absolute_and_cannot_escape_through_dotdot(self):
        for value in ('relative/key', '/srv/config/../other/key', '/srv/config/\x00key'):
            plan = self.plan()
            plan['files']['context_key'] = value
            self.assertIn('absolute_linux_path_required', self.codes(readiness.evaluate(plan)))

    def test_posix_permission_metadata_requires_readable_private_regular_files(self):
        self.assertEqual(readiness._permission_errors(stat.S_IFREG | 0o440, 0, 10001, directory=False), [])
        self.assertIn('runtime_uid_cannot_read_file', readiness._permission_errors(stat.S_IFREG | 0o400, 0, 0, directory=False))
        self.assertIn('permissions_too_broad', readiness._permission_errors(stat.S_IFREG | 0o444, 10001, 10001, directory=False))
        self.assertIn('directory_not_private_runtime_owned', readiness._permission_errors(stat.S_IFDIR | 0o700, 0, 0, directory=True))

    def test_posix_owner_group_other_read_matrix_never_falls_through_a_matching_class(self):
        cases = [
            # A runtime owner with no owner-read cannot borrow group/other read.
            (0o040, 10001, 10001, False),
            (0o004, 10001, 12345, False),
            (0o400, 10001, 12345, True),
            (0o440, 10001, 10001, True),
            # A non-owner in the runtime group uses group bits, not owner/other.
            (0o400, 0, 10001, False),
            (0o004, 0, 10001, False),
            (0o040, 0, 10001, True),
            (0o440, 0, 10001, True),
            # With neither match, only other-read is effective, but it is unsafe.
            (0o440, 0, 12345, False),
            (0o004, 0, 12345, True),
        ]
        for permissions, uid, gid, readable in cases:
            with self.subTest(permissions=oct(permissions), uid=uid, gid=gid):
                errors = readiness._permission_errors(stat.S_IFREG | permissions, uid, gid, directory=False)
                self.assertEqual('runtime_uid_cannot_read_file' not in errors, readable)
                if permissions & 0o007:
                    self.assertIn('permissions_too_broad', errors, 'effective world read is never an accepted private-file layout')

    def test_runtime_directory_requires_exact_uid_gid_and_owner_read_write_traverse(self):
        cases = [
            (0o700, 10001, 10001, True),
            (0o600, 10001, 10001, False),  # No owner traversal.
            (0o500, 10001, 10001, False),  # No owner write.
            (0o300, 10001, 10001, False),  # No owner read.
            (0o070, 10001, 10001, False),  # Group rwx cannot replace owner bits.
            (0o007, 10001, 10001, False),  # Other rwx cannot replace owner bits.
            (0o700, 10001, 12345, False),  # Documented runtime group is required.
            (0o070, 0, 10001, False),      # Group access is not runtime ownership.
        ]
        for permissions, uid, gid, accepted in cases:
            with self.subTest(permissions=oct(permissions), uid=uid, gid=gid):
                errors = readiness._permission_errors(stat.S_IFDIR | permissions, uid, gid, directory=True)
                self.assertEqual('directory_not_private_runtime_owned' not in errors, accepted)

    def test_linux_stat_pipeline_never_reports_configured_for_wrong_effective_class_or_gid(self):
        plan = self.plan()
        files = {Path(value) for value in plan['files'].values()}
        directories = {Path(value) for value in plan['directories'].values()}
        key = Path(plan['files']['context_key'])
        canonical = Path(plan['directories']['canonical'])
        cases = [
            (None, None, None),
            ((0o040, 10001, 10001), None, ('context_key', 'runtime_uid_cannot_read_file')),
            ((0o400, 0, 10001), None, ('context_key', 'runtime_uid_cannot_read_file')),
            ((0o004, 0, 12345), None, ('context_key', 'permissions_too_broad')),
            (None, 12345, ('canonical', 'directory_not_private_runtime_owned')),
        ]
        for key_metadata, directory_gid, expected in cases:
            with self.subTest(key_metadata=key_metadata, directory_gid=directory_gid):
                def info(path):
                    if path in files:
                        mode, uid, gid = key_metadata if path == key and key_metadata else (0o400, 10001, 10001)
                        return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=uid, st_gid=gid, st_size=128)
                    if path in directories:
                        return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=10001, st_gid=directory_gid if path == canonical and directory_gid else 10001)
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
                with patch.object(readiness.sys, 'platform', 'linux'), patch.object(Path, 'lstat', info), patch.object(readiness.os, 'listxattr', return_value=[], create=True), patch.object(Path, 'read_bytes', side_effect=AssertionError('No secret reads')):
                    result = readiness.evaluate(plan, check_files=True)
                if expected:
                    self.assertEqual(result['configuration_state'], 'incomplete')
                    self.assertIn({'component': expected[0], 'code': expected[1]}, result['issues'])
                else:
                    self.assertEqual(result['configuration_state'], 'configured')
                self.assertEqual(result['connectivity_state'], 'not_checked')

    def test_path_checker_rejects_symlink_ancestor_and_never_opens_contents(self):
        target = Path('/srv/family/key')
        def info(path):
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777 if path.name == 'family' else stat.S_IFDIR | 0o755)
        with patch.object(Path, 'lstat', info), patch.object(Path, 'read_bytes', side_effect=AssertionError('No secret read')):
            self.assertEqual(readiness._check_path(str(target), directory=False), ['symlink_ancestor_or_target'])

    def test_path_checker_reads_acl_names_only_and_rejects_writable_short_keys(self):
        target = Path('/srv/family/key')
        def info(path):
            if path == target:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=10001, st_gid=10001, st_size=4)
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)
        with patch.object(Path, 'lstat', info), patch.object(readiness.os, 'listxattr', return_value=[], create=True), patch.object(Path, 'read_bytes', side_effect=AssertionError('No secret read')):
            result = readiness._check_path(str(target), directory=False, minimum_size=32, readonly_file=True)
        self.assertEqual(set(result), {'file_metadata_size_too_small', 'readonly_file_required'})
        with patch.object(Path, 'lstat', info), patch.object(readiness.os, 'listxattr', return_value=['system.posix_acl_access'], create=True):
            self.assertEqual(readiness._check_path(str(target), directory=False), ['extended_acl_requires_review'])


if __name__ == '__main__':
    unittest.main()
