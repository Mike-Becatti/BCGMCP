"""Offline Linux deployment-plan checks. No network, subprocesses or secret reads."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any


SCHEMAS = {'canonical_security': 8, 'family_pwa': 3, 'email_delivery': 1}
ROLE_DOMAINS = {
    'app': {'pwa', 'canonical', 'delivery', 'activation', 'policy', 'context_key', 'delivery_key', 'ingress_keyring', 'openai_key', 'todoist_key', 'trello_key', 'trello_token'},
    'ingress-proxy': {'policy', 'ingress_keyring'},
    'email-worker': {'delivery', 'activation', 'delivery_key', 'recipients', 'agentmail_key'},
    'delivery-reconciler': {'canonical', 'delivery', 'activation', 'policy', 'context_key', 'delivery_key'},
    'email-egress-proxy': set(),
    'tailscale': {'tailscale_state', 'tailscale_auth_key', 'serve_config'},
}
ROLE_NETWORKS = {
    'app': {'app-private', 'app-egress'},
    'ingress-proxy': {'app-private', 'tailnet-ingress'},
    'email-worker': {'email-worker-private'},
    'delivery-reconciler': set(),
    'email-egress-proxy': {'email-worker-private', 'email-proxy-egress'},
    'tailscale': {'tailnet-ingress', 'tailscale-control'},
}
FILES = {'policy', 'context_key', 'delivery_key', 'ingress_keyring', 'backup_hmac_key', 'openai_key', 'todoist_key', 'trello_key', 'trello_token', 'agentmail_key', 'recipients', 'tailscale_auth_key', 'activation_marker'}
DIRECTORIES = {'pwa', 'canonical', 'delivery', 'activation', 'backups'}
INTEGRATIONS = {'openai', 'todoist', 'trello', 'email', 'tailscale', 'calendar', 'home_assistant', 'ynab'}
FUTURE_OFF = {'calendar', 'home_assistant', 'ynab'}


def _linux_path(value: Any) -> bool:
    return (isinstance(value, str) and bool(value) and len(value) <= 4096
            and PurePosixPath(value).is_absolute() and '..' not in PurePosixPath(value).parts
            and not any(ord(char) < 32 for char in value))


def _permission_errors(mode: int, uid: int, gid: int, *, directory: bool) -> list[str]:
    errors = []
    if mode & 0o7000 or mode & 0o027:
        errors.append('permissions_too_broad')
    if directory:
        if not stat.S_ISDIR(mode) or uid != 10001 or gid != 10001 or mode & 0o700 != 0o700:
            errors.append('directory_not_private_runtime_owned')
    elif not stat.S_ISREG(mode):
        errors.append('regular_file_required')
    else:
        # POSIX selects one class; an owner cannot borrow a group's read bit.
        # Effective other-read is still rejected by the private-mode check above.
        read_bit = stat.S_IRUSR if uid == 10001 else stat.S_IRGRP if gid == 10001 else stat.S_IROTH
        if not mode & read_bit:
            errors.append('runtime_uid_cannot_read_file')
    return errors


def _check_path(path: str, *, directory: bool, minimum_size: int = 1, readonly_file: bool = False) -> list[str]:
    target = Path(path)
    try:
        for parent in (*reversed(target.parents), target):
            info = parent.lstat()
            if stat.S_ISLNK(info.st_mode):
                return ['symlink_ancestor_or_target']
            if parent != target and info.st_mode & 0o022:
                return ['writable_ancestor_requires_review']
        names = os.listxattr(target)
        if 'system.posix_acl_access' in names or 'system.posix_acl_default' in names:
            return ['extended_acl_requires_review']
        errors = _permission_errors(info.st_mode, info.st_uid, info.st_gid, directory=directory)
        if not directory and info.st_size < minimum_size:
            errors.append('file_metadata_size_too_small')
        if not directory and readonly_file and info.st_mode & 0o222:
            errors.append('readonly_file_required')
        return errors
    except (OSError, AttributeError):
        return ['path_or_permission_metadata_unavailable']


def evaluate(plan: Any, *, check_files: bool = False) -> dict[str, Any]:
    issues: list[dict[str, str]] = []

    def issue(component: str, code: str) -> None:
        issues.append({'component': component, 'code': code})

    keys = {'format_version', 'source_revision', 'image_digest', 'schemas', 'roles', 'files', 'directories', 'integrations', 'ingress', 'backup'}
    if not isinstance(plan, dict) or set(plan) != keys:
        return {'configuration_state': 'incomplete', 'issues': [{'component': 'plan', 'code': 'closed_plan_shape_required'}], 'connectivity_state': 'not_checked', 'application_verification_state': 'not_checked'}
    if type(plan['format_version']) is not int or plan['format_version'] != 1:
        issue('plan', 'unsupported_plan_format')
    if not isinstance(plan['source_revision'], str) or not re.fullmatch(r'[0-9a-f]{40}', plan['source_revision']):
        issue('source', 'reviewed_commit_required')
    if not isinstance(plan['image_digest'], str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', plan['image_digest']) or plan['image_digest'] == 'sha256:' + '0' * 64:
        issue('image', 'immutable_nonplaceholder_image_required')
    if plan['schemas'] != SCHEMAS or not isinstance(plan['schemas'], dict) or any(type(value) is not int for value in plan['schemas'].values()):
        issue('schemas', 'matching_release_schema_set_required')
    roles = plan['roles']
    if not isinstance(roles, dict) or set(roles) != set(ROLE_DOMAINS):
        issue('roles', 'exact_six_roles_required')
    else:
        for name, domains in ROLE_DOMAINS.items():
            role = roles[name]
            fields = {'mount_domains', 'networks', 'read_only_root', 'host_ports', 'uid', 'network_mode'}
            if not isinstance(role, dict) or set(role) != fields:
                issue(name, 'closed_role_shape_required')
                continue
            if not isinstance(role['mount_domains'], list) or not all(isinstance(item, str) for item in role['mount_domains']) or set(role['mount_domains']) != domains:
                issue(name, 'role_mount_boundary_mismatch')
            if not isinstance(role['networks'], list) or not all(isinstance(item, str) for item in role['networks']) or set(role['networks']) != ROLE_NETWORKS[name]:
                issue(name, 'role_network_boundary_mismatch')
            if role['read_only_root'] is not True or role['host_ports'] != []:
                issue(name, 'readonly_unpublished_service_required')
            if type(role['uid']) is not int or role['uid'] != (0 if name == 'tailscale' else 10001):
                issue(name, 'runtime_uid_mismatch')
            if role['network_mode'] != ('none' if name == 'delivery-reconciler' else 'compose'):
                issue(name, 'network_mode_mismatch')
    if (plan['ingress'] != {'https_port': 443, 'upstream': 'http://ingress-proxy:8081', 'funnel': False, 'tailnet_only': True}
            or type(plan['ingress'].get('https_port')) is not int
            or plan['ingress'].get('funnel') is not False or plan['ingress'].get('tailnet_only') is not True):
        issue('ingress', 'private_https_serve_shape_required')
    for group, required in (('files', FILES), ('directories', DIRECTORIES)):
        values = plan[group]
        if not isinstance(values, dict) or set(values) != required:
            issue(group, 'exact_path_metadata_required')
            continue
        for label, value in values.items():
            if not _linux_path(value):
                issue(label, 'absolute_linux_path_required')
            elif check_files and sys.platform == 'linux':
                for code in _check_path(value, directory=group == 'directories',
                                        minimum_size=32 if label in {'context_key', 'delivery_key', 'backup_hmac_key'} else 1,
                                        readonly_file=group == 'files' and label != 'activation_marker'):
                    issue(label, code)
    if check_files and sys.platform != 'linux':
        issue('filesystem', 'linux_permission_check_required')
    if isinstance(plan['files'], dict) and isinstance(plan['directories'], dict):
        key, backups = plan['files'].get('backup_hmac_key'), plan['directories'].get('backups')
        if _linux_path(key) and _linux_path(backups) and PurePosixPath(key).is_relative_to(PurePosixPath(backups)):
            issue('backup_hmac_key', 'key_must_be_outside_backup_storage')
    integrations = plan['integrations']
    if not isinstance(integrations, dict) or set(integrations) != INTEGRATIONS or any(type(value) is not bool for value in integrations.values()):
        issue('integrations', 'explicit_boolean_integration_set_required')
        integrations = {}
    for name in FUTURE_OFF:
        if integrations.get(name) is not False:
            issue(name, 'not_in_current_release_keep_disabled')
    backup = plan['backup']
    if (not isinstance(backup, dict) or set(backup) != {'format_version', 'retention', 'encrypted_offhost_configured'}
            or type(backup.get('format_version')) is not int or backup.get('format_version') != 2 or type(backup.get('retention')) is not int
            or backup.get('retention', 0) < 2 or type(backup.get('encrypted_offhost_configured')) is not bool):
        issue('backup', 'version_two_retention_configuration_required')
    state = 'incomplete' if issues else 'configured' if check_files else 'planned'
    return {
        'configuration_state': state, 'filesystem_checked': check_files,
        'connectivity_state': 'not_checked', 'application_verification_state': 'not_checked',
        'integrations': {name: 'disabled' if value is False else 'configured' if state == 'configured' else 'configuration_declared' for name, value in integrations.items()},
        'issues': issues,
        'remaining_operator_checks': ['actual_image_and_effective_mounts', 'key_material_distinctness_and_provisioning', 'encrypted_offhost_restore_drill', 'host_access_and_tailnet_identity', 'signed_generation_and_application_acceptance'],
        'backup_encryption': 'declared_not_verified' if isinstance(backup, dict) and backup.get('encrypted_offhost_configured') is True else 'not_configured',
        'automatic_schedule_installed': False,
        'limits': 'Plan/stat metadata only. No secret contents, private database rows, network, subprocesses, schedules or runtime state inspected or changed.',
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plan', type=Path, help='Nonsecret operations metadata JSON, never raw Docker inspect or a security policy.')
    parser.add_argument('--check-files', action='store_true', help='Linux lstat/permission/ACL-name checks only; does not open referenced files.')
    args = parser.parse_args()
    try:
        plan = json.loads(args.plan.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError):
        print(json.dumps({'configuration_state': 'incomplete', 'issues': [{'component': 'plan', 'code': 'plan_unavailable_or_invalid'}]}))
        return 2
    result = evaluate(plan, check_files=args.check_files)
    print(json.dumps(result, sort_keys=True))
    return 2 if result['configuration_state'] == 'incomplete' else 0


if __name__ == '__main__':
    raise SystemExit(main())
