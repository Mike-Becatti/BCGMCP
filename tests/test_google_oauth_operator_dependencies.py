"""Self-contained operator package contract; no OAuth/network/setup calls.

Run directly from any clean source snapshot using the new isolated environment.
Only installed SDK metadata/imports and the public project/lock files are used.
"""
import importlib
from importlib import metadata
import inspect
from pathlib import Path
import platform
import re
import socket
import sys
import unittest
from unittest.mock import patch

if sys.version_info >= (3, 11):
    import tomllib
else:
    tomllib = None


ROOT = Path(__file__).resolve().parents[1]
PINS = {
    'certifi': '2026.11.20', 'cffi': '2.1.1', 'charset-normalizer': '3.5.3',
    'cryptography': '51.0.1', 'google-auth': '2.63.5', 'google-auth-oauthlib': '1.5.0',
    'idna': '3.22', 'oauthlib': '4.0.1', 'pyasn1': '0.6.5', 'pyasn1-modules': '0.4.2',
    'pycparser': '2.23', 'requests': '2.34.2', 'requests-oauthlib': '2.0.0',
    'typing-extensions': '4.15.0', 'urllib3': '2.8.0',
}
MARKERS = {
    'cffi': 'platform_python_implementation != "PyPy"',
    'pycparser': 'platform_python_implementation != "PyPy"',
    'typing-extensions': 'python_version < "3.11"',
}
OLD_EXTRAS = {
    'calendar': ['icalendar==7.3.3', 'python-dateutil==2.9.0.post0', 'six==1.17.0',
        'tzdata==2026.6', "typing-extensions==4.15.0; python_version < '3.11'",
        "typing-extensions==4.16.0; python_version >= '3.11' and python_version < '3.13'"],
    'home-assistant': ["websockets==17.4; python_version >= '3.11'"],
    'family-security': ["tzdata==2026.6; sys_platform == 'win32'", 'cryptography==51.0.1',
        "cffi==2.1.1; platform_python_implementation != 'PyPy'",
        "pycparser==2.23; platform_python_implementation != 'PyPy'",
        "typing-extensions==4.15.0; python_version < '3.11'"],
}


def lock_rows():
    rows = {}; current = None
    for line in (ROOT/'requirements-google-oauth-operator.lock').read_text(encoding='utf-8').splitlines():
        value = line.strip()
        if not value or value.startswith('#'):
            continue
        if value.startswith('--hash=sha256:'):
            if current is None:
                raise AssertionError('Hash without pinned package')
            digest = value.removesuffix('\\').strip().split(':', 1)[1]
            if re.fullmatch('[0-9a-f]{64}', digest) is None:
                raise AssertionError('Invalid full hash')
            rows[current]['hashes'].append(digest)
            continue
        match = re.fullmatch(r'([a-z0-9-]+)==([^ ;]+)(?: ; (.+?))? \\', value)
        if match is None or match[1] in rows:
            raise AssertionError('Unexpected/unpinned/duplicate requirement')
        current = match[1]
        rows[current] = {'version': match[2], 'marker': match[3], 'hashes': []}
    return rows


@unittest.skipIf(tomllib is None, 'Metadata test uses stdlib tomllib; runtime proof is Python3.12 only')
class GoogleOperatorDependencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guards = []
        for name in ('socket.socket.connect', 'socket.socket.connect_ex',
                     'socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(name, side_effect=AssertionError('Operator dependency tests forbid network'))
            cls.addClassCleanup(guard.stop)
            cls.guards.append(guard.start())

    @classmethod
    def tearDownClass(cls):
        for guard in cls.guards:
            guard.assert_not_called()

    def test_default_and_existing_groups_are_unchanged(self):
        project = tomllib.loads((ROOT/'pyproject.toml').read_text(encoding='utf-8'))
        self.assertEqual(project['project']['dependencies'], [])
        self.assertEqual(project['project']['requires-python'], '>=3.10')
        self.assertEqual(project['project']['scripts'], {'home-mcp-server': 'home_mcp_server.server:main'})
        extras = project['project']['optional-dependencies']
        self.assertEqual({k: v for k, v in extras.items() if k != 'google-oauth-operator'}, OLD_EXTRAS)

    def test_optional_group_exact_pins_markers_and_no_tool_extras(self):
        project = tomllib.loads((ROOT/'pyproject.toml').read_text(encoding='utf-8'))
        actual = {}
        for requirement in project['project']['optional-dependencies']['google-oauth-operator']:
            name_version, *marker = requirement.split(';')
            name, version = name_version.strip().split('==')
            self.assertNotIn(name, actual)
            actual[name] = version
            self.assertEqual(marker[0].strip().replace("'", '"') if marker else None, MARKERS.get(name))
        self.assertEqual(actual, PINS)

    def test_lock_complete_wheel_hashes_and_exact_sdk_artifacts(self):
        rows = lock_rows()
        self.assertEqual({name: row['version'] for name, row in rows.items()}, PINS)
        for name, row in rows.items():
            self.assertEqual(row['marker'], MARKERS.get(name))
            self.assertTrue(row['hashes'])
            self.assertEqual(len(row['hashes']), len(set(row['hashes'])))
        self.assertEqual(rows['google-auth-oauthlib']['hashes'],
            ['71625fdea21c6c03217eb9ff13741c3096e6d257ebca0ad084dbd6e9f4aa4ef4'])
        self.assertEqual(rows['google-auth']['hashes'],
            ['f3f9ca7647419e331d8e3683f4347afc0ef55e7d1f7e7d350de3291fa8dfaf42'])

    def test_installed_runtime_versions_and_optional_exclusions(self):
        self.assertNotEqual(sys.prefix, sys.base_prefix, 'Use the new isolated environment')
        for name, expected in PINS.items():
            if name in {'cffi', 'pycparser'} and platform.python_implementation() == 'PyPy':
                continue
            if name == 'typing-extensions' and sys.version_info >= (3, 11):
                continue
            self.assertEqual(metadata.version(name), expected)
        installed = {d.metadata['Name'].lower().replace('_', '-') for d in metadata.distributions()}
        self.assertFalse(installed & {'pyjwt', 'google-api-python-client', 'google-cloud-storage',
                                     'icalendar', 'websockets', 'home-family-pwa'})

    def test_actual_sdk_imports_public_signatures_and_isolated_origins(self):
        names = ('google_auth_oauthlib.flow', 'google.oauth2.id_token', 'google.auth',
                 'requests_oauthlib', 'oauthlib', 'requests', 'cryptography')
        modules = {name: importlib.import_module(name) for name in names}
        prefix = Path(sys.prefix).resolve()
        for module in modules.values():
            self.assertTrue(Path(module.__file__).resolve().is_relative_to(prefix))
        Flow = modules['google_auth_oauthlib.flow'].Flow
        constructor = inspect.signature(Flow.__init__).parameters
        self.assertTrue({'oauth2session', 'client_type', 'client_config', 'redirect_uri',
                         'code_verifier', 'autogenerate_code_verifier'} <= set(constructor))
        self.assertEqual(tuple(inspect.signature(modules['google.oauth2.id_token'].verify_oauth2_token).parameters),
            ('id_token', 'request', 'audience', 'clock_skew_in_seconds'))
        session = inspect.signature(modules['requests_oauthlib'].OAuth2Session.__init__).parameters
        self.assertTrue({'auto_refresh_url', 'token_updater', 'state', 'redirect_uri'} <= set(session))
        self.assertNotIn('home_mcp_server', sys.modules)


if __name__ == '__main__':
    unittest.main(verbosity=2)
