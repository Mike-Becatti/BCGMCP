# Optional Google operator dependencies

The root `google-oauth-operator` extra is for a separately controlled setup/refresh
program. Installing it does not connect an account, register a source, authorize a
family member, start a listener or enable any runtime flag. Root dependencies stay
empty; existing family-security, calendar and home-assistant groups are unchanged.
The family/default process must retain lazy optional imports. No command, service,
vault or operator authentication is supplied by this packaging checkpoint.

`requirements-google-oauth-operator.lock` pins the reviewed graph of15 distributions
and only approved official wheel hashes. CPython3.12 selects14; typing-extensions
4.15.0 applies only below3.11. cffi/pycparser are excluded on PyPy. All native wheel
hashes for the already-pinned cryptography51.0.1/cffi2.1.1 are included; the other
packages select reviewed universal wheels. No source builds or optional tool,
PyJWT, proxy, discovery-client or automatic-refresh extras are selected.

Create a NEW project-local isolated environment; never install into a running PWA,
existing development environment, user packages or global Python. Example using
an existing Python3.12 interpreter:

```text
python -I -m venv .mcp-auth/google-oauth-operator-test-env
.mcp-auth/google-oauth-operator-test-env/Scripts/python.exe -I -m pip --isolated --require-virtualenv install --require-hashes --only-binary=:all: --index-url https://pypi.org/simple -r requirements-google-oauth-operator.lock
.mcp-auth/google-oauth-operator-test-env/Scripts/python.exe -I -m pip --isolated check
.mcp-auth/google-oauth-operator-test-env/Scripts/python.exe -I -B -Werror tests/test_google_oauth_operator_dependencies.py
```

Use `bin/python` on Linux. The trusted launcher must provide a sanitized child
environment containing OS/runtime settings only, set `PIP_CONFIG_FILE` to the
platform null device, disable keyring/interactive authentication and use the
explicit public index. Do not read credential files or inherit provider/proxy
variables into the install. No package credentials or new login are needed.
The normal Python/pip version must be recorded; an existing bundled pip is not
claimed to be a pinned installer. No packages are upgraded elsewhere.

The self-contained test reads ONLY the public project/lock and installed metadata,
blocks socket/DNS calls before actual SDK imports, and checks versions, signatures
and origins inside the isolated environment. It has no ignored audit-manifest
fixture dependency and runs directly from a clean source snapshot under `-I`.
It never constructs a Flow, calls token/certificate APIs, opens a callback, reads
operator configuration or accesses a Google account. `pip check` verifies the
installed graph. Validation is actual Python3.12 Windows only; other versions/
platforms have metadata/marker information, not runtime acceptance. In particular,
the metadata test uses stdlib tomllib and skips below3.11; there is no Python3.10
execution claim.

The exact top-level pins are google-auth-oauthlib1.5.0 and google-auth2.63.5, with
requests-oauthlib2.0.0/oauthlib4.0.1/requests2.34.2. Pinning is not an OAuth security
boundary: requests-oauthlib logs token-bearing data at DEBUG. Future code must use
the reviewed private operator process, log containment, fixed HTTPS adapter and
official ID-token verifier with explicit nonce/client/azp/at_hash checks. It must
not use default Requests transport, AuthorizedSession, run_local_server, ambient
proxies, redirects, automatic refresh or arbitrary discovery URLs.

Package/advisory source audit found no listed exact-version PyPI/OSV advisories at
review time; that is not a no-vulnerabilities guarantee. All actual client values,
tokens, codes and encryption keys must remain in trusted backend/operator inputs,
outside chat, model arguments and logs. No connection/consent, credential storage,
publication, policy/grant, deployment or provider acceptance follows from these
dependency tests.
