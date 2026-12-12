"""Fresh-interpreter tripwires around the actual Python module entry point."""
import builtins
import importlib.abc
import io
import os
import runpy
import sys
from collections.abc import MutableMapping


def forbidden_module(name):
    return name.startswith("home_mcp_server.integrations.ynab") or name in {
        "home_mcp_server.plan_scope", "home_mcp_server.local_gateway", "home_mcp_server.official_ynab",
    }


class NoYnabImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if forbidden_module(fullname):
            raise AssertionError("YNAB implementation imported in family startup: " + fullname)
        return None


class NoYnabEnvironmentAccess(MutableMapping):
    def __init__(self, environment):
        self.environment = environment

    def __getitem__(self, key):
        if key.startswith(("YNAB_", "HOME_MCP_YNAB_")):
            raise AssertionError("Family startup inspected YNAB configuration: " + key)
        return self.environment[key]

    def __setitem__(self, key, value):
        self.environment[key] = value

    def __delitem__(self, key):
        del self.environment[key]

    def __iter__(self):
        return iter(self.environment)

    def __len__(self):
        return len(self.environment)


original_open = builtins.open
original_io_open = io.open


def check_file(path):
    if isinstance(path, (str, bytes, os.PathLike)):
        name = os.fsdecode(path).replace("\\", "/").lower()
        if "/config/ynab/" in "/" + name or name.endswith("ynab-scope.json"):
            raise AssertionError("Family startup opened YNAB configuration")


def guarded_open(path, *args, **kwargs):
    check_file(path)
    return original_open(path, *args, **kwargs)


def guarded_io_open(path, *args, **kwargs):
    check_file(path)
    return original_io_open(path, *args, **kwargs)


assert os.environ.get("HOME_MCP_PROFILE") == "family"
os.environ = NoYnabEnvironmentAccess(os.environ)
sys.meta_path.insert(0, NoYnabImports())
builtins.open = guarded_open
io.open = guarded_io_open
try:
    runpy.run_module("home_mcp_server", run_name="__main__")
except SystemExit as exc:
    # Until the canonical identity factory is installed, production family
    # startup must fail before connector construction rather than fall back.
    assert exc.code == 2
assert not any(forbidden_module(name) for name in sys.modules), "YNAB was present in family sys.modules"
