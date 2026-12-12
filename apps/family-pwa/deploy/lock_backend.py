"""Generate the Python 3.12 universal runtime hash lock with the pinned local uv."""
import os
from pathlib import Path
import re
import subprocess
import sys


UV_VERSION = "0.13.15"


def main():
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("Generate this runtime lock using CPython 3.12.")
    root = Path(__file__).resolve().parents[3]
    backend = root / "apps/family-pwa/backend"
    uv = backend / ".venv" / ("Scripts/uv.exe" if os.name == "nt" else "bin/uv")
    version = subprocess.run([str(uv), "--version"], check=True, capture_output=True, text=True).stdout
    if not version.startswith(f"uv {UV_VERSION} "):
        raise SystemExit("Install the exact requirements-tools.lock generator first.")
    environment = {name: value for name, value in os.environ.items() if name in {
        "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME",
        "USERPROFILE", "LOCALAPPDATA", "APPDATA", "LANG", "LC_ALL", "SSL_CERT_FILE",
    }}
    environment["UV_CACHE_DIR"] = str(backend / ".venv/uv-cache")
    environment["UV_PYTHON_DOWNLOADS"] = "never"
    command = [
        str(uv), "--no-config", "pip", "compile", "--universal",
        "--python-version", "3.12", "--generate-hashes", "--no-sources",
        "--default-index", "https://pypi.org/simple",
        "--custom-compile-command", "python apps/family-pwa/deploy/lock_backend.py",
        "--output-file", "apps/family-pwa/backend/requirements.lock",
        "apps/family-pwa/backend/pyproject.toml",
    ]
    result = subprocess.run(command, cwd=root, env=environment, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(result.stderr)
    text = (backend / "requirements.lock").read_text()
    count = len(re.findall(r"^[A-Za-z0-9_.-]+==", text, re.MULTILINE))
    print(f"Generated universal CPython 3.12 runtime lock using uv {UV_VERSION}: {count} pinned packages.")


if __name__ == "__main__":
    main()
