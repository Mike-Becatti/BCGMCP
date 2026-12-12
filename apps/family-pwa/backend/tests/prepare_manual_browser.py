"""Create isolated synthetic policy/key files for the local browser harness."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import secrets

from test_canonical_integration import _write_policy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory.resolve()
    directory.mkdir(parents=True, exist_ok=False)

    policy_path = directory / "policy.json"
    _write_policy(policy_path)
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    member = policy["members"][0]
    member["login"] = "member@family.test"
    member["display_name"] = "Family Member (Synthetic Test)"
    policy["members"] = [member]
    policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")

    key_path = directory / "context.key"
    key_path.write_bytes(secrets.token_bytes(32))
    print(
        json.dumps(
            {
                "directory": str(directory),
                "policy": str(policy_path),
                "context_key": str(key_path),
                "login": member["login"],
            }
        )
    )


if __name__ == "__main__":
    main()
