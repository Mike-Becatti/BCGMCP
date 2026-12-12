"""GET-only operator evidence capture. No label creation or policy mutation.

Run with existing process credentials, a protected private specification file and
a fresh filename in an ignored owner/SYSTEM-only directory. Only counts print.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, replace
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
from unittest.mock import patch

from ...trello import TrelloReadClient, TrelloSettings
from .marker_plan import MarkerSpec, plan_marker_labels


def _safe_operation(root, operation, path):
    shell = shutil.which("pwsh.exe") or shutil.which("powershell.exe")
    if shell is None:
        raise ValueError("protected-file verification unavailable")
    helper = root / "apps/family-pwa/deploy/local-secret-file.ps1"
    subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(helper),
                    "-Operation", operation, "-Path", str(path)],
                   check=True, capture_output=True)


def _ignored(root, path):
    relative = path.relative_to(root)
    subprocess.run(["git", "-C", str(root), "check-ignore", "-q", "--", str(relative)],
                   check=True, capture_output=True)
    tracked = subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", str(relative)],
                             capture_output=True)
    if tracked.returncode == 0:
        raise ValueError("tracked evidence refused")


def capture(root: Path, spec_path: Path, output: Path, expected_board_id: str):
    root, spec_path, output = root.resolve(), spec_path.absolute(), output.absolute()
    if output.exists():
        raise ValueError("existing evidence refused")
    _ignored(root, spec_path)
    _ignored(root, output)
    _safe_operation(root, "assert-file", spec_path)
    _safe_operation(root, "assert-directory", output.parent)
    _safe_operation(root, "guard", output)
    requested = json.loads(spec_path.read_text(encoding="utf-8"))
    specs = tuple(MarkerSpec(**record) for record in requested["specs"])
    settings = TrelloSettings.optional_from_env()
    if settings is None:
        raise ValueError("Trello unavailable")
    client = TrelloReadClient(replace(settings, access="read-only"))
    original = client._request
    methods = []

    def get_only(method, *args, **kwargs):
        if method != "GET":
            raise ValueError("operator evidence is GET-only")
        methods.append(method)
        return original(method, *args, **kwargs)

    with patch.object(client, "_request", side_effect=get_only):
        board = client.read_board_facts()
        # Validate the exact stable board before any other scoped inventory read.
        if board.get("id") != expected_board_id or board.get("closed") is not False:
            raise ValueError("board identity mismatch")
        labels = client._get(f"/boards/{expected_board_id}/labels", {"fields": "id,idBoard,name,color", "limit": "1000"})
        members = client._get(f"/boards/{expected_board_id}/members", {"fields": "id"})
        if not isinstance(labels, list) or len(labels) >= 1000 or not isinstance(members, list):
            raise ValueError("incomplete inventory refused")
        plan = plan_marker_labels(expected_board_id, board, labels, specs, approved_existing_ids={})
    evidence = {
        "schema_version": 1, "status": "proposed_not_executed", "captured_at": datetime.now(timezone.utc).isoformat(),
        "expected_board_id": expected_board_id,
        "specs": [asdict(spec) for spec in specs],
        "proposed_bindings_note": "Stable IDs must be bound by approved canonical records after verified provisioning; names grant nothing.",
        "inventory": {"board": board, "labels": [{key: label.get(key) for key in ("id", "idBoard", "name", "color")} for label in labels],
                      "member_ids": [member["id"] for member in members]},
        "plan": {"creates": [asdict(spec) for spec in plan.creates], "reuses": [asdict(receipt) for receipt in plan.reuses]},
        "provider_writes": 0, "get_requests": len(methods),
        "holds": ["review required before label creation", "no existing card retagging", "no authority from label names"],
    }
    # This is a private operational artifact, not a source/config edit. Exclusive
    # creation in a prevalidated protected directory prevents overwrite/adoption.
    with output.open("x", encoding="utf-8") as stream:
        json.dump(evidence, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    _safe_operation(root, "protect-file", output)
    _safe_operation(root, "assert-file", output)
    return {"planned_creates": len(plan.creates), "reuses": len(plan.reuses),
            "label_count": len(labels), "member_count": len(members), "get_requests": len(methods),
            "provider_writes": 0, "protected_evidence_saved": True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-board-id", required=True)
    args = parser.parse_args()
    try:
        result = capture(Path(__file__).resolve().parents[3], args.spec, args.output, args.expected_board_id)
    except Exception:
        raise SystemExit("Private marker planning failed; raw inventory/provider diagnostics suppressed.") from None
    print(json.dumps(result))


if __name__ == "__main__":
    main()
