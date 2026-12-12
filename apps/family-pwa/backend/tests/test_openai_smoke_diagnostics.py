import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


path = Path(__file__).resolve().parents[2] / "deploy/check-openai-access.py"
spec = importlib.util.spec_from_file_location("smoke_diagnostics", path)
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class SyntheticError:
    status_code = 429
    code = "insufficient_quota"
    type = "insufficient_quota"
    request_id = "req_synthetic_123"
    response = SimpleNamespace(headers={"retry-after": "12", "authorization": "never-emit-this"})

    @property
    def body(self):
        raise AssertionError("Provider body must not be read")

    @property
    def message(self):
        raise AssertionError("Provider message must not be read")


def test_only_safe_error_metadata_is_retained_without_body_or_raw_headers():
    result = smoke.status_error_metadata(SyntheticError())
    assert result["http_status"] == 429
    assert result["error_code"] == "insufficient_quota"
    assert result["error_type"] == "insufficient_quota"
    assert result["retry_after_seconds"] == 12
    assert len(result["request_id_sha256"]) == 64
    assert result["automatic_retries"] == 0
    serialized = json.dumps(result)
    assert "req_synthetic_123" not in serialized
    assert "never-emit-this" not in serialized


@pytest.mark.parametrize("retry", ["arbitrary-private-value", "-1", "99999"])
def test_unknown_provider_fields_and_unbounded_retry_headers_are_not_echoed(retry):
    error = SyntheticError()
    error.code = "arbitrary-private-value"
    error.type = "arbitrary-private-value"
    error.request_id = "untrusted value with spaces"
    error.response = SimpleNamespace(headers={"retry-after": retry})
    result = smoke.status_error_metadata(error)
    assert result["error_code"] is None
    assert result["error_type"] is None
    assert result["retry_after_seconds"] is None
    assert result["request_id_sha256"] is None
    assert "private-value" not in json.dumps(result)


def test_no_key_read_or_request_without_explicit_approval_flag(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("No key or network access permitted")
    monkeypatch.setattr(smoke, "check_access", forbidden)
    monkeypatch.setattr(Path, "read_text", forbidden)
    with pytest.raises(SystemExit, match="no key read"):
        smoke.main([])
