"""One explicitly approved access check. Never emits provider bodies or credentials."""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import re

from openai import AsyncOpenAI, APIStatusError, APIConnectionError, APITimeoutError


SAFE_CODES = frozenset({
    "invalid_api_key", "insufficient_quota", "model_not_found", "permission_denied",
    "rate_limit_exceeded", "slow_down", "api_key_spend_limit_exceeded",
    "credit_balance_exhausted", "organization_usage_limit_exceeded",
    "billing_hard_limit_reached", "billing_not_active", "project_quota_exceeded",
})
SAFE_TYPES = frozenset({
    "rate_limit_error", "insufficient_quota", "invalid_request_error",
    "authentication_error", "permission_error", "server_error",
})


def request_id_digest(value):
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,256}", value):
        return hashlib.sha256(value.encode()).hexdigest()
    return None


def status_error_metadata(error):
    # SDK attributes and a single allowlisted response header only. Do not access
    # error.body, response content/text/json, error.message or arbitrary headers.
    code = getattr(error, "code", None)
    kind = getattr(error, "type", None)
    headers = getattr(getattr(error, "response", None), "headers", {})
    retry = headers.get("retry-after", "")
    seconds = None
    if isinstance(retry, str) and re.fullmatch(r"\d{1,4}(?:\.\d{1,3})?", retry):
        parsed = float(retry)
        if 0 <= parsed <= 3600:
            seconds = parsed
    return {
        "access_verified": False, "http_status": error.status_code,
        "error_code": code if isinstance(code, str) and code in SAFE_CODES else None,
        "error_type": kind if isinstance(kind, str) and kind in SAFE_TYPES else None,
        "retry_after_seconds": seconds,
        "request_id_sha256": request_id_digest(getattr(error, "request_id", None)),
        "attempts": 1, "automatic_retries": 0,
    }


async def check_access(key_file, model):
    key = key_file.read_text(encoding="utf-8").strip()
    if not key:
        raise SystemExit("Protected key file is empty; no request made.")
    async with AsyncOpenAI(api_key=key, max_retries=0, timeout=30) as client:
        try:
            async with asyncio.timeout(35):
                response = await client.responses.create(
                    model=model, input="Reply with OK.", tools=[],
                    parallel_tool_calls=False, store=False, max_output_tokens=64,
                )
        except APIStatusError as error:
            return status_error_metadata(error)
        except (APIConnectionError, APITimeoutError, TimeoutError):
            return {"access_verified": False, "category": "transport_or_timeout", "attempts": 1, "automatic_retries": 0}
        usage = response.usage
        return {
            "access_verified": True, "status": response.status,
            "input_tokens": usage.input_tokens if usage else None,
            "output_tokens": usage.output_tokens if usage else None,
            "request_id_sha256": request_id_digest(getattr(response, "_request_id", None)),
            "attempts": 1, "automatic_retries": 0,
        }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--approved-single-request", action="store_true")
    parser.add_argument("--key-file", type=Path, default=Path(__file__).resolve().parents[1] / "config/openai_api_key.txt")
    parser.add_argument("--model", default="gpt-5.4-mini")
    args = parser.parse_args(argv)
    if not args.approved_single_request:
        raise SystemExit("An explicit approval for this single request is required; no key read.")
    result = asyncio.run(check_access(args.key_file, args.model))
    print(json.dumps(result))
    return 0 if result["access_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
