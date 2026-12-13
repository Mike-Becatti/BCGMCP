"""Public dummy stdio peer only; no Root, credentials or provider imports."""
import asyncio
import json
import os
import sys
import traceback

import pytest

from family_pwa import mcp
from family_pwa.mcp import McpCancelledError, McpError, SourceReadRpcError, StdioMcpClient


VIEW = "home/sources/google/view"
ENVELOPE = "opaque-public-fixture-not-a-real-context"
PRIVATE = "private-path-token-diagnostic-DO-NOT-EXPOSE"
CHILD_ONLY_MARKER = "child-only-result-R1"
PEER = r'''
import json, os, sys, time
record, mode = sys.argv[1:]
for line in sys.stdin:
    request = json.loads(line)
    with open(record, 'a') as output:
        output.write(json.dumps({'pid': os.getpid(), **request}) + '\n')
    result = {'schema_version': 1, 'items': [], 'read_context': 'public-opaque-comparison'}
    response = {'jsonrpc': '2.0', 'id': request['id'], 'result': result}
    if request['method'].startswith('home/sources/'):
        params = request['params']
        if mode == 'slow': time.sleep(.4)
        if mode == 'bad-json': print('{private-path-token-diagnostic-DO-NOT-EXPOSE', flush=True); continue
        if mode == 'wrong-id': response['id'] += 10
        if mode == 'eof': sys.exit(0)
        if mode.startswith('rejected-'):
            child_marker = 'child-only-' + 'result-R1'
            response['result'] = {
                'rejected-string': child_marker,
                'rejected-list': [child_marker],
                'rejected-content': {'content': [{'text': child_marker}]},
                'rejected-structured': {'structuredContent': {'private': child_marker}},
                'rejected-iserror': {'isError': True, 'diagnostic': child_marker},
            }[mode]
        if 'reply' in params: response['result'] = params['reply']
        if 'error' in params:
            response.pop('result')
            response['error'] = params['error']
    print(json.dumps(response), flush=True)
'''


@pytest.fixture
def peer(tmp_path, monkeypatch):
    runtime = {name: os.environ[name] for name in (
        "COMSPEC", "PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP", "WINDIR",
    ) if name in os.environ}
    monkeypatch.setattr(mcp, "family_child_environment", lambda: {**runtime, "HOME_MCP_PROFILE": "family"})
    script = tmp_path / "public_peer.py"
    script.write_text(PEER, encoding="utf-8")
    record = tmp_path / "calls.jsonl"
    def make(mode="normal"):
        interpreter = getattr(sys, "_base_executable", sys.executable)
        return StdioMcpClient((interpreter, "-I", "-u", str(script), str(record), mode))
    return make, record


def calls(record):
    return [json.loads(line) for line in record.read_text().splitlines()] if record.exists() else []


async def observed(record, method):
    async def wait():
        while not any(row["method"] == method for row in calls(record)):
            await asyncio.sleep(.005)
    await asyncio.wait_for(wait(), 3)


def safe_error(error, kind):
    assert type(error) is SourceReadRpcError
    assert error.kind == kind
    assert error.args == (f"Source read failed: {kind}.",)
    assert vars(error) == {"kind": kind}
    assert error.__cause__ is None and error.__context__ is None
    assert PRIVATE not in repr(error)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", [VIEW, "home/sources/google/read_freebusy", "home/sources/google/read_summary", "home/sources/google/read_details"])
async def test_real_wire_opaque_metadata_and_one_structured_result(peer, method):
    make, record = peer
    client = make()
    expected = {"schema_version": 1, "items": [], "read_context": "public-opaque-comparison"}
    try:
        assert await client.source_read_request(method, {"source_id": "public-fixture"}, ENVELOPE) == expected
        rows = calls(record)
        assert [row["method"] for row in rows] == ["initialize", method]
        assert rows[-1]["params"] == {"source_id": "public-fixture", "_meta": {mcp.REQUEST_CONTEXT_META_KEY: ENVELOPE}}
        assert "content" not in expected and "structuredContent" not in expected
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("method,args,envelope", [
    ("home/tasks/list", {}, ENVELOPE), ("home/sources/google/write", {}, ENVELOPE),
    (None, {}, ENVELOPE), (VIEW, [], ENVELOPE), (VIEW, {}, ""),
    *[(VIEW, {key: PRIVATE}, ENVELOPE) for key in (
        "_meta", "context", "context_envelope", "request_context",
        mcp.REQUEST_CONTEXT_META_KEY, mcp.PROPOSAL_META_KEY,
    )],
])
async def test_local_rejections_start_no_child(peer, method, args, envelope):
    make, record = peer
    client = make()
    with pytest.raises(SourceReadRpcError) as error:
        await client.source_read_request(method, args, envelope)
    safe_error(error.value, "invalid_request")
    assert client._process is None and calls(record) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("wire,kind", [
    ({"code": -32602, "message": PRIVATE}, "invalid_request"),
    ({"code": -32601, "message": PRIVATE}, "unavailable"),
    *[({"code": -32000, "message": PRIVATE, "data": {"source_read_error": kind}}, kind)
      for kind in ("invalid_request", "forbidden", "unavailable", "timeout")],
    ({"code": -32001, "message": "forbidden", "data": {"source_read_error": "forbidden"}}, "unavailable"),
    ({"code": -32000, "message": "forbidden"}, "unavailable"),
    ({"code": -32000, "message": PRIVATE, "data": {"source_read_error": "forbidden", "secret": PRIVATE}}, "unavailable"),
    ({"code": -32000, "message": PRIVATE, "data": {"source_read_error": PRIVATE}}, "unavailable"),
    ({"code": -32000, "message": PRIVATE, "data": ["forbidden"]}, "unavailable"),
    ({"code": True, "message": "forbidden"}, "unavailable"),
    ({"code": -32602, "message": PRIVATE, "extra": PRIVATE}, "unavailable"),
    ({"code": -32602}, "unavailable"),
    ({"code": -32602, "message": {"secret": PRIVATE}}, "unavailable"),
    (PRIVATE, "unavailable"),
])
async def test_error_wire_allowlist_and_no_diagnostic_retention(peer, wire, kind):
    make, record = peer
    client = make()
    try:
        with pytest.raises(SourceReadRpcError) as error:
            await client.source_read_request(VIEW, {"error": wire}, ENVELOPE)
        safe_error(error.value, kind)
        assert sum(row["method"] == VIEW for row in calls(record)) == 1
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [None, [], "text", {"content": [{"text": PRIVATE}]}, {"isError": True}, {"structuredContent": {"schema_version": 1}}])
async def test_tool_result_and_non_mapping_never_unwrapped(peer, result):
    make, _ = peer
    client = make()
    try:
        with pytest.raises(SourceReadRpcError) as error:
            await client.source_read_request(VIEW, {"reply": result}, ENVELOPE)
        safe_error(error.value, "unavailable")
    finally:
        await client.close()


async def capture_rejected_reply(client):
    """No expected marker or child response is supplied to the request/capture."""
    try:
        await client.source_read_request(VIEW, {}, ENVELOPE)
    except SourceReadRpcError as error:
        safe_error(error, "unavailable")
        formatted = "".join(traceback.TracebackException.from_exception(error, capture_locals=True).format())
        cursor = error.__traceback__
        boundary_locals = []
        while cursor is not None:
            if cursor.tb_frame.f_code.co_name == "source_read_request":
                boundary_locals.append(repr(cursor.tb_frame.f_locals))
            cursor = cursor.tb_next
        return boundary_locals, formatted
    raise AssertionError("Rejected child reply unexpectedly succeeded")


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["rejected-string", "rejected-list", "rejected-content", "rejected-structured", "rejected-iserror"])
async def test_rejected_child_only_reply_released_before_public_traceback(peer, mode):
    make, record = peer
    client = make(mode)
    try:
        boundary_locals, formatted = await capture_rejected_reply(client)
        assert len(boundary_locals) == 1
        assert CHILD_ONLY_MARKER not in boundary_locals[0]
        assert CHILD_ONLY_MARKER not in formatted
        rows = calls(record)
        assert [row["method"] for row in rows] == ["initialize", VIEW]
        assert CHILD_ONLY_MARKER not in json.dumps(rows)  # child-only, never request input
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["slow", "bad-json", "wrong-id", "eof"])
async def test_sent_timeout_or_broken_frame_quarantined_without_retry(peer, monkeypatch, mode):
    make, record = peer
    client = make(mode)
    try:
        await client.ping()
        old = client._process
        monkeypatch.setattr(mcp, "REQUEST_TIMEOUT_SECONDS", .06 if mode == "slow" else 2)
        with pytest.raises(SourceReadRpcError) as error:
            await client.source_read_request(VIEW, {}, ENVELOPE)
        safe_error(error.value, "timeout" if mode == "slow" else "unavailable")
        assert client._process is None and old.returncode is not None
        assert sum(row["method"] == VIEW for row in calls(record)) == 1
        monkeypatch.setattr(mcp, "REQUEST_TIMEOUT_SECONDS", 2)
        await client.ping()
        assert client._process.pid != old.pid
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_cancel_after_send_preserves_cancellation_reaps_and_never_retries(peer):
    make, record = peer
    client = make("slow")
    request = asyncio.create_task(client.source_read_request(VIEW, {}, ENVELOPE))
    try:
        await observed(record, VIEW)
        old = client._process
        request.cancel()
        with pytest.raises(McpCancelledError) as error:
            await request
        assert error.value.ambiguous is True
        assert error.value.__cause__ is None and error.value.__context__ is None
        assert client._process is None and old.returncode is not None
        assert sum(row["method"] == VIEW for row in calls(record)) == 1
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_queued_source_does_not_retire_other_caller(peer, monkeypatch, cancel):
    make, record = peer
    client = make("slow")
    first = asyncio.create_task(client.source_read_request(VIEW, {}, ENVELOPE))
    try:
        await observed(record, VIEW)
        old = client._process
        monkeypatch.setattr(mcp, "REQUEST_TIMEOUT_SECONDS", .05)
        second = asyncio.create_task(client.source_read_request(VIEW, {}, ENVELOPE))
        if cancel:
            await asyncio.sleep(.01)
            second.cancel()
            with pytest.raises(McpCancelledError) as error:
                await second
            assert error.value.ambiguous is False
        else:
            with pytest.raises(SourceReadRpcError) as error:
                await second
            safe_error(error.value, "timeout")
        assert await first
        assert client._process is old and old.returncode is None
        assert sum(row["method"] == VIEW for row in calls(record)) == 1
    finally:
        monkeypatch.setattr(mcp, "REQUEST_TIMEOUT_SECONDS", 2)
        await client.close()


@pytest.mark.asyncio
async def test_startup_diagnostic_sanitized_and_no_exception_chain(monkeypatch):
    client = StdioMcpClient(("unused",))
    async def fail():
        raise OSError(PRIVATE)
    monkeypatch.setattr(client, "_ensure_started", fail)
    with pytest.raises(SourceReadRpcError) as error:
        await client.source_read_request(VIEW, {}, ENVELOPE)
    safe_error(error.value, "unavailable")


@pytest.mark.asyncio
async def test_pending_retirement_blocks_new_source_child(peer, monkeypatch):
    make, record = peer
    client = make("slow")
    await client.ping()
    old = client._process
    entered, release = asyncio.Event(), asyncio.Event()
    dispose = client._dispose
    async def delayed_dispose(*args):
        entered.set()
        await release.wait()
        await dispose(*args)
    monkeypatch.setattr(client, "_dispose", delayed_dispose)
    request = asyncio.create_task(client.source_read_request(VIEW, {}, ENVELOPE))
    try:
        await observed(record, VIEW)
        request.cancel()
        await asyncio.wait_for(entered.wait(), 2)
        request.cancel()
        with pytest.raises(McpCancelledError):
            await request
        future = asyncio.create_task(client.source_read_request(VIEW, {}, ENVELOPE))
        await asyncio.sleep(.02)
        assert not future.done() and client._process is None
        assert sum(row["method"] == "initialize" for row in calls(record)) == 1
        release.set()
        assert await future
        assert client._process.pid != old.pid and old.returncode is not None
        assert sum(row["method"] == VIEW for row in calls(record)) == 2  # two callers, no retries
    finally:
        release.set()
        await client.close()


@pytest.mark.asyncio
async def test_ordinary_task_rpc_error_semantics_unchanged(peer):
    make, _ = peer
    client = make()
    try:
        with pytest.raises(McpError) as error:
            await client._request(VIEW, {"error": {"code": -32000, "message": PRIVATE}})
        assert error.value.ambiguous is True
        assert str(error.value) == "MCP request failed; check canonical status."
        old = client._process
        assert await client.task_request("home/tasks/list", {}, ENVELOPE)
        assert client._process is old
    finally:
        await client.close()
