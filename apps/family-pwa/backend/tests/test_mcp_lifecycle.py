"""Disposable stdio peers; no production contexts, services or provider calls."""
import asyncio
import json
import sys

import pytest

from family_pwa import mcp
from family_pwa.mcp import McpCancelledError, McpError, StdioMcpClient


PEER = r'''
import json, os, sys, time
record, mode = sys.argv[1:]
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    with open(record, 'a') as output:
        output.write(json.dumps({'pid': os.getpid(), 'method': method}) + '\n')
    if mode == 'slow-init' and method == 'initialize': time.sleep(.2)
    if method == 'slow': time.sleep(.3)
    if method == 'bad-json': print('{bad', flush=True); continue
    if method == 'oversize': print('x' * (8 * 1024 * 1024 + 1), flush=True); continue
    if method == 'noisy':
        sys.stderr.buffer.write(b'x' * 1000000)
        sys.stderr.buffer.flush()
    if method == 'eof': sys.exit(0)
    response = {'jsonrpc': '2.0', 'id': request['id'], 'result': {'pid': os.getpid()}}
    if method == 'home/tasks/list':
        response['result'] = {'schema_version': 1, 'next_cursor': None, 'items': [
            {'id': 'synthetic-card-' + str(i), 'provider': 'trello', 'kind': 'card',
             'revision': 'synthetic-revision', 'title': 'Public task ' + 'x' * 700,
             'description': '', 'complete': False, 'due': None, 'visibility': 'private',
             'owned_by_me': True, 'assignees': [], 'column': None, 'checklists': [],
             'allowed_operations': []} for i in range(100)]}
    if method == 'frame-size':
        response['result'] = {'padding': ''}
        size = request['params']['size']
        overhead = len(json.dumps(response, separators=(',', ':')).encode()) + 1
        response['result']['padding'] = 'x' * (size - overhead)
        raw = json.dumps(response, separators=(',', ':')).encode() + b'\n'
        assert len(raw) == size
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        continue
    if method == 'truncated':
        sys.stdout.buffer.write(json.dumps(response).encode())
        sys.stdout.buffer.flush()
        sys.exit(0)
    if method == 'wrong-id': response['id'] += 999
    if method == 'bad-shape': response = []
    if method == 'rpc-error':
        response.pop('result')
        response['error'] = {'code': -32000, 'message': 'Synthetic error'}
    print(json.dumps(response), flush=True)
'''


@pytest.fixture
def peer(tmp_path):
    script = tmp_path / 'peer.py'
    script.write_text(PEER, encoding='utf-8')
    record = tmp_path / 'calls.jsonl'
    def client(mode='normal'):
        # The stdlib-only peer needs no virtualenv. On Windows its redirector
        # executable can have a different PID from the actual helper process.
        # Launch the base interpreter so PID/reaping assertions test that peer.
        interpreter = getattr(sys, '_base_executable', sys.executable)
        return StdioMcpClient((interpreter, '-u', str(script), str(record), mode))
    return client, record


def calls(record):
    return [json.loads(line) for line in record.read_text().splitlines()] if record.exists() else []


async def observed(record, method):
    async def wait():
        while not any(row['method'] == method for row in calls(record)):
            await asyncio.sleep(.005)
    await asyncio.wait_for(wait(), 3)


@pytest.mark.asyncio
@pytest.mark.parametrize('cancel', [False, True])
async def test_queued_timeout_or_cancel_does_not_kill_current_request(peer, monkeypatch, cancel):
    make, record = peer
    client = make()
    monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', 2)
    first = asyncio.create_task(client._request('slow'))
    try:
        await observed(record, 'slow')
        monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', .05)
        queued = asyncio.create_task(client.ping())
        if cancel:
            await asyncio.sleep(.01)
            queued.cancel()
        with pytest.raises((McpError, McpCancelledError)) as error:
            await queued
        assert error.value.ambiguous is False
        result = await first
        monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', 2)
        assert (await client._request('ping'))['pid'] == result['pid']
        assert [row['method'] for row in calls(record)] == ['initialize', 'slow', 'ping']
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('method', ['slow', 'bad-json', 'wrong-id', 'bad-shape', 'eof', 'oversize'])
async def test_uncertain_stream_is_retired_no_retry_and_next_request_is_fresh(peer, monkeypatch, method):
    make, record = peer
    client = make()
    try:
        await client.ping()
        old = client._process
        monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', .08 if method == 'slow' else 2)
        with pytest.raises(McpError) as error:
            await client._request(method)
        assert error.value.ambiguous is True
        assert old.returncode is not None
        assert client._process is None
        monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', 2)
        new = await client._request('ping')
        assert new['pid'] != old.pid
        assert sum(row['method'] == method for row in calls(record)) == 1
        assert sum(row['method'] == 'initialize' for row in calls(record)) == 2
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_after_send_cancellation_retires_child_and_is_not_retried(peer):
    make, record = peer
    client = make()
    task = asyncio.create_task(client._request('slow'))
    try:
        await observed(record, 'slow')
        old = client._process
        task.cancel()
        with pytest.raises(McpCancelledError) as error:
            await task
        assert error.value.ambiguous is True and old.returncode is not None
        assert (await client._request('ping'))['pid'] != old.pid
        assert sum(row['method'] == 'slow' for row in calls(record)) == 1
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_time_in_queue_is_not_replaced_by_fresh_io_budget(peer, monkeypatch):
    make, record = peer
    client = make()
    monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', 2)
    first = asyncio.create_task(client._request('slow'))
    try:
        await observed(record, 'slow')
        monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', .44)
        second = asyncio.create_task(client._request('slow'))
        await first
        with pytest.raises(McpError) as error:
            await second
        assert error.value.ambiguous is True
        assert sum(row['method'] == 'slow' for row in calls(record)) == 2
        assert client._process is None
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_repeated_cancellation_cannot_bypass_pending_retirement(peer, monkeypatch):
    make, record = peer
    client = make()
    await client.ping()
    old = client._process
    entered, release = asyncio.Event(), asyncio.Event()
    dispose = client._dispose
    async def delayed_dispose(*args):
        entered.set()
        await release.wait()
        await dispose(*args)
    monkeypatch.setattr(client, '_dispose', delayed_dispose)
    task = asyncio.create_task(client._request('slow'))
    try:
        await observed(record, 'slow')
        task.cancel()
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(McpCancelledError) as error: await task
        assert error.value.ambiguous is True
        future = asyncio.create_task(client._request('ping'))
        await asyncio.sleep(.02)
        assert not future.done() and client._process is None
        assert sum(row['method'] == 'initialize' for row in calls(record)) == 1
        release.set()
        assert (await future)['pid'] != old.pid
        assert old.returncode is not None
    finally:
        release.set()
        await client.close()


@pytest.mark.asyncio
async def test_initialize_and_request_share_deadline(peer, monkeypatch):
    make, record = peer
    client = make('slow-init')
    monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', .43)
    try:
        with pytest.raises(McpError) as error:
            await client._request('slow')
        assert error.value.ambiguous is True
        assert [row['method'] for row in calls(record)] == ['initialize', 'slow']
        assert client._process is None
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_matching_rpc_error_preserves_alignment_but_not_no_effect_claim(peer):
    make, _ = peer
    client = make()
    try:
        original = await client._request('ping')
        with pytest.raises(McpError) as error:
            await client._request('rpc-error')
        assert error.value.ambiguous is True
        assert await client._request('ping') == original
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_authorized_view_fixture_over_64k_and_long_stderr_preserve_stream(peer):
    make, record = peer
    client = make()
    try:
        page = await client.task_request('home/tasks/list', {'connector': 'trello'}, 'synthetic-fixture-envelope')
        assert len(page['items']) == 100 and page['next_cursor'] is None
        assert len(json.dumps(page).encode()) > 65536
        assert len(json.dumps(page).encode()) < mcp.MAX_RESPONSE_FRAME_BYTES
        original = client._process
        await client._request('noisy')
        await client.ping()
        assert client._process is original and not client._stderr_task.done()
        assert [row['method'] for row in calls(record)] == ['initialize', 'home/tasks/list', 'noisy', 'ping']
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('extra', [0, 1])
async def test_frame_byte_boundary_counts_newline_and_quarantines_overlimit(peer, extra):
    make, record = peer
    client = make()
    try:
        await client.ping()
        old = client._process
        if extra:
            with pytest.raises(McpError) as error:
                await client._request('frame-size', {'size': mcp.MAX_RESPONSE_FRAME_BYTES + extra})
            assert error.value.ambiguous and old.returncode is not None
            assert (await client._request('ping'))['pid'] != old.pid
        else:
            result = await client._request('frame-size', {'size': mcp.MAX_RESPONSE_FRAME_BYTES})
            assert len(result['padding']) > 65536
            assert (await client._request('ping'))['pid'] == old.pid
        assert sum(row['method'] == 'frame-size' for row in calls(record)) == 1
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_valid_json_without_terminating_newline_is_not_accepted(peer):
    make, _ = peer
    client = make()
    try:
        with pytest.raises(McpError) as error: await client._request('truncated')
        assert error.value.ambiguous is True and client._process is None
        await client.ping()
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['blocked-drain', 'broken-pipe'])
async def test_send_failure_is_possibly_sent_and_quarantines_child(peer, monkeypatch, failure):
    make, record = peer
    client = make()
    await client.ping()
    old = client._process
    monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', .08)
    if failure == 'blocked-drain':
        async def blocked_drain(): await asyncio.Event().wait()
        monkeypatch.setattr(old.stdin, 'drain', blocked_drain)
    else:
        def broken_write(_payload): raise BrokenPipeError('Synthetic partial write uncertainty')
        monkeypatch.setattr(old.stdin, 'write', broken_write)
    try:
        with pytest.raises(McpError) as error: await client._request('mutation')
        assert error.value.ambiguous is True
        assert old.returncode is not None and client._process is None
        assert sum(row['method'] == 'mutation' for row in calls(record)) <= 1
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_failed_retirement_blocks_new_child(peer, monkeypatch):
    make, _ = peer
    client = make()
    await client.ping()
    real_dispose = client._dispose
    async def failed_dispose(*args):
        await real_dispose(*args)
        raise McpError('Synthetic failure to prove retirement completed')
    monkeypatch.setattr(client, '_dispose', failed_dispose)
    with pytest.raises(McpError):
        await client._request('wrong-id')
    with pytest.raises(McpError, match='unavailable'):
        await client.ping()
    assert client._process is None
    await client.close()


@pytest.mark.asyncio
async def test_delayed_spawn_is_quarantined_before_future_start(peer, monkeypatch):
    make, record = peer
    client = make()
    spawn = asyncio.create_subprocess_exec
    release = asyncio.Event()
    started = asyncio.Event()
    async def delayed_spawn(*args, **kwargs):
        started.set()
        await release.wait()
        return await spawn(*args, **kwargs)
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', delayed_spawn)
    monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', .05)
    monkeypatch.setattr(mcp, 'RETIREMENT_TIMEOUT_SECONDS', .02)
    try:
        with pytest.raises(McpError) as error:
            await client.ping()
        assert started.is_set() and error.value.ambiguous is False
        assert client._retirement is not None and not client._retirement.done()
        with pytest.raises(McpError):
            await client.ping()
        assert calls(record) == []
        release.set()
        await asyncio.wait_for(asyncio.shield(client._retirement), 3)
        monkeypatch.setattr(asyncio, 'create_subprocess_exec', spawn)
        monkeypatch.setattr(mcp, 'REQUEST_TIMEOUT_SECONDS', 2)
        await client.ping()
        assert [row['method'] for row in calls(record)] == ['initialize', 'ping']
    finally:
        release.set()
        await client.close()
