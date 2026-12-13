import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { api, ApiError, errorMessage, receiptText, reviewExpired, SubmissionGate } = await server.ssrLoadModule('/src/requests.ts');
const { ChatConfirmation, default: App } = await server.ssrLoadModule('/src/App.tsx');
const { TaskConfirmation, retryTaskCancellation } = await server.ssrLoadModule('/src/Tasks.tsx');
const now = Date.parse('2026-12-13T00:00:00Z');
const pending = {
  id: 'synthetic-proposal', tool_name: 'trello_update_home_card', expires_at: '2026-12-13T00:05:00Z', binding_sha256: 'a'.repeat(64),
  canonical_preview: { schema_version: 1, summary: 'Edit synthetic task', changes: { Task: 'Synthetic task', Checklist: 'Synthetic list', Item: 'Synthetic step', Title: 'Synthetic proposed title', Visibility: 'Shared with household', Assignee: 'Home MCP / Assignment / Synthetic member', Due: '2026-12-13T00:30:00Z' } },
};
const render = (overrides = {}) => renderToStaticMarkup(React.createElement(ChatConfirmation, { pending, busy: false, submitted: false, cancellationRequested: false, status: null, now, onConfirm() {}, onCancel() {}, onStatus() {}, ...overrides }));
const confirmTag = markup => markup.match(/<button[^>]*>Confirm change<\/button>/)?.[0];

test('real chat confirmation preserves all canonical facts and disables expired/unavailable/submitted confirmation', () => {
  const markup = render();
  for (const value of ['Synthetic task', 'Synthetic list', 'Synthetic step', 'Synthetic proposed title', 'Shared with household', 'Synthetic member', '2026-12-13T00:30:00Z']) assert.ok(markup.includes(value));
  assert.ok(!confirmTag(markup).includes('disabled'));
  for (const overrides of [{ now: now + 300_000 }, { submitted: true }, { cancellationRequested: true }, { pending: { ...pending, binding_sha256: undefined } }, { pending: { ...pending, canonical_preview: undefined } }, { pending: { ...pending, expires_at: 'invalid' } }]) assert.ok(confirmTag(render(overrides)).includes('disabled'));
  assert.ok(render({ submitted: true }).includes('Check action status'));
  const cancelling = render({ cancellationRequested: true, status: { state: 'proposed', local_state: 'cancellation_pending', cancellation_requested: true } });
  assert.ok(cancelling.includes('Retry cancellation') && cancelling.includes('not been confirmed as cancelled'));
  const statusOnly = render({ pending: { id: pending.id, tool_name: pending.tool_name, expires_at: pending.expires_at, state: 'confirmed', cancellation_requested: true }, cancellationRequested: true, status: { state: 'confirmed', local_state: 'cancellation_pending' } });
  assert.ok(statusOnly.includes('no longer be confirmed') && confirmTag(statusOnly).includes('disabled'));
  assert.deepEqual(pending.canonical_preview.changes.Assignee, 'Home MCP / Assignment / Synthetic member', 'source canonical object remains intact');
});

test('only canonical rejection claims cancellation completed; every other outcome retains its truth', () => {
  assert.equal(receiptText({ state: 'rejected', local_state: 'cancelled' }), 'Change cancelled.');
  for (const state of ['proposed', 'confirmed', 'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'expired']) assert.ok(!receiptText({ state, local_state: state }).includes('Change cancelled'));
  assert.ok(receiptText({ state: 'proposed', local_state: 'cancellation_pending', cancellation_requested: true }).includes('not been confirmed as cancelled'));
});

test('task review keeps all facts, freezes a submitted action and never offers confirm during cancellation', () => {
  const preview = { proposal_id: pending.id, tool_name: pending.tool_name, expires_at: pending.expires_at, binding_sha256: pending.binding_sha256, preview: pending.canonical_preview };
  const props = { preview, busy: false, submitted: false, cancellationRequested: false, receipt: null, now, onResolve() {}, onStatus() {} };
  const markup = renderToStaticMarkup(React.createElement(TaskConfirmation, props));
  assert.ok(markup.includes('Synthetic step') && markup.includes('Shared with household'));
  assert.ok(!confirmTag(markup).includes('disabled'));
  for (const overrides of [{ submitted: true }, { cancellationRequested: true }, { now: now + 300_000 }]) {
    const disabled = renderToStaticMarkup(React.createElement(TaskConfirmation, { ...props, ...overrides }));
    assert.ok(confirmTag(disabled).includes('disabled'));
  }
});

test('production cancellation retry settles the matching terminal review before refresh, without another status click', async () => {
  for (const state of ['rejected', 'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'expired']) {
    let preview = { proposal_id: pending.id, preview: pending.canonical_preview };
    let receipt = { proposal_id: pending.id, state: 'proposed', local_state: 'cancellation_pending', cancellation_requested: true };
    const calls = [];
    await retryTaskCancellation(pending.id, async (path, init) => {
      calls.push({ path, init });
      return { ...receipt, state, local_state: state === 'rejected' ? 'cancelled' : state };
    }, { 'X-Synthetic-CSRF': '1' }, result => { receipt = result; }, update => { preview = update(preview); }, async () => {
      assert.equal(preview, null, 'matching preview must be removed before list refresh, not after a further status read');
      assert.equal(receipt.state, state);
      calls.push('reload');
    });
    assert.equal(preview, null);
    assert.equal(calls.length, 2, 'one explicit cancellation POST and one refresh; no automatic retry/status request');
    assert.equal(calls[0].path, '/api/task-proposals/synthetic-proposal/cancel');
    assert.deepEqual(calls[0].init, { method: 'POST', headers: { 'X-Synthetic-CSRF': '1' }, body: '{}' });
    assert.equal(calls[1], 'reload');
    if (state === 'rejected') assert.equal(receiptText(receipt), 'Change cancelled.');
    else assert.ok(!receiptText(receipt).includes('Change cancelled.'));
  }
});

test('production cancellation retry retains a pending review as nonconfirmable', async () => {
  const original = { proposal_id: pending.id, tool_name: pending.tool_name, expires_at: pending.expires_at, preview: pending.canonical_preview };
  let preview = original, receipt;
  let requests = 0;
  await retryTaskCancellation(pending.id, async () => {
    requests++;
    return { proposal_id: pending.id, state: 'proposed', local_state: 'cancellation_pending', cancellation_requested: true };
  }, {}, result => { receipt = result; }, update => { preview = update(preview); }, async () => {});
  assert.equal(preview, original);
  assert.equal(requests, 1);
  const markup = renderToStaticMarkup(React.createElement(TaskConfirmation, { preview, receipt, busy: false, submitted: false, cancellationRequested: true, now, onResolve() {}, onStatus() {} }));
  assert.ok(confirmTag(markup).includes('disabled'));
  assert.ok(markup.includes('Check action status') && markup.includes('Retry cancellation'));
});

test('a late terminal cancellation response never clears a different review', async () => {
  let release;
  const deferred = new Promise(resolve => { release = resolve; });
  let preview = { proposal_id: pending.id };
  const retry = retryTaskCancellation(pending.id, async () => deferred, {}, () => {}, update => { preview = update(preview); }, async () => {});
  const other = { proposal_id: 'different-synthetic-proposal', preview: { summary: 'Different review' } };
  preview = other;
  release({ proposal_id: pending.id, state: 'rejected', local_state: 'cancelled' });
  await retry;
  assert.equal(preview, other);
});

test('first confirmation is claimed before network; losing a response never enables a second POST', async () => {
  const gate = new SubmissionGate();
  let posts = 0;
  async function submit() {
    if (!gate.claim(pending.id)) return;
    posts++;
    throw new Error('Synthetic interrupted response');
  }
  await assert.rejects(submit(), /interrupted/);
  await submit();
  assert.equal(posts, 1);
  assert.equal(gate.has(pending.id), true);
  assert.equal(gate.claim('different-synthetic-proposal'), true);
  assert.equal(reviewExpired('invalid', now), true);
  assert.equal(reviewExpired('2026-12-13T00:00:00Z', now), true);
});

test('request errors retain HTTP/outcome and do not stringify validation input', async () => {
  const savedFetch = globalThis.fetch, savedWindow = globalThis.window;
  const events = [];
  globalThis.window = { dispatchEvent(event) { events.push(event.type); } };
  try {
    globalThis.fetch = async () => ({ ok: false, status: 409, json: async () => ({ detail: 'Synthetic conflict', outcome: 'ambiguous' }) });
    await assert.rejects(api('/api/task-proposals/synthetic/confirm'), error => error instanceof ApiError && error.status === 409 && error.outcome === 'ambiguous' && error.message === 'Synthetic conflict');
    assert.deepEqual(events, []);
    globalThis.fetch = async () => ({ ok: false, status: 401, json: async () => ({ detail: 'Synthetic session expired' }) });
    await assert.rejects(api('/api/tasks?connector=trello'));
    assert.deepEqual(events, ['home-session-expired']);
    await assert.rejects(api('/api/me'));
    assert.equal(events.length, 1, 'normal initial unsigned session does not emit a private-session event');
    globalThis.fetch = async () => ({ ok: false, status: 403, json: async () => ({}) });
    await assert.rejects(api('/api/tasks?connector=todoist'), error => error.status === 403);
    assert.equal(events.length, 1, 'authorization denial does not log out the session');
  } finally { globalThis.fetch = savedFetch; globalThis.window = savedWindow; }
  const message = errorMessage([{ loc: ['body', 'name'], msg: 'Field required', input: 'SYNTHETIC_PRIVATE_INPUT' }], 422);
  assert.equal(message, 'name: Field required');
  assert.ok(!message.includes('SYNTHETIC_PRIVATE_INPUT') && !message.includes('[object Object]'));
});

test('initial app exposes a session status instead of prematurely showing sign-in', () => {
  const markup = renderToStaticMarkup(React.createElement(App));
  assert.ok(markup.includes('role="status"') && markup.includes('Checking your secure session'));
  assert.ok(!markup.includes('Send one-time code'));
});
