import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';
import { transformWithOxc } from 'vite';
import fs from 'node:fs/promises';
import vm from 'node:vm';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { api, ApiError, errorMessage, receiptText, reviewExpired, SubmissionGate } = await server.ssrLoadModule('/src/requests.ts');
const { ChatConfirmation, default: App } = await server.ssrLoadModule('/src/App.tsx');
const { TaskConfirmation, retryTaskCancellation } = await server.ssrLoadModule('/src/Tasks.tsx');
const productionCalendarChat = await server.ssrLoadModule('/src/calendarChat.ts');
const productionReads = await server.ssrLoadModule('/src/sourceReads.ts');
const productionRequests = await server.ssrLoadModule('/src/requests.ts');
const { sourceHttp } = await server.ssrLoadModule('/src/sourceHttp.ts');
const productionDevices = await server.ssrLoadModule('/src/deviceReads.ts');
const { deviceHttp } = await server.ssrLoadModule('/src/deviceHttp.ts');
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

// Actual App + Workspace functions and production HTTP/Reader implementations.
// Hook/JSX/passive scheduling is synthetic, not mounted React/browser evidence.
const workspaceSource = await fs.readFile(new URL('../src/CalendarWorkspace.tsx', import.meta.url), 'utf8');
const devicesSource = await fs.readFile(new URL('../src/DevicesWorkspace.tsx', import.meta.url), 'utf8');
const appSource = await fs.readFile(new URL('../src/App.tsx', import.meta.url), 'utf8');
async function compiled(source, filename, name) {
  const result = await transformWithOxc(source, filename, { jsx: { runtime: 'classic' } });
  return result.code.replace(/^import .*;\n/gm, '').replace(/^export default function /gm, 'function ').replace(/^export function /gm, 'function ').replaceAll('import.meta.env.VITE_DEV_USER', 'undefined') + `\nexports.component = ${name};`;
}
const compiledWorkspace = await compiled(workspaceSource, 'CalendarWorkspace.tsx', 'CalendarWorkspace');
const compiledDevices = await compiled(devicesSource, 'DevicesWorkspace.tsx', 'DevicesWorkspace');
const compiledApp = await compiled(appSource, 'App.tsx', 'App');
function functionSchedule(code, bindings = {}) {
  const slots = [], pending = []; let cursor = 0;
  const hooks = {
    useState(initial) { const index = cursor++; slots[index] ??= { value: initial }; return [slots[index].value, value => { slots[index].value = typeof value === 'function' ? value(slots[index].value) : value; }]; },
    useRef(initial) { const index = cursor++; return slots[index] ??= { current: initial }; },
    useCallback(callback, deps) { const index = cursor++, old = slots[index]; if (!old || deps.some((value, i) => !Object.is(value, old.deps[i]))) slots[index] = { value: callback, deps }; return slots[index].value; },
    useEffect(effect, deps) { const index = cursor++, old = slots[index]; if (!old || deps.some((value, i) => !Object.is(value, old.deps[i]))) pending.push({ index, effect, deps }); },
  };
  const exports = {};
  vm.runInNewContext(code, { exports, AbortController, ...hooks, ...productionCalendarChat, ...productionReads, ...productionDevices, ...productionRequests, sourceHttp, deviceHttp, ...bindings, crypto: globalThis.crypto, Date, window: globalThis.window, React: { createElement: (type, props, ...children) => ({ type, props: { ...props, children } }) } });
  return { component: exports.component, render(props) { cursor = 0; return exports.component(props); }, flush() { for (const next of pending.splice(0)) { slots[next.index]?.cleanup?.(); slots[next.index] = { deps: next.deps, cleanup: next.effect() }; } }, unmount() { for (const slot of slots) slot?.cleanup?.(); } };
}
function nodes(tree) { if (!tree || typeof tree !== 'object') return []; if (Array.isArray(tree)) return tree.flatMap(nodes); return [tree, ...nodes(tree.props?.children)]; }
function content(tree) { if (tree == null || typeof tree === 'boolean') return ''; if (typeof tree !== 'object') return String(tree); if (Array.isArray(tree)) return tree.map(content).join(''); return content(tree.props?.children); }
const find = (tree, type, match = () => true) => nodes(tree).find(node => node.type === type && match(node));
const button = (tree, label) => find(tree, 'button', node => content(node) === label);
const ticks = async () => { for (let i = 0; i < 16; i++) await Promise.resolve(); };
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const who = { login: 'synthetic', display_name: 'Synthetic member', role: 'member', capabilities: { chat: true, tools: true } };
const response = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const sid = '11111111-1111-1111-1111-111111111111';
const sourceView = () => ({ schema_version: 1, read_context: '22222222-2222-2222-2222-222222222222', as_of: '2001-02-03T06:30:00Z', sources: [{ id: sid, label: 'PRIVATE_SOURCE_LABEL', calendar_timezone: 'UTC', week_start: 1, today: '2001-02-03', supported_window_kinds: ['day', 'week'], supported_ceilings: ['details'] }] });
async function syntheticApp(fetcher, kind = 'calendar') {
  const oldFetch = globalThis.fetch, oldWindow = globalThis.window;
  const listeners = new Map();
  globalThis.window = { addEventListener(name, callback) { if (!listeners.has(name)) listeners.set(name, new Set()); listeners.get(name).add(callback); }, removeEventListener(name, callback) { listeners.get(name)?.delete(callback); }, dispatchEvent(event) { for (const callback of listeners.get(event.type) ?? []) callback(); }, setInterval() { return 1; }, clearInterval() {}, confirm() { return true; } };
  globalThis.fetch = fetcher;
  const workspace = functionSchedule(kind === 'devices' ? compiledDevices : compiledWorkspace, { CalendarAgenda() {} });
  const app = functionSchedule(compiledApp, { CalendarWorkspace: kind === 'calendar' ? workspace.component : function CalendarWorkspace() {}, DevicesWorkspace: kind === 'devices' ? workspace.component : function DevicesWorkspace() {}, Tasks() {}, Review() {} });
  const workspaceNode = tree => find(tree, workspace.component);
  return { app, workspace, workspaceNode, expire() { globalThis.window.dispatchEvent(new Event('home-session-expired')); }, cleanup() { workspace.unmount(); app.unmount(); globalThis.fetch = oldFetch; globalThis.window = oldWindow; } };
}
async function signInAgain(ui) {
  let tree = ui.app.render(); find(tree, 'input', node => node.props.id === 'email').props.onChange({ target: { value: 'synthetic@example.invalid' } });
  tree = ui.app.render(); await find(tree, 'form').props.onSubmit({ preventDefault() {} });
  tree = ui.app.render(); find(tree, 'input', node => node.props.id === 'code').props.onChange({ target: { value: '000123' } });
  tree = ui.app.render(); await find(tree, 'form').props.onSubmit({ preventDefault() {} });
  return ui.app.render();
}
const authResponse = path => path === '/api/me' ? response(who) : path === '/api/auth/request-code' ? response({ challenge_id: 'synthetic-challenge', expires_at: '2099-01-01T00:00:00Z' }) : path === '/api/auth/verify-code' ? response({ status: 'ok' }) : null;

test('actual App mounts source Workspace only on explicit Calendar entry, with cookie adapter; exit aborts', async () => {
  const pending = deferred(), calls = []; let signal;
  const ui = await syntheticApp(async (path, init) => { calls.push(path); if (path === '/api/me') return response(who); signal = init.signal; return pending.promise; });
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); assert.deepEqual(calls, ['/api/me']); assert.equal(ui.workspaceNode(tree), undefined);
    button(tree, 'Calendar').props.onClick(); tree = ui.app.render(); const selected = ui.workspaceNode(tree); assert.ok(selected); assert.equal(typeof selected.props.requestKey, 'string');
    ui.workspace.render(selected.props); ui.workspace.flush(); assert.equal(calls.length, 2); assert.equal(calls[1], '/api/source-reads/google/view');
    button(tree, 'Chat').props.onClick(); tree = ui.app.render(); assert.equal(ui.workspaceNode(tree), undefined); ui.workspace.unmount(); assert.equal(signal.aborted, true);
    pending.resolve(response(sourceView())); await ticks(); assert.equal(calls.length, 2);
  } finally { ui.cleanup(); }
});
test('actual App current source401 globally clears drafts/identity, same-login reauth gets a new epoch', async () => {
  const late = deferred();
  const ui = await syntheticApp(async path => authResponse(path) ?? late.promise);
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); find(tree, 'textarea').props.onChange({ target: { value: 'PRIVATE_DRAFT' } });
    tree = ui.app.render(); button(tree, 'Calendar').props.onClick(); tree = ui.app.render(); const before = ui.workspaceNode(tree).props;
    ui.workspace.render(before); ui.workspace.flush(); late.resolve(response({ detail: 'PRIVATE_BODY' }, 401)); await ticks();
    tree = ui.app.render(); assert.ok(content(tree).includes('Sign in to Home')); assert.equal(ui.workspaceNode(tree), undefined); assert.ok(!content(tree).includes('PRIVATE_DRAFT'));
    tree = await signInAgain(ui); assert.ok(content(tree).includes(who.display_name)); assert.equal(find(tree, 'textarea').props.value, '');
    button(tree, 'Calendar').props.onClick(); const after = ui.workspaceNode(ui.app.render()).props;
    assert.notEqual(before.requestKey, after.requestKey); assert.notEqual(before.key, after.key);
    before.onReauthenticate(); assert.ok(content(ui.app.render()).includes(who.display_name), 'old App callback cannot clear the new same-login session');
  } finally { ui.cleanup(); }
});
test('actual App/Workspace oldactor401 before passive cleanup cannot sign out a new same-login session', async () => {
  const late = deferred(); let sourceCalls = 0;
  const ui = await syntheticApp(async path => authResponse(path) ?? (++sourceCalls === 1 ? late.promise : response({})));
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); button(tree, 'Calendar').props.onClick(); const oldProps = ui.workspaceNode(ui.app.render()).props;
    ui.workspace.render(oldProps); ui.workspace.flush(); ui.expire(); tree = await signInAgain(ui);
    // Keep old Workspace active, deliberately before its passive unmount cleanup.
    late.resolve(response({}, 401)); await ticks(); tree = ui.app.render(); assert.ok(content(tree).includes(who.display_name)); assert.ok(!content(tree).includes('Sign in to Home')); assert.equal(sourceCalls, 1);
  } finally { ui.cleanup(); }
});
test('actual App retains identity on source403 while Workspace removes source choices and agenda', async () => {
  const ui = await syntheticApp(async path => authResponse(path) ?? (path.endsWith('/view') ? response(sourceView()) : response({}, 403)));
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); button(tree, 'Calendar').props.onClick(); const props = ui.workspaceNode(ui.app.render()).props;
    ui.workspace.render(props); ui.workspace.flush(); await ticks(); const panel = ui.workspace.render(props);
    assert.deepEqual(panel.props.state, { kind: 'forbidden' }); assert.ok(!JSON.stringify(panel.props.state).includes('PRIVATE_SOURCE_LABEL')); assert.ok(content(ui.app.render()).includes(who.display_name));
  } finally { ui.cleanup(); }
});
test('actual App rejects delayed session identity after expiry and ignores old request-code results', async () => {
  for (const scenario of ['identity', 'request-code']) {
    const late = deferred();
    const ui = await syntheticApp(async path => { if (scenario === 'identity') return late.promise; return path === '/api/me' ? response({}, 401) : late.promise; });
    try {
      ui.app.render(); ui.app.flush(); await ticks();
      if (scenario === 'request-code') { let tree = ui.app.render(); find(tree, 'input', n => n.props.id === 'email').props.onChange({ target: { value: 'synthetic@example.invalid' } }); tree = ui.app.render(); void find(tree, 'form').props.onSubmit({ preventDefault() {} }); }
      ui.expire(); late.resolve(response(scenario === 'identity' ? who : { challenge_id: 'PRIVATE_OLD', expires_at: '2099-01-01T00:00:00Z' })); await ticks();
      const tree = ui.app.render(); assert.ok(content(tree).includes('Sign in to Home')); assert.ok(find(tree, 'input', n => n.props.id === 'email')); assert.equal(find(tree, 'input', n => n.props.id === 'code'), undefined); assert.ok(!content(tree).includes(who.display_name));
    } finally { ui.cleanup(); }
  }
});
test('actual App late chat/confirm/status results and finalizers cannot repopulate new session state', async () => {
  for (const scenario of ['chat', 'confirm', 'status']) {
    const late = deferred(); let chatCalls = 0;
    const ui = await syntheticApp(async path => {
      const auth = authResponse(path); if (auth) return auth;
      if (path === '/api/chat' && (scenario !== 'chat' || chatCalls++ > 0)) return response({ conversation_id: 'synthetic-conversation', message: 'Synthetic review', pending_action: { ...pending, expires_at: '2099-01-01T00:00:00Z' } });
      return late.promise;
    });
    try {
      ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); find(tree, 'textarea').props.onChange({ target: { value: 'Synthetic request' } }); tree = ui.app.render();
      const sending = find(tree, 'form').props.onSubmit({ preventDefault() {} });
      if (scenario !== 'chat') {
        await sending; tree = ui.app.render(); const review = nodes(tree).find(node => typeof node.type === 'function' && node.type.name === 'ChatConfirmation'); assert.ok(review);
        if (scenario === 'confirm') review.props.onConfirm();
        else review.props.onStatus();
      }
      ui.expire(); await signInAgain(ui);
      late.resolve(response(scenario === 'status' ? { state: 'succeeded', local_state: 'succeeded' } : { conversation_id: 'PRIVATE_OLD_CONVERSATION', message: 'PRIVATE_OLD_MESSAGE', pending_action: pending })); await ticks();
      tree = ui.app.render(); assert.ok(content(tree).includes(who.display_name)); assert.ok(!content(tree).includes('PRIVATE_OLD') && !content(tree).includes('Synthetic review') && !content(tree).includes('Change completed'));
      assert.equal(nodes(tree).filter(node => typeof node.type === 'function' && node.type.name === 'ChatConfirmation').length, 0); assert.equal(find(tree, 'textarea').props.value, ''); assert.equal(button(tree, 'Calendar').props.disabled, false);
    } finally { ui.cleanup(); }
  }
});
test('actual App old chat success/error finalizer cannot release a new session busy request', async () => {
  for (const outcome of ['success', 'error']) {
    const old = deferred(), current = deferred(); let sends = 0;
    const ui = await syntheticApp(async path => authResponse(path) ?? (++sends === 1 ? old.promise : current.promise));
    try {
      ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); find(tree, 'textarea').props.onChange({ target: { value: 'Old request' } }); tree = ui.app.render(); void find(tree, 'form').props.onSubmit({ preventDefault() {} });
      ui.expire(); tree = await signInAgain(ui); find(tree, 'textarea').props.onChange({ target: { value: 'Current request' } }); tree = ui.app.render(); void find(tree, 'form').props.onSubmit({ preventDefault() {} });
      if (outcome === 'success') old.resolve(response({ conversation_id: 'PRIVATE_OLD', message: 'PRIVATE_OLD', pending_action: null })); else old.reject(new Error('PRIVATE_OLD_ERROR'));
      await ticks(); tree = ui.app.render(); assert.equal(button(tree, 'Calendar').props.disabled, true, 'old finally cannot clear new busy state'); assert.ok(!content(tree).includes('PRIVATE_OLD')); assert.equal(find(tree, 'textarea').props.value, 'Current request');
      current.resolve(response({ conversation_id: 'current-synthetic', message: 'Current response', pending_action: null })); await ticks(); assert.equal(button(ui.app.render(), 'Calendar').props.disabled, false);
    } finally { ui.cleanup(); }
  }
});
test('actual App guards both verification awaits against a session clear', async () => {
  for (const phase of ['verify', 'identity']) {
    const late = deferred(); let me = 0;
    const ui = await syntheticApp(async path => {
      if (path === '/api/me') return ++me === 1 ? response({}, 401) : late.promise;
      if (path === '/api/auth/request-code') return response({ challenge_id: 'synthetic', expires_at: '2099-01-01T00:00:00Z' });
      return phase === 'verify' ? late.promise : response({ status: 'ok' });
    });
    try {
      ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); find(tree, 'input', n => n.props.id === 'email').props.onChange({ target: { value: 'synthetic@example.invalid' } }); tree = ui.app.render(); await find(tree, 'form').props.onSubmit({ preventDefault() {} });
      tree = ui.app.render(); find(tree, 'input', n => n.props.id === 'code').props.onChange({ target: { value: '000123' } }); tree = ui.app.render(); const checking = find(tree, 'form').props.onSubmit({ preventDefault() {} }); await ticks();
      ui.expire(); late.resolve(response(phase === 'verify' ? { status: 'ok' } : who)); await checking;
      tree = ui.app.render(); assert.ok(content(tree).includes('Sign in to Home')); assert.ok(!content(tree).includes(who.display_name)); assert.equal(me, phase === 'verify' ? 1 : 2, 'expired verification cannot initiate identity read');
    } finally { ui.cleanup(); }
  }
});
test('actual App default-off503 is neutral and makes one explicit source read without logout or agenda fanout', async () => {
  const calls = [];
  const ui = await syntheticApp(async path => { calls.push(path); return authResponse(path) ?? response({ detail: 'PRIVATE_REASON' }, 503); });
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); button(tree, 'Calendar').props.onClick(); const props = ui.workspaceNode(ui.app.render()).props;
    ui.workspace.render(props); ui.workspace.flush(); await ticks(); const panel = ui.workspace.render(props);
    assert.equal(panel.props.state.kind, 'error'); assert.ok(!JSON.stringify(panel.props.state).includes('PRIVATE_REASON')); assert.ok(content(ui.app.render()).includes(who.display_name)); assert.deepEqual(calls, ['/api/me', '/api/source-reads/google/view']);
  } finally { ui.cleanup(); }
});

const deviceChoice = (source = sid) => ({ source_id: source, id: '44444444-4444-4444-4444-444444444444', label: 'PRIVATE_DEVICE_LABEL', allowed_operations: ['entity.read_state'] });
const deviceView = () => ({ schema_version: 1, read_context: '22222222-2222-2222-2222-222222222222', as_of: '2001-02-03T06:30:00Z', devices: [deviceChoice()], page: { state: 'complete' } });
const deviceState = () => ({ schema_version: 1, read_context: '22222222-2222-2222-2222-222222222222', binding_id: deviceChoice().id, label: deviceChoice().label, as_of: '2001-02-03T06:30:00Z', state: 'reported', reported_state: 'off', last_updated: '2001-02-03T05:00:00Z', allowed_operations: ['entity.read_state'] });
const devicePath = `/api/source-reads/home-assistant/${sid}/devices/${deviceChoice().id}`;

test('actual App Devices entry loads choices only; explicit choice/read and refresh retain pair, exit aborts', async () => {
  const calls = [], late = deferred(); let reads = 0, signal;
  const ui = await syntheticApp(async (path, init) => { calls.push(path); const auth = authResponse(path); if (auth) return auth; if (path.endsWith('/view')) return response(deviceView()); signal = init.signal; return ++reads === 1 ? response(deviceState()) : late.promise; }, 'devices');
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); assert.deepEqual(calls, ['/api/me']); assert.equal(ui.workspaceNode(tree), undefined);
    button(tree, 'Devices').props.onClick(); tree = ui.app.render(); const props = ui.workspaceNode(tree).props; ui.workspace.render(props); ui.workspace.flush(); await ticks();
    assert.deepEqual(calls, ['/api/me', '/api/source-reads/home-assistant/view']); assert.equal(ui.workspace.render(props).props.state.choice, null);
    ui.workspace.render(props).props.onSelect(deviceChoice()); await ticks(); assert.equal(calls.at(-1), devicePath); assert.equal(ui.workspace.render(props).props.state.data.reported_state, 'off');
    ui.workspace.render(props).props.onRefresh(); assert.equal(reads, 2); assert.equal(ui.workspace.render(props).props.state.data, null);
    button(tree, 'Chat').props.onClick(); assert.equal(ui.workspaceNode(ui.app.render()), undefined); ui.workspace.unmount(); assert.equal(signal.aborted, true); late.resolve(response(deviceState())); await ticks(); assert.equal(calls.length, 4);
  } finally { ui.cleanup(); }
});
test('actual Devices source403 clears choices/state without App logout, no state read without selection', async () => {
  for (const phase of ['view', 'state']) {
    const calls = [];
    const ui = await syntheticApp(async path => { calls.push(path); return authResponse(path) ?? (phase === 'state' && path.endsWith('/view') ? response(deviceView()) : response({ detail: 'PRIVATE_REASON' }, 403)); }, 'devices');
    try {
      ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); button(tree, 'Devices').props.onClick(); const props = ui.workspaceNode(ui.app.render()).props; ui.workspace.render(props); ui.workspace.flush(); await ticks();
      if (phase === 'state') { ui.workspace.render(props).props.onSelect(deviceChoice()); await ticks(); }
      const state = ui.workspace.render(props).props.state; assert.deepEqual(state, { kind: 'forbidden' }); assert.ok(!JSON.stringify(state).includes('PRIVATE_DEVICE_LABEL')); assert.ok(content(ui.app.render()).includes(who.display_name)); assert.equal(calls.length, phase === 'view' ? 2 : 3);
    } finally { ui.cleanup(); }
  }
});
test('actual Devices current401 clears App private state and same-login reauth receives new epoch', async () => {
  const late = deferred();
  const ui = await syntheticApp(async path => authResponse(path) ?? (path.endsWith('/view') ? response(deviceView()) : late.promise), 'devices');
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); find(tree, 'textarea').props.onChange({ target: { value: 'PRIVATE_DRAFT' } }); tree = ui.app.render(); button(tree, 'Devices').props.onClick(); const before = ui.workspaceNode(ui.app.render()).props;
    ui.workspace.render(before); ui.workspace.flush(); await ticks(); ui.workspace.render(before).props.onSelect(deviceChoice()); late.resolve(response({}, 401)); await ticks(); tree = ui.app.render(); assert.ok(content(tree).includes('Sign in to Home')); assert.equal(ui.workspaceNode(tree), undefined);
    tree = await signInAgain(ui); assert.equal(find(tree, 'textarea').props.value, ''); button(tree, 'Devices').props.onClick(); const after = ui.workspaceNode(ui.app.render()).props; assert.notEqual(before.requestKey, after.requestKey); before.onReauthenticate(); assert.ok(content(ui.app.render()).includes(who.display_name));
  } finally { ui.cleanup(); }
});
test('actual Devices oldactor401 before passive unmount cleanup cannot clear a new same-login session', async () => {
  const late = deferred();
  const ui = await syntheticApp(async path => authResponse(path) ?? late.promise, 'devices');
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); button(tree, 'Devices').props.onClick(); const props = ui.workspaceNode(ui.app.render()).props; ui.workspace.render(props); ui.workspace.flush();
    ui.expire(); await signInAgain(ui); late.resolve(response({}, 401)); await ticks(); assert.ok(content(ui.app.render()).includes(who.display_name));
  } finally { ui.cleanup(); }
});
test('actual Devices exit render fences old-entry401 before passive cleanup without changing Calendar', async () => {
  const late = deferred(); let signal;
  const ui = await syntheticApp(async (path, init) => authResponse(path) ?? (path.endsWith('/view') ? response(deviceView()) : (signal = init.signal, late.promise)), 'devices');
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); button(tree, 'Devices').props.onClick(); tree = ui.app.render(); const props = ui.workspaceNode(tree).props; ui.workspace.render(props); ui.workspace.flush(); await ticks(); ui.workspace.render(props).props.onSelect(deviceChoice());
    button(tree, 'Calendar').props.onClick(); tree = ui.app.render(); assert.equal(ui.workspaceNode(tree), undefined); assert.equal(signal.aborted, false, 'exercise real render-to-passive-cleanup interval');
    late.resolve(response({}, 401)); await ticks(); assert.ok(content(ui.app.render()).includes(who.display_name)); ui.workspace.unmount(); assert.equal(signal.aborted, true);
    button(tree, 'Devices').props.onClick(); const newEntry = ui.workspaceNode(ui.app.render()).props; assert.equal(newEntry.requestKey, props.requestKey); props.onReauthenticate(); assert.ok(content(ui.app.render()).includes(who.display_name), 'old entry callback stays invalid even after returning in same session');
  } finally { ui.cleanup(); }
});
test('actual Devices OFF503 is neutral one-read unavailability without logout, probe or provider fanout', async () => {
  const calls = [];
  const ui = await syntheticApp(async path => { calls.push(path); return authResponse(path) ?? response({ detail: 'PRIVATE' }, 503); }, 'devices');
  try {
    ui.app.render(); ui.app.flush(); await ticks(); let tree = ui.app.render(); button(tree, 'Devices').props.onClick(); const props = ui.workspaceNode(ui.app.render()).props; ui.workspace.render(props); ui.workspace.flush(); await ticks(); const state = ui.workspace.render(props).props.state;
    assert.equal(state.kind, 'error'); assert.ok(!JSON.stringify(state).includes('PRIVATE')); assert.ok(content(ui.app.render()).includes(who.display_name)); assert.deepEqual(calls, ['/api/me', '/api/source-reads/home-assistant/view']);
  } finally { ui.cleanup(); }
});

test('App answers tomorrow through the signed-in calendar, without posting chat or keeping the agenda after tab changes', async () => {
  const calls = [];
  const ui = await syntheticApp(async path => {
    if (path === '/api/me') return response(who);
    calls.push(path);
    const view = sourceView();
    view.sources[0].supported_ceilings = ['summary', 'details'];
    if (path === '/api/source-reads/google/view') return response(view);
    if (path.includes('kind=week')) return response({
      schema_version:1, source_id:sid, calendar_timezone:'UTC', read_context:view.read_context, as_of:view.as_of,
      window:{start:'2001-02-05T00:00:00Z',end:'2001-02-12T00:00:00Z'},page:{state:'complete'},
      items:[{id:sid,projection:'summary',title:'Synthetic next week',busy:true,span:{kind:'date',start:'2001-02-06',end_exclusive:'2001-02-07'}}]
    });
    if (path.startsWith('/api/source-reads/google/')) return response({
      schema_version:1, source_id:sid, calendar_timezone:'UTC', read_context:view.read_context, as_of:view.as_of,
      window:{start:'2001-02-04T00:00:00Z',end:'2001-02-05T00:00:00Z'},page:{state:'complete'},
      items:[{id:sid,projection:'summary',title:'Synthetic practice',busy:true,span:{kind:'date',start:'2001-02-04',end_exclusive:'2001-02-05'}}]
    });
    throw new Error('Unexpected endpoint');
  });
  try {
    ui.app.render(); ui.app.flush(); await ticks();
    let tree = ui.app.render();
    find(tree, 'textarea').props.onChange({target:{value:'what do i have tomorrow'}});
    await find(ui.app.render(),'form').props.onSubmit({preventDefault() {}});
    tree = ui.app.render();
    assert.deepEqual(calls,['/api/source-reads/google/view','/api/source-reads/google/'+sid+'/calendar?chosen_date=2001-02-04&kind=day&ceiling=summary']);
    assert.match(content(tree),/Synthetic practice/);
    for (const value of ['What does next week look like?', 'Calendar']) {
      find(tree, 'textarea').props.onChange({target:{value}});
      await find(ui.app.render(),'form').props.onSubmit({preventDefault() {}});
      tree = ui.app.render();
      assert.match(content(tree), /Synthetic next week/);
      assert.doesNotMatch(content(tree), /Synthetic practice/);
      assert.deepEqual(calls.slice(-2),['/api/source-reads/google/view','/api/source-reads/google/'+sid+'/calendar?chosen_date=2001-02-10&kind=week&ceiling=summary']);
    }
    assert.equal(calls.length,6);
    button(tree,'Calendar').props.onClick();
    button(ui.app.render(),'Chat').props.onClick();
    assert.doesNotMatch(content(ui.app.render()),/Synthetic practice|Synthetic next week/);
  } finally {ui.cleanup();}
});
