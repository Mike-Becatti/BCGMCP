import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer, transformWithOxc } from 'vite';
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const production = await server.ssrLoadModule('/src/deviceReads.ts');
const { default: DevicesWorkspace, DevicesPanel } = await server.ssrLoadModule('/src/DevicesWorkspace.tsx');
const a = '11111111-1111-1111-1111-111111111111', b = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', binding = '22222222-2222-2222-2222-222222222222', context = '33333333-3333-3333-3333-333333333333';
const choice = (source = a) => ({ source_id: source, id: binding, label: 'Synthetic device', allowed_operations: ['entity.read_state'] });
const view = () => ({ schema_version: 1, read_context: context, as_of: '2026-12-13T10:00:00Z', devices: [choice(a), choice(b)], page: { state: 'complete' } });
const reported = () => ({ schema_version: 1, binding_id: binding, read_context: context, label: 'Synthetic device', as_of: '2026-12-13T10:00:00Z', state: 'reported', last_updated: '2026-12-12T09:00:00.123456Z', reported_state: 'off', allowed_operations: ['entity.read_state'] });
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const ticks = async () => { for (let i = 0; i < 12; i++) await Promise.resolve(); };
const markup = state => renderToStaticMarkup(React.createElement(DevicesPanel, { state, onReload() {}, onSelect() {}, onRefresh() {} }));

// Actual production component + actual Reader. Only hooks, JSX and passive
// scheduling are synthetic. This does not mount React or a browser.
async function schedule(component = 'workspace') {
  const source = await fs.readFile(new URL('../src/DevicesWorkspace.tsx', import.meta.url), 'utf8');
  const result = await transformWithOxc(source, 'DevicesWorkspace.tsx', { jsx: { runtime: 'classic' } });
  const code = result.code.replace(/^import .*;\n/gm, '').replace(/^export default function DevicesWorkspace\(/m, 'function DevicesWorkspace(').replace(/^export function /gm, 'function ') + '\nexports.workspace = DevicesWorkspace; exports.panel = DevicesPanel;';
  const slots = [], pending = [], published = []; let cursor = 0;
  const hooks = {
    useState(initial) { const index = cursor++; slots[index] ??= { value: initial }; return [slots[index].value, value => { slots[index].value = value; published.push(value); }]; },
    useRef(initial) { const index = cursor++; return slots[index] ??= { current: initial }; },
    useEffect(effect, deps) { const index = cursor++, old = slots[index]; if (!old || deps.some((value, i) => !Object.is(value, old.deps[i]))) pending.push({ index, effect, deps }); },
  };
  const exports = {}; vm.runInNewContext(code, { exports, ...hooks, ...production, crypto: globalThis.crypto, React: { createElement: (type, props, ...children) => ({ type, props: { ...props, children } }) } });
  return { published, render(props) { cursor = 0; return exports[component](props); }, flush() { for (const next of pending.splice(0)) { slots[next.index]?.cleanup?.(); slots[next.index] = { deps: next.deps, cleanup: next.effect() }; } }, pendingCount() { return pending.length; }, snapshot() { return slots[0].value.state; }, unmount() { for (const slot of slots) slot?.cleanup?.(); } };
}
test('actual panel presentation handles map exact current pairs without exposing IDs or joining duplicate labels', async () => {
  const ui = await schedule('panel'), selected = [];
  const source = production.decodeDeviceSourceView(view());
  const props = { state: { kind: 'ready', view: source, choice: null, data: null, reading: false, error: null }, onReload() {}, onRefresh() {}, onSelect: row => selected.push(row) };
  const nodes = tree => !tree || typeof tree !== 'object' ? [] : Array.isArray(tree) ? tree.flatMap(nodes) : [tree, ...nodes(tree.props?.children)];
  const tree = ui.render(props), selector = nodes(tree).find(row => row.type === 'select');
  const options = nodes(selector).filter(row => row.type === 'option' && row.props.value);
  assert.equal(options.length, 2); assert.notEqual(options[0].props.value, options[1].props.value);
  for (const option of options) { assert.ok(![a, b, binding].includes(option.props.value)); selector.props.onChange({ target: { value: option.props.value } }); }
  assert.equal(selected[0], source.devices[0]); assert.equal(selected[1], source.devices[1]);
  const next = ui.render({ ...props, state: { ...props.state, choice: source.devices[1] } });
  assert.equal(nodes(next).find(row => row.type === 'select').props.value, options[1].props.value);
  ui.render({ ...props, state: { kind: 'forbidden' } }); selector.props.onChange({ target: { value: options[0].props.value } }); assert.equal(selected.at(-1), null, 'cleared private map cannot resolve an old handle');
});
test('actual component suppresses old actor metadata ready/401/403 before passive cleanup', async () => {
  for (const outcome of ['ready', 401, 403]) {
    const ui = await schedule(), old = deferred(); let signal, views = 0, reads = 0, auth = 0;
    const props = { requestKey: 'actor-A', view: request => { signal = request.signal; views++; return old.promise; }, read: async () => { reads++; return reported(); }, onReauthenticate: () => auth++ };
    ui.render(props); ui.flush(); const next = ui.render({ ...props, requestKey: 'actor-B' }); assert.equal(next.props.state.kind, 'idle'); assert.equal(signal.aborted, false);
    if (outcome === 'ready') old.resolve(view()); else old.reject({ status: outcome }); await ticks();
    assert.equal(auth, 0); assert.equal(views, 1); assert.equal(reads, 0); assert.equal(ui.published.filter(row => row.state.kind !== 'loading').length, 0); ui.unmount(); assert.equal(signal.aborted, true);
  }
});
test('actual component suppresses old actor state ready/401/403 before passive cleanup', async () => {
  for (const outcome of ['ready', 401, 403]) {
    const ui = await schedule(), old = deferred(); let signal, auth = 0;
    const props = { requestKey: 'actor-A', view: async () => view(), read: request => { signal = request.signal; return old.promise; }, onReauthenticate: () => auth++ };
    ui.render(props); ui.flush(); await ticks(); ui.render(props).props.onSelect(choice(a)); await ticks();
    ui.render({ ...props, requestKey: 'actor-B' }); assert.equal(signal.aborted, false); const count = ui.published.length;
    if (outcome === 'ready') old.resolve(reported()); else old.reject({ status: outcome }); await ticks(); assert.equal(auth, 0); assert.equal(ui.published.length, count); ui.unmount();
  }
});
test('actual tuple-change callback aborts same-binding old source and suppresses late ready/401/403', async () => {
  for (const outcome of ['ready', 401, 403]) {
    const ui = await schedule(), old = deferred(), requests = []; let auth = 0;
    const props = { requestKey: 'actor', view: async () => view(), read: request => { requests.push(request); return request.sourceId === a ? old.promise : Promise.resolve(reported()); }, onReauthenticate: () => auth++ };
    ui.render(props); ui.flush(); await ticks(); ui.render(props).props.onSelect(choice(a)); await ticks(); ui.render(props).props.onSelect(choice(b)); await ticks();
    assert.equal(requests[0].signal.aborted, true); assert.equal(ui.snapshot().choice.source_id, b);
    if (outcome === 'ready') old.resolve(reported()); else old.reject({ status: outcome }); await ticks(); assert.equal(auth, 0); assert.equal(ui.snapshot().choice.source_id, b); assert.equal(requests.length, 2); ui.unmount();
  }
});
test('actual component callback-ref update does not read again; current401 clears before latest reauth', async () => {
  const ui = await schedule(), old = deferred(); let views = 0, oldAuth = 0, latestAuth = 0;
  const props = { requestKey: 'actor', view: () => { views++; return old.promise; }, read: async () => reported(), onReauthenticate: () => oldAuth++ };
  ui.render(props); ui.flush(); ui.render({ ...props, onReauthenticate: () => { latestAuth++; assert.deepEqual(ui.snapshot(), { kind: 'signed_out' }); } });
  assert.equal(ui.pendingCount(), 0); old.reject({ status: 401 }); await ticks(); assert.equal(views, 1); assert.equal(oldAuth, 0); assert.equal(latestAuth, 1); ui.unmount();
});
test('actual current state403 clears every choice/label; latest read refs and no implicit single-device read', async () => {
  const ui = await schedule(); let oldReads = 0, newReads = 0;
  const props = { requestKey: 'actor', view: async () => ({ ...view(), devices: [choice()] }), read: async () => { oldReads++; return reported(); }, onReauthenticate: () => assert.fail() };
  ui.render(props); ui.flush(); await ticks(); assert.equal(oldReads, 0);
  const next = { ...props, read: async () => { newReads++; throw { status: 403, message: 'PRIVATE' }; } };
  ui.render(next).props.onSelect(choice()); await ticks(); assert.equal(oldReads, 0); assert.equal(newReads, 1); assert.deepEqual(ui.snapshot(), { kind: 'forbidden' }); assert.ok(!JSON.stringify(ui.snapshot()).includes('Synthetic')); ui.unmount();
});
test('unmount aborts and clears before late state or reauth; Refresh state is one explicit read', async () => {
  const ui = await schedule(), old = deferred(), requests = [];
  const props = { requestKey: 'actor', view: async () => view(), read: request => { requests.push(request); return requests.length === 1 ? Promise.resolve(reported()) : old.promise; }, onReauthenticate: () => assert.fail() };
  ui.render(props); ui.flush(); await ticks(); ui.render(props).props.onSelect(choice()); await ticks(); assert.equal(requests.length, 1);
  ui.render(props).props.onRefresh(); assert.equal(requests.length, 2); assert.equal(ui.snapshot().data, null); const count = ui.published.length;
  ui.unmount(); assert.equal(requests[1].signal.aborted, true); old.reject({ status: 401 }); await ticks(); assert.equal(ui.published.length, count);
});
test('actual readonly panel escapes reported text, uses distinct original UTC observations and renders no IDs/control/units', () => {
  const selected = choice(), raw = reported(); selected.label = '<script>synthetic()</script>'; raw.label = selected.label; raw.reported_state = '<img src=x onerror=synthetic()>';
  const state = { kind: 'ready', view: production.decodeDeviceSourceView({ ...view(), devices: [selected] }), choice: selected, data: production.decodeDeviceRead(raw, selected), reading: false, error: null };
  const html = markup(state);
  assert.ok(html.includes('Reported:') && html.includes('&lt;img') && html.includes('&lt;script&gt;')); assert.ok(!html.includes('<img ') && !html.includes('<script>'));
  assert.ok(html.includes('Checked') && html.includes('State updated') && html.includes('2026-12-13 10:00:00 UTC') && html.includes('2026-12-12 09:00:00.123456 UTC'));
  for (const id of [a, b, binding, context]) assert.ok(!html.includes(id));
  for (const value of ['Connected', 'Turn on', 'Turn off', 'friendly_name', 'attributes', 'units', 'hidden_count']) assert.ok(!html.includes(value));
  assert.ok(html.includes('<select') && html.includes('Refresh state'));
  for (const kind of ['unknown', 'unavailable']) { const data = production.decodeDeviceRead({ ...reported(), state: kind, last_updated: null, reported_state: null }, choice()); const text = markup({ ...state, choice: choice(), data }); assert.ok(text.includes(`Reported state ${kind}`)); assert.ok(!text.includes('State updated') && !text.includes('>off<')); }
});
test('loading/empty/denied/expired/drift states stay distinct and SSR performs no reads', () => {
  assert.ok(markup({ kind: 'loading' }).includes('role="status"'));
  assert.ok(markup({ kind: 'ready', view: production.decodeDeviceSourceView({ ...view(), devices: [] }), choice: null, data: null, reading: false, error: null }).includes('No devices are available to your account'));
  for (const kind of ['forbidden', 'signed_out', 'refresh_required']) { const html = markup({ kind }); assert.ok(html.includes('role="alert"') && !html.includes('<select') && !html.includes('Synthetic')); assert.equal(html.includes('Sign in again'), kind === 'signed_out'); }
  let calls = 0; const html = renderToStaticMarkup(React.createElement(DevicesWorkspace, { requestKey: 'actor', view: async () => { calls++; return view(); }, read: async () => { calls++; return reported(); }, onReauthenticate() {} })); assert.equal(calls, 0); assert.ok(html.includes('Loading devices'));
});
