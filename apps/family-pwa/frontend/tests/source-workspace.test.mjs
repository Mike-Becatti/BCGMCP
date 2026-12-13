import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer, transformWithOxc } from 'vite';
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const production = await server.ssrLoadModule('/src/sourceReads.ts');
const { CalendarWorkspaceReader } = production;
const { default: Workspace, CalendarWorkspacePanel } = await server.ssrLoadModule('/src/CalendarWorkspace.tsx');
const a = '11111111-1111-1111-1111-111111111111', b = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
const choice = id => ({ id, label: id === a ? 'Synthetic A' : 'Synthetic B', calendar_timezone: 'America/New_York', week_start: 1, today: '2001-02-03', supported_window_kinds: ['day', 'week'], supported_ceilings: ['freebusy', 'summary', 'details'] });
const metadata = (ids = [a]) => ({ schema_version: 1, read_context: '22222222-2222-2222-2222-222222222222', as_of: '2001-02-03T06:30:00Z', sources: ids.map(choice) });
const agenda = id => ({ schema_version: 1, source_id: id, read_context: '33333333-3333-3333-3333-333333333333', as_of: '2001-02-03T06:30:00Z', calendar_timezone: 'America/New_York', window: { start: '2001-02-03T05:00:00Z', end: '2001-02-04T05:00:00Z' }, items: [], page: { state: 'complete' } });
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const ticks = async () => { for (let i = 0; i < 12; i++) await Promise.resolve(); };
const markup = state => renderToStaticMarkup(React.createElement(CalendarWorkspacePanel, { state, onReload() {}, onSelect() {}, onChoose() {}, onRefresh() {} }));

// Actual production Workspace function, real WorkspaceReader and codec. Only
// hooks/JSX/passive scheduling are synthetic; this is not mounted React proof.
async function schedule() {
  const source = await fs.readFile(new URL('../src/CalendarWorkspace.tsx', import.meta.url), 'utf8');
  const transformed = await transformWithOxc(source, 'CalendarWorkspace.tsx', { jsx: { runtime: 'classic' } });
  const compiled = transformed.code.replace(/^import .*;\n/gm, '').replace(/^export default function CalendarWorkspace\(/m, 'function CalendarWorkspace(').replace(/^export function /gm, 'function ') + '\nexports.workspace = CalendarWorkspace;';
  const slots = [], pending = [], published = []; let cursor = 0;
  const hooks = {
    useState(initial) { const index = cursor++; slots[index] ??= { value: initial }; return [slots[index].value, value => { slots[index].value = value; published.push(value); }]; },
    useRef(initial) { const index = cursor++; return slots[index] ??= { current: initial }; },
    useEffect(effect, deps) { const index = cursor++, previous = slots[index]; if (!previous || deps.some((value, i) => !Object.is(value, previous.deps[i]))) pending.push({ index, effect, deps }); },
  };
  const exports = {}; vm.runInNewContext(compiled, { exports, ...hooks, ...production, React: { createElement: (type, props) => ({ type, props }) } });
  return { published, render(props) { cursor = 0; return exports.workspace(props); }, flush() { for (const next of pending.splice(0)) { slots[next.index]?.cleanup?.(); slots[next.index] = { deps: next.deps, cleanup: next.effect() }; } }, pendingCount() { return pending.length; }, snapshot() { return slots[0].value.state; }, unmount() { for (const slot of slots) slot?.cleanup?.(); } };
}

test('single choice uses Root today, explicit intent only; multiple/empty do not fan out', async () => {
  for (const ids of [[a], [a, b], []]) {
    const requests = [], reader = new CalendarWorkspaceReader({ view: async request => { assert.deepEqual(Object.keys(request), ['signal']); return metadata(ids); }, read: async request => { requests.push(request); return agenda(request.sourceId); } }, () => {}, () => assert.fail());
    await reader.loadView(); assert.equal(requests.length, ids.length === 1 ? 1 : 0);
    if (ids.length === 1) { assert.equal(requests[0].chosenDate, '2001-02-03'); assert.equal(requests[0].kind, 'day'); assert.equal(requests[0].ceiling, 'details'); assert.deepEqual(Object.keys(requests[0]).sort(), ['ceiling', 'chosenDate', 'kind', 'signal', 'sourceId']); }
    if (ids.length === 2) { await reader.select(b); assert.equal(requests.length, 1); assert.equal(requests[0].sourceId, b); }
    reader.dispose();
  }
});
test('date/kind/ceiling intent aborts old read, clears agenda, reads once and keeps only current result', async () => {
  const requests = [], first = deferred(), next = deferred();
  const reader = new CalendarWorkspaceReader({ view: async () => metadata([a, b]), read: request => { requests.push(request); return requests.length === 1 ? first.promise : next.promise; } }, () => {}, () => assert.fail());
  await reader.loadView(); const old = reader.select(a);
  const change = reader.choose({ sourceId: a, chosenDate: '2001-02-05', kind: 'week', ceiling: 'summary' });
  assert.equal(requests.length, 2); assert.equal(requests[0].signal.aborted, true); assert.equal(reader.getSnapshot().agenda, null);
  next.resolve(agenda(a)); await change; first.resolve(agenda(a)); await old;
  assert.equal(reader.getSnapshot().intent.chosenDate, '2001-02-05'); assert.equal(reader.getSnapshot().intent.kind, 'week');
  const count = requests.length; await reader.choose({ ...reader.getSnapshot().intent, chosenDate: '' }); assert.equal(requests.length, count); assert.equal(reader.getSnapshot().agenda, null); assert.equal(reader.getSnapshot().error, 'Choose a valid date.');
  reader.dispose();
});
test('old source 401/403/ready cannot affect current selected source; no automatic retry', async () => {
  for (const outcome of [401, 403, 'ready']) {
    const pending = deferred(), requests = []; let auth = 0;
    const reader = new CalendarWorkspaceReader({ view: async () => metadata([a, b]), read: request => { requests.push(request); return request.sourceId === a ? pending.promise : Promise.resolve(agenda(b)); } }, () => {}, () => auth++);
    await reader.loadView(); const old = reader.select(a); await reader.select(b);
    if (outcome === 'ready') pending.resolve(agenda(a)); else pending.reject({ status: outcome }); await old;
    assert.equal(reader.getSnapshot().agenda.source_id, b); assert.equal(auth, 0); assert.equal(requests[0].signal.aborted, true); assert.equal(requests.length, 2); reader.dispose();
  }
});
test('current agenda 401 clears choices before reauth; 403 clears choices without logout; failures never refill', async () => {
  for (const status of [401, 403, 503]) {
    let auth = 0, calls = 0, reader;
    reader = new CalendarWorkspaceReader({ view: async () => metadata(), read: async () => { calls++; throw { status, message: 'PRIVATE' }; } }, () => {}, () => { auth++; assert.deepEqual(reader.getSnapshot(), { kind: 'signed_out' }); });
    await reader.loadView(); assert.equal(calls, 1); assert.equal(auth, status === 401 ? 1 : 0);
    if (status !== 503) assert.ok(!JSON.stringify(reader.getSnapshot()).includes('Synthetic'));
    assert.ok(!JSON.stringify(reader.getSnapshot()).includes('PRIVATE')); reader.dispose();
  }
});
test('capability metadata never enables fake item data; lower projection accepted, ceiling overrun rejected', async () => {
  for (const ceiling of ['details', 'freebusy']) {
    const reader = new CalendarWorkspaceReader({ view: async () => metadata([a, b]), read: async () => ({ ...agenda(a), items: [{ id: '44444444-4444-4444-4444-444444444444', projection: 'summary', busy: true, title: 'Synthetic', span: { kind: 'date', start: '2001-02-03', end_exclusive: '2001-02-04' } }] }) }, () => {}, () => assert.fail());
    await reader.loadView(); await reader.choose({ sourceId: a, chosenDate: '2001-02-03', kind: 'day', ceiling });
    assert.equal(!!reader.getSnapshot().agenda, ceiling === 'details'); reader.dispose();
  }
});
test('actual Workspace render fences actor-switch late metadata 401/403/ready before passive cleanup', async () => {
  for (const outcome of [401, 403, 'ready']) {
    const ui = await schedule(), old = deferred(); let signal, views = 0, reads = 0, auth = 0;
    const props = { requestKey: 'actor-A', view: request => { views++; signal = request.signal; return old.promise; }, read: async request => { reads++; return agenda(request.sourceId); }, onReauthenticate: () => auth++ };
    ui.render(props); ui.flush();
    const rendered = ui.render({ ...props, requestKey: 'actor-B' }); assert.equal(rendered.props.state.kind, 'idle'); assert.equal(signal.aborted, false);
    if (outcome === 'ready') old.resolve(metadata()); else old.reject({ status: outcome }); await ticks();
    assert.equal(auth, 0); assert.equal(views, 1); assert.equal(reads, 0); assert.equal(ui.published.filter(row => row.state.kind !== 'loading').length, 0);
    ui.unmount(); assert.equal(signal.aborted, true);
  }
});
test('actual Workspace callback-only changes cause no read loop; current 401 clears before latest callback', async () => {
  const ui = await schedule(), pending = deferred(); let views = 0, oldAuth = 0, newAuth = 0;
  const props = { requestKey: 'actor', view: () => { views++; return pending.promise; }, read: async request => agenda(request.sourceId), onReauthenticate: () => oldAuth++ };
  ui.render(props); ui.flush(); ui.render({ ...props, view: async () => { views++; return metadata(); }, onReauthenticate: () => { newAuth++; assert.deepEqual(ui.snapshot(), { kind: 'signed_out' }); } });
  assert.equal(ui.pendingCount(), 0); pending.reject({ status: 401 }); await ticks();
  assert.equal(views, 1); assert.equal(newAuth, 1); assert.equal(oldAuth, 0); ui.unmount();
});
test('actual Workspace current metadata 403 clears choices and label; refresh metadata publishes no cached choice', async () => {
  const ui = await schedule(); let views = 0, auth = 0;
  const props = { requestKey: 'actor', view: async () => { if (++views === 1) return metadata([a, b]); throw { status: 403, message: 'Synthetic A' }; }, read: async request => agenda(request.sourceId), onReauthenticate: () => auth++ };
  ui.render(props); ui.flush(); await ticks();
  const ready = ui.render(props); assert.equal(ready.props.state.view.sources.length, 2);
  ready.props.onReload(); assert.equal(ui.snapshot().kind, 'loading'); await ticks();
  const denied = ui.render(props); assert.deepEqual(denied.props.state, { kind: 'forbidden' }); assert.ok(!markup(denied.props.state).includes('Synthetic A')); assert.equal(auth, 0); assert.equal(views, 2); ui.unmount();
});
test('actual Workspace uses latest callback refs for selected read without refetching metadata', async () => {
  const ui = await schedule(); let views = 0, oldReads = 0, newReads = 0;
  const props = { requestKey: 'actor', view: async () => { views++; return metadata([a, b]); }, read: async request => { oldReads++; return agenda(request.sourceId); }, onReauthenticate() {} };
  ui.render(props); ui.flush(); await ticks();
  const rendered = ui.render({ ...props, read: async request => { newReads++; return agenda(request.sourceId); } });
  assert.equal(ui.pendingCount(), 0); rendered.props.onSelect(b); await ticks();
  assert.equal(views, 1); assert.equal(oldReads, 0); assert.equal(newReads, 1); assert.equal(ui.snapshot().agenda.source_id, b); ui.unmount();
});
test('actual Workspace intent callbacks exercise controller and unmount fences late agenda', async () => {
  const ui = await schedule(), pending = deferred(), requests = [];
  const props = { requestKey: 'actor', view: async () => metadata([a, b]), read: request => { requests.push(request); return pending.promise; }, onReauthenticate: () => assert.fail() };
  ui.render(props); ui.flush(); await ticks();
  let rendered = ui.render(props); rendered.props.onSelect(a); await ticks();
  rendered = ui.render(props); rendered.props.onChoose({ ...rendered.props.state.intent, chosenDate: '2001-02-04', kind: 'week' }); await ticks();
  assert.equal(requests.length, 2); assert.equal(requests[0].signal.aborted, true); assert.equal(requests[1].kind, 'week'); assert.equal(requests[1].chosenDate, '2001-02-04');
  const count = ui.published.length; ui.unmount(); assert.equal(requests[1].signal.aborted, true); pending.resolve(agenda(a)); await ticks(); assert.equal(ui.published.length, count);
});
test('SSR shows accessible native choices, supported views, UTC snapshot, empty/access states without IDs or grants', async () => {
  const reader = new CalendarWorkspaceReader({ view: async () => metadata(), read: async () => agenda(a) }, () => {}, () => {}); await reader.loadView();
  const html = markup(reader.getSnapshot()); assert.ok(html.includes('type="date"') && html.includes('required=""') && html.includes('value="2001-02-03"') && html.includes('aria-pressed="true"'));
  assert.ok(html.includes('Calendar zone: America/New_York') && html.includes(' UTC') && html.includes('Event access is checked'));
  assert.ok(!html.includes('Connected') && !html.includes('allowed_operations') && !html.includes('33333333-3333'));
  for (const state of [{ kind: 'forbidden' }, { kind: 'signed_out' }]) { const text = markup(state); assert.ok(!text.includes('Synthetic') && !text.includes('<select')); assert.equal(text.includes('Sign in again'), state.kind === 'signed_out'); }
  await reader.loadView(); const limited = metadata(); limited.sources[0].supported_window_kinds = ['week']; limited.sources[0].supported_ceilings = ['freebusy'];
  const state = { kind: 'ready', view: production.decodeCalendarSourceView(limited), intent: { sourceId: a, chosenDate: '2001-02-03', kind: 'week', ceiling: 'freebusy' }, reading: false, agenda: null, error: null };
  assert.ok(!markup(state).includes('>Day<')); assert.ok(!markup(state).includes('>Details<'));
  assert.ok(markup({ ...state, view: production.decodeCalendarSourceView(metadata([])), intent: null }).includes('No calendars are available'));
  let calls = 0; renderToStaticMarkup(React.createElement(Workspace, { requestKey: 'actor', view: async () => { calls++; return metadata(); }, read: async () => agenda(a), onReauthenticate() {} })); assert.equal(calls, 0); reader.dispose();
});
test('unsupported browser zone is explicit UTC while source date/zone and request intent stay unchanged', async () => {
  const original = Intl.DateTimeFormat, requests = [];
  try {
    Intl.DateTimeFormat = function(locale, options) { if (options?.timeZone === 'America/New_York') throw new RangeError('Synthetic unsupported zone'); return new original(locale, options); };
    const reader = new CalendarWorkspaceReader({ view: async () => metadata(), read: async request => { requests.push(request); return agenda(a); } }, () => {}, () => assert.fail());
    await reader.loadView(); const html = markup(reader.getSnapshot());
    assert.ok(html.includes('shown in UTC') && html.includes('America/New_York') && html.includes('value="2001-02-03"'));
    assert.equal(requests[0].chosenDate, '2001-02-03'); assert.equal('calendar_timezone' in requests[0], false); reader.dispose();
  } finally { Intl.DateTimeFormat = original; }
});
