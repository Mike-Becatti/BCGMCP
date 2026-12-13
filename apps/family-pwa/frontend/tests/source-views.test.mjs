import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import { createServer, transformWithOxc } from 'vite';
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const productionReads = await server.ssrLoadModule('/src/sourceReads.ts');
const { CalendarReader, decodeCalendarRead, decodeCalendarSource, calendarSelectionKey } = productionReads;
const { default: Calendar, CalendarAgenda, CalendarPanel } = await server.ssrLoadModule('/src/Calendar.tsx');
const source = decodeCalendarSource({ id: '11111111-1111-1111-1111-111111111111', label: 'Synthetic calendar', calendar_timezone: 'America/New_York', allowed_operations: ['calendar.read_details'] });
const fixture = () => ({ schema_version: 1, source_id: source.id, read_context: '22222222-2222-2222-2222-222222222222', as_of: '2026-12-13T06:30:00Z', calendar_timezone: source.calendar_timezone,
  window: { start: '2026-12-13T05:00:00Z', end: '2026-12-14T05:00:00Z' }, page: { state: 'complete' }, items: [
    { id: '33333333-3333-3333-3333-333333333333', projection: 'freebusy', busy: true, span: { kind: 'timed', start: '2026-12-13T14:00:00Z', end: '2026-12-13T15:00:00Z', event_timezone: 'America/New_York' } },
    { id: '44444444-4444-4444-4444-444444444444', projection: 'summary', busy: true, title: null, span: { kind: 'date', start: '2026-12-13', end_exclusive: '2026-12-16' } },
    { id: '55555555-5555-5555-5555-555555555555', projection: 'details', busy: true, title: '<script>synthetic()</script>', description: '<img src=x onerror=synthetic()>\n<a href="https://synthetic.invalid">text</a>', location: 'Sample location', span: { kind: 'timed', start: '2026-12-13T16:00:00Z', end: '2026-12-13T17:00:00Z', event_timezone: 'Europe/Paris' } },
  ] });
const agenda = raw => renderToStaticMarkup(React.createElement(CalendarAgenda, { data: decodeCalendarRead(raw, source), sourceLabel: source.label }));
const panel = state => renderToStaticMarkup(React.createElement(CalendarPanel, { state, selectionKey: calendarSelectionKey(source), requestKey: 'window', onRefresh() {} }));

// Invoke the actual pinned-Vite-transformed Calendar function and real Reader.
// Only hooks/passive scheduling and JSX module wiring are synthetic. This is
// not mounted React/browser evidence, and does not duplicate the lifecycle fix.
async function calendarSchedule() {
  const original = await fs.readFile(new URL('../src/Calendar.tsx', import.meta.url), 'utf8');
  const transformed = await transformWithOxc(original, 'Calendar.tsx', { jsx: { runtime: 'classic' } });
  const compiled = transformed.code.replace(/^import .*;\n/gm, '')
    .replace(/^export default function Calendar\(/m, 'function Calendar(')
    .replace(/^export function /gm, 'function ') + '\nexports.calendar = Calendar;';
  const slots = [], pending = [], published = [];
  let cursor = 0;
  const hooks = {
    useState(initial) {
      const index = cursor++;
      slots[index] ??= { value: initial };
      return [slots[index].value, value => { slots[index].value = typeof value === 'function' ? value(slots[index].value) : value; published.push(slots[index].value); }];
    },
    useRef(initial) { const index = cursor++; return slots[index] ??= { current: initial }; },
    useEffect(effect, deps) {
      const index = cursor++, previous = slots[index];
      if (!previous || deps.some((value, i) => !Object.is(value, previous.deps[i]))) pending.push({ index, effect, deps });
    },
  };
  const exports = {};
  vm.runInNewContext(compiled, { exports, ...hooks, ...productionReads, React: { createElement: (type, props) => ({ type, props }) } });
  return {
    published,
    render(props) { cursor = 0; return exports.calendar(props); },
    flushPassive() { for (const next of pending.splice(0)) { slots[next.index]?.cleanup?.(); slots[next.index] = { deps: next.deps, cleanup: next.effect() }; } },
    pendingCount() { return pending.length; },
    snapshot() { return slots[0].value; },
    unmount() { for (const slot of slots) slot?.cleanup?.(); },
  };
}
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };
const microtasks = async () => { for (let i = 0; i < 4; i++) await Promise.resolve(); };

test('actual Calendar fences old 401 at render-time request/source transitions before passive cleanup', async () => {
  for (const transition of ['request', 'source']) {
    const schedule = await calendarSchedule(), old = deferred();
    let reads = 0, signal, oldAuth = 0, newAuth = 0;
    schedule.render({ source, requestKey: 'actor-A', read: request => { reads++; signal = request.signal; return old.promise; }, onReauthenticate: () => oldAuth++ });
    schedule.flushPassive();
    const nextSource = transition === 'source' ? { ...source, id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', label: 'Other synthetic source' } : source;
    schedule.render({ source: nextSource, requestKey: transition === 'request' ? 'actor-B' : 'actor-A', read: async () => { reads++; throw new Error('No read before effects'); }, onReauthenticate: () => newAuth++ });
    assert.equal(signal.aborted, false, 'exercise the real render-to-passive-cleanup gap, not an already-aborted reader');
    old.reject({ status: 401 }); await microtasks();
    assert.equal(newAuth, 0, `${transition}: old 401 must not call new reauthentication`);
    assert.equal(oldAuth, 0);
    assert.equal(schedule.published.filter(value => value.kind === 'signed_out').length, 0, 'stale 401 must not publish a session state');
    assert.equal(reads, 1);
    schedule.unmount();
  }
});

test('actual Calendar suppresses stale ready publication after new render but before passive cleanup', async () => {
  for (const transition of ['request', 'source']) {
    const schedule = await calendarSchedule(), old = deferred(); let signal, reads = 0;
    schedule.render({ source, requestKey: 'old-window', read: request => { signal = request.signal; reads++; return old.promise; }, onReauthenticate() {} });
    schedule.flushPassive();
    schedule.render({ source: transition === 'source' ? { ...source, id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' } : source, requestKey: transition === 'request' ? 'new-window' : 'old-window', read: async () => { reads++; return fixture(); }, onReauthenticate() {} });
    assert.equal(signal.aborted, false);
    old.resolve(fixture()); await microtasks();
    assert.equal(schedule.published.filter(value => value.kind === 'ready').length, 0, `${transition}: stale data cannot publish even if Reader itself still considers it current`);
    assert.equal(reads, 1); schedule.unmount();
  }
});

test('callback-ref-only render keeps the current reader without another read; current 401 clears before new callback', async () => {
  const schedule = await calendarSchedule(), pending = deferred();
  let reads = 0, oldAuth = 0, newAuth = 0;
  schedule.render({ source, requestKey: 'same-actor-window', read: () => { reads++; return pending.promise; }, onReauthenticate: () => oldAuth++ });
  schedule.flushPassive();
  schedule.render({ source, requestKey: 'same-actor-window', read: async () => { reads++; return fixture(); }, onReauthenticate: () => { newAuth++; assert.equal(schedule.snapshot().kind, 'signed_out'); assert.equal('data' in schedule.snapshot(), false); } });
  assert.equal(schedule.pendingCount(), 0); assert.equal(reads, 1);
  pending.reject({ status: 401 }); await microtasks();
  assert.equal(newAuth, 1); assert.equal(oldAuth, 0); assert.equal(reads, 1);
  schedule.unmount();
});

test('actual agenda renders closed projections and exclusive DATE ranges without IDs or invented freebusy titles', () => {
  const raw = fixture(), markup = agenda(raw);
  assert.ok(markup.includes('Busy') && markup.includes('Time only') && markup.includes('Untitled event'));
  assert.ok(markup.includes('All day · Dec 13, 2026–Dec 15, 2026'));
  assert.ok(!markup.includes('Dec 16, 2026'));
  assert.ok(markup.includes('America/New_York') && markup.includes('Event timezone: Europe/Paris') && markup.includes('As of'));
  for (const value of [raw.source_id, raw.read_context, ...raw.items.map(item => item.id)]) assert.ok(!markup.includes(value));
  assert.ok(markup.includes('Event details') && markup.includes('Sample location'));
  assert.ok(!markup.includes('<script>') && !markup.includes('<img ') && !markup.includes('<a '));
  assert.ok(markup.includes('&lt;script&gt;') && markup.includes('&lt;img'));
  assert.ok(!markup.includes('Connected') && !markup.includes('hidden') && !markup.includes('<form') && !markup.includes('<input'));
  const free = fixture(); free.items = [{ ...free.items[0], busy: false }];
  const freeMarkup = agenda(free); assert.ok(freeMarkup.includes('Not busy')); assert.ok(!freeMarkup.includes('Untitled') && !freeMarkup.includes('<details'));
});

test('complete-empty is explicit; rejected partial response is an error rather than an empty agenda', async () => {
  const empty = fixture(); empty.items = [];
  assert.ok(agenda(empty).includes('No events are available in this window.'));
  const reader = new CalendarReader(async () => ({ ...empty, page: { state: 'incomplete' } }), () => {}, () => assert.fail());
  await reader.load(source, 'window'); const markup = panel(reader.getSnapshot());
  assert.ok(markup.includes('role="alert"') && !markup.includes('No events'));
});

test('unsupported browser IANA falls back to explicit UTC plus source zone, keeping DATE values unchanged', () => {
  const original = Intl.DateTimeFormat;
  try {
    Intl.DateTimeFormat = function(locale, options) { if (options?.timeZone === source.calendar_timezone) throw new RangeError('Synthetic unsupported browser zone'); return new original(locale, options); };
    const markup = agenda(fixture());
    assert.ok(markup.includes('shown in UTC') && markup.includes(`Source calendar zone: ${source.calendar_timezone}`));
    assert.ok(markup.includes('All day · Dec 13, 2026–Dec 15, 2026'));
    assert.ok(markup.includes('2026-12-13T14:00:00Z'));
  } finally { Intl.DateTimeFormat = original; }
});

test('the component view consumes production reader states: loading, 401, 403 and stale-source suppression', async () => {
  let status = 200;
  const reader = new CalendarReader(async () => { if (status !== 200) throw { status, message: source.label }; return fixture(); }, () => {}, () => {});
  await reader.load(source, 'window'); const ready = reader.getSnapshot(); assert.ok(panel(ready).includes(source.label));
  const mismatched = { ...ready, selectionKey: 'different-selection' }; assert.ok(!panel(mismatched).includes(source.label)); assert.ok(panel(mismatched).includes('Loading calendar'));
  status = 403; await reader.load(source, 'window'); const denied = panel(reader.getSnapshot());
  assert.ok(denied.includes('not available to your account') && !denied.includes(source.label) && !denied.includes('Sign in again'));
  status = 401; await reader.load(source, 'window'); const expired = panel(reader.getSnapshot());
  assert.ok(expired.includes('Sign in again') && !expired.includes(source.label) && !expired.includes('Refresh'));
  let reads = 0;
  const initial = renderToStaticMarkup(React.createElement(Calendar, { source, requestKey: 'window', read: async () => { reads++; return fixture(); }, onReauthenticate() {} }));
  assert.ok(initial.includes('role="status"') && initial.includes('disabled=""') && !initial.includes(source.label));
  assert.equal(reads, 0, 'SSR does not start a request');
  assert.ok(!initial.includes('Day') && !initial.includes('Week'), 'no speculative window controls');
});
