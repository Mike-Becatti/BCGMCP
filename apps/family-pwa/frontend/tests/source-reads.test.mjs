import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { decodeCalendarRead, decodeCalendarSource, decodeCalendarSourceView, CalendarReader, SourceReadCodecError } = await server.ssrLoadModule('/src/sourceReads.ts');
const source = { id: '11111111-1111-1111-1111-111111111111', label: 'Synthetic calendar', calendar_timezone: 'America/New_York' };
const itemId = '33333333-3333-3333-3333-333333333333';
const fixture = () => ({ schema_version: 1, source_id: source.id, read_context: '22222222-2222-2222-2222-222222222222', as_of: '2026-12-13T06:30:00Z', calendar_timezone: source.calendar_timezone,
  window: { start: '2026-12-13T05:00:00Z', end: '2026-12-14T05:00:00Z' }, page: { state: 'complete' }, items: [
    { id: itemId, projection: 'freebusy', busy: true, span: { kind: 'timed', start: '2026-12-13T14:00:00Z', end: '2026-12-13T15:00:00Z', event_timezone: 'America/New_York' } },
  ] });
const clone = value => JSON.parse(JSON.stringify(value));
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };

const sourceView = () => ({ schema_version: 1, read_context: '22222222-2222-2222-2222-222222222222', as_of: '2026-12-13T06:30:00Z', sources: [{ ...source, week_start: 1, today: '2026-12-13', supported_window_kinds: ['day', 'week'], supported_ceilings: ['freebusy', 'summary', 'details'] }] });
test('closed SourceView mirrors Root metadata only, accepts variants and freezes every collection', () => {
  const raw = sourceView(), value = decodeCalendarSourceView(raw);
  assert.deepEqual(value, raw); assert.ok(Object.isFrozen(value) && Object.isFrozen(value.sources) && Object.isFrozen(value.sources[0]) && Object.isFrozen(value.sources[0].supported_ceilings));
  raw.sources[0].label = 'Changed'; assert.equal(value.sources[0].label, source.label);
  const variant = sourceView(); variant.sources[0].week_start = 7; variant.sources[0].supported_window_kinds = ['week']; variant.sources[0].supported_ceilings = ['freebusy'];
  assert.deepEqual(decodeCalendarSourceView(variant), variant);
  assert.equal(decodeCalendarSourceView({ ...sourceView(), sources: [] }).sources.length, 0);
  assert.equal('allowed_operations' in value.sources[0], false, 'source metadata is not an item grant');
});
test('SourceView rejects private extras, invalid variants, duplicates and limits without executing accessors', () => {
  for (const extra of ['allowed_operations', 'owner', 'provider_id', 'credential', 'hidden_count']) {
    const raw = sourceView(); raw.sources[0][extra] = 'PRIVATE'; assert.throws(() => decodeCalendarSourceView(raw));
    assert.throws(() => decodeCalendarSourceView({ ...sourceView(), [extra]: 'PRIVATE' }));
  }
  for (const patch of [{ week_start: true }, { week_start: 0 }, { week_start: 8 }, { today: '2026-02-30' }, { supported_window_kinds: [] }, { supported_window_kinds: ['day', 'day'] }, { supported_window_kinds: ['month'] }, { supported_ceilings: [] }, { supported_ceilings: ['details', 'details'] }, { supported_ceilings: ['admin'] }, { label: ' '.repeat(129) }]) {
    const raw = sourceView(); Object.assign(raw.sources[0], patch); assert.throws(() => decodeCalendarSourceView(raw));
  }
  const duplicate = sourceView(); duplicate.sources.push(duplicate.sources[0]); assert.throws(() => decodeCalendarSourceView(duplicate));
  const tooMany = sourceView(); tooMany.sources = Array(65).fill(tooMany.sources[0]); assert.throws(() => decodeCalendarSourceView(tooMany));
  const raw = sourceView(); let calls = 0; Object.defineProperty(raw.sources[0], 'id', { enumerable: true, get() { calls++; return source.id; } });
  assert.throws(() => decodeCalendarSourceView(raw)); assert.equal(calls, 0);
});

test('strict Root Calendar DTO accepts exact variants and preserves immutable source/DATE/UTC data', () => {
  const raw = fixture();
  raw.items.push({ id: '44444444-4444-4444-4444-444444444444', projection: 'summary', busy: false, title: null, span: { kind: 'date', start: '2026-12-13', end_exclusive: '2026-12-14' } });
  raw.items.push({ id: '55555555-5555-5555-5555-555555555555', projection: 'details', busy: true, title: 'Synthetic', description: null, location: null, span: clone(raw.items[0].span) });
  raw.as_of = '2026-12-13T06:30:00.123456Z';
  const decoded = decodeCalendarRead(raw, decodeCalendarSource(source));
  assert.deepEqual(decoded, raw);
  assert.ok(Object.isFrozen(decoded) && Object.isFrozen(decoded.items) && Object.isFrozen(decoded.items[0].span));
  raw.items[0].span.start = 'changed';
  assert.equal(decoded.items[0].span.start, '2026-12-13T14:00:00Z');
  assert.equal(decoded.items.length, 3, 'equal spans with distinct authorized IDs are not deduplicated');
});

test('lower projections, incomplete windows and non-Root fields fail closed rather than leak or look empty', () => {
  const bad = [];
  for (const extra of [{ title: null }, { description: 'private' }, { actor_id: 'private' }, { provider_id: 'private' }]) { const raw = fixture(); Object.assign(raw.items[0], extra); bad.push(raw); }
  bad.push({ ...fixture(), hidden_count: 2 }, { ...fixture(), controls: [] }, { ...fixture(), page: { state: 'more', next_cursor: 'opaque' } }, { ...fixture(), page: { state: 'incomplete' } });
  const missingTitle = fixture(); missingTitle.items[0].projection = 'summary'; bad.push(missingTitle);
  const duplicate = fixture(); duplicate.items.push(clone(duplicate.items[0])); bad.push(duplicate);
  const foreign = fixture(); foreign.source_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; bad.push(foreign);
  const wrongZone = fixture(); wrongZone.calendar_timezone = 'Europe/Paris'; bad.push(wrongZone);
  for (const raw of bad) assert.throws(() => decodeCalendarRead(raw, source), SourceReadCodecError);
});

test('codec enforces real dates, exact UTC serialization/order, projection limits and aggregate UTF-8 cap', () => {
  for (const stamp of ['2026-02-30T00:00:00Z', '2026-12-13T24:00:00Z', '2026-12-13T00:00:00', '2026-12-13T00:00:00+00:00']) assert.throws(() => decodeCalendarRead({ ...fixture(), as_of: stamp }, source));
  const backwards = fixture(); backwards.window.end = backwards.window.start; assert.throws(() => decodeCalendarRead(backwards, source));
  const huge = fixture(); huge.window.end = '2028-01-01T00:00:00Z'; assert.throws(() => decodeCalendarRead(huge, source));
  const dateSpan = fixture(); dateSpan.items[0].span = { kind: 'date', start: '2026-02-29', end_exclusive: '2026-03-01' }; assert.throws(() => decodeCalendarRead(dateSpan, source));
  const excess = fixture(); excess.items[0] = { ...excess.items[0], projection: 'details', title: 'x', description: 'x'.repeat(65537), location: null }; assert.throws(() => decodeCalendarRead(excess, source));
  const total = fixture(); total.items = Array.from({ length: 17 }, (_, index) => ({ ...fixture().items[0], id: `${String(index + 1).padStart(8, '0')}-0000-0000-0000-000000000001`, projection: 'details', title: 'x', description: 'x'.repeat(65536), location: null })); assert.throws(() => decodeCalendarRead(total, source));
  const badUnicode = fixture(); badUnicode.items[0] = { ...badUnicode.items[0], projection: 'summary', title: '\ud800' }; assert.throws(() => decodeCalendarRead(badUnicode, source));
  assert.throws(() => decodeCalendarSource({ ...source, role: 'owner' }));
  assert.throws(() => decodeCalendarSource({ ...source, allowed_operations: ['entity.read_state'] }));
  assert.throws(() => decodeCalendarSource({ ...source, label: ' Bad label ' }));
});

test('codec rejects accessor payloads without executing their content', () => {
  const raw = fixture(); let getterCalls = 0;
  Object.defineProperty(raw.items[0], 'projection', { enumerable: true, get() { getterCalls++; return 'freebusy'; } });
  assert.throws(() => decodeCalendarRead(raw, source)); assert.equal(getterCalls, 0);
  const sparse = fixture(); sparse.items.length = 2; assert.throws(() => decodeCalendarRead(sparse, source));
  const accessor = fixture(); Object.defineProperty(accessor.items, '0', { enumerable: true, get() { getterCalls++; return raw.items[0]; } });
  assert.throws(() => decodeCalendarRead(accessor, source)); assert.equal(getterCalls, 0);
});

test('the actual component reader clears before read, fences stale sources/request keys and never retries', async () => {
  const old = deferred(), fresh = deferred(), requests = [], states = [];
  const reader = new CalendarReader(request => { requests.push(request); return requests.length === 1 ? old.promise : fresh.promise; }, state => states.push(state), () => assert.fail('no auth error'));
  const first = reader.load(source, 'window-a');
  assert.equal(reader.getSnapshot().kind, 'loading'); assert.equal(requests.length, 1);
  const secondSource = { ...source, id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', label: 'Other synthetic calendar' };
  const second = reader.load(secondSource, 'window-b');
  assert.equal(requests[0].signal.aborted, true);
  const other = { ...fixture(), source_id: secondSource.id };
  fresh.resolve(other); await second;
  old.resolve(fixture()); await first;
  assert.equal(reader.getSnapshot().kind, 'ready'); assert.equal(reader.getSnapshot().data.source_id, secondSource.id); assert.equal(reader.getSnapshot().requestKey, 'window-b');
  assert.equal(states.filter(state => state.kind === 'ready').length, 1);
  assert.equal(requests.length, 2); assert.deepEqual(Object.keys(requests[0]).sort(), ['signal', 'sourceId']);
});

test('401 clears private data before reauthentication and latches until a new reader/session', async () => {
  let calls = 0, reauth = 0, published;
  const reader = new CalendarReader(async () => { if (++calls === 1) return fixture(); throw { status: 401, message: 'PRIVATE_BODY' }; }, state => { published = state; }, () => { reauth++; assert.deepEqual(reader.getSnapshot(), { kind: 'signed_out' }); assert.deepEqual(published, { kind: 'signed_out' }); });
  await reader.load(source, 'a'); await reader.load(source, 'a'); await reader.load(source, 'b');
  assert.equal(reauth, 1); assert.equal(calls, 2); assert.ok(!JSON.stringify(reader.getSnapshot()).includes(source.id));
});

test('403 and read failures clear payload without logout, raw errors or automatic retries', async () => {
  for (const error of [{ status: 403, message: 'PRIVATE_BODY' }, { status: 503, message: 'PRIVATE_BODY' }]) {
    let calls = 0, reauth = 0;
    const reader = new CalendarReader(async () => { if (++calls === 1) return fixture(); throw error; }, () => {}, () => reauth++);
    await reader.load(source, 'a'); await reader.load(source, 'a');
    assert.equal(reader.getSnapshot().kind, error.status === 403 ? 'forbidden' : 'error');
    assert.equal(calls, 2); assert.equal(reauth, 0);
    assert.ok(!JSON.stringify(reader.getSnapshot()).includes(source.id) && !JSON.stringify(reader.getSnapshot()).includes('PRIVATE_BODY'));
  }
});

test('stale 401 cannot log out the new selection; unmount aborts and clears before late completion', async () => {
  const stale = deferred(); let calls = 0, reauth = 0, state;
  const reader = new CalendarReader(async () => ++calls === 1 ? stale.promise : fixture(), value => { state = value; }, () => reauth++);
  const old = reader.load(source, 'old'); await reader.load(source, 'new'); stale.reject({ status: 401 }); await old;
  assert.equal(reauth, 0); assert.equal(reader.getSnapshot().kind, 'ready');
  reader.dispose(); assert.deepEqual(state, { kind: 'idle' }); assert.deepEqual(reader.getSnapshot(), { kind: 'idle' });
  const late = deferred(); let signal, ready = 0;
  const pending = new CalendarReader(request => { signal = request.signal; return late.promise; }, value => { if (value.kind === 'ready') ready++; }, () => reauth++);
  const request = pending.load(source, 'one'); pending.dispose(); assert.equal(signal.aborted, true);
  late.resolve(fixture()); await request; await pending.load(source, 'two');
  assert.deepEqual(pending.getSnapshot(), { kind: 'idle' }); assert.equal(ready, 0); assert.equal(reauth, 0);
});
