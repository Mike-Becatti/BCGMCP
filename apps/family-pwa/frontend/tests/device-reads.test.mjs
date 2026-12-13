import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createServer } from 'vite';
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { decodeDeviceSourceView, decodeDeviceRead, DevicesReader, deviceChoiceKey, DeviceSelectionChanged } = await server.ssrLoadModule('/src/deviceReads.ts');
const a = '11111111-1111-1111-1111-111111111111', b = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', binding = '22222222-2222-2222-2222-222222222222', context = '33333333-3333-3333-3333-333333333333';
const choice = (source = a) => ({ source_id: source, id: binding, label: 'Synthetic device', allowed_operations: ['entity.read_state'] });
const view = (devices = [choice()]) => ({ schema_version: 1, read_context: context, as_of: '2026-12-13T10:00:00Z', devices, page: { state: 'complete' } });
const state = () => ({ schema_version: 1, binding_id: binding, read_context: context, label: 'Synthetic device', as_of: '2026-12-13T10:00:00Z', state: 'reported', last_updated: '2026-12-12T09:00:00Z', reported_state: 'off', allowed_operations: ['entity.read_state'] });
const clone = value => JSON.parse(JSON.stringify(value));
const deferred = () => { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; };

test('actual Root Device metadata is closed, sorted by full pair, immutable and complete', () => {
  const raw = view([choice(a), choice(b)]), decoded = decodeDeviceSourceView(raw);
  assert.deepEqual(decoded, raw); assert.ok(Object.isFrozen(decoded) && Object.isFrozen(decoded.devices) && Object.isFrozen(decoded.devices[0].allowed_operations));
  assert.notEqual(deviceChoiceKey(decoded.devices[0]), deviceChoiceKey(decoded.devices[1])); raw.devices[0].label = 'changed'; assert.equal(decoded.devices[0].label, 'Synthetic device');
  assert.equal(decodeDeviceSourceView(view([])).devices.length, 0);
  const devices = Array.from({ length: 256 }, (_, index) => choice(`${String(index + 1).padStart(8, '0')}-0000-0000-0000-000000000001`));
  assert.equal(decodeDeviceSourceView(view(devices)).devices.length, 256); assert.throws(() => decodeDeviceSourceView(view([...devices, choice(b)])));
  assert.throws(() => decodeDeviceSourceView(view([choice(b), choice(a)]))); assert.throws(() => decodeDeviceSourceView(view([choice(a), choice(a)])));
});
test('metadata refuses omitted context, private extras, partial pages, invalid IDs/ops/canonical labels', () => {
  for (const field of ['read_context', 'as_of', 'page']) { const raw = view(); delete raw[field]; assert.throws(() => decodeDeviceSourceView(raw)); }
  for (const field of ['hidden_count', 'owner', 'attributes', 'provider_id', 'source_label', 'connected']) {
    assert.throws(() => decodeDeviceSourceView({ ...view(), [field]: 'PRIVATE' })); const raw = view(); raw.devices[0][field] = 'PRIVATE'; assert.throws(() => decodeDeviceSourceView(raw));
  }
  for (const page of [{ state: 'partial' }, { state: 'complete', next_cursor: null }]) assert.throws(() => decodeDeviceSourceView({ ...view(), page }));
  for (const patch of [{ id: '00000000-0000-0000-0000-000000000000' }, { source_id: b.toUpperCase() }, { allowed_operations: [] }, { allowed_operations: ['entity.turn_on'] }, { allowed_operations: ['entity.read_state', 'entity.read_state'] }, { label: ' trailing ' }, { label: 'x'.repeat(129) }, { label: 'e\u0301' }, { label: 'bad\nvalue' }, { label: '\ud800' }]) assert.throws(() => decodeDeviceSourceView(view([{ ...choice(), ...patch }])));
});
test('codec rejects accessors/sparse/extra array fields without executing private getters', () => {
  let calls = 0; const raw = view(); Object.defineProperty(raw.devices[0], 'label', { enumerable: true, get() { calls++; return 'PRIVATE'; } }); assert.throws(() => decodeDeviceSourceView(raw)); assert.equal(calls, 0);
  const sparse = view(); sparse.devices.length = 2; assert.throws(() => decodeDeviceSourceView(sparse));
  const arrayGetter = view(); Object.defineProperty(arrayGetter.devices, '0', { enumerable: true, get() { calls++; return choice(); } }); assert.throws(() => decodeDeviceSourceView(arrayGetter)); assert.equal(calls, 0);
  const extra = view(); extra.devices.secret = 'PRIVATE'; assert.throws(() => decodeDeviceSourceView(extra));
});
test('reported and sentinel states mirror Root, with UTC microsecond order and binding/label drift fail closed', () => {
  const raw = state(); assert.deepEqual(decodeDeviceRead(raw, choice()), raw); assert.ok(Object.isFrozen(decodeDeviceRead(raw, choice())));
  for (const kind of ['unknown', 'unavailable']) assert.equal(decodeDeviceRead({ ...state(), state: kind, last_updated: null, reported_state: null }, choice()).state, kind);
  const precise = state(); precise.as_of = '2026-12-13T10:00:00.123456Z'; precise.last_updated = '2026-12-13T10:00:00.123456Z'; assert.deepEqual(decodeDeviceRead(precise, choice()), precise);
  assert.throws(() => decodeDeviceRead({ ...precise, last_updated: '2026-12-13T10:00:00.123457Z' }, choice()));
  assert.throws(() => decodeDeviceRead({ ...state(), binding_id: b }, choice()), DeviceSelectionChanged); assert.throws(() => decodeDeviceRead({ ...state(), label: 'Changed' }, choice()), DeviceSelectionChanged);
  for (const patch of [{ state: 'unknown' }, { state: 'unavailable', reported_state: null }, { state: 'on' }, { reported_state: '' }, { reported_state: 'x'.repeat(256) }, { units: 'C' }, { attributes: {} }, { allowed_operations: ['entity.turn_on'] }]) assert.throws(() => decodeDeviceRead({ ...state(), ...patch }, choice()));
  for (const stamp of ['2026-02-30T00:00:00Z', '0000-01-01T00:00:00Z', '2026-12-13T24:00:00Z', '2026-12-13T10:00:00+00:00', '2026-12-13T10:00:00', '2026-12-13T10:00:00.123Z']) assert.throws(() => decodeDeviceRead({ ...state(), as_of: stamp }, choice()));
});
test('Reader never reads single device automatically; explicit selection/refresh sends exact pair only', async () => {
  const requests = []; let views = 0;
  const reader = new DevicesReader({ view: async request => { views++; assert.deepEqual(Object.keys(request), ['signal']); return view(); }, read: async request => { requests.push(request); return state(); } }, () => {}, () => assert.fail());
  await reader.loadView(); assert.equal(requests.length, 0); await reader.select(choice()); await reader.refresh(); assert.equal(requests.length, 2);
  assert.deepEqual(Object.keys(requests[0]).sort(), ['bindingId', 'signal', 'sourceId']); assert.equal(requests[0].sourceId, a); assert.equal(requests[0].bindingId, binding);
  await reader.select(null); assert.equal(reader.getSnapshot().data, null); assert.equal(reader.getSnapshot().choice, null); assert.equal(requests.length, 2);
  await reader.loadView(); assert.equal(views, 2); assert.equal(reader.getSnapshot().choice, null); assert.equal(requests.length, 2); reader.dispose();
});
test('Reader distinguishes identical binding IDs across sources and aborts stale tuple ready/401/403', async () => {
  for (const outcome of ['ready', 401, 403]) {
    const late = deferred(), requests = []; let auth = 0;
    const reader = new DevicesReader({ view: async () => view([choice(a), choice(b)]), read: request => { requests.push(request); return request.sourceId === a ? late.promise : Promise.resolve(state()); } }, () => {}, () => auth++);
    await reader.loadView(); const old = reader.select(choice(a)); await reader.select(choice(b)); assert.equal(requests[0].signal.aborted, true);
    if (outcome === 'ready') late.resolve(state()); else late.reject({ status: outcome }); await old;
    assert.equal(reader.getSnapshot().choice.source_id, b); assert.equal(reader.getSnapshot().data.reported_state, 'off'); assert.equal(auth, 0); assert.equal(requests.length, 2); reader.dispose();
  }
});
test('current401 clears choices/state before reauth and latches; current403 clears without logout', async () => {
  for (const status of [401, 403]) {
    let auth = 0, reads = 0, reader;
    reader = new DevicesReader({ view: async () => view(), read: async () => { reads++; throw { status, message: 'PRIVATE' }; } }, () => {}, () => { auth++; assert.deepEqual(reader.getSnapshot(), { kind: 'signed_out' }); });
    await reader.loadView(); await reader.select(choice()); assert.deepEqual(reader.getSnapshot(), { kind: status === 401 ? 'signed_out' : 'forbidden' }); assert.equal(auth, status === 401 ? 1 : 0); assert.equal(reads, 1);
    if (status === 401) { await reader.loadView(); assert.equal(reads, 1); } reader.dispose();
  }
});
test('label drift clears choices; unavailable/error never reuse old state or retry automatically', async () => {
  let result = state(), calls = 0;
  const reader = new DevicesReader({ view: async () => view(), read: async () => { calls++; return clone(result); } }, () => {}, () => assert.fail());
  await reader.loadView(); await reader.select(choice()); result = { ...state(), label: 'Changed' }; await reader.refresh(); assert.deepEqual(reader.getSnapshot(), { kind: 'refresh_required' }); assert.equal(calls, 2);
  await reader.loadView(); result = { ...state(), state: 'unavailable', reported_state: null, last_updated: null }; await reader.select(choice()); assert.equal(reader.getSnapshot().data.reported_state, null);
  result = { ...state(), attributes: { private: true } }; await reader.refresh(); assert.equal(reader.getSnapshot().data, null); assert.equal(reader.getSnapshot().reading, false); assert.equal(calls, 4); reader.dispose();
});
