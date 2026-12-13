import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { createServer } from 'vite';
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { deviceHttp } = await server.ssrLoadModule('/src/deviceHttp.ts');
const { ApiError } = await server.ssrLoadModule('/src/requests.ts');
// Exact retrieved runtime ASGI OpenAPI bytes, independently reviewed with API6.
// Public tracked fixture, not a handwritten schema or a generated client.
const bytes = await fs.readFile(new URL('./fixtures/device-read-openapi.json', import.meta.url));
assert.equal(createHash('sha256').update(bytes).digest('hex'), '18a5685d582fcf1b2bef3e77f28cf2c8c8f74a04ca6dcc574c2d60d78a5f1195');
const openapi = JSON.parse(bytes);
const a = '11111111-1111-1111-1111-111111111111', b = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', binding = '22222222-2222-2222-2222-222222222222';

test('actual device GETs emit reviewed runtime path/cookie contract and preserve full source/binding pair', async () => {
  const saved = globalThis.fetch, calls = [], controller = new AbortController(); const payload = { synthetic: true };
  globalThis.fetch = async (path, init) => { calls.push({ path, init }); return { ok: true, json: async () => payload }; };
  try {
    assert.equal(await deviceHttp.view({ signal: controller.signal }), payload);
    assert.equal(calls[0].path, '/api/source-reads/home-assistant/view');
    const view = openapi.paths[calls[0].path].get; assert.equal(view.parameters.length, 1); assert.equal(view.parameters[0].name, 'source_id'); assert.equal(view.parameters[0].required, false);
    for (const sourceId of [a, b]) await deviceHttp.read({ sourceId, bindingId: binding, signal: controller.signal });
    const operation = openapi.paths['/api/source-reads/home-assistant/{source_id}/devices/{binding_id}'].get;
    assert.deepEqual(operation.parameters.map(p => [p.name, p.in, p.required, p.schema.format]), [['source_id', 'path', true, 'uuid'], ['binding_id', 'path', true, 'uuid']]);
    assert.deepEqual(operation.security, [{ APIKeyCookie: [] }]); assert.deepEqual(openapi.components.securitySchemes.APIKeyCookie, { type: 'apiKey', in: 'cookie', name: 'home_mcp_session' });
    assert.equal(calls[1].path, `/api/source-reads/home-assistant/${a}/devices/${binding}`); assert.equal(calls[2].path, `/api/source-reads/home-assistant/${b}/devices/${binding}`);
    for (const { path, init } of calls) { assert.equal(path.includes('?'), false); assert.deepEqual(Object.keys(init).sort(), ['cache', 'credentials', 'headers', 'method', 'signal']); assert.equal(init.method, 'GET'); assert.equal(init.credentials, 'same-origin'); assert.equal(init.cache, 'no-store'); assert.equal(init.signal, controller.signal); assert.deepEqual(init.headers, { Accept: 'application/json' }); }
    assert.equal(calls.length, 3);
  } finally { globalThis.fetch = saved; }
});
test('both device path components are encoded without query/context/owner injection', async () => {
  const saved = globalThis.fetch; let path;
  globalThis.fetch = async value => { path = value; return { ok: true, json: async () => ({}) }; };
  try { await deviceHttp.read({ sourceId: 'synthetic/source?owner=x', bindingId: 'synthetic/binding?read_context=x', signal: new AbortController().signal }); assert.equal(path, '/api/source-reads/home-assistant/synthetic%2Fsource%3Fowner%3Dx/devices/synthetic%2Fbinding%3Fread_context%3Dx'); assert.equal(new URL(path, 'https://synthetic.invalid').search, ''); }
  finally { globalThis.fetch = saved; }
});
test('status errors never consume raw bodies or dispatch global expiry; no retries', async () => {
  const savedFetch = globalThis.fetch, savedWindow = globalThis.window; let calls = 0, bodies = 0; const events = [];
  globalThis.window = { dispatchEvent(event) { events.push(event.type); } };
  try { for (const status of [401, 403, 404, 422, 503, 504]) { globalThis.fetch = async () => { calls++; return { ok: false, status, json: async () => { bodies++; return { detail: 'PRIVATE_REASON' }; } }; }; await assert.rejects(deviceHttp.view({ signal: new AbortController().signal }), error => error instanceof ApiError && error.status === status && !String(error).includes('PRIVATE') && !('cause' in error)); } assert.equal(calls, 6); assert.equal(bodies, 0); assert.deepEqual(events, []); }
  finally { globalThis.fetch = savedFetch; globalThis.window = savedWindow; }
});
test('network/JSON failures are safe; abort preserves cancellation without raw errors', async () => {
  const saved = globalThis.fetch;
  try {
    for (const mode of ['network', 'json']) { globalThis.fetch = async () => { if (mode === 'network') throw new Error('PRIVATE_NETWORK'); return { ok: true, json: async () => { throw new Error('PRIVATE_JSON'); } }; }; await assert.rejects(deviceHttp.view({ signal: new AbortController().signal }), error => error instanceof ApiError && error.status === 0 && !String(error).includes('PRIVATE') && !('cause' in error)); }
    const controller = new AbortController(); controller.abort(); globalThis.fetch = async () => { throw new Error('PRIVATE_ABORT'); }; await assert.rejects(deviceHttp.view({ signal: controller.signal }), error => error.name === 'AbortError' && !String(error).includes('PRIVATE'));
  } finally { globalThis.fetch = saved; }
});
