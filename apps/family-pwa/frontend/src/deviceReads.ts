// Closed DATA-only consumer of frozen Root DeviceSourceView / DeviceRead.
export type DeviceChoice = Readonly<{ source_id: string; id: string; label: string; allowed_operations: readonly ['entity.read_state'] }>;
export type DeviceSourceView = Readonly<{ schema_version: 1; read_context: string; as_of: string; devices: readonly DeviceChoice[]; page: Readonly<{ state: 'complete' }> }>;
type DeviceBase = { readonly schema_version: 1; readonly binding_id: string; readonly read_context: string; readonly label: string; readonly as_of: string; readonly allowed_operations: readonly ['entity.read_state'] };
export type DeviceRead = DeviceBase & ({ readonly state: 'reported'; readonly last_updated: string; readonly reported_state: string }
  | { readonly state: 'unknown' | 'unavailable'; readonly last_updated: null; readonly reported_state: null });
export class DeviceReadCodecError extends Error { constructor() { super('The device response could not be read.'); } }
export class DeviceSelectionChanged extends DeviceReadCodecError {}
const invalid = (): never => { throw new DeviceReadCodecError(); };
function object(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return invalid();
  const names = Reflect.ownKeys(value);
  if (names.length !== keys.length || names.some(key => typeof key !== 'string' || !keys.includes(key))) return invalid();
  for (const descriptor of Object.values(Object.getOwnPropertyDescriptors(value))) if (!descriptor.enumerable || !('value' in descriptor)) return invalid();
  return value as Record<string, unknown>;
}
function array(value: unknown, maximum: number): unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum || Reflect.ownKeys(value).length !== value.length + 1) return invalid();
  for (let index = 0; index < value.length; index++) { const d = Object.getOwnPropertyDescriptor(value, String(index)); if (!d || !d.enumerable || !('value' in d)) return invalid(); }
  return value;
}
function id(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) || value === '00000000-0000-0000-0000-000000000000') return invalid();
  return value;
}
function label(value: unknown, maximum: number): string {
  if (typeof value !== 'string' || !value || Array.from(value).length > maximum || value.trim() !== value || value.normalize('NFC') !== value || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(value)) return invalid();
  return value;
}
function utc(value: unknown): string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{6})?Z$/.test(value)) return invalid();
  const [year, month, day, hour, minute, second] = value.slice(0, 19).split(/[-T:]/).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > days || hour > 23 || minute > 59 || second > 59) return invalid();
  return value;
}
function micros(value: string) { return BigInt(Date.parse(`${value.slice(0, 19)}Z`)) * 1000n + BigInt(value.includes('.') ? value.slice(20, 26) : '0'); }
function operations(value: unknown): readonly ['entity.read_state'] {
  const ops = array(value, 1); if (ops.length !== 1 || ops[0] !== 'entity.read_state') return invalid();
  return Object.freeze(['entity.read_state']);
}
function capped<T>(value: T): T { if (new TextEncoder().encode(JSON.stringify(value)).length > 1_048_576) return invalid(); return value; }
export function deviceChoiceKey(choice: DeviceChoice): string { return `${choice.source_id}/${choice.id}`; }
export function decodeDeviceSourceView(value: unknown): DeviceSourceView {
  const row = object(value, ['schema_version', 'read_context', 'as_of', 'devices', 'page']);
  if (row.schema_version !== 1 || object(row.page, ['state']).state !== 'complete') return invalid();
  let previous = '';
  const devices = array(row.devices, 256).map(raw => {
    const choice = object(raw, ['source_id', 'id', 'label', 'allowed_operations']);
    const result: DeviceChoice = Object.freeze({ source_id: id(choice.source_id), id: id(choice.id), label: label(choice.label, 128), allowed_operations: operations(choice.allowed_operations) });
    const key = deviceChoiceKey(result); if (key <= previous) return invalid(); previous = key;
    return result;
  });
  return capped(Object.freeze({ schema_version: 1, read_context: id(row.read_context), as_of: utc(row.as_of), devices: Object.freeze(devices), page: Object.freeze({ state: 'complete' }) }));
}
export function decodeDeviceRead(value: unknown, expected: DeviceChoice): DeviceRead {
  const row = object(value, ['schema_version', 'binding_id', 'read_context', 'label', 'as_of', 'state', 'last_updated', 'reported_state', 'allowed_operations']);
  if (row.schema_version !== 1) return invalid();
  const base = { schema_version: 1 as const, binding_id: id(row.binding_id), read_context: id(row.read_context), label: label(row.label, 128), as_of: utc(row.as_of), allowed_operations: operations(row.allowed_operations) };
  if (base.binding_id !== expected.id || base.label !== expected.label) throw new DeviceSelectionChanged();
  if (row.state === 'reported') {
    const last_updated = utc(row.last_updated), reported_state = label(row.reported_state, 255);
    if (micros(last_updated) > micros(base.as_of)) return invalid();
    return capped(Object.freeze({ ...base, state: 'reported', last_updated, reported_state }));
  }
  if (!['unknown', 'unavailable'].includes(row.state as string) || row.last_updated !== null || row.reported_state !== null) return invalid();
  return capped(Object.freeze({ ...base, state: row.state as 'unknown' | 'unavailable', last_updated: null, reported_state: null }));
}
export type DevicePorts = { view: (request: { signal: AbortSignal }) => Promise<unknown>; read: (request: { sourceId: string; bindingId: string; signal: AbortSignal }) => Promise<unknown> };
export type DevicesState = { kind: 'idle' | 'loading' | 'signed_out' | 'forbidden' | 'refresh_required' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; view: DeviceSourceView; choice: DeviceChoice | null; data: DeviceRead | null; reading: boolean; error: string | null };
export class DevicesReader {
  private generation = 0;
  private pending: AbortController | null = null;
  private stopped = false;
  private signedOut = false;
  private state: DevicesState = { kind: 'idle' };
  constructor(private ports: DevicePorts, private publish: (state: DevicesState) => void, private reauthenticate: () => void) {}
  getSnapshot() { return this.state; }
  private emit(state: DevicesState) { this.state = state; this.publish(state); }
  private begin() { this.pending?.abort(); const controller = new AbortController(); this.pending = controller; return { generation: ++this.generation, controller }; }
  private current(generation: number, signal: AbortSignal) { return !this.stopped && generation === this.generation && !signal.aborted; }
  private failure(error: unknown) {
    const status = error && typeof error === 'object' && 'status' in error ? error.status : undefined;
    if (status === 401) { this.signedOut = true; this.emit({ kind: 'signed_out' }); this.reauthenticate(); }
    else if (status === 403) this.emit({ kind: 'forbidden' });
    else this.emit({ kind: 'error', message: 'Devices are unavailable. Refresh devices to try again.' });
  }
  async loadView() {
    if (this.stopped || this.signedOut) return;
    const { generation, controller } = this.begin(); this.emit({ kind: 'loading' });
    try {
      const raw = await this.ports.view({ signal: controller.signal });
      if (!this.current(generation, controller.signal)) return;
      this.emit({ kind: 'ready', view: decodeDeviceSourceView(raw), choice: null, data: null, reading: false, error: null });
    } catch (error) { if (this.current(generation, controller.signal)) this.failure(error); }
  }
  async select(input: DeviceChoice | null) {
    if (this.stopped || this.signedOut || this.state.kind !== 'ready') return;
    const view = this.state.view, { generation, controller } = this.begin();
    const choice = input ? view.devices.find(row => deviceChoiceKey(row) === deviceChoiceKey(input)) : null;
    // Exact current server choice supplies all metadata; caller label/ops ignored.
    if (!choice) { this.emit({ kind: 'ready', view, choice: null, data: null, reading: false, error: null }); return; }
    this.emit({ kind: 'ready', view, choice, data: null, reading: true, error: null });
    try {
      const raw = await this.ports.read({ sourceId: choice.source_id, bindingId: choice.id, signal: controller.signal });
      if (!this.current(generation, controller.signal)) return;
      this.emit({ kind: 'ready', view, choice, data: decodeDeviceRead(raw, choice), reading: false, error: null });
    } catch (error) {
      if (!this.current(generation, controller.signal)) return;
      const status = error && typeof error === 'object' && 'status' in error ? error.status : undefined;
      if (status === 401 || status === 403) this.failure(error);
      else if (error instanceof DeviceSelectionChanged) this.emit({ kind: 'refresh_required' });
      else this.emit({ kind: 'ready', view, choice, data: null, reading: false, error: 'The reported state could not be read. Refresh state to try again.' });
    }
  }
  async refresh() { if (this.state.kind === 'ready' && this.state.choice) await this.select(this.state.choice); }
  dispose() { this.stopped = true; this.generation++; this.pending?.abort(); this.pending = null; this.emit({ kind: 'idle' }); this.publish = () => {}; this.reauthenticate = () => {}; }
}
export function deviceUtc(value: string): string { return value.replace('T', ' ').replace('Z', ' UTC'); }
