// DATA-only consumer of source_read_schemas.py. No routes, credentials or grants.
export type CalendarSource = Readonly<{
  id: string; label: string; calendar_timezone: string;
  allowed_operations: readonly ('calendar.read_freebusy' | 'calendar.read_summary' | 'calendar.read_details')[];
}>;
export type CalendarSpan = Readonly<{ kind: 'date'; start: string; end_exclusive: string }>
  | Readonly<{ kind: 'timed'; start: string; end: string; event_timezone: string }>;
type ItemBase = { readonly id: string; readonly busy: boolean; readonly span: CalendarSpan };
export type CalendarItem = ItemBase & (
  { readonly projection: 'freebusy' }
  | { readonly projection: 'summary'; readonly title: string | null }
  | { readonly projection: 'details'; readonly title: string | null; readonly description: string | null; readonly location: string | null }
);
export type CalendarRead = Readonly<{
  schema_version: 1; source_id: string; read_context: string; as_of: string; calendar_timezone: string;
  window: Readonly<{ start: string; end: string }>; items: readonly CalendarItem[]; page: Readonly<{ state: 'complete' }>;
}>;
export class SourceReadCodecError extends Error {
  constructor() { super('The calendar response could not be read.'); }
}
const invalid = (): never => { throw new SourceReadCodecError(); };
const maxBytes = 1_048_576;
function plain(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return invalid();
  for (const descriptor of Object.values(Object.getOwnPropertyDescriptors(value))) if (!descriptor.enumerable || !('value' in descriptor)) return invalid();
  return value as Record<string, unknown>;
}
function object(value: unknown, keys: readonly string[]): Record<string, unknown> {
  const result = plain(value), names = Reflect.ownKeys(result);
  if (names.length !== keys.length || names.some(key => typeof key !== 'string' || !keys.includes(key))) return invalid();
  return result;
}
function array(value: unknown, maximum: number): unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum || Reflect.ownKeys(value).length !== value.length + 1) return invalid();
  for (let index = 0; index < value.length; index++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !descriptor.enumerable || !('value' in descriptor)) return invalid();
  }
  return value;
}
function text(value: unknown, maximum: number, metadata = false): string {
  if (typeof value !== 'string' || Array.from(value).length > maximum || /\p{Cs}/u.test(value)) return invalid();
  if (metadata && (!value || value.trim() !== value || value.normalize('NFC') !== value || /[\p{Cc}\p{Cf}]/u.test(value))) return invalid();
  return value;
}
function id(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) || value === '00000000-0000-0000-0000-000000000000') return invalid();
  return value;
}
function zone(value: unknown): string {
  const key = text(value, 128, true);
  if (key.startsWith('/') || key.startsWith('.') || key.includes('\\') || key.split('/').includes('..') || !/^[A-Za-z0-9_+./-]+$/.test(key)) return invalid();
  // Core validates IANA membership. Browser support is a separate display check.
  return key;
}
function leap(year: number): boolean { return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0); }
function days(year: number, month: number): number { return [31, leap(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1] || 0; }
function date(value: unknown): string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return invalid();
  const [year, month, day] = value.split('-').map(Number);
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > days(year, month)) return invalid();
  return value;
}
function utc(value: unknown): string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{6})?Z$/.test(value)) return invalid();
  date(value.slice(0, 10));
  const [hour, minute, second] = value.slice(11, 19).split(':').map(Number);
  if (hour > 23 || minute > 59 || second > 59) return invalid();
  return value;
}
function micros(value: string): bigint {
  return BigInt(Date.parse(`${value.slice(0, 19)}Z`)) * 1000n + BigInt(value.includes('.') ? value.slice(20, 26) : '0');
}
export function decodeCalendarSource(value: unknown): CalendarSource {
  const row = object(value, ['id', 'label', 'allowed_operations', 'calendar_timezone']);
  const ops = array(row.allowed_operations, 3);
  if (!ops.length || new Set(ops).size !== ops.length || ops.some(op => typeof op !== 'string' || !['calendar.read_freebusy', 'calendar.read_summary', 'calendar.read_details'].includes(op))) return invalid();
  return Object.freeze({ id: id(row.id), label: text(row.label, 128, true), calendar_timezone: zone(row.calendar_timezone), allowed_operations: Object.freeze([...ops]) }) as CalendarSource;
}
export function calendarSelectionKey(source: CalendarSource): string {
  return JSON.stringify([source.id, source.label, source.calendar_timezone, source.allowed_operations]);
}
export function decodeCalendarRead(value: unknown, expected: CalendarSource): CalendarRead {
  const row = object(value, ['schema_version', 'source_id', 'read_context', 'as_of', 'calendar_timezone', 'window', 'items', 'page']);
  if (row.schema_version !== 1 || row.source_id !== expected.id || row.calendar_timezone !== expected.calendar_timezone) return invalid();
  const window = object(row.window, ['start', 'end']);
  const start = utc(window.start), end = utc(window.end);
  if (micros(end) <= micros(start) || micros(end) - micros(start) > 366n * 86_400_000_000n) return invalid();
  const page = object(row.page, ['state']);
  if (page.state !== 'complete') return invalid();
  const rawItems = array(row.items, 2000);
  let contentBytes = 0;
  function content(value: unknown, maximum: number): string | null {
    if (value === null) return null;
    const result = text(value, maximum);
    contentBytes += new TextEncoder().encode(JSON.stringify(result)).length;
    if (contentBytes > maxBytes) return invalid();
    return result;
  }
  const seen = new Set<string>();
  const items = rawItems.map((raw): CalendarItem => {
    const projection = plain(raw).projection;
    const extra = projection === 'freebusy' ? [] : projection === 'summary' ? ['title'] : projection === 'details' ? ['title', 'description', 'location'] : invalid();
    const item = object(raw, ['id', 'projection', 'busy', 'span', ...extra]);
    const identifier = id(item.id);
    if (seen.has(identifier) || typeof item.busy !== 'boolean') return invalid();
    seen.add(identifier);
    let span: CalendarSpan;
    const timing = plain(item.span);
    if (timing.kind === 'date') {
      const dates = object(timing, ['kind', 'start', 'end_exclusive']);
      const first = date(dates.start), exclusive = date(dates.end_exclusive);
      if (exclusive <= first) return invalid();
      span = Object.freeze({ kind: 'date', start: first, end_exclusive: exclusive });
    } else {
      const timed = object(timing, ['kind', 'start', 'end', 'event_timezone']);
      const first = utc(timed.start), last = utc(timed.end);
      if (timed.kind !== 'timed' || micros(last) <= micros(first)) return invalid();
      span = Object.freeze({ kind: 'timed', start: first, end: last, event_timezone: zone(timed.event_timezone) });
    }
    const base = { id: identifier, busy: item.busy, span };
    if (projection === 'freebusy') return Object.freeze({ ...base, projection });
    const title = content(item.title, 4096);
    if (projection === 'summary') return Object.freeze({ ...base, projection, title });
    return Object.freeze({ ...base, projection: 'details', title, description: content(item.description, 65536), location: content(item.location, 4096) });
  });
  const result: CalendarRead = Object.freeze({ schema_version: 1, source_id: id(row.source_id), read_context: id(row.read_context), as_of: utc(row.as_of), calendar_timezone: zone(row.calendar_timezone), window: Object.freeze({ start, end }), items: Object.freeze(items), page: Object.freeze({ state: 'complete' }) });
  if (new TextEncoder().encode(JSON.stringify(result)).length > maxBytes) return invalid();
  return result;
}

export type CalendarState = { kind: 'idle' | 'signed_out' | 'forbidden' } | { kind: 'error'; message: string }
  | { kind: 'loading'; selectionKey: string; requestKey: string }
  | { kind: 'ready'; selectionKey: string; requestKey: string; source: CalendarSource; data: CalendarRead };
export type CalendarReadPort = (request: { sourceId: string; signal: AbortSignal }) => Promise<unknown>;
export class CalendarReader {
  private generation = 0;
  private pending: AbortController | null = null;
  private stopped = false;
  private signedOut = false;
  private snapshot: CalendarState = { kind: 'idle' };
  constructor(private read: CalendarReadPort, private publish: (state: CalendarState) => void, private reauthenticate: () => void) {}
  getSnapshot(): CalendarState { return this.snapshot; }
  private emit(state: CalendarState) { this.snapshot = state; this.publish(state); }
  async load(input: unknown, requestKey: string): Promise<void> {
    if (this.stopped || this.signedOut) return;
    const generation = ++this.generation;
    this.pending?.abort();
    const controller = new AbortController(); this.pending = controller;
    try {
      const source = decodeCalendarSource(input), selectionKey = calendarSelectionKey(source);
      this.emit({ kind: 'loading', selectionKey, requestKey });
      const raw = await this.read({ sourceId: source.id, signal: controller.signal });
      if (this.stopped || generation !== this.generation || controller.signal.aborted) return;
      const data = decodeCalendarRead(raw, source);
      this.emit({ kind: 'ready', selectionKey, requestKey, source, data });
    } catch (error) {
      if (this.stopped || generation !== this.generation || controller.signal.aborted) return;
      const status = error && typeof error === 'object' && 'status' in error ? (error as { status: unknown }).status : undefined;
      if (status === 401) { this.signedOut = true; this.emit({ kind: 'signed_out' }); this.reauthenticate(); }
      else if (status === 403) this.emit({ kind: 'forbidden' });
      else this.emit({ kind: 'error', message: error instanceof SourceReadCodecError ? 'The calendar response could not be read. Refresh the selection before trying again.' : 'Calendar is unavailable. Refresh to try again.' });
    } finally { if (generation === this.generation) this.pending = null; }
  }
  dispose() {
    this.stopped = true; this.generation++; this.pending?.abort(); this.pending = null;
    this.emit({ kind: 'idle' }); this.publish = () => {}; this.reauthenticate = () => {};
  }
}

export function calendarDisplayZone(sourceZone: string): { zone: string; fallback: boolean } {
  try { new Intl.DateTimeFormat('en', { timeZone: sourceZone }).format(0); return { zone: sourceZone, fallback: false }; }
  catch { return { zone: 'UTC', fallback: true }; }
}
export function calendarInstant(value: string, displayZone: string): string {
  try { return new Intl.DateTimeFormat(undefined, { timeZone: displayZone, year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' }).format(new Date(value)); }
  catch { return `${value.slice(0, 19).replace('T', ' ')} UTC`; }
}
function dateLabel(value: string): string {
  const [year, month, day] = value.split('-').map(Number);
  return `${['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][month - 1]} ${day}, ${year}`;
}
export function calendarDateSpan(start: string, exclusiveEnd: string): string {
  let [year, month, day] = exclusiveEnd.split('-').map(Number);
  if (--day === 0) { if (--month === 0) { year--; month = 12; } day = days(year, month); }
  const last = `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  return start === last ? `All day · ${dateLabel(start)}` : `All day · ${dateLabel(start)}–${dateLabel(last)}`;
}
