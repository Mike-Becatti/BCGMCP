// DATA-only consumer of source_read_schemas.py. No routes, credentials or grants.
export type CalendarSource = Readonly<{
  id: string; label: string; calendar_timezone: string;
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
  const row = object(value, ['id', 'label', 'calendar_timezone']);
  return Object.freeze({ id: id(row.id), label: text(row.label, 128, true), calendar_timezone: zone(row.calendar_timezone) });
}
export function calendarSelectionKey(source: CalendarSource): string {
  return JSON.stringify([source.id, source.label, source.calendar_timezone]);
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

export type CalendarWindowKind = 'day' | 'week';
export type CalendarCeiling = 'freebusy' | 'summary' | 'details';
// SOURCE-authorized metadata is not evidence of event-level permission.
export type CalendarSourceChoice = CalendarSource & Readonly<{
  week_start: number; today: string; supported_window_kinds: readonly CalendarWindowKind[];
  supported_ceilings: readonly CalendarCeiling[];
}>;
export type CalendarSourceView = Readonly<{
  schema_version: 1; read_context: string; as_of: string; sources: readonly CalendarSourceChoice[];
}>;
function choices<T extends string>(value: unknown, allowed: readonly T[]): readonly T[] {
  const values = array(value, allowed.length);
  if (!values.length || new Set(values).size !== values.length || values.some(v => typeof v !== 'string' || !allowed.includes(v as T))) return invalid();
  return Object.freeze([...values]) as readonly T[];
}
export function decodeCalendarSourceView(value: unknown): CalendarSourceView {
  const row = object(value, ['schema_version', 'read_context', 'as_of', 'sources']);
  if (row.schema_version !== 1) return invalid();
  const seen = new Set<string>();
  const sources = array(row.sources, 64).map(raw => {
    const choice = object(raw, ['id', 'label', 'calendar_timezone', 'week_start', 'today', 'supported_window_kinds', 'supported_ceilings']);
    const identifier = id(choice.id);
    if (seen.has(identifier) || !Number.isInteger(choice.week_start) || (choice.week_start as number) < 1 || (choice.week_start as number) > 7) return invalid();
    seen.add(identifier);
    return Object.freeze({ id: identifier, label: text(choice.label, 128, true), calendar_timezone: zone(choice.calendar_timezone),
      week_start: choice.week_start as number, today: date(choice.today),
      supported_window_kinds: choices(choice.supported_window_kinds, ['day', 'week'] as const),
      supported_ceilings: choices(choice.supported_ceilings, ['freebusy', 'summary', 'details'] as const) });
  });
  const result: CalendarSourceView = Object.freeze({ schema_version: 1, read_context: id(row.read_context), as_of: utc(row.as_of), sources: Object.freeze(sources) });
  if (new TextEncoder().encode(JSON.stringify(result)).length > maxBytes) return invalid();
  // Root validates today against its server clock in the source IANA zone.
  // Do not replace that civil date using the browser's clock or zone database.
  return result;
}
export type CalendarIntent = Readonly<{ sourceId: string; chosenDate: string; kind: CalendarWindowKind; ceiling: CalendarCeiling }>;
export type CalendarWorkspacePorts = {
  view: (request: { signal: AbortSignal }) => Promise<unknown>;
  read: (request: CalendarIntent & { signal: AbortSignal }) => Promise<unknown>;
};
export type CalendarWorkspaceState = { kind: 'idle' | 'loading' | 'signed_out' | 'forbidden' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; view: CalendarSourceView; intent: CalendarIntent | null; agenda: CalendarRead | null; reading: boolean; error: string | null };
export class CalendarWorkspaceReader {
  private generation = 0;
  private pending: AbortController | null = null;
  private stopped = false;
  private signedOut = false;
  private snapshot: CalendarWorkspaceState = { kind: 'idle' };
  constructor(private ports: CalendarWorkspacePorts, private publish: (state: CalendarWorkspaceState) => void, private reauthenticate: () => void) {}
  getSnapshot() { return this.snapshot; }
  private emit(state: CalendarWorkspaceState) { this.snapshot = state; this.publish(state); }
  private begin() { this.pending?.abort(); const controller = new AbortController(); this.pending = controller; return { controller, generation: ++this.generation }; }
  private current(generation: number, signal: AbortSignal) { return !this.stopped && generation === this.generation && !signal.aborted; }
  private failure(error: unknown) {
    const status = error && typeof error === 'object' && 'status' in error ? error.status : undefined;
    if (status === 401) { this.signedOut = true; this.emit({ kind: 'signed_out' }); this.reauthenticate(); }
    else if (status === 403) this.emit({ kind: 'forbidden' });
    else this.emit({ kind: 'error', message: 'Calendar is unavailable. Refresh calendars to try again.' });
  }
  async loadView() {
    if (this.stopped || this.signedOut) return;
    const { generation, controller } = this.begin(); this.emit({ kind: 'loading' });
    try {
      const raw = await this.ports.view({ signal: controller.signal });
      if (!this.current(generation, controller.signal)) return;
      const view = decodeCalendarSourceView(raw);
      this.emit({ kind: 'ready', view, intent: null, agenda: null, reading: false, error: null });
      if (view.sources.length === 1) await this.select(view.sources[0].id);
    } catch (error) { if (this.current(generation, controller.signal)) this.failure(error); }
  }
  async select(sourceId: string) {
    if (this.stopped || this.signedOut || this.snapshot.kind !== 'ready') return;
    const source = this.snapshot.view.sources.find(row => row.id === sourceId);
    if (!source) { this.begin(); this.emit({ ...this.snapshot, intent: null, agenda: null, reading: false, error: null }); return; }
    await this.choose({ sourceId, chosenDate: source.today, kind: source.supported_window_kinds.includes('day') ? 'day' : 'week',
      ceiling: source.supported_ceilings.includes('details') ? 'details' : source.supported_ceilings.includes('summary') ? 'summary' : 'freebusy' });
  }
  async choose(intent: CalendarIntent) {
    if (this.stopped || this.signedOut || this.snapshot.kind !== 'ready') return;
    const view = this.snapshot.view, source = view.sources.find(row => row.id === intent.sourceId);
    const { generation, controller } = this.begin();
    if (!source || !source.supported_window_kinds.includes(intent.kind) || !source.supported_ceilings.includes(intent.ceiling)) {
      this.emit({ kind: 'ready', view, intent: null, agenda: null, reading: false, error: 'Choose an available calendar and view.' }); return;
    }
    const selection = Object.freeze({ sourceId: source.id, chosenDate: intent.chosenDate, kind: intent.kind, ceiling: intent.ceiling });
    try { date(selection.chosenDate); } catch {
      this.emit({ kind: 'ready', view, intent: selection, agenda: null, reading: false, error: 'Choose a valid date.' }); return;
    }
    this.emit({ kind: 'ready', view, intent: selection, agenda: null, reading: true, error: null });
    try {
      const raw = await this.ports.read({ ...selection, signal: controller.signal });
      if (!this.current(generation, controller.signal)) return;
      const data = decodeCalendarRead(raw, source);
      // Ceiling limits the request; a lower server projection is always valid.
      const levels = { freebusy: 0, summary: 1, details: 2 };
      if (data.items.some(item => levels[item.projection] > levels[selection.ceiling])) return invalid();
      this.emit({ kind: 'ready', view, intent: selection, agenda: data, reading: false, error: null });
    } catch (error) {
      if (!this.current(generation, controller.signal)) return;
      const status = error && typeof error === 'object' && 'status' in error ? error.status : undefined;
      if (status === 401 || status === 403) this.failure(error);
      else this.emit({ kind: 'ready', view, intent: selection, agenda: null, reading: false, error: 'This calendar could not be read. Refresh to try again.' });
    }
  }
  async refresh() { if (this.snapshot.kind === 'ready' && this.snapshot.intent) await this.choose(this.snapshot.intent); }
  dispose() { this.stopped = true; this.generation++; this.pending?.abort(); this.pending = null; this.emit({ kind: 'idle' }); this.publish = () => {}; this.reauthenticate = () => {}; }
}
