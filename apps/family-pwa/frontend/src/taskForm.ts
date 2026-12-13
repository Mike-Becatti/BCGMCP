export type Schema = { type?: string; enum?: unknown[]; anyOf?: Schema[]; properties?: Record<string, Schema>; required?: string[]; additionalProperties?: boolean; minimum?: number; maximum?: number; description?: string };
export type Option = { id: string; label: string };
export type RoutineToday = {
  date: string; timezone: string; state: 'completed' | 'not_completed' | 'unknown'; as_of: string; completed_at: string | null;
  reason: null | 'budget_exhausted' | 'history_unavailable' | 'incomplete_history' | 'invalid_history' | 'reversal' | 'resource_changed';
};
export type Task = {
  id: string; provider: string; kind: 'task' | 'card'; revision: string; title: string; description: string; complete: boolean;
  due: null | { date: string | null; datetime: string | null; display: string; recurring: boolean };
  visibility: 'private' | 'household'; owned_by_me: boolean; assignees: Option[]; column: Option | null;
  checklists: { id: string; title: string; items: { id: string; title: string; complete: boolean }[] }[];
  allowed_operations: string[];
  today?: RoutineToday | null; can_complete_today?: boolean;
};
export type Operation = { tool_name: string; label: string; input_schema: Schema };
export type Options = { schema_version: 1; assignees: Option[]; destinations: Option[]; operations: Operation[] };
export type Draft = {
  tool: string; values: Record<string, unknown>; baseline: Record<string, unknown>;
  due: { date: string; time: string; offset?: number; zone: string; original?: string; baselineDate: string; baselineTime: string; baselineOffset?: number; baselineZone: string };
};
export type FieldErrors = Record<string, string>;

export function personLabel(label: string): string {
  const prefix = 'Home MCP / Assignment / ';
  return label.startsWith(prefix) ? label.slice(prefix.length) : label;
}
export function humanField(name: string): string {
  return ({ name: 'Task name', content: 'Routine name', list_id: 'Column', assignee_option_id: 'Assigned to', sharing: 'Sharing', due: 'Due date and time', due_string: 'Repeat', checklist_id: 'Checklist', check_item_id: 'Item', checked: 'Completed' } as Record<string, string>)[name]
    || name.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase());
}
export function deviceZone(): string { return Intl.DateTimeFormat().resolvedOptions().timeZone; }
function localParts(instant: number, zone: string) {
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).formatToParts(instant);
  const value = (type: string) => parts.find(part => part.type === type)!.value;
  return { date: `${value('year')}-${value('month')}-${value('day')}`, time: `${value('hour')}:${value('minute')}:${value('second')}` };
}
function wallTime(date: string, time: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?$/.test(time)) return null;
  const [year, month, day] = date.split('-').map(Number);
  if (year < 1) return null;
  const [hour, minute, second = 0] = time.split(':').map(Number);
  if (hour > 23 || minute > 59 || second >= 60) return null;
  const parsed = new Date(0);
  parsed.setUTCFullYear(year, month - 1, day); parsed.setUTCHours(hour, minute, Math.floor(second), Math.round((second % 1) * 1000));
  if (parsed.getUTCFullYear() !== year || parsed.getUTCMonth() !== month - 1 || parsed.getUTCDate() !== day) return null;
  return parsed.getTime();
}
export function offsetLabel(minutes: number): string {
  return `UTC${minutes < 0 ? '−' : '+'}${String(Math.floor(Math.abs(minutes) / 60)).padStart(2, '0')}:${String(Math.abs(minutes) % 60).padStart(2, '0')}`;
}
export function dueChoices(date: string, time: string, zone: string): { iso: string; offset: number }[] {
  const wall = wallTime(date, time);
  if (wall === null) return [];
  const offsets = new Set<number>();
  // Sample both sides of transitions, then verify each candidate against the
  // selected wall clock. Never let Date normalize a gap or choose a fold.
  for (let hours = -36; hours <= 36; hours += 6) {
    const sample = Math.floor((wall + hours * 3_600_000) / 1000) * 1000;
    const parts = localParts(sample, zone);
    offsets.add((wallTime(parts.date, parts.time)! - sample) / 60_000);
  }
  return [...offsets].map(offset => ({ offset, instant: wall - offset * 60_000 })).filter(({ instant }) => {
    const parts = localParts(instant, zone);
    return wallTime(parts.date, parts.time) === Math.floor(wall / 1000) * 1000;
  }).sort((a, b) => a.instant - b.instant).map(({ offset, instant }) => ({ offset, iso: new Date(instant).toISOString() }));
}
export function readableDue(value: string, zone = deviceZone()): string {
  if (!/(Z|[+-]\d{2}:?\d{2})$/i.test(value) || !Number.isFinite(Date.parse(value))) return value;
  try {
    const instant = Date.parse(value), parts = localParts(instant, zone);
    const offset = (wallTime(parts.date, parts.time)! - Math.floor(instant / 1000) * 1000) / 60_000;
    return `${new Intl.DateTimeFormat(undefined, { timeZone: zone, dateStyle: 'medium', timeStyle: 'short' }).format(instant)} · ${zone} (${offsetLabel(offset)})`;
  } catch { return value; }
}
export function newDraft(operation: Operation, task?: Task, options?: Options, zone = deviceZone()): Draft {
  const values: Record<string, unknown> = {};
  const properties = operation.input_schema.properties || {};
  for (const name of Object.keys(properties)) {
    if (task && ['task_id', 'card_id'].includes(name)) values[name] = task.id;
  }
  const tool = operation.tool_name;
  if (task) {
    if (tool === 'trello_update_home_card') { values.name = task.title; values.description = task.description; }
    if (tool === 'todoist_update_daily_routine') { values.content = task.title; values.description = task.description; }
    if ('due_string' in properties && task.due?.recurring && task.due.display === 'every day') values.due_string = 'every day';
    if ('sharing' in properties) values.sharing = task.visibility;
    if ('assignee_option_id' in properties) {
      const current = task.assignees.find(option => options?.assignees.some(candidate => candidate.id === option.id));
      if (current) values.assignee_option_id = current.id;
      // Missing/redacted metadata is not evidence of unassignment.
    }
    if ('list_id' in properties && task.column && options?.destinations.some(option => option.id === task.column!.id)) values.list_id = task.column.id;
  }
  const raw = 'due' in properties ? task?.due?.datetime : undefined;
  let date = '', time = '', offset: number | undefined;
  if (raw && Number.isFinite(Date.parse(raw))) {
    const parts = localParts(Date.parse(raw), zone);
    date = parts.date; time = parts.time;
    const milliseconds = new Date(raw).getUTCMilliseconds();
    if (milliseconds) time += `.${String(milliseconds).padStart(3, '0')}`;
    offset = (wallTime(parts.date, parts.time)! - Math.floor(Date.parse(raw) / 1000) * 1000) / 60_000;
  }
  return { tool, values, baseline: { ...values }, due: { date, time, offset, zone, original: raw || undefined, baselineDate: date, baselineTime: time, baselineOffset: offset, baselineZone: zone } };
}
export function changeField(draft: Draft, name: string, value: unknown, task?: Task): Draft {
  const next = { ...draft, values: { ...draft.values, [name]: value }, baseline: { ...draft.baseline } };
  if (name === 'checklist_id' || name === 'check_item_id') {
    if (name === 'checklist_id') delete next.values.check_item_id;
    const item = task?.checklists.find(list => list.id === next.values.checklist_id)?.items.find(item => item.id === next.values.check_item_id);
    if (!draft.tool.includes('check_item')) return next;
    for (const field of ['name', 'checked']) {
      delete next.values[field]; delete next.baseline[field];
    }
    if (item) {
      next.values.name = next.baseline.name = item.title;
      next.values.checked = next.baseline.checked = item.complete;
    }
  }
  return next;
}
function dueChanged(draft: Draft): boolean {
  const due = draft.due;
  const sameClock = due.date === due.baselineDate && (due.time === due.baselineTime || (wallTime(due.date, due.time) !== null && wallTime(due.date, due.time) === wallTime(due.baselineDate, due.baselineTime)));
  return !sameClock || (Boolean(due.date || due.time) && due.zone !== due.baselineZone) || (due.offset !== undefined && due.baselineOffset !== undefined && due.offset !== due.baselineOffset);
}
const targetFields = new Set(['task_id', 'card_id', 'checklist_id', 'check_item_id']);
export function hasChanges(draft: Draft, operation: Operation): boolean {
  if (!/_(update|move|assign|reclassify|set)_/.test(operation.tool_name)) return true;
  return Object.keys(operation.input_schema.properties || {}).some(name => !targetFields.has(name) && (name === 'due' ? dueChanged(draft) : !(draft.values[name] === '' && draft.baseline[name] === undefined) && draft.values[name] !== draft.baseline[name]));
}
export function serializeDraft(draft: Draft, operation: Operation, task?: Task, currentZone = draft.due.zone): { arguments: Record<string, unknown>; errors: FieldErrors } {
  const result: Record<string, unknown> = {}, errors: FieldErrors = {};
  const required = new Set(operation.input_schema.required || []);
  const creating = operation.tool_name.includes('_create_') || operation.tool_name === 'trello_add_home_checklist_item';
  for (const [name, schema] of Object.entries(operation.input_schema.properties || {})) {
    if (name === 'due') {
      if (!dueChanged(draft)) continue;
      const { date, time, zone, offset, original } = draft.due;
      if (!date && !time) { if (original) result.due = null; continue; }
      if (!date || !time) { errors.due = !date ? 'Choose a due date.' : 'Choose a due time.'; continue; }
      if (zone !== currentZone) { errors.due = 'Your device timezone changed. Review the timezone before continuing.'; continue; }
      let choices: ReturnType<typeof dueChoices>;
      try { choices = dueChoices(date, time, zone); } catch { errors.due = 'The device timezone is unavailable. Choose a supported timezone on your device.'; continue; }
      if (!choices.length) { errors.due = 'Choose a valid date and time. This time may not exist because the clocks change.'; continue; }
      const selected = choices.length === 1 ? choices[0] : choices.find(choice => choice.offset === offset);
      if (!selected) { errors.due = 'This time occurs twice. Choose which occurrence you mean.'; continue; }
      result.due = selected.iso;
      continue;
    }
    const value = draft.values[name];
    if (required.has(name) && (value === undefined || value === '' || (typeof value === 'string' && !value.trim()))) { errors[name] = `Choose or enter ${humanField(name).toLowerCase()}.`; continue; }
    if (['name', 'content'].includes(name) && value !== draft.baseline[name] && typeof value === 'string' && !value.trim()) { errors[name] = 'Enter a name; it cannot be blank.'; continue; }
    if (!required.has(name) && value === draft.baseline[name]) continue;
    if (!required.has(name) && (value === undefined || (creating && value === ''))) continue;
    if (value === null && !schema.anyOf?.some(spec => spec.type === 'null')) { errors[name] = 'This field cannot be cleared.'; continue; }
    if (schema.type === 'integer') {
      if (value === '' || value === undefined) continue;
      const number = Number(value);
      if (!Number.isInteger(number) || (schema.minimum !== undefined && number < schema.minimum) || (schema.maximum !== undefined && number > schema.maximum)) errors[name] = `Enter a whole number from ${schema.minimum} to ${schema.maximum}.`;
      else result[name] = number;
    } else if (schema.enum && !schema.enum.includes(value)) errors[name] = 'Choose one of the available options.';
    else result[name] = value;
  }
  if (result.assignee_option_id === null && (draft.values.sharing ?? task?.visibility ?? 'private') !== 'household') errors.assignee_option_id = 'Private tasks need an assignee. Choose a person or share the task with the household.';
  if (!hasChanges(draft, operation)) errors.form = 'No changes to review.';
  return { arguments: result, errors };
}
