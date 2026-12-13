import { FormEvent, useEffect, useId, useMemo, useRef, useState } from 'react';
import { changeField, deviceZone, Draft, dueChoices, FieldErrors, hasChanges, humanField, newDraft, offsetLabel, Operation, Options, personLabel, Schema, serializeDraft, Task } from './taskForm';

export default function TaskEditor({ operation, options, task, busy, onCancel, onPropose }: {
  operation: Operation; options: Options; task?: Task; busy: boolean;
  onCancel: () => void; onPropose: (arguments_: Record<string, unknown>) => void;
}) {
  const [draft, setDraft] = useState(() => newDraft(operation, task, options));
  const [errors, setErrors] = useState<FieldErrors>({});
  const heading = useRef<HTMLHeadingElement>(null);
  const prefix = useId();
  useEffect(() => { heading.current?.focus(); }, []);
  const update = (name: string, value: unknown) => { setDraft(current => changeField(current, name, value, task)); setErrors({}); };
  const choices = useMemo(() => {
    try { return dueChoices(draft.due.date, draft.due.time, draft.due.zone); } catch { return []; }
  }, [draft.due.date, draft.due.time, draft.due.zone]);
  function updateDue(values: Partial<Draft['due']>) {
    setDraft(current => ({ ...current, due: { ...current.due, offset: undefined, ...values } })); setErrors({});
  }
  function submit(event: FormEvent) {
    event.preventDefault(); if (busy) return;
    const result = serializeDraft(draft, operation, task, deviceZone());
    setErrors(result.errors);
    if (Object.keys(result.errors).length) {
      const first = Object.keys(result.errors)[0];
      document.getElementById(`${prefix}-${first === 'due' ? 'due-date' : first}`)?.focus();
      return;
    }
    onPropose(result.arguments);
  }
  function field(name: string, spec: Schema) {
    if (task && ['task_id', 'card_id'].includes(name)) return null;
    const required = operation.input_schema.required?.includes(name);
    const type = spec.type || spec.anyOf?.find(s => s.type !== 'null')?.type;
    const nullable = spec.anyOf?.some(s => s.type === 'null');
    const id = `${prefix}-${name}`, help = `${id}-help`, error = errors[name];
    let label = humanField(name);
    if (name === 'name' && operation.tool_name.includes('check')) label = operation.tool_name.includes('item') ? 'Item name' : 'Checklist name';
    let options_: { id: string; label: string }[] | undefined;
    if (name === 'assignee_option_id') options_ = options.assignees.map(option => ({ ...option, label: personLabel(option.label) }));
    else if (name === 'list_id') options_ = options.destinations;
    else if (name === 'checklist_id') options_ = task?.checklists.map(list => ({ id: list.id, label: list.title })) || [];
    else if (name === 'check_item_id') options_ = task?.checklists.find(list => list.id === draft.values.checklist_id)?.items.map(item => ({ id: item.id, label: item.title })) || [];
    else if (spec.enum) options_ = spec.enum.map(value => ({ id: String(value), label: value === 'household' ? 'Shared with household' : value === 'private' ? 'Private' : value === 'every day' ? 'Every day' : humanField(String(value)) }));
    const creating = operation.tool_name.includes('_create_');
    const initial = name === 'assignee_option_id' && creating ? 'You (default)' : name === 'sharing' && creating ? 'Private (default)' : name === 'due_string' && creating ? 'Every day (default)' : task && !required ? `Keep current ${label.toLowerCase()}` : `Select ${label.toLowerCase()}`;
    const dependent = (name === 'check_item_id' && !draft.values.checklist_id) || (['name', 'checked'].includes(name) && operation.tool_name.includes('check_item') && !draft.values.check_item_id);
    const props = { id, disabled: busy || dependent, required, 'aria-invalid': Boolean(error), 'aria-describedby': error ? help : undefined };
    if (name === 'due') return <fieldset className="task-field due-field" key={name} disabled={busy} aria-describedby={`${id}-help`}>
      <legend>Due date and time <span className="optional">(optional)</span></legend>
      <div className="due-inputs"><div><label htmlFor={`${prefix}-due-date`}>Date</label><input id={`${prefix}-due-date`} type="date" value={draft.due.date} aria-invalid={Boolean(error)} aria-describedby={`${id}-help`} onChange={event => updateDue({ date: event.target.value })} /></div>
        <div><label htmlFor={`${prefix}-due-time`}>Time</label><input id={`${prefix}-due-time`} type="time" step="any" value={draft.due.time} aria-invalid={Boolean(error)} aria-describedby={`${id}-help`} onChange={event => updateDue({ time: event.target.value })} /></div></div>
      <small>Device time: {draft.due.zone}{choices.length === 1 ? ` (${offsetLabel(choices[0].offset)})` : ''}. Choose both a date and a time.</small>
      {choices.length > 1 && <><label htmlFor={`${prefix}-due-occurrence`}>This time occurs twice</label><select id={`${prefix}-due-occurrence`} value={draft.due.offset ?? ''} onChange={event => updateDue({ offset: event.target.value === '' ? undefined : Number(event.target.value) })}><option value="">Choose an occurrence</option>{choices.map((choice, index) => <option key={choice.iso} value={choice.offset}>{index === 0 ? 'First' : 'Second'} occurrence ({offsetLabel(choice.offset)})</option>)}</select></>}
      {(draft.due.date || draft.due.time) && <button type="button" className="link-button" onClick={() => updateDue({ date: '', time: '' })}>{draft.due.original ? 'Remove due date' : 'Clear due date'}</button>}
      {draft.due.original && !draft.due.date && !draft.due.time && <p>Due date will be removed. <button type="button" onClick={() => updateDue({ date: draft.due.baselineDate, time: draft.due.baselineTime, offset: draft.due.baselineOffset })}>Undo removal</button></p>}
      {deviceZone() !== draft.due.zone && <button type="button" onClick={() => updateDue({ zone: deviceZone() })}>Use current device timezone: {deviceZone()}</button>}
      <small id={`${id}-help`} className={error ? 'field-error' : ''}>{error || 'Leave blank for no due date.'}</small>
    </fieldset>;
    return <div className="task-field" key={name}>
      {type !== 'boolean' && <label htmlFor={id}>{label} <span className="optional">({required ? 'required' : 'optional'})</span></label>}
      {options_ ? <select {...props} value={draft.values[name] === null ? '__clear__' : String(draft.values[name] ?? '')} onChange={event => update(name, event.target.value === '__clear__' ? null : event.target.value || undefined)}>
        <option value="" disabled={required}>{initial}</option>
        {nullable && name === 'assignee_option_id' && ((draft.values.sharing ?? task?.visibility) === 'household' || draft.values[name] === null) && <option value="__clear__">Unassigned</option>}
        {options_.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}
      </select> : type === 'boolean' ? <label className="checkbox-label" htmlFor={id}><input {...props} type="checkbox" checked={Boolean(draft.values[name])} onChange={event => update(name, event.target.checked)} />{label}</label>
        : type === 'integer' ? <input {...props} type="number" inputMode="numeric" min={spec.minimum} max={spec.maximum} placeholder={task ? 'Keep current value' : 'Use default'} value={String(draft.values[name] ?? '')} onChange={event => update(name, event.target.value)} />
          : name === 'description' ? <textarea {...props} rows={3} maxLength={operation.tool_name.startsWith('trello_') ? 5000 : 16384} value={String(draft.values[name] ?? '')} onChange={event => update(name, event.target.value)} />
            : <input {...props} type="text" maxLength={operation.tool_name.startsWith('trello_') ? 512 : 2048} value={String(draft.values[name] ?? '')} onChange={event => update(name, event.target.value)} />}
      {name === 'assignee_option_id' && creating && <small>Assigned to you unless you choose someone else.</small>}
      {dependent && <small>Choose {name === 'check_item_id' ? 'a checklist' : 'an item'} first.</small>}
      {error && <small id={help} className="field-error">{error}</small>}
    </div>;
  }
  const properties = operation.input_schema.properties || {};
  const order = ['card_id', 'task_id', 'checklist_id', 'check_item_id', 'name', 'content', 'description', 'list_id', 'assignee_option_id', 'sharing', 'due', 'due_string', 'priority', 'checked'];
  const fields = Object.keys(properties).sort((a, b) => (order.includes(a) ? order.indexOf(a) : order.length) - (order.includes(b) ? order.indexOf(b) : order.length));
  return <form className="task-form" onSubmit={submit} noValidate aria-busy={busy}>
    <h3 tabIndex={-1} ref={heading}>{operation.label}</h3>{task && <p className="task-target">For: <strong>{task.title}</strong></p>}
    {fields.map(name => field(name, properties[name]))}
    {Object.keys(errors).length > 0 && <div className="error" role="alert">{errors.form || 'Check the highlighted fields before reviewing.'}</div>}
    {!hasChanges(draft, operation) && <p role="status">No changes to review.</p>}
    <div className="confirmation-actions"><button type="button" className="secondary" disabled={busy} onClick={onCancel}>Cancel</button><button className="primary" disabled={busy || !hasChanges(draft, operation)}>{busy ? 'Preparing review…' : 'Review change'}</button></div>
    <small>Review the exact change before confirming. Your draft stays here when you switch tabs.</small>
  </form>;
}
