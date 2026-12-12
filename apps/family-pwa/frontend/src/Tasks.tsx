import { FormEvent, useEffect, useState } from 'react';

export type HumanReview = { schema_version: 1; summary: string; changes: Record<string, unknown> };
type Schema = { type?: string; enum?: unknown[]; anyOf?: Schema[]; properties?: Record<string, Schema>; required?: string[]; additionalProperties?: boolean; minimum?: number; maximum?: number; description?: string };
type Option = { id: string; label: string };
type Task = {
  id: string; provider: string; kind: 'task' | 'card'; revision: string; title: string; description: string; complete: boolean;
  due: null | { date: string | null; datetime: string | null; display: string; recurring: boolean };
  visibility: 'private' | 'household'; owned_by_me: boolean; assignees: Option[]; column: Option | null;
  checklists: { id: string; title: string; items: { id: string; title: string; complete: boolean }[] }[];
  allowed_operations: string[];
};
type Operation = { tool_name: string; label: string; input_schema: Schema };
type Options = { schema_version: 1; assignees: Option[]; destinations: Option[]; operations: Operation[] };
type Preview = { proposal_id: string; tool_name: string; action: string; operation: string; state: string; expires_at: string; binding_sha256: string; arguments_sha256: string; preview: HumanReview };
type Receipt = { proposal_id: string; state: string; local_state: string; expires_at: string; retry_allowed: false };
type Requester = <T>(path: string, init?: RequestInit) => Promise<T>;

function humanField(value: string): string { return value.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase()); }
function humanValue(value: unknown): string {
  if (value === null) return 'None';
  if (Array.isArray(value)) return value.map(humanValue).join(', ');
  if (typeof value === 'object') return Object.entries(value as Record<string, unknown>).map(([key, item]) => `${humanField(key)}: ${humanValue(item)}`).join('; ');
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return String(value);
}

export function Review({ review }: { review: HumanReview }) {
  return <><h3>{review.summary}</h3><dl className="task-changes">{Object.entries(review.changes).map(([key, value]) => <div key={key}><dt>{humanField(key)}</dt><dd>{humanValue(value)}</dd></div>)}</dl></>;
}

export default function Tasks({ connector, api, headers }: { connector: 'todoist' | 'trello'; api: Requester; headers: (mutating?: boolean) => HeadersInit }) {
  const [items, setItems] = useState<Task[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [catalog, setCatalog] = useState<{ tool_name: string; label: string }[]>([]);
  const [form, setForm] = useState<{ operation: Operation; options: Options; task?: Task } | null>(null);
  const [values, setValues] = useState<Record<string, unknown>>({});
  const [included, setIncluded] = useState<Set<string>>(new Set());
  const [preview, setPreview] = useState<Preview | null>(null);
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [recent, setRecent] = useState<(Receipt & { tool_name: string })[]>([]);

  async function load(next?: string) {
    setBusy(true); setError(null);
    try {
      const result = await api<{ schema_version: 1; items: Task[]; next_cursor: string | null }>(`/api/tasks?connector=${connector}${next ? `&cursor=${encodeURIComponent(next)}` : ''}`, { headers: headers() });
      setItems(current => next ? [...current, ...result.items] : result.items); setCursor(result.next_cursor);
      const available = await api<{ operations: { tool_name: string; label: string }[] }>('/api/tasks/catalog', { headers: headers() });
      setCatalog(available.operations);
      if (available.operations.length) {
        const actions = await api<{ items: (Receipt & { tool_name: string })[] }>('/api/task-proposals', { headers: headers() });
        setRecent(actions.items.filter(action => action.tool_name.startsWith(`${connector}_`)));
      }
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }
  useEffect(() => { void load(); }, [connector]);

  async function open(tool: string, task?: Task) {
    setBusy(true); setError(null); setReceipt(null);
    try {
      const options = await api<Options>(`/api/tasks/options?tool_name=${encodeURIComponent(tool)}${task ? `&target_id=${encodeURIComponent(task.id)}` : ''}`, { headers: headers() });
      const operation = options.operations.find(item => item.tool_name === tool);
      if (!operation || operation.input_schema.type !== 'object' || operation.input_schema.additionalProperties !== false) throw new Error('This task form is unavailable.');
      const initial: Record<string, unknown> = {};
      const required = new Set(operation.input_schema.required || []);
      for (const [field, spec] of Object.entries(operation.input_schema.properties || {})) {
        if (task && (field === 'task_id' || field === 'card_id')) { initial[field] = task.id; required.add(field); }
        else if (required.has(field)) initial[field] = spec.type === 'boolean' ? false : '';
      }
      setValues(initial); setIncluded(required); setForm({ operation, options, task });
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  async function propose(event: FormEvent) {
    event.preventDefault(); if (!form || busy) return;
    setBusy(true); setError(null);
    try {
      const intent = Object.fromEntries(Object.entries(values).filter(([key]) => included.has(key)));
      const result = await api<Preview>('/api/task-proposals', { method: 'POST', headers: headers(true), body: JSON.stringify({ tool_name: form.operation.tool_name, arguments: intent }) });
      setPreview(result); setSubmitted(false); setForm(null);
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  async function resolve(action: 'confirm' | 'cancel') {
    if (!preview || busy || submitted) return;
    setBusy(true); setError(null); if (action === 'confirm') setSubmitted(true);
    try {
      const result = await api<Receipt>(`/api/task-proposals/${encodeURIComponent(preview.proposal_id)}/${action}`, { method: 'POST', headers: headers(true), body: JSON.stringify(action === 'confirm' ? { binding_sha256: preview.binding_sha256 } : {}) });
      setReceipt(result); setPreview(null); await load();
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  async function checkStatus() {
    const id = preview?.proposal_id || receipt?.proposal_id;
    if (!id || busy) return;
    setBusy(true); setError(null);
    try { setReceipt(await api<Receipt>(`/api/task-proposals/${encodeURIComponent(id)}/status`, { headers: headers() })); }
    catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  async function resume(action: Receipt) {
    setBusy(true); setError(null);
    try {
      if (action.local_state === 'pending' && action.state === 'proposed') {
        setPreview(await api<Preview>(`/api/task-proposals/${encodeURIComponent(action.proposal_id)}`, { headers: headers() }));
        setSubmitted(false); setReceipt(null);
      } else {
        setReceipt(await api<Receipt>(`/api/task-proposals/${encodeURIComponent(action.proposal_id)}/status`, { headers: headers() }));
      }
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  function field(name: string, spec: Schema) {
    const required = form?.operation.input_schema.required?.includes(name);
    if (form?.task && ['task_id', 'card_id'].includes(name)) return null;
    const nullable = spec.anyOf?.some(s => s.type === 'null');
    const type = spec.type || spec.anyOf?.find(s => s.type !== 'null')?.type;
    let choices: Option[] | undefined;
    if (name === 'assignee_option_id') choices = form?.options.assignees;
    else if (name === 'list_id') choices = form?.options.destinations;
    else if (name === 'checklist_id') choices = form?.task?.checklists.map(c => ({ id: c.id, label: c.title }));
    else if (name === 'check_item_id') choices = form?.task?.checklists.find(c => c.id === values.checklist_id)?.items.map(i => ({ id: i.id, label: i.title }));
    else if (spec.enum) choices = spec.enum.map(v => ({ id: String(v), label: humanField(String(v)) }));
    const enabled = included.has(name);
    const update = (value: unknown) => setValues(current => ({ ...current, [name]: value, ...(name === 'checklist_id' ? { check_item_id: '' } : {}) }));
    return <div className="task-field" key={name}>
      <label htmlFor={`task-${name}`}>{!required && <input type="checkbox" checked={enabled} onChange={event => { setIncluded(current => { const next = new Set(current); if (event.target.checked) next.add(name); else next.delete(name); return next; }); if (values[name] === undefined) update(type === 'boolean' ? false : ''); }} />} {humanField(name)}</label>
      {choices ? <select id={`task-${name}`} disabled={!enabled || busy} required={required} value={values[name] === null ? '__clear__' : String(values[name] ?? '')} onChange={event => update(event.target.value === '__clear__' ? null : event.target.value)}>
        <option value="" disabled>Choose…</option>{nullable && <option value="__clear__">None / clear</option>}{choices.map(choice => <option key={choice.id} value={choice.id}>{choice.label}</option>)}
      </select> : type === 'boolean' ? <input id={`task-${name}`} type="checkbox" disabled={!enabled || busy} checked={Boolean(values[name])} onChange={event => update(event.target.checked)} />
        : type === 'integer' ? <input id={`task-${name}`} type="number" disabled={!enabled || busy} min={spec.minimum} max={spec.maximum} required={required} value={String(values[name] ?? '')} onChange={event => update(Number(event.target.value))} />
        : <><input id={`task-${name}`} type="text" disabled={!enabled || busy || values[name] === null} required={required} maxLength={8000} value={String(values[name] ?? '')} onChange={event => update(event.target.value)} />{nullable && <label><input type="checkbox" disabled={!enabled || busy} checked={values[name] === null} onChange={event => update(event.target.checked ? null : '')} /> Clear value</label>}</>}
      {spec.description && <small>{spec.description}</small>}
    </div>;
  }

  const createTool = connector === 'todoist' ? 'todoist_create_daily_routine' : 'trello_create_home_card';
  const create = catalog.find(item => item.tool_name === createTool);
  return <section className="tasks-screen" aria-label={connector === 'todoist' ? 'My routines' : 'Home board'}>
    <div className="tasks-heading"><div><h2>{connector === 'todoist' ? 'My routines' : 'Home board'}</h2><p>Only tasks available to your account appear here.</p></div><button disabled={busy} onClick={() => void load()}>Refresh</button></div>
    {create && <button className="primary" disabled={busy || Boolean(preview)} onClick={() => void open(createTool)}>＋ {connector === 'todoist' ? 'New routine' : 'New Home task'}</button>}
    {form && <form className="task-form" onSubmit={propose}><h3>{form.operation.label}</h3>{Object.entries(form.operation.input_schema.properties || {}).map(([name, schema]) => field(name, schema))}<div className="confirmation-actions"><button type="button" className="secondary" disabled={busy} onClick={() => setForm(null)}>Cancel</button><button className="primary" disabled={busy}>Review change</button></div></form>}
    {preview && <section className="confirmation" aria-label="Review task change"><Review review={preview.preview} /><p>Expires {new Date(preview.expires_at).toLocaleTimeString()}. Confirmation applies only to this review.</p><small title={preview.binding_sha256}>Review {preview.binding_sha256.slice(0, 12)}</small><div className="confirmation-actions"><button className="secondary" disabled={busy || submitted} onClick={() => void resolve('cancel')}>Cancel</button><button className="primary" disabled={busy || submitted || Date.parse(preview.expires_at) <= Date.now()} onClick={() => void resolve('confirm')}>Confirm change</button></div>{submitted && <button disabled={busy} onClick={() => void checkStatus()}>Check action status</button>}</section>}
    {receipt && <section className="task-receipt" role="status"><h3>{receipt.state === 'succeeded' ? 'Change completed' : 'Action status'}</h3><p>{humanField(receipt.state)}</p>{['ambiguous_after_dispatch', 'submitted'].includes(receipt.local_state) && <p>The outcome is uncertain. Check status and the task before making another change.</p>}<button disabled={busy} onClick={() => void checkStatus()}>Check status</button></section>}
    {error && <div className="error" role="alert">{error}</div>}
    {busy && <p role="status">Loading…</p>}
    {!busy && !error && items.length === 0 && <p className="task-empty">No tasks are available in this view.</p>}
    <div className="task-list">{items.map(task => <article className={`task-card ${task.complete ? 'task-complete' : ''}`} key={task.id}>
      <div className="task-meta"><span>{task.visibility === 'household' ? 'Shared Home task' : 'Personal'}{task.owned_by_me ? ' · Assigned to you' : ''}</span>{task.column && <span>{task.column.label}</span>}</div>
      <h3>{task.complete ? '✓ ' : ''}{task.title}</h3>{task.description && <p>{task.description}</p>}
      {task.due && <p className="task-due">{task.due.display}{task.due.recurring ? ' · Repeats' : ''}</p>}
      {task.assignees.length > 0 && <p>{task.assignees.map(assignee => assignee.label).join(', ')}</p>}
      {task.checklists.map(list => <section key={list.id} className="task-checklist"><h4>{list.title}</h4><ul>{list.items.map(item => <li key={item.id}><span aria-label={item.complete ? 'Complete' : 'Incomplete'}>{item.complete ? '☑' : '☐'}</span> {item.title}</li>)}</ul></section>)}
      <div className="task-actions">{task.allowed_operations.map(name => <button key={name} disabled={busy || Boolean(preview)} onClick={() => void open(name, task)}>{catalog.find(op => op.tool_name === name)?.label || 'Task action'}</button>)}</div>
    </article>)}</div>
    {cursor && <button disabled={busy} onClick={() => void load(cursor)}>Load more</button>}
    {recent.length > 0 && <section className="task-receipt"><h3>Recent changes</h3>{recent.map(action => <p key={action.proposal_id}><button disabled={busy || Boolean(preview)} onClick={() => void resume(action)}>{action.local_state === 'pending' && action.state === 'proposed' ? 'Review pending change' : `Check ${humanField(action.state).toLowerCase()}`}</button></p>)}</section>}
    <small>Changes always require a review and confirmation. Browsing tasks does not use the chat model.</small>
  </section>;
}
