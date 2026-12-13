import { useEffect, useRef, useState } from 'react';
import TaskEditor from './TaskEditor';
import { humanField, Operation, Options, personLabel, readableDue, Task } from './taskForm';
import { receiptText, reviewExpired, SubmissionGate } from './requests';

export type HumanReview = { schema_version: 1; summary: string; changes: Record<string, unknown> };
type Preview = { proposal_id: string; tool_name: string; action: string; operation: string; state: string; expires_at: string; binding_sha256: string; arguments_sha256: string; preview: HumanReview };
type Receipt = { proposal_id: string; state: string; local_state: string; expires_at: string; retry_allowed: false; cancellation_requested?: boolean };
type Requester = <T>(path: string, init?: RequestInit) => Promise<T>;

export async function retryTaskCancellation(proposalId: string, api: Requester, headers: HeadersInit,
  receive: (receipt: Receipt) => void, updatePreview: (update: (current: Preview | null) => Preview | null) => void,
  reload: () => Promise<void>) {
  const result = await api<Receipt>(`/api/task-proposals/${encodeURIComponent(proposalId)}/cancel`, { method: 'POST', headers, body: '{}' });
  if (result.proposal_id !== proposalId) throw new Error('The cancellation status did not match this change.');
  receive(result);
  if (['succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'rejected', 'expired'].includes(result.state)) {
    // Settle only this review before refreshing. A late response must not remove
    // a different review or reset its submission/cancellation presentation.
    updatePreview(current => current?.proposal_id === proposalId ? null : current);
  }
  await reload();
}

function humanValue(value: unknown): string {
  if (value === null) return 'None';
  if (Array.isArray(value)) return value.map(humanValue).join(', ');
  if (typeof value === 'object') return Object.entries(value as Record<string, unknown>).map(([key, item]) => `${humanField(key)}: ${humanValue(item)}`).join('; ');
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return String(value);
}

export function Review({ review }: { review: HumanReview }) {
  return <><h3>{review.summary}</h3><dl className="task-changes">{Object.entries(review.changes).map(([key, value]) => <div key={key}><dt>{humanField(key)}</dt><dd>{key === 'Assignee' && typeof value === 'string' ? personLabel(value) : key === 'Due' && value === null ? 'Remove due date' : key === 'Due' && typeof value === 'string' ? <>{readableDue(value)}<small className="source-value">{value}</small></> : value === '' ? '(empty)' : humanValue(value)}</dd></div>)}</dl></>;
}

export function TaskConfirmation({ preview, busy, submitted, cancellationRequested, receipt, now, onResolve, onStatus }: {
  preview: Preview; busy: boolean; submitted: boolean; cancellationRequested: boolean; receipt: Receipt | null; now: number;
  onResolve: (action: 'confirm' | 'cancel') => void; onStatus: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, [preview.proposal_id]);
  const retryCancellation = receipt?.proposal_id === preview.proposal_id && ['proposed', 'confirmed'].includes(receipt.state);
  return <section className="confirmation" aria-label="Review task change">
    <h2 tabIndex={-1} ref={heading}>{cancellationRequested ? 'Cancellation status' : 'Review task change'}</h2>
    <Review review={preview.preview} />
    <p>{submitted || cancellationRequested ? 'The outcome must be checked; the review expiry does not establish what happened.' : reviewExpired(preview.expires_at, now) ? 'This review has expired. Cancel it and prepare a new review.' : `Expires ${new Date(preview.expires_at).toLocaleString()}. Confirmation applies only to this review.`}</p>
    <div className="confirmation-actions"><button className="secondary" disabled={busy || submitted || (cancellationRequested && !retryCancellation)} onClick={() => onResolve('cancel')}>{cancellationRequested ? 'Retry cancellation' : 'Cancel change'}</button><button className="primary" disabled={busy || submitted || cancellationRequested || reviewExpired(preview.expires_at, now)} onClick={() => onResolve('confirm')}>{busy && submitted ? 'Confirming…' : 'Confirm change'}</button></div>
    {(submitted || cancellationRequested) && <><p>{submitted ? 'Confirmation was submitted. Check its status before making another change.' : 'Cancellation was requested. Check its canonical status before making another change.'}</p><button disabled={busy} onClick={onStatus}>Check action status</button></>}
  </section>;
}

export default function Tasks({ connector, api, headers, onBusyChange, onUnfinishedChange }: { connector: 'todoist' | 'trello'; api: Requester; headers: (mutating?: boolean) => HeadersInit; onBusyChange?: (busy: boolean) => void; onUnfinishedChange?: (unfinished: boolean) => void }) {
  const [items, setItems] = useState<Task[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [catalog, setCatalog] = useState<{ tool_name: string; label: string }[]>([]);
  const [form, setForm] = useState<{ operation: Operation; options: Options; task?: Task } | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [recent, setRecent] = useState<(Receipt & { tool_name: string })[]>([]);
  const [activity, setActivity] = useState('Loading tasks…');
  const [now, setNow] = useState(Date.now());
  const sent = useRef(new SubmissionGate());
  const cancelled = useRef(new Set<string>());
  const [cancellationRequested, setCancellationRequested] = useState(false);
  useEffect(() => { onBusyChange?.(busy); }, [busy, onBusyChange]);
  const unfinished = Boolean(form || preview || (receipt && ['proposed', 'confirmed', 'ambiguous_after_dispatch'].includes(receipt.state)));
  useEffect(() => { onUnfinishedChange?.(unfinished); }, [unfinished, onUnfinishedChange]);
  useEffect(() => {
    if (!preview) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [preview]);

  async function load(next?: string) {
    setBusy(true); setActivity('Loading tasks…'); setError(null);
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
    setBusy(true); setActivity('Loading task options…'); setError(null); setReceipt(null);
    try {
      const options = await api<Options>(`/api/tasks/options?tool_name=${encodeURIComponent(tool)}${task ? `&target_id=${encodeURIComponent(task.id)}` : ''}`, { headers: headers() });
      const operation = options.operations.find(item => item.tool_name === tool);
      if (!operation || operation.input_schema.type !== 'object' || operation.input_schema.additionalProperties !== false) throw new Error('This task form is unavailable.');
      setForm({ operation, options, task });
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  async function propose(intent: Record<string, unknown>) {
    if (!form || busy) return;
    setBusy(true); setActivity('Preparing review…'); setError(null);
    try {
      const result = await api<Preview>('/api/task-proposals', { method: 'POST', headers: headers(true), body: JSON.stringify({ tool_name: form.operation.tool_name, arguments: intent }) });
      setPreview(result); setSubmitted(sent.current.has(result.proposal_id)); setCancellationRequested(cancelled.current.has(result.proposal_id)); setForm(null);
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  async function resolve(action: 'confirm' | 'cancel') {
    if (!preview || busy || submitted) return;
    if (action === 'confirm' && (cancellationRequested || reviewExpired(preview.expires_at, Date.now()) || !sent.current.claim(preview.proposal_id))) return;
    if (action === 'cancel' && cancellationRequested && !(receipt?.proposal_id === preview.proposal_id && ['proposed', 'confirmed'].includes(receipt.state))) return;
    if (action === 'cancel') { cancelled.current.add(preview.proposal_id); setCancellationRequested(true); }
    setBusy(true); setActivity(action === 'confirm' ? 'Confirming change…' : 'Cancelling change…'); setError(null); if (action === 'confirm') setSubmitted(true);
    try {
      const result = await api<Receipt>(`/api/task-proposals/${encodeURIComponent(preview.proposal_id)}/${action}`, { method: 'POST', headers: headers(true), body: JSON.stringify(action === 'confirm' ? { binding_sha256: preview.binding_sha256 } : {}) });
      setReceipt(result); setPreview(null); await load();
    } catch (caught) { setError(`${(caught as Error).message} Check action status before making another change.`); }
    finally { setBusy(false); }
  }

  async function checkStatus() {
    const id = preview?.proposal_id || receipt?.proposal_id;
    if (!id || busy) return;
    setBusy(true); setActivity('Checking action status…'); setError(null);
    try {
      const result = await api<Receipt>(`/api/task-proposals/${encodeURIComponent(id)}/status`, { headers: headers() });
      setReceipt(result);
      if (result.cancellation_requested || result.local_state === 'cancellation_pending') { cancelled.current.add(id); setCancellationRequested(true); }
      if (['succeeded', 'failed_before_effect', 'ambiguous_after_dispatch', 'rejected', 'expired'].includes(result.state)) { setPreview(null); await load(); }
    }
    catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  async function retryCancellation() {
    if (!receipt || busy || receipt.local_state !== 'cancellation_pending') return;
    setBusy(true); setActivity('Retrying cancellation…'); setError(null);
    try {
      await retryTaskCancellation(receipt.proposal_id, api, headers(true), setReceipt, setPreview, load);
    } catch (caught) { setError(`${(caught as Error).message} Cancellation has not been verified. Check status.`); }
    finally { setBusy(false); }
  }

  async function resume(action: Receipt) {
    setBusy(true); setActivity('Opening action status…'); setError(null);
    try {
      if (action.local_state === 'pending' && action.state === 'proposed') {
        setPreview(await api<Preview>(`/api/task-proposals/${encodeURIComponent(action.proposal_id)}`, { headers: headers() }));
        setSubmitted(sent.current.has(action.proposal_id)); setCancellationRequested(cancelled.current.has(action.proposal_id)); setReceipt(null);
      } else {
        setReceipt(await api<Receipt>(`/api/task-proposals/${encodeURIComponent(action.proposal_id)}/status`, { headers: headers() }));
      }
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  const createTool = connector === 'todoist' ? 'todoist_create_daily_routine' : 'trello_create_home_card';
  const create = catalog.find(item => item.tool_name === createTool);
  return <section className="tasks-screen" aria-label={connector === 'todoist' ? 'My routines' : 'Home board'}>
    <div className="tasks-heading"><div><h2>{connector === 'todoist' ? 'My routines' : 'Home board'}</h2><p>Only tasks available to your account appear here.</p></div><button disabled={busy} onClick={() => void load()}>Refresh</button></div>
    {create && <button className="primary" disabled={busy || Boolean(preview || form)} onClick={() => void open(createTool)}>＋ {connector === 'todoist' ? 'New routine' : 'New Home task'}</button>}
    {form && <TaskEditor key={`${form.operation.tool_name}:${form.task?.id || 'new'}`} {...form} busy={busy} onCancel={() => { setForm(null); setError(null); }} onPropose={intent => void propose(intent)} />}
    {preview && <TaskConfirmation preview={preview} busy={busy} submitted={submitted} cancellationRequested={cancellationRequested} receipt={receipt} now={now} onResolve={action => void resolve(action)} onStatus={() => void checkStatus()} />}
    {receipt && <section className="task-receipt" role="status"><h3>Action status</h3><p>{receiptText(receipt)}</p>{receipt.local_state === 'cancellation_pending' && ['proposed', 'confirmed'].includes(receipt.state) && <button disabled={busy} onClick={() => void retryCancellation()}>Retry cancellation</button>}<button disabled={busy} onClick={() => void checkStatus()}>Check status</button></section>}
    {error && <div className="error" role="alert">{error}</div>}
    {busy && <p role="status">{activity}</p>}
    {!busy && !error && items.length === 0 && <p className="task-empty">No tasks are available in this view.</p>}
    <div className="task-list">{items.map(task => <article className={`task-card ${task.complete ? 'task-complete' : ''}`} key={task.id}>
      <div className="task-meta"><span>{task.visibility === 'household' ? 'Shared Home task' : 'Personal'}{task.owned_by_me ? ' · Assigned to you' : ''}</span>{task.column && <span>{task.column.label}</span>}</div>
      <h3>{task.complete ? '✓ ' : ''}{task.title}</h3>{task.description && <p>{task.description}</p>}
      {task.due && <p className="task-due">{task.due.datetime ? readableDue(task.due.datetime) : task.due.display}{task.due.recurring ? ' · Repeats' : ''}</p>}
      {task.assignees.length > 0 && <p>{task.assignees.map(assignee => personLabel(assignee.label)).join(', ')}</p>}
      {task.checklists.map(list => <section key={list.id} className="task-checklist"><h4>{list.title}</h4><ul>{list.items.map(item => <li key={item.id}><span aria-label={item.complete ? 'Complete' : 'Incomplete'}>{item.complete ? '☑' : '☐'}</span> {item.title}</li>)}</ul></section>)}
      <div className="task-actions">{task.allowed_operations.map(name => <button key={name} disabled={busy || Boolean(preview || form)} onClick={() => void open(name, task)}>{catalog.find(op => op.tool_name === name)?.label || 'Task action'}</button>)}</div>
    </article>)}</div>
    {cursor && <button disabled={busy} onClick={() => void load(cursor)}>Load more</button>}
    {recent.length > 0 && <section className="task-receipt"><h3>Recent changes</h3>{recent.map(action => <p key={action.proposal_id}><button disabled={busy || Boolean(preview || form)} onClick={() => void resume(action)}>{action.local_state === 'pending' && action.state === 'proposed' ? 'Review pending change' : `Check ${humanField(action.state).toLowerCase()}`}</button></p>)}</section>}
    <small>Changes always require a review and confirmation. Browsing tasks does not use the chat model.</small>
  </section>;
}
