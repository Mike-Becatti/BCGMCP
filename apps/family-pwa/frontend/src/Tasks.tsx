import { useEffect, useRef, useState } from 'react';
import TaskEditor from './TaskEditor';
import { deviceZone, humanField, Operation, Options, personLabel, readableDue, Task } from './taskForm';
import { receiptText, reviewExpired, SubmissionGate } from './requests';
import Routines from './Routines';
import { prepareRoutineCompletion, prepareRoutineRename, renameRoutineTool } from './routineActions';
import { completeRoutineTool, CompletionReference, CompletionVerifications, readRoutinePage, recordedCompletion, reconcileCompletionVerifications, RoutineScope, routineStatus } from './routineToday';

export type HumanReview = { schema_version: 1; summary: string; changes: Record<string, unknown> };
export type Preview = { proposal_id: string; tool_name: string; action: string; operation: string; state: string; expires_at: string; binding_sha256: string; arguments_sha256: string; preview: HumanReview };
export type Receipt = { proposal_id: string; state: string; local_state: string; expires_at: string; retry_allowed: false; cancellation_requested?: boolean };
export type Requester = <T>(path: string, init?: RequestInit) => Promise<T>;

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

export async function resumeTaskStatus(action: Receipt & { tool_name: string }, api: Requester, headers: HeadersInit,
  receive: (receipt: Receipt) => void, completionNotice: (proposalId: string) => void, reload: () => Promise<void>): Promise<Receipt> {
  const result = await api<Receipt>(`/api/task-proposals/${encodeURIComponent(action.proposal_id)}/status`, { headers });
  if (result.proposal_id !== action.proposal_id) throw new Error('The action status did not match this change.');
  receive(result);
  if (action.tool_name === completeRoutineTool && result.state === 'succeeded') {
    // A recent row supplies the tool, not a target association. Keep this
    // receipt global; only the authorized fresh list may determine row status.
    completionNotice(result.proposal_id);
    await reload();
  }
  return result;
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
  const label = preview.tool_name?.startsWith('home_icloud_') ? 'Review calendar change' : 'Review task change';
  return <section className="confirmation" aria-label={label}>
    <h2 tabIndex={-1} ref={heading}>{cancellationRequested ? 'Cancellation status' : label}</h2>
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
  const [routineEditing, setRoutineEditing] = useState(false);
  const [routineDraftCount, setRoutineDraftCount] = useState(0);
  const [routineScope, setRoutineScope] = useState<RoutineScope>();
  const pageScope = useRef<RoutineScope | undefined>(undefined);
  const readGeneration = useRef(0);
  const [readNotice, setReadNotice] = useState<string | null>(null);
  const completionRequests = useRef(new Map<string, CompletionReference>());
  const unmatchedSubmissions = useRef(new Map<string, string>());
  const resumedTools = useRef(new Map<string, string>());
  const recordedReceipts = useRef(new SubmissionGate());
  const [unmatchedCompletion, setUnmatchedCompletion] = useState<string | null>(null);
  const [verifying, setVerifying] = useState<CompletionVerifications>({});
  useEffect(() => { onBusyChange?.(busy); }, [busy, onBusyChange]);
  const unfinished = Boolean(form || preview || routineDraftCount || Object.keys(verifying).length || (receipt && ['proposed', 'confirmed', 'ambiguous_after_dispatch'].includes(receipt.state)));
  useEffect(() => { onUnfinishedChange?.(unfinished); }, [unfinished, onUnfinishedChange]);
  useEffect(() => {
    if (!preview) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [preview]);

  async function load(next?: string) {
    const generation = ++readGeneration.current;
    setBusy(true); setActivity('Loading tasks…'); setError(null);
    try {
      if (connector === 'todoist') {
        let zone: string | undefined;
        try { zone = deviceZone() || undefined; } catch { /* Missing device zone has no inferred default. */ }
        const page = await readRoutinePage(api, headers(), zone, next && pageScope.current ? { cursor: next, scope: pageScope.current } : undefined, () => {
          if (generation !== readGeneration.current) return false;
          setItems([]); setCursor(null); pageScope.current = undefined; setRoutineScope(undefined);
          return true;
        });
        if (generation !== readGeneration.current) return;
        setItems(current => page.replace ? page.items : [...current, ...page.items]); setCursor(page.next_cursor);
        pageScope.current = page.scope; setRoutineScope(page.scope); setReadNotice(page.notice || null);
        setVerifying(current => reconcileCompletionVerifications(current, page.items, page.scope));
      } else {
        const result = await api<{ schema_version: 1; items: Task[]; next_cursor: string | null }>(`/api/tasks?connector=${connector}${next ? `&cursor=${encodeURIComponent(next)}` : ''}`, { headers: headers() });
        if (generation !== readGeneration.current) return;
        setItems(current => next ? [...current, ...result.items] : result.items); setCursor(result.next_cursor);
      }
      const available = await api<{ operations: { tool_name: string; label: string }[] }>('/api/tasks/catalog', { headers: headers() });
      if (generation !== readGeneration.current) return;
      setCatalog(available.operations);
      if (available.operations.length) {
        const actions = await api<{ items: (Receipt & { tool_name: string })[] }>('/api/task-proposals', { headers: headers() });
        if (generation === readGeneration.current) setRecent(actions.items.filter(action => action.tool_name.startsWith(`${connector}_`)));
      }
    } catch (caught) {
      if (generation !== readGeneration.current) return;
      setError((caught as Error).message);
      if (connector === 'todoist') { setItems(current => current.map(task => ({ ...task, today: null, can_complete_today: false }))); setCursor(null); pageScope.current = undefined; setRoutineScope(undefined); }
    }
    finally { if (generation === readGeneration.current) setBusy(false); }
  }
  useEffect(() => { void load(); return () => { readGeneration.current++; }; }, [connector]);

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

  async function renameRoutine(task: Task, name: string): Promise<boolean> {
    if (connector !== 'todoist' || busy || form || preview) return false;
    setBusy(true); setActivity('Preparing name review…'); setError(null); setReceipt(null);
    try {
      const result = await prepareRoutineRename(task, name, api, headers);
      setPreview(result); setSubmitted(sent.current.has(result.proposal_id)); setCancellationRequested(cancelled.current.has(result.proposal_id));
      return true;
    } catch (caught) { setError((caught as Error).message); return false; }
    finally { setBusy(false); }
  }

  async function completeRoutine(task: Task) {
    if (connector !== 'todoist' || busy || form || preview || !routineStatus(task, routineScope, verifying[task.id]).canComplete) return;
    let zone: string | undefined;
    try { zone = deviceZone() || undefined; } catch { /* Require a new authorized read. */ }
    if (!routineScope || zone !== routineScope.timezone) { await load(); setReadNotice('The device timezone changed. Review the fresh routine status before continuing.'); return; }
    setBusy(true); setActivity('Preparing completion review…'); setError(null); setReceipt(null);
    try {
      const { preview: result, reference } = await prepareRoutineCompletion(task, routineScope, api, headers);
      completionRequests.current.set(result.proposal_id, reference);
      setPreview(result); setSubmitted(sent.current.has(result.proposal_id)); setCancellationRequested(cancelled.current.has(result.proposal_id));
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  function recordRoutineCompletion(result: Receipt) {
    if (connector !== 'todoist' || result.state !== 'succeeded') return;
    const reference = recordedCompletion(result.proposal_id, result.state, completionRequests.current.get(result.proposal_id));
    if ((!reference && !unmatchedSubmissions.current.has(result.proposal_id)) || !recordedReceipts.current.claim(result.proposal_id)) return;
    if (reference) setVerifying(current => ({ ...current, [reference.taskId]: reference }));
    else if (unmatchedSubmissions.current.has(result.proposal_id)) setUnmatchedCompletion(result.proposal_id);
  }

  async function resolve(action: 'confirm' | 'cancel') {
    if (!preview || busy || submitted) return;
    if (action === 'confirm' && (cancellationRequested || reviewExpired(preview.expires_at, Date.now()) || !sent.current.claim(preview.proposal_id))) return;
    if (action === 'cancel' && cancellationRequested && !(receipt?.proposal_id === preview.proposal_id && ['proposed', 'confirmed'].includes(receipt.state))) return;
    if (action === 'cancel') { cancelled.current.add(preview.proposal_id); setCancellationRequested(true); }
    if (action === 'confirm' && preview.tool_name === completeRoutineTool) {
      const reference = completionRequests.current.get(preview.proposal_id);
      if (reference?.binding === preview.binding_sha256) completionRequests.current.set(preview.proposal_id, { ...reference, submittedBinding: preview.binding_sha256 });
      else unmatchedSubmissions.current.set(preview.proposal_id, preview.binding_sha256);
    }
    setBusy(true); setActivity(action === 'confirm' ? 'Confirming change…' : 'Cancelling change…'); setError(null); if (action === 'confirm') setSubmitted(true);
    try {
      const result = await api<Receipt>(`/api/task-proposals/${encodeURIComponent(preview.proposal_id)}/${action}`, { method: 'POST', headers: headers(true), body: JSON.stringify(action === 'confirm' ? { binding_sha256: preview.binding_sha256 } : {}) });
      recordRoutineCompletion(result); setReceipt(result); setPreview(null); await load();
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
      recordRoutineCompletion(result);
      if (result.state === 'succeeded' && resumedTools.current.get(id) === completeRoutineTool) setUnmatchedCompletion(id);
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
      await retryTaskCancellation(receipt.proposal_id, api, headers(true), result => { recordRoutineCompletion(result); setReceipt(result); }, setPreview, load);
    } catch (caught) { setError(`${(caught as Error).message} Cancellation has not been verified. Check status.`); }
    finally { setBusy(false); }
  }

  async function resume(action: Receipt & { tool_name: string }) {
    setBusy(true); setActivity('Opening action status…'); setError(null);
    try {
      if (action.local_state === 'pending' && action.state === 'proposed') {
        setPreview(await api<Preview>(`/api/task-proposals/${encodeURIComponent(action.proposal_id)}`, { headers: headers() }));
        setSubmitted(sent.current.has(action.proposal_id)); setCancellationRequested(cancelled.current.has(action.proposal_id)); setReceipt(null);
      } else {
        const result = await resumeTaskStatus(action, api, headers(), setReceipt, setUnmatchedCompletion, load);
        // Preserve the server recent row's exact tool for a later status check
        // if this first check is still nonterminal. This never identifies a row.
        resumedTools.current.set(result.proposal_id, action.tool_name);
      }
    } catch (caught) { setError((caught as Error).message); }
    finally { setBusy(false); }
  }

  const createTool = connector === 'todoist' ? 'todoist_create_daily_routine' : 'trello_create_home_card';
  const create = catalog.find(item => item.tool_name === createTool);
  const history = recent.map(action => <p key={action.proposal_id}><button disabled={busy || Boolean(preview || form)} onClick={() => void resume(action)}>{action.local_state === 'pending' && action.state === 'proposed' ? 'Review pending change' : `Check ${humanField(action.state).toLowerCase()}`}</button></p>);
  return <section className={`tasks-screen${connector === 'todoist' ? ' routines-screen' : ''}`} aria-label={connector === 'todoist' ? 'My routines' : 'Home board'}>
    <div className="tasks-heading"><div><h2>{connector === 'todoist' ? 'My routines' : 'Home board'}</h2><p>{connector === 'todoist' ? 'Your personal routines.' : 'Only tasks available to your account appear here.'}</p></div><div className="tasks-heading-actions">{connector === 'todoist' && <button aria-pressed={routineEditing} disabled={busy || Boolean(preview || form) || (!routineEditing && !routineDraftCount && !items.some(task => task.allowed_operations.includes(renameRoutineTool)))} onClick={() => setRoutineEditing(current => !current)}>{routineEditing ? 'Finish editing' : routineDraftCount ? `Edit (${routineDraftCount} ${routineDraftCount === 1 ? 'draft' : 'drafts'})` : 'Edit'}</button>}<button disabled={busy} onClick={() => void load()}>Refresh</button></div></div>
    {create && <button className={connector === 'todoist' ? 'routine-new secondary' : 'primary'} disabled={busy || Boolean(preview || form)} onClick={() => void open(createTool)}>＋ {connector === 'todoist' ? 'New routine' : 'New Home task'}</button>}
    {form && <TaskEditor key={`${form.operation.tool_name}:${form.task?.id || 'new'}`} {...form} busy={busy} onCancel={() => { setForm(null); setError(null); }} onPropose={intent => void propose(intent)} />}
    {preview && <TaskConfirmation preview={preview} busy={busy} submitted={submitted} cancellationRequested={cancellationRequested} receipt={receipt} now={now} onResolve={action => void resolve(action)} onStatus={() => void checkStatus()} />}
    {receipt && <section className="task-receipt" role="status"><h3>Action status</h3><p>{receiptText(receipt)}</p>{receipt.local_state === 'cancellation_pending' && ['proposed', 'confirmed'].includes(receipt.state) && <button disabled={busy} onClick={() => void retryCancellation()}>Retry cancellation</button>}<button disabled={busy} onClick={() => void checkStatus()}>Check status</button></section>}
    {error && <div className="error" role="alert">{error}</div>}
    {connector === 'todoist' && readNotice && <p role="status">{readNotice}</p>}
    {connector === 'todoist' && receipt?.state === 'succeeded' && receipt.proposal_id === unmatchedCompletion && <p role="status">Completion recorded. Refresh routines to see updated status.</p>}
    {connector === 'todoist' && Object.keys(verifying).length > 0 && <p role="status">Completion recorded; verifying Todoist. Refresh routines if status is still pending.</p>}
    {busy && <p role="status">{activity}</p>}
    {!busy && !error && items.length === 0 && <p className="task-empty">No tasks are available in this view.</p>}
    {connector === 'todoist' ? <Routines tasks={items} editing={routineEditing} scope={routineScope} disabled={busy || Boolean(preview || form)} statusFor={task => routineStatus(task, routineScope, verifying[task.id])} onRename={renameRoutine} onComplete={task => void completeRoutine(task)} onDraftCountChange={setRoutineDraftCount} /> : <div className="task-list">{items.map(task => <article className={`task-card ${task.complete ? 'task-complete' : ''}`} key={task.id}>
      <div className="task-meta"><span>{task.visibility === 'household' ? 'Shared Home task' : 'Personal'}{task.owned_by_me ? ' · Assigned to you' : ''}</span>{task.column && <span>{task.column.label}</span>}</div>
      <h3>{task.complete ? '✓ ' : ''}{task.title}</h3>{task.description && <p>{task.description}</p>}
      {task.due && <p className="task-due">{task.due.datetime ? readableDue(task.due.datetime) : task.due.display}{task.due.recurring ? ' · Repeats' : ''}</p>}
      {task.assignees.length > 0 && <p>{task.assignees.map(assignee => personLabel(assignee.label)).join(', ')}</p>}
      {task.checklists.map(list => <section key={list.id} className="task-checklist"><h4>{list.title}</h4><ul>{list.items.map(item => <li key={item.id}><span aria-label={item.complete ? 'Complete' : 'Incomplete'}>{item.complete ? '☑' : '☐'}</span> {item.title}</li>)}</ul></section>)}
      <div className="task-actions">{task.allowed_operations.map(name => <button key={name} disabled={busy || Boolean(preview || form)} onClick={() => void open(name, task)}>{catalog.find(op => op.tool_name === name)?.label || 'Task action'}</button>)}</div>
    </article>)}</div>}
    {cursor && <button disabled={busy} onClick={() => void load(cursor)}>Load more</button>}
    {recent.length > 0 && (connector === 'todoist' ? <details className="task-receipt routine-history"><summary>Recent changes</summary>{history}</details> : <section className="task-receipt"><h3>Recent changes</h3>{history}</section>)}
    <small>{connector === 'todoist' ? 'Every change needs review and confirmation.' : 'Changes always require a review and confirmation. Browsing tasks does not use the chat model.'}</small>
  </section>;
}
