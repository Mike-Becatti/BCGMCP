import { useEffect, useRef, useState } from 'react';
import { api, receiptText, reviewExpired, SubmissionGate } from './requests';
import { TaskConfirmation, type Preview, type Receipt } from './Tasks';

type Entry = { event_id: string; version: string; title: string; start: string; end: string; all_day: boolean; recurring: boolean };
type Shared = Pick<Entry, 'title' | 'start' | 'end' | 'all_day'> & { mine: boolean; calendar: string; timezone: string };
type Agenda = { events: Entry[]; timezone: string };
type Draft = { original?: Entry; title: string; start: string; end: string; allDay: boolean };
const base = '/api/task-proposals';

function shift(day: string, offset: number) {
  if (!day) return '';
  const value = new Date(day + 'T00:00:00Z');
  value.setUTCDate(value.getUTCDate() + offset);
  return value.toISOString().slice(0, 10);
}

function edit(entry: Entry): Draft {
  return { original: entry, title: entry.title, allDay: entry.all_day,
    start: entry.start.slice(0, 16), end: entry.all_day ? shift(entry.end, -1) : entry.end.slice(0, 16) };
}

export function proposal(day: string, draft: Draft, remove = false) {
  const { original, title, start, end, allDay } = draft;
  const prior = original && edit(original);
  const args: Record<string, string> = original ? { event_id: original.event_id, version: original.version, date: day } : {};
  if (!remove) {
    if (title.trim() !== prior?.title) args.title = title.trim();
    if (start !== prior?.start || end !== prior?.end || allDay !== prior?.allDay) {
      args.start = start;
      args.end = allDay ? shift(end, 1) : end;
    }
  }
  return { tool_name: 'home_icloud_' + (remove ? 'delete' : original ? 'update' : 'create') + '_event', arguments: args };
}

export default function ICloudEvents({ headers, now, onBusy, manage }: {
  manage: boolean;
  headers: (write?: boolean) => HeadersInit; now: number; onBusy: (value: boolean) => void;
}) {
  const [day, setDay] = useState(() => new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10));
  const [revision, refresh] = useState(0);
  const [shared, setShared] = useState<Shared[]>();
  const [sharedError, setSharedError] = useState(false);
  const [agenda, setAgenda] = useState<Agenda>();
  const [draft, setDraft] = useState<Draft>();
  const [review, setReview] = useState<Preview>();
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState<'confirm' | 'cancel'>();
  const gate = useRef(new SubmissionGate());
  const lock = useRef(false);

  useEffect(() => {
    setAgenda(undefined);
    setShared(undefined);
    setSharedError(false);
    setError('');
    if (!day) return;
    const controller = new AbortController();
    api<{ events: Shared[] }>('/api/icloud/shared?day=' + encodeURIComponent(day), { headers: headers(), signal: controller.signal })
      .then(value => { if (!controller.signal.aborted) setShared(value.events); })
      .catch(() => { if (!controller.signal.aborted) setSharedError(true); });
    if (manage) api<Agenda>('/api/icloud/events?day=' + encodeURIComponent(day), { headers: headers(), signal: controller.signal })
      .then(value => { if (!controller.signal.aborted) setAgenda(value); })
      .catch(() => { if (!controller.signal.aborted) setError('Couldn’t load iCloud. Refresh to check again.'); });
    return () => controller.abort();
  }, [day, revision, headers, manage]);

  async function run(work: () => Promise<void>, failure: string) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true); onBusy(true); setError(''); setNotice('');
    try { await work(); }
    catch { setError(failure); }
    finally { lock.current = false; setBusy(false); onBusy(false); }
  }

  function prepare(value: Draft, remove = false) {
    void run(async () => {
      const intent = proposal(day, value, remove);
      const preview = await api<Preview>(base, { method: 'POST', headers: headers(true), body: JSON.stringify(intent) });
      if (preview.tool_name !== intent.tool_name) throw new Error();
      setReview(preview); setDraft(undefined); setSent(undefined); setReceipt(null);
    }, 'Couldn’t prepare this change. Check the dates or refresh. Use Apple Calendar for invitations and repeating events.');
  }

  function resolve(action: 'confirm' | 'cancel' | 'status') {
    if (!review || lock.current) return;
    const id = review.proposal_id;
    if (action === 'confirm' && (sent || reviewExpired(review.expires_at, Date.now()) || !gate.current.claim(id))) return;
    if (action !== 'status') setSent(action);
    void run(async () => {
      const init = action === 'status' ? { headers: headers() } : { method: 'POST', headers: headers(true),
        body: JSON.stringify(action === 'confirm' ? { binding_sha256: review.binding_sha256 } : {}) };
      const result = await api<Receipt>(base + '/' + encodeURIComponent(id) + '/' + action, init);
      if (result.proposal_id !== id) throw new Error();
      setReceipt(result);
      setNotice(result.state === 'ambiguous_after_dispatch'
        ? 'Result unknown. Verify in Apple Calendar before making another change.' : receiptText(result));
      if (['succeeded', 'rejected', 'expired', 'failed_before_effect'].includes(result.state)) {
        setReview(undefined); refresh(v => v + 1);
      }
    }, 'Result unknown. Check status before making another change.');
  }

  const valid = draft && draft.title.trim() && draft.start && draft.end &&
    (draft.allDay ? draft.start <= draft.end : draft.start < draft.end) &&
    (!draft.original || Object.keys(proposal(day, draft).arguments).length > 3);

  const others = shared?.filter(item => !agenda || !item.mine);
  return <section className="source-calendar source-workspace" aria-label="Shared iCloud calendars">
    <h2>Shared iCloud calendars</h2>
    <p className="source-calendar-context">{manage ? 'Only you can change your shared events in Home. Your family can see them.' : 'View events your family chose to share.'} {agenda?.timezone}</p>
    {notice && <p role="status">{notice}</p>}
    {error && <p role="alert">{error}</p>}
    {review ? <>
      <p>For all-day events, the end date in this review is the first day after the event.</p>
      <TaskConfirmation preview={review} busy={busy} submitted={sent === 'confirm'} cancellationRequested={sent === 'cancel'}
        receipt={receipt} now={now} onResolve={resolve} onStatus={() => resolve('status')} />
    </> : draft ? <fieldset disabled={busy} className="icloud-editor">
      <legend>{draft.original ? 'Edit event' : 'New event'}</legend>
      <label className="source-workspace-field">Title<input maxLength={256} value={draft.title} onChange={e => setDraft({ ...draft, title: e.target.value })} /></label>
      <label><input type="checkbox" checked={draft.allDay} onChange={e => {
        const allDay = e.target.checked;
        setDraft({ ...draft, allDay, start: (draft.start.slice(0, 10) || day) + (allDay ? '' : 'T09:00'),
          end: (draft.end.slice(0, 10) || day) + (allDay ? '' : 'T10:00') });
      }} /> All day</label>
      {(['start', 'end'] as const).map(key => <label key={key} className="source-workspace-field">
        {key === 'start' ? 'Starts' : draft.allDay ? 'Last day' : 'Ends'}
        <input type={draft.allDay ? 'date' : 'datetime-local'} value={draft[key]} onChange={e => setDraft({ ...draft, [key]: e.target.value })} />
      </label>)}
      <div className="source-workspace-controls"><button onClick={() => setDraft(undefined)}>Back</button>
        <button disabled={!valid} onClick={() => prepare(draft)}>Review change</button></div>
    </fieldset> : <>
      <div className="source-workspace-controls">
        <label className="source-workspace-field">Day<input type="date" value={day} disabled={busy} onChange={e => { setDay(e.target.value); setNotice(''); }} /></label>
        <button disabled={busy || !day} onClick={() => refresh(v => v + 1)}>Refresh</button>
        {manage && <button disabled={busy || !agenda} onClick={() => setDraft({ title: '', allDay: false, start: day+'T09:00', end: day+'T10:00' })}>Add event</button>}
      </div>
      {sharedError && <p role="alert">Couldn’t check family calendars. Refresh to try again.</p>}
      {day && !shared && !sharedError && <p role="status">Checking family calendars…</p>}
      {agenda && <h3>My events</h3>}
      {agenda && !agenda.events.length && <p>No events on your shared calendar on this day.</p>}
      <ul className="source-calendar-items">{agenda?.events.map(item => {
        const value = edit(item);
        return <li key={item.event_id + item.start}><h4>{item.title}</h4>
          <p>{item.all_day ? 'All day · ' : ''}{value.start.replace('T', ' ')}{value.end !== value.start && ' – ' + value.end.replace('T', ' ')}</p>
          {item.recurring ? <small>Manage repeating events in Apple Calendar.</small> :
            <div className="source-workspace-controls">
              <button disabled={busy} onClick={() => setDraft(value)}>Edit</button>
              <button disabled={busy} onClick={() => prepare(value, true)}>Review deletion</button>
            </div>}
        </li>;
      })}</ul>
      {others && others.length > 0 && <>
        <h3>Shared with me</h3>
        <ul className="source-calendar-items">{others.map((item, index) =>
          <li key={index}><small>{item.calendar}</small><h4>{item.title}</h4>
            <p>{item.all_day ? 'All day' : item.start.slice(0, 16).replace('T', ' ') + ' – ' + item.end.slice(0, 16).replace('T', ' ') + ' ' + item.timezone}</p>
          </li>)}</ul>
      </>}
      {others?.length === 0 && <p>No other shared iCloud events on this day.</p>}
    </>}
  </section>;
}
