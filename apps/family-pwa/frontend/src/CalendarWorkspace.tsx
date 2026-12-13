import { useEffect, useRef, useState } from 'react';
import { CalendarAgenda } from './Calendar';
import { CalendarWorkspacePorts, CalendarWorkspaceReader, CalendarWorkspaceState } from './sourceReads';
import './source-views.css';

// A component port only: the parent owns transport and actor/session generation.
export default function CalendarWorkspace({ requestKey, view, read, onReauthenticate }: CalendarWorkspacePorts & {
  requestKey: string; onReauthenticate: () => void;
}) {
  const [snapshot, setSnapshot] = useState<{ token: object | null; state: CalendarWorkspaceState }>({ token: null, state: { kind: 'idle' } });
  const latest = useRef({ requestKey });
  if (latest.current.requestKey !== requestKey) latest.current = { requestKey };
  const token = latest.current;
  const ports = useRef({ view, read, onReauthenticate }); ports.current = { view, read, onReauthenticate };
  const reader = useRef<{ token: object; current: CalendarWorkspaceReader } | null>(null);
  useEffect(() => {
    if (latest.current !== token) return;
    let active = true;
    const isCurrent = () => active && latest.current === token;
    const current = new CalendarWorkspaceReader({
      view: request => { if (!isCurrent()) throw new Error('Selection changed.'); return ports.current.view(request); },
      read: request => { if (!isCurrent()) throw new Error('Selection changed.'); return ports.current.read(request); },
    }, state => { if (isCurrent()) setSnapshot({ token, state }); }, () => { if (isCurrent()) ports.current.onReauthenticate(); });
    reader.current = { token, current }; void current.loadView();
    return () => { active = false; current.dispose(); if (reader.current?.current === current) reader.current = null; };
  }, [token]);
  const current = () => reader.current?.token === token ? reader.current.current : null;
  const state: CalendarWorkspaceState = snapshot.token === token ? snapshot.state : { kind: 'idle' };
  return <CalendarWorkspacePanel state={state} onReload={() => void current()?.loadView()} onSelect={id => void current()?.select(id)}
    onChoose={intent => void current()?.choose(intent)} onRefresh={() => void current()?.refresh()} />;
}

export function CalendarWorkspacePanel({ state, onReload, onSelect, onChoose, onRefresh }: {
  state: CalendarWorkspaceState; onReload: () => void; onSelect: (id: string) => void;
  onChoose: (intent: import('./sourceReads').CalendarIntent) => void; onRefresh: () => void;
}) {
  const ready = state.kind === 'ready' ? state : null;
  const source = ready?.view.sources.find(row => row.id === ready.intent?.sourceId);
  const intent = ready?.intent;
  const loading = state.kind === 'idle' || state.kind === 'loading';
  return <section className="source-calendar source-workspace" aria-label="Calendar workspace" aria-busy={loading || !!ready?.reading}>
    <div className="source-calendar-heading"><h2>Calendar</h2>{state.kind !== 'signed_out' && state.kind !== 'forbidden' && <button type="button" onClick={onReload} disabled={loading}>Refresh calendars</button>}</div>
    {loading && <p role="status">Loading calendars…</p>}
    {state.kind === 'signed_out' && <p role="alert">Your session ended. Sign in again to read calendars.</p>}
    {state.kind === 'forbidden' && <p role="alert">Calendars are not available to your account.</p>}
    {state.kind === 'error' && <p role="alert">{state.message}</p>}
    {ready && <>
      <p className="source-calendar-context">Calendar choices as of <time dateTime={ready.view.as_of}>{ready.view.as_of.replace('T', ' ').replace('Z', ' UTC')}</time></p>
      {!ready.view.sources.length ? <p>No calendars are available to your account.</p> : <label className="source-workspace-field">Calendar<select value={intent?.sourceId ?? ''} onChange={event => onSelect(event.target.value)}>
        <option value="">Choose a calendar</option>{ready.view.sources.map(row => <option key={row.id} value={row.id}>{row.label}</option>)}
      </select></label>}
      {source && intent && <>
        <p className="source-calendar-context">Calendar zone: {source.calendar_timezone}. Week starts {['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'][source.week_start - 1]}.</p>
        <div className="source-workspace-controls">
          <label className="source-workspace-field">Date<input type="date" required aria-invalid={ready.error === 'Choose a valid date.' ? true : undefined} value={intent.chosenDate} onChange={event => onChoose({ ...intent, chosenDate: event.target.value })} /></label>
          <div className="source-workspace-kinds" role="group" aria-label="Calendar view">{source.supported_window_kinds.map(kind => <button key={kind} type="button" aria-pressed={intent.kind === kind} onClick={() => { if (intent.kind !== kind) onChoose({ ...intent, kind }); }}>{kind === 'day' ? 'Day' : 'Week'}</button>)}</div>
          <label className="source-workspace-field">Detail preference<select value={intent.ceiling} onChange={event => onChoose({ ...intent, ceiling: event.target.value as typeof intent.ceiling })}>
            {source.supported_ceilings.map(ceiling => <option key={ceiling} value={ceiling}>{ceiling === 'freebusy' ? 'Time only' : ceiling === 'summary' ? 'Summary' : 'Details'}</option>)}
          </select></label>
          <button type="button" onClick={onRefresh} disabled={ready.reading || !intent.chosenDate}>Refresh agenda</button>
        </div>
        <p className="source-calendar-context">Event access is checked when reading. Some entries may show less detail.</p>
      </>}
      {ready.reading && <p role="status">Loading agenda…</p>}
      {ready.error && <p role="alert">{ready.error}</p>}
      {source && ready.agenda && <CalendarAgenda data={ready.agenda} sourceLabel={source.label} />}
    </>}
  </section>;
}
