import { Ref, useEffect, useRef, useState } from 'react';
import { CalendarRead, CalendarReader, CalendarReadPort, CalendarSource, CalendarState, calendarDateSpan, calendarDisplayZone, calendarInstant, calendarSelectionKey } from './sourceReads';
import './source-views.css';

export function CalendarAgenda({ data, sourceLabel }: { data: CalendarRead; sourceLabel: string }) {
  const display = calendarDisplayZone(data.calendar_timezone);
  return <div className="source-calendar-agenda">
    <h3>{sourceLabel}</h3>
    <p className="source-calendar-context">Calendar zone: {data.calendar_timezone}<br />
      Window: <time dateTime={data.window.start}>{calendarInstant(data.window.start, display.zone)}</time> to <time dateTime={data.window.end}>{calendarInstant(data.window.end, display.zone)}</time> (end not included)<br />
      As of <time dateTime={data.as_of}>{calendarInstant(data.as_of, display.zone)}</time>{display.zone === 'UTC' ? ' UTC' : ''}</p>
    {display.fallback && <p className="source-calendar-notice" role="status">This browser cannot display the calendar timezone. Timed entries and the window are shown in UTC. Source calendar zone: {data.calendar_timezone}. All-day dates are unchanged.</p>}
    {data.items.length === 0 ? <p>No events are available in this window.</p> : <ol className="source-calendar-items" aria-label="Calendar agenda">{data.items.map(item => <li key={item.id}>
      <p className="source-calendar-time">{item.span.kind === 'date' ? calendarDateSpan(item.span.start, item.span.end_exclusive) : <><time dateTime={item.span.start}>{calendarInstant(item.span.start, display.zone)}</time> – <time dateTime={item.span.end}>{calendarInstant(item.span.end, display.zone)}</time>{display.zone === 'UTC' ? ' UTC' : ''}</>}</p>
      <h4>{item.projection === 'freebusy' ? item.busy ? 'Busy' : 'Not busy' : item.title?.trim() ? item.title : 'Untitled event'}</h4>
      {item.projection === 'freebusy' && <small>Time only</small>}
      {item.span.kind === 'timed' && item.span.event_timezone !== data.calendar_timezone && <small>Event timezone: {item.span.event_timezone}</small>}
      {item.projection === 'details' && (item.description || item.location) && <details><summary>Event details</summary>{item.description && <p>{item.description}</p>}{item.location && <p><strong>Location:</strong> {item.location}</p>}</details>}
    </li>)}</ol>}
  </div>;
}

export default function Calendar({ source, requestKey, read, onReauthenticate }: {
  source: CalendarSource; requestKey: string; read: CalendarReadPort; onReauthenticate: () => void;
}) {
  const [state, setState] = useState<CalendarState>({ kind: 'idle' });
  const reader = useRef<CalendarReader | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const ports = useRef({ read, onReauthenticate });
  ports.current = { read, onReauthenticate };
  // Source metadata carries no event grants. The parent changes requestKey for
  // its selected complete window. Neither component nor port builds a URL,
  // auth header, clock or window boundary.
  const selectionKey = calendarSelectionKey(source);
  const latestSelection = useRef({ selectionKey, requestKey });
  if (latestSelection.current.selectionKey !== selectionKey || latestSelection.current.requestKey !== requestKey) {
    latestSelection.current = { selectionKey, requestKey };
  }
  const renderSelection = latestSelection.current;
  useEffect(() => {
    if (latestSelection.current !== renderSelection) return;
    let active = true;
    // Render can change actor/window/source before passive cleanup aborts the
    // old reader. Fence callbacks now, not only when cleanup eventually runs.
    const isCurrent = () => active && latestSelection.current === renderSelection;
    const current = new CalendarReader(request => {
      if (!isCurrent()) throw new Error('This calendar read is no longer current.');
      return ports.current.read(request);
    }, next => { if (isCurrent()) setState(next); }, () => { if (isCurrent()) ports.current.onReauthenticate(); });
    reader.current = current; void current.load(source, requestKey);
    return () => { active = false; current.dispose(); if (reader.current === current) reader.current = null; };
  }, [selectionKey, requestKey]);
  useEffect(() => { heading.current?.focus(); }, [selectionKey, requestKey]);
  return <CalendarPanel state={state} selectionKey={selectionKey} requestKey={requestKey} headingRef={heading} onRefresh={() => void reader.current?.load(source, requestKey)} />;
}

export function CalendarPanel({ state, selectionKey, requestKey, onRefresh, headingRef }: {
  state: CalendarState; selectionKey: string; requestKey: string; onRefresh: () => void; headingRef?: Ref<HTMLHeadingElement>;
}) {
  const matching = (state.kind === 'ready' || state.kind === 'loading') && state.selectionKey === selectionKey && state.requestKey === requestKey;
  const loading = state.kind === 'idle' || ((state.kind === 'ready' || state.kind === 'loading') && (!matching || state.kind === 'loading'));
  return <section className="source-calendar" aria-label="Calendar" aria-busy={loading}>
    <div className="source-calendar-heading"><h2 ref={headingRef} tabIndex={-1}>Calendar agenda</h2>{state.kind !== 'signed_out' && state.kind !== 'forbidden' && <button type="button" disabled={loading} onClick={onRefresh}>Refresh</button>}</div>
    {loading && <p role="status">Loading calendar…</p>}
    {state.kind === 'signed_out' && <p role="alert">Your session ended. Sign in again to read the calendar.</p>}
    {state.kind === 'forbidden' && <p role="alert">This calendar is not available to your account.</p>}
    {state.kind === 'error' && <p role="alert">{state.message}</p>}
    {matching && state.kind === 'ready' && <CalendarAgenda data={state.data} sourceLabel={state.source.label} />}
  </section>;
}
