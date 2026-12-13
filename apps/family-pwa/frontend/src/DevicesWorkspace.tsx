import { useEffect, useRef, useState } from 'react';
import { DeviceChoice, DevicePorts, DevicesReader, DevicesState, deviceChoiceKey, deviceUtc } from './deviceReads';
import './device-views.css';

export default function DevicesWorkspace({ requestKey, view, read, onReauthenticate }: DevicePorts & { requestKey: string; onReauthenticate: () => void }) {
  const [snapshot, setSnapshot] = useState<{ token: object | null; state: DevicesState }>({ token: null, state: { kind: 'idle' } });
  const latest = useRef({ requestKey }); if (latest.current.requestKey !== requestKey) latest.current = { requestKey };
  const token = latest.current;
  const ports = useRef({ view, read, onReauthenticate }); ports.current = { view, read, onReauthenticate };
  const reader = useRef<{ token: object; current: DevicesReader } | null>(null);
  useEffect(() => {
    if (latest.current !== token) return;
    let active = true;
    const isCurrent = () => active && latest.current === token;
    const current = new DevicesReader({
      view: request => { if (!isCurrent()) throw new Error('Selection changed.'); return ports.current.view(request); },
      read: request => { if (!isCurrent()) throw new Error('Selection changed.'); return ports.current.read(request); },
    }, state => { if (isCurrent()) setSnapshot({ token, state }); }, () => { if (isCurrent()) ports.current.onReauthenticate(); });
    reader.current = { token, current }; void current.loadView();
    return () => { active = false; current.dispose(); if (reader.current?.current === current) reader.current = null; };
  }, [token]);
  const current = () => latest.current === token && reader.current?.token === token ? reader.current.current : null;
  const state: DevicesState = snapshot.token === token ? snapshot.state : { kind: 'idle' };
  return <DevicesPanel state={state} onReload={() => void current()?.loadView()} onSelect={choice => void current()?.select(choice)} onRefresh={() => void current()?.refresh()} />;
}

export function DevicesPanel({ state, onReload, onSelect, onRefresh }: { state: DevicesState; onReload: () => void; onSelect: (choice: DeviceChoice | null) => void; onRefresh: () => void }) {
  const ready = state.kind === 'ready' ? state : null;
  // Presentation handles contain no source/binding IDs. They map only to exact
  // current server choices, never to identity inferred from label or ordering.
  const handles = useRef<{ view: object | null; rows: Map<string, DeviceChoice> }>({ view: null, rows: new Map() });
  if (handles.current.view !== ready?.view) handles.current = { view: ready?.view ?? null, rows: new Map(ready?.view.devices.map(choice => [crypto.randomUUID(), choice]) ?? []) };
  const selected = ready?.choice ? [...handles.current.rows].find(([, choice]) => deviceChoiceKey(choice) === deviceChoiceKey(ready.choice!))?.[0] ?? '' : '';
  const loading = state.kind === 'idle' || state.kind === 'loading';
  return <section className="device-workspace" aria-label="Devices" aria-busy={loading || !!ready?.reading}>
    <div className="device-heading"><h2>Devices</h2>{state.kind !== 'signed_out' && state.kind !== 'forbidden' && <button type="button" disabled={loading} onClick={onReload}>Refresh devices</button>}</div>
    {loading && <p role="status">Loading devices…</p>}
    {state.kind === 'signed_out' && <p role="alert">Your session ended. Sign in again to read devices.</p>}
    {state.kind === 'forbidden' && <p role="alert">Devices are not available to your account.</p>}
    {state.kind === 'refresh_required' && <p role="alert">Device choices changed. Refresh devices before reading again.</p>}
    {state.kind === 'error' && <p role="alert">{state.message}</p>}
    {ready && <>
      <p className="device-context">Device choices as of <time dateTime={ready.view.as_of}>{deviceUtc(ready.view.as_of)}</time></p>
      {ready.view.devices.length === 0 ? <p>No devices are available to your account.</p> : <label className="device-field">Device<select value={selected} onChange={event => onSelect(handles.current.rows.get(event.target.value) ?? null)}><option value="">Choose a device</option>{[...handles.current.rows].map(([handle, choice]) => <option key={handle} value={handle}>{choice.label}</option>)}</select></label>}
      {ready.choice && <button type="button" disabled={ready.reading} onClick={onRefresh}>Refresh state</button>}
      {ready.reading && <p role="status">Reading reported state…</p>}
      {ready.error && <p role="alert">{ready.error}</p>}
      {ready.data && <article className="device-card"><h3>{ready.data.label}</h3>
        <p className="device-reported">{ready.data.state === 'reported' ? <>Reported: <span>{ready.data.reported_state}</span></> : ready.data.state === 'unknown' ? 'Reported state unknown' : 'Reported state unavailable'}</p>
        <p className="device-context">Checked <time dateTime={ready.data.as_of}>{deviceUtc(ready.data.as_of)}</time>
          {ready.data.state === 'reported' && <><br />State updated <time dateTime={ready.data.last_updated}>{deviceUtc(ready.data.last_updated)}</time></>}</p>
      </article>}
    </>}
  </section>;
}
