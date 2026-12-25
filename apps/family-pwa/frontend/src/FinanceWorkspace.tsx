import { money, milliunits } from './financeMoney';
import { useEffect, useRef, useState } from 'react';
import './finance.css';
import FinancePlan from './FinancePlan';

type Props = { headers: (post?: boolean) => HeadersInit; onExpired: () => void; canPreview: boolean; tools?: string[] };
type Summary = {
  version: 1; revision: number; currency: 'USD'; status: 'available' | 'shortfall' | 'review'; reasons: string[];
};
type Dashboard = Summary & {
  as_of: string; next_payday: string; days_remaining: number; remainder: number | null;
  breakdown: { net_pay: number | null; adjustments: number; protected: number; uncovered_posted: number;
    uncovered_pending: number; remaining_essentials: number };
};
type Explanation = Summary & {
  as_of: string; payday: string; last_success: string | null; posted_total: number; reserve_used: number;
  protected_used: number; pending_count: number; pending_total: number;
  repayment_total: number; contribution_total: number;
};
type Preview = Summary & { before: number | null; after: number | null };
type Snapshot = { day: Dashboard; why: Explanation };

const reasons: Record<string, string> = {
  missing_payroll: 'The paycheck needs confirmation.',
  period_expired: 'The next pay period needs to be opened.',
  stale_input: 'The last import is out of date. Wait for a successful sync.',
  incomplete_input: 'Some changes still need reconciliation.',
  ambiguous_match: 'A pending purchase may already have posted. Check the match before spending.',
  unresolved_expense: 'A transaction needs review before the total is reliable.',
};

function dayLabel(iso: string) {
  return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
}

function imported(iso: string | null) {
  return iso ? new Date(iso).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric',
    minute: '2-digit', timeZone: 'America/New_York', timeZoneName: 'short' }) : 'No successful import';
}

async function read<T extends Summary>(path: string, props: Props, signal: AbortSignal, body?: object): Promise<T> {
  const response = await fetch('/api/finance/' + path, {
    cache: 'no-store', credentials: 'same-origin', signal, headers: props.headers(!!body),
    method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
  });
  if (!response.ok) throw response.status;
  const data: T = await response.json();
  if (data.version !== 1 || data.currency !== 'USD' || !Number.isSafeInteger(data.revision)) throw 503;
  return data;
}

export function Spending({ day, why }: Snapshot) {
  const b = day.breakdown;
  const rows: [string, number | null][] = [['Take-home pay', b.net_pay]];
  if (b.adjustments) rows.push(['Adjustments', b.adjustments]);
  rows.push(['Set aside from this pay', -b.protected], ['Posted, after coverage', -b.uncovered_posted],
    ['Pending, after coverage', -b.uncovered_pending], ['Essentials still needed', -b.remaining_essentials]);
  return <section className="fin-card">
    <h3>Where the money goes</h3>
    <dl>{rows.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{money(value)}</dd></div>)}</dl>
    {why.posted_total > 0 && <p className="fin-note">
      Of <strong>{money(why.posted_total)}</strong> posted, {money(why.reserve_used)} came from reserves
      {why.protected_used > 0 && <> and {money(why.protected_used)} from money already set aside</>}.
      {' '}Only <strong>{money(b.uncovered_posted)}</strong> counts against what’s left.
    </p>}
    {(why.repayment_total > 0 || why.contribution_total > 0) && <>
      <h4>Other money received</h4>
      <dl>
        {why.repayment_total > 0 && <div><dt>Repayments without a linked purchase</dt>
          <dd>{money(why.repayment_total)}</dd></div>}
        {why.contribution_total > 0 && <div><dt>Household contributions</dt>
          <dd>{money(why.contribution_total)}</dd></div>}
      </dl>
      <p className="fin-note">These amounts don’t increase what’s left from this paycheck.</p>
    </>}
    <h4>Pending review</h4>
    <p>{why.pending_count === 0 ? 'No purchases waiting to post.' :
      <>{why.pending_count} {why.pending_count === 1 ? 'purchase' : 'purchases'} totaling {money(why.pending_total)}
        {day.reasons.includes('ambiguous_match') ? ' may overlap with posted spending.' : ' already included above.'}</>}</p>
  </section>;
}

export function Balance({ day, why }: Snapshot) {
  const review = day.status === 'review';
  return <section className={'fin-balance ' + day.status}>
    <div className="fin-period"><span>{dayLabel(why.payday)} – {dayLabel(day.next_payday)}</span>
      <span>{day.days_remaining} {day.days_remaining === 1 ? 'day' : 'days'} left</span></div>
    {review ? <div role="status">
      <h3>{day.reasons.includes('stale_input') ? 'Data out of date' : 'Review needed'}</h3>
      {day.reasons.map(code => <p key={code}>{reasons[code] ?? 'Check the ledger.'}</p>)}
      <p>Spending amount and preview paused.</p>
    </div> : <>
      <strong>{money(day.remainder)}</strong>
      <p>{day.status === 'shortfall' ? 'Shortfall' : 'Available'} until payday on {dayLabel(day.next_payday)}</p>
    </>}
    <small>Last import · {imported(why.last_success)}</small>
  </section>;
}

export default function FinanceWorkspace(props: Props) {
  const [planning, setPlanning] = useState(false);
  if (!props.tools?.includes('finance_plan')) return <Today {...props} />;
  return <>
    <nav className="fin-switch" aria-label="Finance views">
      <button type="button" aria-pressed={!planning} onClick={() => setPlanning(false)}>Today</button>
      <button type="button" aria-pressed={planning} onClick={() => setPlanning(true)}>Plan &amp; history</button>
    </nav>
    {planning ? <FinancePlan {...props} tools={props.tools} /> : <Today {...props} />}
  </>;
}

function Today(props: Props) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [error, setError] = useState('');
  const [refresh, setRefresh] = useState(0);
  const [amount, setAmount] = useState('');
  const [quote, setQuote] = useState<Preview | null>(null);
  const current = useRef(props);
  current.current = props;
  const units = milliunits(amount);

  function clear() {
    setSnapshot(null); setAmount(''); setQuote(null); setError('');
  }
  function reload() { clear(); setRefresh(n => n + 1); }
  function failed(status: unknown) {
    clear();
    if (status === 401) current.current.onExpired();
    else if (status === 409) setError('The figures changed. Refresh to see the latest pay period.');
    else if (status === 404) setError('There is no open pay period.' +
      (current.current.tools?.includes('finance_plan') ? ' Check Plan & history for a paycheck.' : ''));
    else if (status === 403) setError('Finance access is unavailable for this session.');
    else setError('Couldn’t verify the latest figures. Please refresh.');
  }

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      const day = await read<Dashboard>('dashboard', current.current, signal);
      const why = await read<Explanation>('explain?revision=' + day.revision, current.current, signal);
      if (why.revision !== day.revision || why.as_of !== day.as_of || why.status !== day.status
        || why.reasons.join() !== day.reasons.join()) throw 409;
      if (!signal.aborted) setSnapshot({ day, why });
    }
    function visibility() {
      if (document.hidden) { controller.abort(); clear(); }
      else reload();
    }
    document.addEventListener('visibilitychange', visibility);
    if (!document.hidden) void load().catch(status => { if (!signal.aborted) failed(status); });
    const timeout = window.setTimeout(() => {
      if (!signal.aborted) { controller.abort(); clear(); setError('Refresh to check the latest figures.'); }
    }, 5 * 60_000);
    return () => {
      controller.abort(); window.clearTimeout(timeout); document.removeEventListener('visibilitychange', visibility);
    };
  }, [refresh]);

  useEffect(() => {
    if (!snapshot || snapshot.day.status === 'review' || !props.canPreview || !units) return;
    const controller = new AbortController();
    const { signal } = controller;
    const { revision, currency, remainder } = snapshot.day;
    const timer = window.setTimeout(() => {
      void read<Preview>('preview', current.current, signal, { revision, currency, amount: units }).then(result => {
        if (signal.aborted) return;
        if (result.revision !== revision || result.before !== remainder || result.status === 'review') throw 409;
        setQuote(result);
      }).catch(status => { if (!signal.aborted) failed(status); });
    }, 400);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [amount, units, snapshot, props.canPreview]);

  return <article className="finance" aria-label="Household finance">
    <header><h2>This paycheck</h2><button type="button" onClick={reload}>Refresh</button></header>
    {error ? <p role="alert">{error}</p> : !snapshot ? <p role="status">Checking the current pay period…</p> : <>
      <Balance {...snapshot} />
      <Spending {...snapshot} />
      {props.canPreview && snapshot.day.status !== 'review' && <section className="fin-card">
        <h3>What if I spend…</h3>
        <label>Purchase amount in dollars
          <input inputMode="decimal" autoComplete="off" maxLength={17} placeholder="0.00" value={amount}
            onChange={e => { setAmount(e.target.value); setQuote(null); }} />
        </label>
        <p role="status">{quote
          ? <><strong>{money(quote.after)}</strong> {quote.status === 'shortfall' ? 'shortfall' : 'left'} after this purchase.
            {' '}Your current amount stays at {money(quote.before)}.</>
          : amount ? units ? 'Checking…' : 'Enter a positive amount with up to three decimal places.'
            : 'Preview only. Nothing is recorded.'}</p>
      </section>}
    </>}
  </article>;
}
