import { useEffect, useRef, useState } from 'react';
import { money, milliunits } from './financeMoney';

type Line = { key: string; amount: number };
type Payroll = { payday: string; net_pay: number };
type Template = { protected: Line[]; essentials: Line[]; allowances: Line[] };
type Change = { kind: string; [key: string]: unknown };
type Reference = { proposal_id: string; revision: number };
type Review = Reference & { change: Change; summary: string; expires_at: string; review_sha256: string;
  before: number | null; after: number | null };
type Receipt = { receipt_id: string; revision: number; kind: string; remainder: number | null };
type History = { payday: string; next_payday: string; remainder: number; allocated: number; adjustments: number };
type Statement = History & Payroll & { pay_adjustments: number; protected: number; uncovered_posted: number;
  remaining_essentials: number; carried: Line[]; goals: Line[]; revised_remainder: number | null };
type Plan = {
  revision: number; stale: boolean; as_of: string; payday: string | null; next_payday: string | null;
  template: Template; payroll: Payroll[]; obligations: Line[]; estimates: Line[]; reserves: Line[]; goals: Line[];
  deferred: { item_id: string; label: string; category: string; priority: string; amount: number; added: string }[];
  pending: { pending_id: string; purchased: string; label: string; amount: number;
    candidates: { candidate: string; posted: string; amount: number }[] }[];
  recent: (Reference & { kind: string; applied: boolean })[]; history: History[]; more_history: boolean;
};
type Props = { headers: (post?: boolean) => HeadersInit; onExpired: () => void; tools: string[] };
const names: Record<string, string> = {
  open_period: 'Open paycheck', set_obligation: 'Set obligation', set_estimate: 'Adjust essentials',
  transfer: 'Move allowance', add_pending: 'Pending purchase', match_pending: 'Match purchase',
  defer: 'Defer purchase', resolve_deferred: 'Remove deferred item', close: 'Close paycheck',
};
const labels: Record<string, string> = {
  amount: 'Amount', net_pay: 'Take-home pay', adjustments: 'Adjustments', label: 'Description',
  source: 'From', target: 'To', key: 'Name', priority: 'Priority', category: 'Category', next_payday: 'Next payday',
  payday: 'Payday', protected: 'Obligations', essentials: 'Essentials', allowances: 'Optional limits',
  opening_reserves: 'Opening reserves', goals: 'Goal allocations',
};
const reference = ({ proposal_id, revision }: Reference) => ({ proposal_id, revision });
const figures = (value: number | null) => value === null ? 'Unavailable' : money(value);

function Balances({ title, lines }: { title: string; lines: Line[] }) {
  if (!lines.length) return null;
  return <><h4>{title}</h4><dl>{lines.map(line =>
    <div key={line.key}><dt>{line.key}</dt><dd>{money(line.amount)}</dd></div>)}</dl></>;
}

export function ReviewDetails({ review }: { review: Review }) {
  const change = review.change;
  return <>
    <h3>{names[change.kind]}</h3><p>{review.summary}</p>
    {Object.entries(change).map(([key, value]) => {
      if (!labels[key]) return null;
      if (Array.isArray(value)) return <Balances key={key} title={labels[key]} lines={value} />;
      return <dl key={key}><div><dt>{labels[key]}</dt><dd>{typeof value === 'number' ? money(value) : String(value)}</dd></div></dl>;
    })}
    <dl><div><dt>Before</dt><dd>{figures(review.before)}</dd></div>
      <div><dt>After</dt><dd>{figures(review.after)}</dd></div></dl>
    <p>Local ledger only. No payment or bank transfer.</p>
    <p>Review expires at {new Date(review.expires_at).toLocaleTimeString()}.</p>
  </>;
}

function StatementView({ data }: { data: Statement }) {
  return <section className="fin-card"><h3>Statement · {data.payday}</h3>
    <p>Next payday {data.next_payday}</p>
    <dl>{Object.entries({ 'Take-home pay': data.net_pay, Adjustments: data.pay_adjustments,
      Protected: -data.protected, 'Posted after coverage': -data.uncovered_posted,
      'Remaining essentials': -data.remaining_essentials, 'Closing balance': data.remainder,
      'Allocated to goals': data.allocated }).map(([name, value]) =>
        <div key={name}><dt>{name}</dt><dd>{money(value)}</dd></div>)}</dl>
    <Balances title="Goals" lines={data.goals} /><Balances title="Carried forward" lines={data.carried} />
    {data.adjustments > 0 && <p>Later adjustments · {data.adjustments}. Revised balance {figures(data.revised_remainder)}.</p>}
  </section>;
}

function decimal(value: number) {
  const digits = Math.abs(value).toString().padStart(4, '0');
  return (value < 0 ? '-' : '') + digits.slice(0, -3) + '.' + digits.slice(-3);
}

function dollars(raw: string, zero = false) {
  if (zero && /^0+(\.0{1,3})?$/.test(raw)) return 0;
  const amount = milliunits(raw);
  if (!amount) throw Error('Check the dollar amounts. Use up to three decimal places.');
  return amount;
}

function lineText(lines: Line[]) {
  return lines.map(line => line.key + ' = ' + decimal(line.amount)).join('\n');
}

export function parseLines(text: string) {
  const seen = new Set<string>();
  return text.split('\n').filter(row => row.trim()).map(row => {
    const [key, raw, extra] = row.split('=').map(s => s.trim());
    if (!key || !raw || extra !== undefined || seen.has(key)) throw Error('Use one unique name = amount per line.');
    seen.add(key);
    return { key, amount: dollars(raw, true) };
  });
}

type EditorProps = { plan: Plan; prepare: (change: Change) => void };

function Editor({ plan, prepare }: EditorProps) {
  const closed = !plan.payday;
  const [kind, setKind] = useState(closed ? 'open_period' : 'add_pending');
  const [error, setError] = useState('');
  const fields = useRef<HTMLDivElement>(null);
  const kinds = closed ? ['open_period'] : ['add_pending', 'defer', 'set_obligation', 'set_estimate', 'transfer', 'close'];
  function value(name: string) {
    return fields.current?.querySelector<HTMLInputElement>('[name="' + name + '"]')?.value.trim() ?? '';
  }
  function build() {
    setError('');
    try {
      let change: Change = { kind };
      if (kind === 'open_period') {
        const adjustment = value('adjustments');
        change = { kind, ...plan.payroll[Number(value('payroll'))], next_payday: value('next_payday'),
          adjustments: (adjustment.startsWith('-') ? -1 : 1) * dollars(adjustment.replace(/^-/, ''), true),
          protected: parseLines(value('protected')), essentials: parseLines(value('essentials')),
          allowances: parseLines(value('allowances')), opening_reserves: parseLines(value('opening_reserves')) };
      } else if (kind === 'close') change.goals = parseLines(value('goals'));
      else {
        change.amount = dollars(value('amount'), kind === 'set_obligation' || kind === 'set_estimate');
        for (const key of ['key', 'label', 'source', 'target', 'category', 'priority']) {
          if (value(key)) change[key] = value(key);
        }
      }
      prepare(change);
    } catch (err) { setError((err as Error).message); }
  }
  function lines(name: string, defaults: Line[] = []) {
    return <label key={name}>{labels[name]}<textarea name={name} rows={3} placeholder="Name = 0.00"
      defaultValue={lineText(defaults)} /></label>;
  }
  if (closed && !plan.payroll.length) return <p>No confirmed payroll deposit is ready.</p>;
  const allocations = kind === 'open_period' || kind === 'close';
  return <section className="fin-card fin-editor">
    <h3>Plan a change</h3>
    <label>Action<select value={kind} onChange={e => { setKind(e.target.value); setError(''); }}>
      {kinds.map(k => <option key={k} value={k}>{names[k]}</option>)}</select></label>
    <div key={kind} ref={fields}>
      {kind === 'open_period' && <>
        <label>Confirmed deposit<select name="payroll">{plan.payroll.map((pay, i) =>
          <option key={i} value={i}>{pay.payday} · {money(pay.net_pay)}</option>)}</select></label>
        <label>Next payday<input type="date" name="next_payday" /></label>
        <label>Adjustments in dollars<input name="adjustments" defaultValue="0" /></label>
        <p>Check the previous template. Enter one name = dollar amount per line.</p>
        {lines('protected', plan.template.protected)}{lines('essentials', plan.template.essentials)}
        {lines('allowances', plan.template.allowances)}{!plan.next_payday && lines('opening_reserves')}
      </>}
      {kind === 'close' && <>
        <p>Close on or after {plan.next_payday}. Match pending purchases first. Enter one goal = dollar amount
          per line, or leave blank to allocate nothing.</p>{lines('goals')}
      </>}
      {(kind === 'defer' || kind === 'add_pending') && <label>Description<input name="label" maxLength={80} /></label>}
      {kind === 'defer' && <><label>Category<input name="category" maxLength={64} /></label>
        <label>Priority<select name="priority"><option>need now</option><option>need soon</option><option>want</option></select></label></>}
      {kind === 'set_obligation' && <label>New or existing obligation<input name="key" maxLength={64} /></label>}
      {kind === 'set_estimate' && <label>Essential<select name="key">{plan.estimates.map(x =>
        <option key={x.key}>{x.key}</option>)}</select></label>}
      {kind === 'transfer' && ['source', 'target'].map(key =>
        <label key={key}>{labels[key]}<select name={key}>{plan.template.allowances.map(x =>
          <option key={x.key}>{x.key}</option>)}</select></label>)}
      {!allocations && <label>{kind === 'set_estimate' ? 'Remaining need' : kind === 'set_obligation'
        ? 'Total commitment including paid amounts' : 'Amount'} in dollars<input name="amount" inputMode="decimal" /></label>}
    </div>
    {error && <p role="alert">{error}</p>}
    <button type="button" onClick={build}>Review change</button>
  </section>;
}

export default function FinancePlan({ headers, onExpired, tools }: Props) {
  const [plan, setPlan] = useState<Plan | null>(null);
  const [review, setReview] = useState<Review | null>(null);
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [statement, setStatement] = useState<Statement | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const active = useRef<AbortController | null>(null);
  const root = useRef<HTMLElement>(null);
  const can = (name: string) => tools.includes('finance_' + name);
  const editable = can('prepare_change') && !plan?.stale;

  function reset() {
    active.current?.abort(); active.current = null;
    setBusy(false); setPlan(null); setReview(null); setReceipt(null); setStatement(null); setError('');
  }
  async function request(path: string, body: object = {}) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller; setBusy(true); setError('');
    try {
      const response = await fetch('/api/finance/' + path, { method: 'POST', headers: headers(true),
        credentials: 'same-origin', cache: 'no-store', signal: controller.signal, body: JSON.stringify(body) });
      if (!response.ok) throw response.status;
      const data = await response.json();
      if (controller.signal.aborted) return;
      if (data.version !== 1 || data.currency !== 'USD') throw 503;
      setStatement(null); setReceipt(null); setReview(null);
      if (path === 'plan') setPlan(data);
      else if (path === 'prepare' || path === 'review') setReview(data);
      else if (path === 'statement') setStatement(data);
      else if (path === 'cancel') { setPlan(null); setError('Review discarded. Refresh to continue.'); }
      else { setReceipt(data); if (path === 'confirm') setPlan(null); }
    } catch (status) {
      if (controller.signal.aborted) return;
      reset();
      if (status === 401) onExpired();
      else if (status === 403) setError('Access or approval was denied.');
      else if (status === 410) setError('The review expired. Prepare a new one.');
      else if (status === 409) setError('The plan changed or needs reconciliation. Refresh before making a change.');
      else if (status === 422) setError('Check the amounts, names, dates and available funds.');
      else if (path === 'confirm') setError('Confirmation could not be verified. Check recent receipts before trying again.');
      else setError('Could not load the plan. Check that a paycheck has been imported.');
    } finally {
      if (active.current === controller) { active.current = null; setBusy(false); }
      if (!controller.signal.aborted || root.current) root.current?.scrollIntoView({ block: 'start' });
    }
  }
  useEffect(() => {
    function visibility() {
      reset();
      if (!document.hidden) void request('plan');
    }
    visibility();
    document.addEventListener('visibilitychange', visibility);
    return () => { active.current?.abort(); document.removeEventListener('visibilitychange', visibility); };
  }, []);
  useEffect(() => {
    if (!plan && !receipt && !review && !statement) return;
    const timer = window.setTimeout(() => { reset(); setError('Refresh to check the latest plan.'); }, 300000);
    return () => window.clearTimeout(timer);
  }, [plan, receipt, review, statement]);
  function prepare(change: Change) {
    if (plan) void request('prepare', { revision: plan.revision, currency: 'USD', change });
  }
  return <article ref={root} className="finance fin-plan" aria-label="Paycheck plan">
    <header><h2>Plan &amp; history</h2><button type="button" disabled={busy} onClick={() => request('plan')}>Refresh</button></header>
    {error && <p role="alert">{error}</p>}
    {busy && <p role="status">Checking the ledger…</p>}
    <fieldset disabled={busy}>
      {review && <section className="fin-card"><ReviewDetails review={review} />
        {can('confirm_change') && <button type="button" className="fin-confirm" onClick={() =>
          request('confirm', { ...reference(review), review_sha256: review.review_sha256 })}>Confirm local change</button>}
        {can('cancel_change') && <button type="button" onClick={() => request('cancel', reference(review))}>Discard review</button>}
      </section>}
      {receipt && <section className="fin-card" role="status"><h3>{names[receipt.kind]} · recorded</h3>
        <p>Balance at confirmation {figures(receipt.remainder)}. Revision {receipt.revision}.</p>
        <small>Receipt {receipt.receipt_id}</small></section>}
      {statement && <StatementView data={statement} />}
      {(statement || receipt || review) && <button type="button" onClick={() => request('plan')}>Back to plan</button>}
      {plan && !review && !statement && !receipt && <>
        {plan.stale && <p role="alert">Import out of date. Changes paused.</p>}
        {!!plan.recent.length && <details className="fin-card"><summary>My reviews and receipts</summary>
          {plan.recent.map(item => <div key={item.proposal_id}>
            {can(item.applied ? 'get_receipt' : 'get_proposal') && <button type="button"
              onClick={() => request(item.applied ? 'receipt' : 'review', reference(item))}>
              {item.applied ? 'Receipt' : 'Review'} · {names[item.kind]} · #{item.revision}</button>}
          </div>)}</details>}
        {plan.payday && <section className="fin-card"><h3>{plan.payday} – {plan.next_payday}</h3>
          <Balances title="Obligations left" lines={plan.obligations} /><Balances title="Essentials left" lines={plan.estimates} />
          <Balances title="Optional allowances" lines={plan.template.allowances} /><Balances title="Reserves" lines={plan.reserves} />
        </section>}
        {!!plan.pending.length && <section className="fin-card"><h3>Pending purchases</h3>
          {plan.pending.map(item => <div key={item.pending_id}><h4>{item.label} · {money(item.amount)}</h4>
            <p>Purchased {item.purchased}</p>
            {item.candidates.map(candidate => <div key={candidate.candidate}>
              <p>Possible match · {money(candidate.amount)} on {candidate.posted} · {candidate.candidate.slice(0, 8)}</p>
              {editable && <button type="button" onClick={() => prepare({ kind: 'match_pending', pending_id: item.pending_id,
                candidate: candidate.candidate })}>Review match</button>}
            </div>)}</div>)}</section>}
        {editable && <Editor key={plan.revision} plan={plan} prepare={prepare} />}
        {!!plan.deferred.length && <section className="fin-card"><h3>For a later payday</h3>
          {plan.deferred.map(item => <div key={item.item_id}><h4>{item.label} · {money(item.amount)}</h4>
            <p>{item.category} · {item.priority} · {item.added}</p>
            {editable && plan.payday && <button type="button" onClick={() =>
              prepare({ kind: 'resolve_deferred', item_id: item.item_id })}>Review removal</button>}</div>)}</section>}
        <section className="fin-card"><h3>Goals and history</h3><Balances title="Goal balances" lines={plan.goals} />
          {!plan.history.length && <p>No closed paychecks yet.</p>}
          {plan.history.map(item => <div key={item.payday}><h4>{item.payday} · {money(item.remainder)}</h4>
            <p>{money(item.allocated)} allocated to goals</p>
            {can('statement') && <button type="button" onClick={() => request('statement', { payday: item.payday })}>View statement</button>}</div>)}
          {plan.more_history && <button type="button" onClick={() =>
            request('plan', { before_payday: plan.history.at(-1)?.payday })}>Older paychecks</button>}
        </section>
      </>}
    </fieldset>
  </article>;
}
