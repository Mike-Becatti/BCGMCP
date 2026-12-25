import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { milliunits, money } = await server.ssrLoadModule('/src/financeMoney.ts');
const { Balance, Spending } = await server.ssrLoadModule('/src/FinanceWorkspace.tsx');

test('preview amounts retain exact integer milliunits', () => {
  for (const [text, units] of [['100', 100000], ['2.05', 2050], ['0.001', 1], ['9007199254740.991', Number.MAX_SAFE_INTEGER]]) {
    assert.equal(milliunits(text), units);
  }
  for (const text of ['0', '-1', '1e3', '', '2.0001', '9007199254740.992', '5,000']) assert.equal(milliunits(text), null);
  assert.equal(money(-1), '−$0.001');
  assert.equal(money(0), '$0');
  assert.equal(money(2050), '$2.05');
  assert.equal(money(Number.MAX_SAFE_INTEGER), '$9,007,199,254,740.991');
});

const day = { next_payday: '2026-05-15', days_remaining: 5, status: 'available', reasons: [], remainder: 250000,
  breakdown: { net_pay: 3000000, adjustments: 0, protected: 1800000, uncovered_posted: 350000,
    uncovered_pending: 0, remaining_essentials: 600000 } };
const why = { payday: '2026-05-01', last_success: '2026-05-10T16:00:00+00:00', posted_total: 1200000,
  reserve_used: 850000, protected_used: 0, pending_total: 0, pending_count: 0 };
const render = (component, changes = {}, details = {}) => renderToStaticMarkup(React.createElement(component,
  { day: { ...day, ...changes }, why: { ...why, ...details } }));

test('the breakdown distinguishes posted spending, reserves and pending review', () => {
  const html = render(Spending);
  for (const value of ['$3,000', '$1,800', '$600', '$1,200', '$850', '−$350', 'No purchases']) assert.ok(html.includes(value));
  assert.match(render(Spending, { reasons: ['ambiguous_match'] }, { pending_total: 80000, pending_count: 1 }), /may overlap/);
});

test('repayments and contributions appear separately from paycheck arithmetic', () => {
  assert.doesNotMatch(render(Spending), /Other money received/);
  const html = render(Spending, {}, { repayment_total: 12340, contribution_total: 500000 });
  assert.match(html, /Repayments without a linked purchase.*\$12\.34.*Household contributions.*\$500/);
  assert.match(html, /don’t increase/);
  assert.match(html, /Take-home pay.*\$3,000/);
});

test('review withholds even an old amount and explains multiple flags', () => {
  const review = render(Balance, { status: 'review', reasons: ['stale_input', 'ambiguous_match'] });
  assert.doesNotMatch(review, /\$250|Available/);
  assert.match(review, /out of date/);
  assert.match(review, /Check the match/);
  assert.match(render(Balance, { status: 'shortfall', remainder: -1000 }), /−\$1.*Shortfall/);
});

const { parseLines, ReviewDetails } = await server.ssrLoadModule('/src/FinancePlan.tsx');

test('template and goal rows use exact dollars, unique keys and explicit amounts', () => {
  assert.deepEqual(parseLines('Fuel = 120.01\n\nHouse = 0.005'), [{ key: 'Fuel', amount: 120010 }, { key: 'House', amount: 5 }]);
  for (const value of ['trip = -10', 'trip = 1\ntrip = 2', 'x', 'a = 8 = 5']) assert.throws(() => parseLines(value));
});

test('review presents the selected change safely before local confirmation', () => {
  const renderReview = change => renderToStaticMarkup(React.createElement(ReviewDetails, {
    review: { change, before: 250000, after: 170000, summary: 'Review', expires_at: '2026-05-10T16:05:00Z' }
  }));
  const pending = renderReview({ kind: 'add_pending', label: '<img src=x>', amount: 80000 });
  assert.doesNotMatch(pending, /<img/);
  for (const value of ['&lt;img', '$80', '$250', '$170', 'No payment']) assert.ok(pending.includes(value));
  const split = renderReview({ kind: 'close', goals: [{ key: 'Travel', amount: 80000 }] });
  assert.match(split, /Travel.*\$80/);
});
