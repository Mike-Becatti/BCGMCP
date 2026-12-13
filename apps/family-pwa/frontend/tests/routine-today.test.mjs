import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { readRoutinePage, routineStatus, recordedCompletion, reconcileCompletionVerifications } = await server.ssrLoadModule('/src/routineToday.ts');
const { prepareRoutineCompletion } = await server.ssrLoadModule('/src/routineActions.ts');
const { ApiError } = await server.ssrLoadModule('/src/requests.ts');
const { default: Routines } = await server.ssrLoadModule('/src/Routines.tsx');
const { Review, resumeTaskStatus } = await server.ssrLoadModule('/src/Tasks.tsx');
const scope = { date: '2026-12-12', timezone: 'America/New_York' };
const today = { ...scope, state: 'not_completed', as_of: '2026-12-13T01:00:00Z', completed_at: null, reason: null };
const task = { id: 'opaque/routine?one', provider: 'todoist', kind: 'task', revision: 'synthetic', title: 'Synthetic routine', description: '', complete: false,
  due: { date: '2026-12-12', datetime: null, display: '2026-12-12', recurring: true }, visibility: 'private', owned_by_me: true, assignees: [], column: null, checklists: [],
  today, can_complete_today: true, allowed_operations: ['todoist_complete_daily_routine', 'todoist_update_daily_routine'] };
const page = (items = [task], next_cursor = null) => ({ schema_version: 1, items, next_cursor });
const contextTask = (date, timezone = scope.timezone) => ({ ...task, today: { ...today, date, timezone } });
const headers = mutating => mutating ? { 'X-Synthetic-CSRF': '1' } : { Accept: 'application/json' };

test('production terminal resume with empty associations records completion globally and performs one fresh read only', async () => {
  for (const prior of [{ state: 'succeeded', local_state: 'succeeded' }, { state: 'confirmed', local_state: 'submitted' }]) {
    const action = { proposal_id: 'synthetic/completion', tool_name: 'todoist_complete_daily_routine', ...prior };
    const canonical = { proposal_id: action.proposal_id, state: 'succeeded', local_state: 'succeeded', retry_allowed: false };
    const associations = new Map(), verifications = {};
    const calls = [];
    let receipt, notice, rows = [task], refreshes = 0;
    const api = async (path, init) => {
      calls.push({ path, init });
      if (path.endsWith('/status')) return canonical;
      assert.ok(path.startsWith('/api/tasks?'));
      return page([{ ...task, can_complete_today: false }]);
    };
    const result = await resumeTaskStatus(action, api, headers(), value => { receipt = value; }, id => { notice = id; }, async () => {
      refreshes++;
      assert.equal(receipt, canonical);
      assert.equal(notice, action.proposal_id, 'global notice precedes the authorized refresh');
      rows = (await readRoutinePage(api, headers(), scope.timezone)).items;
    });
    assert.equal(result, canonical);
    assert.equal(refreshes, 1);
    assert.equal(calls.length, 2);
    assert.equal(calls[0].path, '/api/task-proposals/synthetic%2Fcompletion/status');
    assert.deepEqual(calls[0].init, { headers: headers() });
    assert.equal(associations.size, 0);
    assert.deepEqual(verifications, {});
    assert.equal(recordedCompletion(result.proposal_id, result.state, associations.get(result.proposal_id)), undefined);
    assert.equal(routineStatus(rows[0], scope, verifications[task.id]).state, 'not_done', 'receipt cannot manufacture row Done/Verifying');
    assert.equal(routineStatus(rows[0], scope).canComplete, false, 'the refreshed server controls eligibility');
    assert.ok(!calls.some(call => call.init.method === 'POST'), 'resume never proposes, confirms or retries a mutation');
  }
});

test('production resume does not refresh or claim completion for nonterminal outcomes or other exact tool names', async () => {
  for (const [tool_name, state] of [
    ['todoist_complete_daily_routine', 'confirmed'], ['todoist_complete_daily_routine', 'ambiguous_after_dispatch'],
    ['todoist_complete_daily_routine', 'failed_before_effect'], ['todoist_update_daily_routine', 'succeeded'],
    ['trello_complete_home_card', 'succeeded'], ['todoist_complete_daily_routine_other', 'succeeded'],
  ]) {
    let calls = 0, notices = 0, refreshes = 0, receipt;
    const action = { proposal_id: 'synthetic-proposal', tool_name, state: 'confirmed', local_state: 'submitted' };
    const canonical = { proposal_id: action.proposal_id, state, local_state: state };
    await resumeTaskStatus(action, async () => { calls++; return canonical; }, {}, value => { receipt = value; }, () => notices++, async () => { refreshes++; });
    assert.equal(receipt, canonical); assert.equal(calls, 1); assert.equal(notices, 0); assert.equal(refreshes, 0);
  }
});

test('mismatched or interrupted terminal status never claims a global outcome or starts recovery reads', async () => {
  const action = { proposal_id: 'synthetic-proposal', tool_name: 'todoist_complete_daily_routine' };
  let calls = 0, applied = 0;
  const fail = () => { applied++; };
  await assert.rejects(resumeTaskStatus(action, async () => { calls++; return { proposal_id: 'different-proposal', state: 'succeeded' }; }, {}, fail, fail, async () => fail()), /did not match/);
  await assert.rejects(resumeTaskStatus(action, async () => { calls++; throw new Error('Synthetic interrupted status'); }, {}, fail, fail, async () => fail()), /interrupted/);
  assert.equal(calls, 2); assert.equal(applied, 0);
});

test('production routine read sends only explicit timezone and opaque cursor, not caller day/window/owner', async () => {
  const requests = [];
  const first = await readRoutinePage(async (path, init) => { requests.push({ path, init }); return page([task], 'opaque-cursor'); }, headers(), scope.timezone);
  assert.deepEqual(first.scope, scope);
  assert.equal(first.replace, true);
  const next = await readRoutinePage(async (path, init) => { requests.push({ path, init }); return page([{ ...task, id: 'second' }]); }, headers(), scope.timezone, { cursor: first.next_cursor, scope: first.scope });
  assert.equal(next.replace, false);
  const query = new URL(requests[1].path, 'https://synthetic.invalid').searchParams;
  assert.deepEqual([...query.keys()].sort(), ['calendar_timezone', 'connector', 'cursor']);
  assert.equal(query.get('calendar_timezone'), scope.timezone);
  assert.equal(query.get('cursor'), 'opaque-cursor');
  assert.deepEqual(requests[0].init.headers, headers());
});

test('device timezone change discards the old cursor and clears before one fresh read', async () => {
  const order = [];
  const result = await readRoutinePage(async path => { order.push(path); return page([contextTask('2026-12-13', 'Europe/Paris')]); }, {}, 'Europe/Paris', { cursor: 'old-cursor', scope }, () => order.push('cleared'));
  assert.equal(order[0], 'cleared');
  assert.equal(order.length, 2);
  assert.ok(!order[1].includes('cursor='));
  assert.equal(new URL(order[1], 'https://synthetic.invalid').searchParams.get('calendar_timezone'), 'Europe/Paris');
  assert.equal(result.replace, true);
  assert.deepEqual(result.scope, { date: '2026-12-13', timezone: 'Europe/Paris' });
});

test('server day change is replaced with a cursorless read, never merged with the old day', async () => {
  const requests = [];
  let cleared = false;
  const result = await readRoutinePage(async path => {
    requests.push(path);
    if (requests.length === 1) return page([{ ...contextTask('2026-12-13'), id: 'stale-continuation' }]);
    assert.equal(cleared, true);
    return page([{ ...contextTask('2026-12-13'), id: 'fresh-first-page' }]);
  }, {}, scope.timezone, { cursor: 'old-day-cursor', scope }, () => { cleared = true; });
  assert.equal(requests.length, 2);
  assert.ok(!requests[1].includes('cursor='));
  assert.equal(result.replace, true);
  assert.deepEqual(result.items.map(item => item.id), ['fresh-first-page']);
});

test('continuation recovery is at most one read, never retries authentication/authority denial', async () => {
  for (const status of [400, 409, 410, 422, 502]) {
    let count = 0, cleared = 0;
    const result = await readRoutinePage(async () => { if (++count === 1) throw new ApiError('Synthetic cursor error', status); return page(); }, {}, scope.timezone, { cursor: 'synthetic-cursor', scope }, () => cleared++);
    assert.equal(count, 2); assert.equal(cleared, 1); assert.equal(result.replace, true);
  }
  for (const status of [401, 403]) {
    let count = 0, cleared = 0;
    await assert.rejects(readRoutinePage(async () => { count++; throw new ApiError('Synthetic denial', status); }, {}, scope.timezone, { cursor: 'synthetic-cursor', scope }, () => cleared++));
    assert.equal(count, 1); assert.equal(cleared, 0);
  }
  let count = 0;
  await assert.rejects(readRoutinePage(async () => { count++; throw new ApiError('Synthetic unavailable', 502); }, {}, scope.timezone, { cursor: 'synthetic-cursor', scope }));
  assert.equal(count, 2, 'failed fresh read is not recursively retried');
  let staleCalls = 0;
  await assert.rejects(readRoutinePage(async () => { staleCalls++; throw new ApiError('Synthetic expired cursor', 502); }, {}, scope.timezone, { cursor: 'synthetic-cursor', scope }, () => false), /no longer active/);
  assert.equal(staleCalls, 1, 'an ended session/read generation cannot start recovery in another session');
});

test('Done/Not done/Unknown and eligibility use only consistent server Today evidence', () => {
  const completed = { ...task, complete: false, can_complete_today: true, today: { ...today, state: 'completed', completed_at: '2026-12-13T00:30:00Z' } };
  assert.equal(routineStatus(completed, scope).state, 'done');
  assert.equal(routineStatus(completed, scope).canComplete, false, 'active recurring task does not offer another completion after Done');
  const future = { ...task, due: { ...task.due, date: '2099-01-01', display: '2099-01-01' }, can_complete_today: false };
  assert.equal(routineStatus(future, scope).state, 'not_done');
  assert.equal(routineStatus(future, scope).canComplete, false);
  assert.ok(routineStatus(future, scope).hint.includes('2099-01-01'));
  assert.equal(routineStatus(task, scope).canComplete, true);
  assert.equal(routineStatus({ ...task, allowed_operations: [] }, scope).canComplete, false);
  for (const current of [
    { ...task, complete: true, today: undefined },
    { ...task, today: { ...today, state: 'unknown', reason: 'reversal' } },
    { ...task, today: { ...today, state: 'unknown', reason: 'incomplete_history' } },
    { ...task, today: { ...today, state: 'completed', completed_at: null } },
    { ...task, today: { ...today, as_of: '2026-12-13T01:00:00' } },
    { ...task, today: { ...today, timezone: 'Europe/Paris' } },
  ]) { assert.equal(routineStatus(current, scope).state, 'unknown'); assert.equal(routineStatus(current, scope).canComplete, false); }
  assert.equal(routineStatus(task, undefined).state, 'unknown');
});

test('completion proposal orchestration sends only authorized ID and preserves bound occurrence date review', async () => {
  const operation = { tool_name: 'todoist_complete_daily_routine', input_schema: { type: 'object', additionalProperties: false, properties: { task_id: { type: 'string' } }, required: ['task_id'] } };
  const preview = { proposal_id: 'synthetic-completion', tool_name: operation.tool_name, binding_sha256: 'a'.repeat(64), preview: { schema_version: 1, summary: 'Complete routine', changes: { Routine: task.title, 'Occurrence due': today.date, Completion: 'Advance to next occurrence' } } };
  const requests = [];
  const result = await prepareRoutineCompletion(task, scope, async (path, init) => { requests.push({ path, init }); return requests.length === 1 ? { operations: [operation] } : preview; }, headers);
  assert.equal(result.preview, preview);
  assert.deepEqual(JSON.parse(requests[1].init.body), { tool_name: operation.tool_name, arguments: { task_id: task.id } });
  assert.equal(requests.length, 2);
  assert.deepEqual(result.reference, { taskId: task.id, proposalId: preview.proposal_id, binding: preview.binding_sha256, date: today.date, timezone: today.timezone });
  const review = renderToStaticMarkup(React.createElement(Review, { review: result.preview.preview }));
  assert.ok(review.includes('Occurrence due') && review.includes(today.date) && review.includes('Advance to next occurrence'));
  let invalidCalls = 0;
  for (const current of [{ ...task, can_complete_today: false }, { ...task, allowed_operations: [] }, { ...task, today: { ...today, state: 'unknown', reason: 'history_unavailable' } }]) {
    await assert.rejects(prepareRoutineCompletion(current, scope, async () => { invalidCalls++; }, headers));
  }
  assert.equal(invalidCalls, 0);
});

test('exact successful submitted binding creates only transient verification; lag never flashes X', () => {
  const reference = { taskId: task.id, proposalId: 'synthetic-completion', binding: 'a'.repeat(64), submittedBinding: 'a'.repeat(64), ...scope };
  assert.equal(recordedCompletion(reference.proposalId, 'succeeded', reference), reference);
  assert.equal(recordedCompletion(reference.proposalId, 'failed_before_effect', reference), undefined);
  assert.equal(recordedCompletion(reference.proposalId, 'succeeded', { ...reference, submittedBinding: 'b'.repeat(64) }), undefined);
  assert.equal(recordedCompletion('different-proposal', 'succeeded', reference), undefined);
  assert.equal(recordedCompletion(reference.proposalId, 'succeeded'), undefined, 'resumed receipt without an exact association cannot invent a row');
  const pending = { [task.id]: reference };
  const lag = reconcileCompletionVerifications(pending, [task], scope);
  assert.equal(lag, pending);
  assert.equal(routineStatus(task, scope, lag[task.id]).state, 'verifying');
  assert.equal(routineStatus(task, scope, lag[task.id]).canComplete, false);
  const markup = renderToStaticMarkup(React.createElement(Routines, { tasks: [task], scope, editing: false, disabled: false, statusFor: item => routineStatus(item, scope, lag[item.id]), onRename: async () => true, onComplete() {}, onDraftCountChange() {} }));
  assert.ok(markup.includes('Completion recorded; verifying Todoist'));
  assert.ok(!markup.includes('<button ') && !markup.includes('×'));
  assert.equal(reconcileCompletionVerifications(pending, [], scope), pending, 'off-page target is not guessed as verified');
  const verified = { ...task, today: { ...today, state: 'completed', completed_at: '2026-12-13T00:30:00Z' } };
  const finished = reconcileCompletionVerifications(pending, [verified], scope);
  assert.deepEqual(finished, {});
  assert.equal(routineStatus(verified, scope, finished[task.id]).state, 'done');
  const nextScope = { ...scope, date: '2026-12-13' };
  assert.deepEqual(reconcileCompletionVerifications(pending, [contextTask(nextScope.date)], nextScope), {}, 'new server day ends the old transient scope without local calendar inference');
  assert.equal(routineStatus({ ...task, id: 'other', title: task.title }, scope, reference).state, 'not_done', 'same title cannot bind another ID');
});

test('real rows display server calendar/as-of, read-only Done/Unknown and disabled future occurrence', () => {
  const tasks = [
    { ...task, id: 'done', today: { ...today, state: 'completed', completed_at: '2026-12-13T00:30:00Z' } },
    { ...task, id: 'eligible' },
    { ...task, id: 'future', can_complete_today: false, due: { ...task.due, display: '2099-01-01' } },
    { ...task, id: 'unknown', today: { ...today, state: 'unknown', reason: 'history_unavailable' } },
  ];
  const markup = renderToStaticMarkup(React.createElement(Routines, { tasks, scope, editing: false, disabled: false, statusFor: item => routineStatus(item, scope), onRename: async () => true, onComplete() {}, onDraftCountChange() {} }));
  assert.equal([...markup.matchAll(/<button /g)].length, 1);
  assert.deepEqual([...markup.matchAll(/<button[^>]*>(.*?)<\/button>/g)].map(match => match[1]), ['Mark done'], 'X is a read-only status; only explicit Mark done prepares a review');
  for (const text of ['✓', '×', 'Done', 'Not done', 'Unknown', scope.date, scope.timezone, 'Next due: 2099-01-01']) assert.ok(markup.includes(text));
  assert.ok(markup.includes(`dateTime="${today.as_of}"`) || markup.includes(`datetime="${today.as_of}"`));
  assert.ok(!markup.includes('Reopen') && !markup.includes('Skip') && !markup.includes('Delete'));
});
