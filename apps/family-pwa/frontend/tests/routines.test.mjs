import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { prepareRoutineRename, routineRenameIntent, reconcileRoutineNames } = await server.ssrLoadModule('/src/routineActions.ts');
const { default: Routines } = await server.ssrLoadModule('/src/Routines.tsx');
const operation = { tool_name: 'todoist_update_daily_routine', label: 'Edit', input_schema: {
  type: 'object', additionalProperties: false, properties: { task_id: { type: 'string' }, content: { type: 'string' }, description: { type: 'string' }, due_string: { type: 'string', enum: ['every day'] }, priority: { type: 'integer', minimum: 1, maximum: 4 } }, required: ['task_id'],
} };
const task = { id: 'opaque/routine?one', provider: 'todoist', kind: 'task', revision: 'synthetic-revision', title: 'Synthetic routine', description: 'SYNTHETIC_DESCRIPTION_TO_PRESERVE', complete: false,
  due: { date: '2026-12-14', datetime: null, display: 'every day', recurring: true }, visibility: 'private', owned_by_me: true, assignees: [], column: null, checklists: [],
  allowed_operations: ['todoist_update_daily_routine', 'todoist_complete_daily_routine'] };
const preview = { proposal_id: 'synthetic-proposal', tool_name: operation.tool_name, preview: { schema_version: 1, summary: 'Rename routine', changes: { Routine: task.title, Title: 'Synthetic new name' } }, binding_sha256: 'a'.repeat(64) };
const headers = mutating => mutating ? { 'X-Synthetic-CSRF': '1', 'Content-Type': 'application/json' } : { Accept: 'application/json' };

test('production inline rename requests current authorized options then proposes only opaque task ID and exact name', async () => {
  const calls = [];
  const name = '  Synthetic renamed <routine>  ';
  const result = await prepareRoutineRename(task, name, async (path, init) => {
    calls.push({ path, init });
    if (calls.length === 1) return { operations: [operation] };
    return preview;
  }, headers);
  assert.equal(result, preview, 'canonical preview and binding are passed through unchanged');
  assert.equal(calls.length, 2);
  assert.equal(calls[0].path, '/api/tasks/options?tool_name=todoist_update_daily_routine&target_id=opaque%2Froutine%3Fone');
  assert.equal(calls[1].path, '/api/task-proposals');
  assert.equal(calls[1].init.method, 'POST');
  assert.deepEqual(JSON.parse(calls[1].init.body), { tool_name: operation.tool_name, arguments: { task_id: task.id, content: name } });
  assert.deepEqual(calls[1].init.headers, headers(true));
  assert.ok(!calls.some(call => /confirm|complete|reopen/.test(call.path)));
});

test('blank, unchanged and unavailable names never make a request; incompatible schema never proposes', async () => {
  let requests = 0;
  const api = async () => { requests++; return { operations: [operation] }; };
  for (const name of ['', '   ', task.title, 'x'.repeat(2049)]) await assert.rejects(prepareRoutineRename(task, name, api, headers));
  await assert.rejects(prepareRoutineRename({ ...task, allowed_operations: [] }, 'Synthetic new name', api, headers));
  assert.equal(requests, 0);
  await assert.rejects(prepareRoutineRename(task, 'Synthetic new name', async () => { requests++; return { operations: [{ ...operation, input_schema: { ...operation.input_schema, required: ['task_id', 'due_string'] } }] }; }, headers), /unavailable/);
  assert.equal(requests, 1, 'unexpected required settings do not get fabricated or submitted');
  assert.throws(() => routineRenameIntent(task, 'Synthetic new name', { ...operation, input_schema: { ...operation.input_schema, additionalProperties: true } }), /unavailable/);
});

test('a lost proposal response is not retried or confirmed by the inline rename orchestration', async () => {
  const calls = [];
  await assert.rejects(prepareRoutineRename(task, 'Synthetic new name', async path => {
    calls.push(path);
    if (path.startsWith('/api/tasks/options?')) return { operations: [operation] };
    throw new Error('Synthetic interrupted response');
  }, headers), /interrupted/);
  assert.equal(calls.length, 2);
  assert.equal(calls.filter(path => path === '/api/task-proposals').length, 1);
});

test('name drafts reconcile authorized refreshes without losing deliberate names or sharing by duplicate title', () => {
  const other = { ...task, id: 'other-opaque-routine' };
  const drafts = { [task.id]: { baseline: task.title, value: 'Synthetic pending name' }, [other.id]: { baseline: other.title, value: other.title } };
  const refreshed = reconcileRoutineNames(drafts, [{ ...task, title: 'Synthetic server changed name' }, { ...other, title: 'Synthetic new other name' }]);
  assert.deepEqual(refreshed[task.id], { baseline: 'Synthetic server changed name', value: 'Synthetic pending name' });
  assert.deepEqual(refreshed[other.id], { baseline: 'Synthetic new other name', value: 'Synthetic new other name' });
  const confirmed = reconcileRoutineNames(refreshed, [{ ...task, title: 'Synthetic pending name' }]);
  assert.deepEqual(confirmed[task.id], { baseline: 'Synthetic pending name', value: 'Synthetic pending name' });
  assert.equal(reconcileRoutineNames(confirmed, []), confirmed, 'pagination does not discard off-page drafts');
  assert.notEqual(drafts[task.id], refreshed[task.id], 'previous state remains intact');
});

test('real routine rows suppress generic metadata; Edit mode exposes name-only inputs without writes', () => {
  let actions = 0;
  const props = { tasks: [task], editing: false, disabled: false, statusFor: () => ({ state: 'unknown', label: 'Status unavailable' }), onRename: async () => { actions++; return true; }, onComplete: () => { actions++; }, onDraftCountChange() {} };
  const normal = renderToStaticMarkup(React.createElement(Routines, props));
  assert.ok(normal.includes(task.title) && normal.includes('Status unavailable'));
  assert.ok(!normal.includes(task.description) && !normal.includes('every day') && !normal.includes('Assigned to you'));
  assert.ok(!normal.includes('Review name') && !normal.includes('<input') && !normal.includes('<form'));
  const edit = renderToStaticMarkup(React.createElement(Routines, { ...props, editing: true }));
  assert.equal([...edit.matchAll(/<input /g)].length, 1);
  assert.ok(edit.includes(`value="${task.title}"`) && edit.includes('Review name'));
  assert.ok(!edit.includes('<textarea') && !edit.includes('<select') && !edit.includes('type="checkbox"'));
  assert.ok(!edit.includes('due_string') && !edit.includes('priority') && !edit.includes('description'));
  assert.ok(/<button[^>]*disabled[^>]*>Review name<\/button>/.test(edit), 'unchanged names cannot create a proposal');
  assert.equal(actions, 0, 'rendering/editing mode does not bulk-submit anything');
  const unsafe = renderToStaticMarkup(React.createElement(Routines, { ...props, editing: true, tasks: [{ ...task, title: '<img src=x onerror=synthetic()>' }] }));
  assert.ok(unsafe.includes('&lt;img') && !unsafe.includes('<img '));
});

test('routine symbols use explicit supplied status; Done and Unknown never offer complete or reopen', () => {
  const tasks = [{ ...task, id: 'done', complete: false }, { ...task, id: 'not-done', complete: false, can_complete_today: true }, { ...task, id: 'unknown', complete: true }];
  const states = { done: { state: 'done', label: 'Done', canComplete: false }, 'not-done': { state: 'not_done', label: 'Not done', canComplete: true }, unknown: { state: 'unknown', label: 'Status unavailable', canComplete: false } };
  const props = { tasks, editing: false, disabled: false, statusFor: item => states[item.id], onRename: async () => true, onComplete() {}, onDraftCountChange() {} };
  const markup = renderToStaticMarkup(React.createElement(Routines, props));
  assert.equal([...markup.matchAll(/<button /g)].length, 1, 'only authorized Not done offers a review action');
  assert.ok(markup.includes('✓') && markup.includes('×') && markup.includes('Done') && markup.includes('Not done'));
  assert.ok(markup.includes('Review marking done:'));
  assert.ok(!markup.includes('Reopen') && !markup.includes('Skip') && !markup.includes('Delete'));
  const denied = renderToStaticMarkup(React.createElement(Routines, { ...props, tasks: [{ ...tasks[1], allowed_operations: [] }] }));
  assert.ok(!denied.includes('<button '), 'status does not manufacture an authorization grant');
});
