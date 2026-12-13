import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { newDraft, changeField, serializeDraft, hasChanges, dueChoices } = await server.ssrLoadModule('/src/taskForm.ts');
const { default: TaskEditor } = await server.ssrLoadModule('/src/TaskEditor.tsx');
const string = { type: 'string' }, nullable = { anyOf: [string, { type: 'null' }] };
const operation = (tool_name, properties, required) => ({ tool_name, label: 'Synthetic task action', input_schema: { type: 'object', additionalProperties: false, properties, required } });
const create = operation('trello_create_home_card', { name: string, description: string, due: nullable, assignee_option_id: nullable, sharing: { type: 'string', enum: ['private', 'household'] }, list_id: string }, ['name', 'list_id']);
const edit = operation('trello_update_home_card', { card_id: string, name: string, description: string, due: nullable }, ['card_id']);
const task = {
  id: 'opaque-card', provider: 'trello', kind: 'card', revision: 'synthetic-revision', title: 'Synthetic task', description: 'Existing description', complete: false,
  due: { date: null, datetime: '2026-12-12T18:30:45.123456-05:00', display: 'synthetic due', recurring: false },
  visibility: 'household', owned_by_me: false, assignees: [{ id: 'opaque-person-z', label: 'Home MCP / Assignment / Synthetic member' }], column: { id: 'opaque-list', label: 'Synthetic column' },
  checklists: [{ id: 'list-a', title: 'Synthetic first list', items: [{ id: 'item-a', title: 'Synthetic first item', complete: true }] }, { id: 'list-b', title: 'Synthetic second list', items: [{ id: 'item-b', title: 'Synthetic second item', complete: false }] }], allowed_operations: [],
};
const options = { schema_version: 1, operations: [create, edit], assignees: [{ id: 'opaque-person-a', label: 'Home MCP / Assignment / Synthetic member' }, ...task.assignees], destinations: [task.column] };
const draftFor = (op, target) => newDraft(op, target, options, 'America/New_York');
const setDue = (draft, date, time, offset) => ({ ...draft, due: { ...draft.due, date, time, offset } });

test('create omits untouched defaults and cleared optional values, never chooses the first person/list', () => {
  let draft = draftFor(create);
  assert.equal(draft.values.assignee_option_id, undefined);
  assert.equal(draft.values.list_id, undefined);
  draft = changeField(changeField(draft, 'name', 'New synthetic task'), 'list_id', 'opaque-list');
  draft = changeField(changeField(draft, 'description', 'Temporary'), 'description', '');
  assert.deepEqual(serializeDraft(draft, create), { arguments: { name: 'New synthetic task', list_id: 'opaque-list' }, errors: {} });
  draft = changeField(draft, 'assignee_option_id', 'opaque-person-z');
  assert.equal(serializeDraft(draft, create).arguments.assignee_option_id, 'opaque-person-z');
  draft = changeField(draft, 'assignee_option_id', undefined);
  assert.ok(!Object.hasOwn(serializeDraft(draft, create).arguments, 'assignee_option_id'));
});

test('edit prefill, revert, empty description and due null remain distinct', () => {
  let draft = draftFor(edit, task);
  assert.equal(draft.values.name, task.title);
  assert.equal(draft.values.description, task.description);
  assert.equal(hasChanges(draft, edit), false);
  assert.deepEqual(serializeDraft(draft, edit, task).arguments, { card_id: task.id });
  draft = changeField(changeField(draft, 'name', 'Temporary title'), 'name', task.title);
  assert.equal(hasChanges(draft, edit), false);
  draft = changeField(draft, 'description', '');
  assert.deepEqual(serializeDraft(draft, edit, task), { arguments: { card_id: task.id, description: '' }, errors: {} });
  draft = setDue(draft, '', '');
  assert.deepEqual(serializeDraft(draft, edit, task).arguments, { card_id: task.id, description: '', due: null });
  draft = setDue(draft, draft.due.baselineDate, draft.due.baselineTime, draft.due.baselineOffset);
  assert.ok(!Object.hasOwn(serializeDraft(draft, edit, task).arguments, 'due'));
  assert.equal(draft.due.original, task.due.datetime, 'untouched raw aware ISO is retained verbatim');
});

test('required title blanks fail and blank optional integers never turn into zero', () => {
  const routine = operation('todoist_update_daily_routine', { task_id: string, content: string, description: string, priority: { type: 'integer', minimum: 1, maximum: 4 } }, ['task_id']);
  let draft = draftFor(routine, task);
  draft = changeField(draft, 'priority', '');
  assert.equal(hasChanges(draft, routine), false);
  assert.ok(!Object.hasOwn(serializeDraft(draft, routine, task).arguments, 'priority'));
  draft = changeField(draft, 'priority', '2.5');
  assert.ok(serializeDraft(draft, routine, task).errors.priority);
  draft = changeField(draft, 'priority', '2');
  assert.equal(serializeDraft(draft, routine, task).arguments.priority, 2);
  const blank = changeField(changeField(draftFor(create), 'name', '   '), 'list_id', 'opaque-list');
  assert.ok(serializeDraft(blank, create).errors.name);
  assert.ok(serializeDraft(changeField(draftFor(edit, task), 'name', ''), edit, task).errors.name);
});

test('authorized assignment prefills by opaque ID and missing metadata never becomes null', () => {
  const assign = operation('trello_assign_home_card', { card_id: string, assignee_option_id: nullable }, ['card_id', 'assignee_option_id']);
  let draft = draftFor(assign, task);
  assert.equal(draft.values.assignee_option_id, 'opaque-person-z', 'duplicate labels do not choose the first person');
  draft = changeField(draft, 'assignee_option_id', null);
  assert.equal(serializeDraft(draft, assign, task).arguments.assignee_option_id, null);
  assert.ok(serializeDraft(draft, assign, { ...task, visibility: 'private' }).errors.assignee_option_id);
  const redacted = draftFor(assign, { ...task, assignees: [] });
  assert.equal(redacted.values.assignee_option_id, undefined);
  assert.ok(serializeDraft(redacted, assign, task).errors.assignee_option_id);
});

test('child rename/status baseline is selected child; parent changes clear stale child intent', () => {
  const rename = operation('trello_update_home_check_item', { card_id: string, checklist_id: string, check_item_id: string, name: string }, ['card_id', 'checklist_id', 'check_item_id', 'name']);
  let draft = draftFor(rename, task);
  assert.equal(draft.values.name, undefined, 'never prefill parent card title');
  draft = changeField(draft, 'checklist_id', 'list-a', task);
  draft = changeField(draft, 'check_item_id', 'item-a', task);
  assert.equal(draft.values.name, 'Synthetic first item');
  assert.equal(hasChanges(draft, rename), false);
  draft = changeField(draft, 'name', 'Synthetic renamed item', task);
  assert.deepEqual(serializeDraft(draft, rename, task).arguments, { card_id: task.id, checklist_id: 'list-a', check_item_id: 'item-a', name: 'Synthetic renamed item' });
  draft = changeField(draft, 'checklist_id', 'list-b', task);
  assert.equal(draft.values.check_item_id, undefined);
  assert.equal(draft.values.name, undefined);
  draft = changeField(draft, 'check_item_id', 'item-b', task);
  assert.equal(draft.values.name, 'Synthetic second item');
  const checked = operation('trello_set_home_check_item', { card_id: string, checklist_id: string, check_item_id: string, checked: { type: 'boolean' } }, ['card_id', 'checklist_id', 'check_item_id', 'checked']);
  let check = changeField(changeField(draftFor(checked, task), 'checklist_id', 'list-a', task), 'check_item_id', 'item-a', task);
  check = changeField(check, 'checked', false, task);
  assert.equal(serializeDraft(check, checked, task).arguments.checked, false);
  const add = operation('trello_add_home_checklist_item', { card_id: string, checklist_id: string, name: string }, ['card_id', 'checklist_id', 'name']);
  const adding = changeField(changeField(draftFor(add, task), 'name', 'New synthetic step', task), 'checklist_id', 'list-b', task);
  assert.equal(adding.values.name, 'New synthetic step', 'choosing a parent does not erase a new item title');
});

test('complete/reopen still require review even with no editable fields', () => {
  for (const action of ['complete', 'reopen']) {
    const op = operation(`trello_${action}_home_card`, { card_id: string }, ['card_id']);
    const draft = draftFor(op, task);
    assert.equal(hasChanges(draft, op), true);
    assert.deepEqual(serializeDraft(draft, op, task), { arguments: { card_id: task.id }, errors: {} });
  }
});

test('date conversion uses selected date timezone, crosses UTC days, and rejects invalid clocks', () => {
  assert.equal(dueChoices('2026-12-12', '23:30', 'America/Los_Angeles')[0].iso, '2026-12-13T07:30:00.000Z');
  assert.equal(dueChoices('2026-12-12', '00:30', 'Pacific/Auckland')[0].iso, '2026-12-11T11:30:00.000Z');
  assert.equal(dueChoices('2026-07-12', '12:00', 'America/New_York')[0].offset, -240);
  assert.equal(dueChoices('2026-12-12', '12:00', 'America/New_York')[0].offset, -300);
  assert.equal(dueChoices('2026-12-12', '12:00:03.125', 'UTC')[0].iso, '2026-12-12T12:00:03.125Z');
  for (const [date, time] of [['2026-02-30', '12:00'], ['2026-12-12', '24:00'], ['2026-03-08', '02:30']]) assert.deepEqual(dueChoices(date, time, 'America/New_York'), []);
  assert.deepEqual(dueChoices('2026-10-04', '02:15', 'Australia/Lord_Howe'), []);
});

test('ambiguous DST time requires an explicit occurrence; incomplete/change-of-zone never invent a time', () => {
  const choices = dueChoices('2026-11-01', '01:30', 'America/New_York');
  assert.deepEqual(choices, [{ offset: -240, iso: '2026-11-01T05:30:00.000Z' }, { offset: -300, iso: '2026-11-01T06:30:00.000Z' }]);
  let draft = setDue(draftFor(edit, task), '2026-11-01', '01:30');
  assert.ok(serializeDraft(draft, edit, task).errors.due);
  draft = setDue(draft, '2026-11-01', '01:30', -300);
  assert.equal(serializeDraft(draft, edit, task).arguments.due, choices[1].iso);
  assert.ok(serializeDraft(draft, edit, task, 'UTC').errors.due);
  assert.ok(serializeDraft(setDue(draft, '2026-11-01', ''), edit, task).errors.due);
  assert.ok(serializeDraft(setDue(draft, '', '12:00'), edit, task).errors.due);
  const baseline = draftFor(edit, task);
  const adopted = { ...baseline, due: { ...baseline.due, zone: 'UTC', offset: undefined } };
  assert.equal(serializeDraft(adopted, edit, task, 'UTC').arguments.due, '2026-12-12T18:30:45.123Z', 'explicitly adopting a new zone is not silently treated as unchanged');
});

test('real editor uses enabled native controls, stable IDs, safe text and unique accessible labels', () => {
  const props = { operation: create, options, busy: false, onCancel() {}, onPropose() {} };
  const markup = renderToStaticMarkup(React.createElement(React.Fragment, null, React.createElement(TaskEditor, props), React.createElement(TaskEditor, props)));
  assert.ok(markup.includes('type="date"') && markup.includes('type="time"'));
  assert.ok(markup.includes('<textarea'));
  assert.ok(markup.includes('value="opaque-person-z"'));
  assert.ok(!markup.includes('Home MCP / Assignment /'));
  assert.ok(!markup.includes('type="checkbox"'), 'no include/clear checkboxes');
  assert.ok(!/<(?:select|input|textarea)[^>]*disabled/.test(markup), 'optional create controls are enabled');
  const ids = [...markup.matchAll(/\sid="([^"]+)"/g)].map(match => match[1]);
  assert.equal(ids.length, new Set(ids).size, 'mounted forms do not share DOM IDs');
  for (const match of markup.matchAll(/\sfor="([^"]+)"/g)) assert.ok(ids.includes(match[1]));
  const dangerous = { ...task, title: '<img src=x onerror=synthetic()>', description: '<script>synthetic()</script>' };
  const editMarkup = renderToStaticMarkup(React.createElement(TaskEditor, { ...props, operation: edit, task: dangerous }));
  assert.ok(editMarkup.includes('&lt;img') && editMarkup.includes('&lt;script'));
  assert.ok(!editMarkup.includes('<script>') && !editMarkup.includes('<img '));
});
