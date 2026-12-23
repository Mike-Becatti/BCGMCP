import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { default: Calendar, proposal } = await server.ssrLoadModule('/src/ICloudEvents.tsx');
const { TaskConfirmation } = await server.ssrLoadModule('/src/Tasks.tsx');
const day = '2026-03-07';
const original = { title: 'Family', start: day, end: '2026-03-09', all_day: true, event_id: 'opaque', version: 'reviewed' };
const draft = { title: 'Family', start: day, end: '2026-03-08', allDay: true };

test('all-day inclusive last day becomes the correct exclusive date across DST', () => {
  assert.deepEqual(proposal(day, draft), { tool_name: 'home_icloud_create_event',
    arguments: { title: 'Family', start: day, end: '2026-03-09' } });
});

test('rename preserves event times and deletion is bound to original day and version', () => {
  const target = { event_id: 'opaque', date: day, version: 'reviewed' };
  assert.deepEqual(proposal(day, { ...draft, original, title: 'Renamed' }), {
    tool_name: 'home_icloud_update_event', arguments: { ...target, title: 'Renamed' } });
  assert.deepEqual(proposal(day, { ...draft, original }, true), {
    tool_name: 'home_icloud_delete_event', arguments: target });
});

test('read-only members see no add button', () => {
  const render = manage => renderToStaticMarkup(React.createElement(Calendar, { manage, headers: () => ({}) }));
  assert.doesNotMatch(render(false), /Add event/);
  assert.match(render(true), /Add event/);
});

test('calendar review includes the deletion and escapes event titles', () => {
  const preview = { proposal_id: 'one', tool_name: 'home_icloud_delete_event', expires_at: '2026-03-08T12:00Z',
    preview: { summary: 'Delete shared iCloud event', changes: { before: { title: '<b>sample</b>' } } } };
  const html = renderToStaticMarkup(React.createElement(TaskConfirmation, { preview, now: 0 }));
  assert.match(html, /Review calendar change/);
  assert.match(html, /Delete shared iCloud event/);
  assert.match(html, /&lt;b&gt;sample/);
});
