import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

// Vite's pinned JSX transform loads the real component without a browser,
// listener, new dependency or any action/form submission.
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom' });
after(async () => { await server.close(); });
const { Review } = await server.ssrLoadModule('/src/Tasks.tsx');

test('all authorized target, checklist and item path facts remain visible in review', () => {
  const review = { schema_version: 1, summary: 'Update checklist item', changes: {
    Task: 'Synthetic Home task', Checklist: 'Synthetic preparation list',
    Item: 'Synthetic existing step', Title: 'Synthetic proposed step',
    Visibility: 'Shared with household', Assignee: 'Synthetic member',
    'From column': 'To do', 'To column': 'In progress',
  } };
  const markup = renderToStaticMarkup(React.createElement(Review, { review }));
  for (const [label, value] of Object.entries(review.changes)) {
    assert.ok(markup.includes(label), `Missing human field ${label}`);
    assert.ok(markup.includes(value), `Missing human value for ${label}`);
  }
  assert.ok(markup.includes(review.summary));
});

test('untrusted provider-derived titles and nested values render only as escaped text', () => {
  const markup = renderToStaticMarkup(React.createElement(Review, { review: {
    schema_version: 1, summary: '<script>synthetic()</script>',
    changes: { Task: '<img src=x onerror=synthetic()>', Path: ['Synthetic parent', '<b>synthetic child</b>'], Complete: false, Due: null },
  } }));
  assert.ok(markup.includes('&lt;script&gt;'));
  assert.ok(markup.includes('&lt;img'));
  assert.ok(markup.includes('&lt;b&gt;'));
  assert.ok(markup.includes('No') && markup.includes('Remove due date'));
  assert.ok(!markup.includes('<script>') && !markup.includes('<img ') && !markup.includes('<b>'));
});
