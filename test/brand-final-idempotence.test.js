import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

test('footer branding normalization is idempotent under subtree mutations', () => {
  let value = '40 SOURCES · EVIDENCE v2 · READ ONLY';
  let writes = 0;
  let callback;
  const footer = { get textContent() { return value; }, set textContent(next) { writes++; value = next; } };
  const workspace = { querySelectorAll(selector) { return selector.includes('shell-footer') ? [footer] : []; } };
  const document = { querySelectorAll: workspace.querySelectorAll, getElementById(id) { return id === 'workspace' ? workspace : null; } };
  class MutationObserver {
    constructor(fn) { callback = fn; }
    observe() {}
  }
  runInNewContext(readFileSync(new URL('../app/brand-final.js', import.meta.url), 'utf8'), { document, MutationObserver });
  assert.equal(value, '39 SOURCES · EVIDENCE v2 · READ ONLY');
  assert.equal(writes, 1);
  for (let i = 0; i < 20; i++) callback([{ addedNodes: [] }]);
  assert.equal(writes, 1, 'observer must not replace unchanged text nodes');
});
