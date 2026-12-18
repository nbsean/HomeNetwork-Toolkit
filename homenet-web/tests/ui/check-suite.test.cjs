// SPDX-License-Identifier: GPL-3.0-or-later
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const verify = require('./check-suite.cjs');

test('shards must agree on discovery and pass each test exactly once', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'homenet-suite-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dirs = ['a', 'b'].map(name => path.join(root, name));
  function write(dir, file, titles, statuses = ['passed'], errors = []) {
    const specs = titles.map(title => ({ title, tests: [{ projectName: 'chromium',
      expectedStatus: 'passed', results: statuses.map(status => ({ status })) }] }));
    fs.writeFileSync(path.join(dir, file + '.json'), JSON.stringify({
      errors, suites: [{ title: 'page', specs }] }));
  }
  for (const dir of dirs) {
    fs.mkdirSync(dir);
    write(dir, 'expected', ['A', 'B', 'C']);
  }
  write(dirs[0], 'results', ['A']);
  assert.throws(() => verify(dirs));
  for (const args of [[['C']], [['A', 'B', 'C']], [['B', 'C'], ['skipped']],
    [['B', 'C'], ['failed', 'passed']], [['B', 'C'], ['passed'], ['failed']]]) {
    write(dirs[1], 'results', ...args);
    assert.throws(() => verify(dirs));
  }
  write(dirs[1], 'results', ['C', 'B']);
  assert.equal(verify(dirs), 3);
  write(dirs[1], 'expected', ['C', 'B']);
  assert.throws(() => verify(dirs));
});
