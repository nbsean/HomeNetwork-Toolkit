// SPDX-License-Identifier: GPL-3.0-or-later
// Compare Playwright discovery and execution by name, independent of ordering.
const assert = require('node:assert/strict');
const fs = require('node:fs');
function names(file, executed) {
  const report = JSON.parse(fs.readFileSync(file, 'utf8'));
  const keys = [];
  function visit(suite, path) {
    const prefix = [...path, suite.title];
    for (const spec of suite.specs || []) {
      for (const test of spec.tests) {
        const key = JSON.stringify([...prefix, spec.title, test.projectName]);
        if (executed) {
          assert.equal(test.expectedStatus, 'passed', key);
          assert.deepEqual(test.results.map(r => r.status), ['passed'], key);
        }
        keys.push(key);
      }
    }
    for (const child of suite.suites || []) visit(child, prefix);
  }
  for (const suite of report.suites) visit(suite, []);
  assert.ok(keys.length && new Set(keys).size === keys.length, 'empty or duplicate tests');
  return keys.sort();
}
const expected = names('test-results/expected.json', false);
assert.deepEqual(names('test-results/results.json', true), expected);
console.log('Playwright verified ' + expected.length + ' unique tests, each passed once.');
