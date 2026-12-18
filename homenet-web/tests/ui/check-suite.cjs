// SPDX-License-Identifier: GPL-3.0-or-later
// Compare Playwright discovery and execution by name, independent of ordering.
const assert = require('node:assert/strict');
const fs = require('node:fs');
function names(file, executed) {
  const report = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.deepEqual(report.errors, [], 'Playwright global errors');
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
function verify(dirs) {
  const expected = names(dirs[0] + '/expected.json', false);
  const actual = [];
  for (const dir of dirs) {
    if (dir !== dirs[0]) assert.deepEqual(names(dir + '/expected.json', false), expected, 'discovery changed');
    actual.push(...names(dir + '/results.json', true));
  }
  assert.equal(new Set(actual).size, actual.length, 'duplicate execution');
  assert.deepEqual(actual.sort(), expected);
  return expected.length;
}
module.exports = verify;
if (require.main === module) {
  const count = verify(process.argv.length > 2 ? process.argv.slice(2) : ['test-results']);
  console.log('Playwright verified ' + count + ' unique tests, each passed once.');
}
