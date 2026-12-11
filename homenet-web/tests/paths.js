// SPDX-License-Identifier: GPL-3.0-or-later
// homenet-web test path resolver (test-only, never packaged). Every homenet-web
// test resolves files through this module: PKG is the homenet-web/ package
// root; CONTRACTS is the repository's contracts/ directory, the only path
// outside homenet-web/ the tests may read. The repository root is found by
// walking up from the package until a directory holding contracts/ appears,
// so no test carries a ../.. chain.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const PKG = path.dirname(__dirname);

function findRepoRoot(start) {
  let dir = start;
  for (;;) {
    if (fs.existsSync(path.join(dir, 'contracts', 'README.md'))) return dir;
    const up = path.dirname(dir);
    if (up === dir) throw new Error('contracts/ not found above ' + start);
    dir = up;
  }
}

const REPO = findRepoRoot(PKG);

module.exports = {
  packageVersion: () => {
    const makefile = fs.readFileSync(path.join(PKG, 'Makefile'), 'utf8');
    const value = name => makefile.match(new RegExp('^' + name + ':=(\\S+)', 'm'))[1];
    return value('PKG_VERSION') + '-' + value('PKG_RELEASE');
  },
  PKG,
  WWW: path.join(PKG, 'www'),
  ROOTFS: path.join(PKG, 'root'),
  TESTS: __dirname,
  CONTRACTS: path.join(REPO, 'contracts'),
  contract(name) { return JSON.parse(fs.readFileSync(path.join(REPO, 'contracts', name), 'utf8')); }
};
