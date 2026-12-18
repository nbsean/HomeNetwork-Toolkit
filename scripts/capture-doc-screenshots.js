// SPDX-License-Identifier: GPL-3.0-or-later
// Runs inside the network-isolated release screenshot container.
'use strict';
const { spawn } = require('node:child_process');
const { createRequire } = require('node:module');
const fs = require('node:fs');
const path = require('node:path');

const base = 'http://127.0.0.1:18791';

// Follow the actual dependency chain. A machine may have a stale nested
// installation even though the image declaration and lockfile agree.
function runtime() {
  const lock = path.resolve(__dirname, '../homenet-web/tests/ui/package-lock.json');
  const ui = createRequire(lock);
  const pinned = ui(lock).packages[''].devDependencies['@playwright/test'];
  let load = ui;
  for (const name of ['@playwright/test', 'playwright', 'playwright-core']) {
    const pkg = load.resolve(name + '/package.json');
    const actual = load(pkg).version;
    if (!pinned || actual !== pinned) throw Error(name+' runtime '+actual+', expected '+pinned+' from the UI lockfile');
    load = createRequire(pkg);
  }
  const shell = load('./browsers.json').browsers.find(b => b.name === 'chromium-headless-shell');
  if (!shell?.browserVersion) throw Error('Missing Chromium revision');
  const { chromium, expect } = ui('@playwright/test');
  return { chromium, expect, expected: shell.browserVersion };
}

async function capture() {
  const { chromium, expect, expected } = runtime();
  let browser, stub;
  try {
    browser = await chromium.launch({ args: ['--disable-gpu', '--disable-skia-runtime-opts', '--force-color-profile=srgb'] });
    if (browser.version() !== expected) throw Error('Chromium runtime '+browser.version()+', expected '+expected);
    if (process.argv[2] === '--check-runtime') return;
    const version = fs.readFileSync('/repo/VERSION', 'utf8').trim() + '-1';
    stub = spawn(process.execPath, ['/repo/homenet-web/tests/ui/stub/server.js'], {
      env: { ...process.env, QA_PACKAGE_VERSION: version }, stdio: 'inherit'
    });
    await expect.poll(async () => {
      if (stub.exitCode !== null) throw Error('Fixture server stopped');
      return fetch(base + '/__ctl/health').then(r => r.ok, () => false);
    }).toBe(true);
    const context = await browser.newContext({ viewport: { width: 1280, height: 820 },
      deviceScaleFactor: 2, locale: 'zh-CN', timezoneId: 'UTC', colorScheme: 'light',
      reducedMotion: 'reduce', serviceWorkers: 'block' });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    await page.clock.setFixedTime(new Date('2026-01-02T00:00:00Z'));
    await page.goto(base);
    await page.fill('#inpPass', 'qa-fixture-pw');
    await page.click('#btnLogin');
    await expect(page.locator('#hnVersion')).toHaveText('HomeNet ' + version);

    // Login now paints the version before the deferred audit. Wait for the
    // completed fixture before switching themes or measuring native selects.
    await expect(page.locator('#auditBadge')).toHaveText('通过');
    await expect(page.locator('#selProbeScope')).toHaveValue('active');
    await page.waitForLoadState('networkidle');
    // Chromium's native select can round the label baseline differently
    // across Linux hosts. Keep the actual control, option and measured box.
    const scope = page.locator('#selProbeScope');
    const { width, height } = await scope.boundingBox();
    await page.addStyleTag({ content: `
      #selProbeScope {
        appearance: base-select;
        width: ${width}px !important;
        height: ${height}px;
        padding-block: 0;
        align-items: center;
        line-height: 20px;
      }
    ` });

    for (const [name, route, theme] of [
      ['overview', 'overview', 'light'], ['overview-dark', 'overview', 'dark'],
      ['routes', 'routes', 'light'], ['inbound', 'inbound', 'light'],
      ['maintenance', 'maintenance', 'light']
    ]) {
      await page.selectOption('#selTheme', theme);
      await page.locator('.nav-tab[data-tab="' + route + '"]').click();
      await expect(page.locator('body')).toHaveAttribute('data-theme', 'argon-' + theme);
      await expect(page.locator('.nav-tab.active')).toHaveAttribute('data-tab', route);
      await expect(page.locator('#viewHost .stack')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await page.evaluate(async () => {
        document.activeElement?.blur();
        await document.fonts.ready;
      });
      await page.screenshot({ path: path.join('/output', 'console-' + name + '.png'),
        animations: 'disabled', caret: 'hide' });
    }
  } finally {
    try { if (browser) await browser.close(); } finally { stub?.kill(); }
  }
}
capture().catch(error => { console.error(error); process.exitCode = 1; });
