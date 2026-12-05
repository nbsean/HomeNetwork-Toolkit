// SPDX-License-Identifier: GPL-3.0-or-later
// Playwright QA for the luci-app-homenet LuCI 2 view (v1.5.0 PR L: embedded homenet-web console).
import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env.QA_PORT || 18790);

// The stub keeps one shared scenario, so tests run serially in one worker.
export default defineConfig({
  testDir: '.',
  testMatch: ['luci2-console.spec.ts'],
  outputDir: 'test-results/artifacts',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list'], ['html', { outputFolder: 'playwright-report', open: 'never' }], ['json', { outputFile: 'test-results/results.json' }]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    serviceWorkers: 'block'
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: 'node stub/server.js',
    url: `http://127.0.0.1:${PORT}/__ctl/health`,
    reuseExistingServer: false,
    env: { QA_PORT: String(PORT) },
    stdout: 'ignore',
    stderr: 'pipe',
    timeout: 30_000
  }
});
