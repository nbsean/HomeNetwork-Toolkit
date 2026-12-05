// SPDX-License-Identifier: GPL-3.0-or-later
import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env.QA_PORT || 18791);

// One shared stub scenario: serial, one worker.
export default defineConfig({
  testDir: '.',
  testMatch: ['*.spec.ts'],
  outputDir: 'test-results/artifacts',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list'], ['json', { outputFile: 'test-results/results.json' }]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    serviceWorkers: 'block',
    locale: 'zh-CN', // the console's source language; English is covered by explicit en-US contexts
    contextOptions: { reducedMotion: 'reduce' }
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