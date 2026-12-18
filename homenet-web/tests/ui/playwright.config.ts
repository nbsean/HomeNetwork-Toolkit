// SPDX-License-Identifier: GPL-3.0-or-later
import { defineConfig, devices } from '@playwright/test';

// Every worker has its own loopback server and scenario state.
export default defineConfig({
  testDir: '.',
  testMatch: ['*.spec.ts'],
  outputDir: 'test-results/artifacts',
  fullyParallel: true,
  workers: 2,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list'], ['json', { outputFile: 'test-results/results.json' }]],
  use: {
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    serviceWorkers: 'block',
    locale: 'zh-CN', // the console's source language; English is covered by explicit en-US contexts
    contextOptions: { reducedMotion: 'reduce' }
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }]
});
