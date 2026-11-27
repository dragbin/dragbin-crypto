import { existsSync } from 'node:fs';
import { defineConfig, devices } from '@playwright/test';

const localChrome = !process.env.CI && existsSync('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome');

export default defineConfig({
  testDir: './test/browser',
  timeout: 60_000,
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:41739',
    trace: 'retain-on-failure',
  },
  webServer: {
    command: 'node test/browser/server.mjs',
    url: 'http://127.0.0.1:41739',
    reuseExistingServer: false,
    timeout: 15_000,
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'], ...(localChrome ? { channel: 'chrome' } : {}) } },
    { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
    { name: 'webkit', use: { ...devices['Desktop Safari'] } },
  ],
});
