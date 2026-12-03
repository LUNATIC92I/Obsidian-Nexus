import { defineConfig } from '@playwright/test'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// End-to-end tests: a throwaway API (SQLite, demo data) and the production build served by `vite preview`.
const API_PORT = 8765
const WEB_PORT = 4175
const dataDir = process.env.ONX_E2E_DIR ?? mkdtempSync(join(tmpdir(), 'onx-e2e-'))
export const INITIAL_PASSWORD = 'E2e!Initial-Passw0rd'

export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  workers: 1,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { baseURL: `http://localhost:${WEB_PORT}`, viewport: { width: 1600, height: 1000 }, trace: 'off' },
  webServer: [
    {
      command: `python -m uvicorn onx.main:app --port ${API_PORT}`,
      cwd: '../backend',
      url: `http://localhost:${API_PORT}/api/health`,
      reuseExistingServer: false,
      timeout: 60_000,
      env: {
        ONX_ENV: 'test',
        ONX_SECRET_KEY: 'e2e-secret-key-that-is-long-enough-0123456789',
        ONX_DATABASE_URL: `sqlite:///${dataDir}/onx.db`,
        ONX_STORAGE_PATH: `${dataDir}/objects`,
        ONX_BOOTSTRAP_ADMIN_PASSWORD: INITIAL_PASSWORD,
        ONX_LOAD_DEMO_DATA: 'true',
        ONX_SANDBOX: 'disabled',
        ONX_CORS_ORIGINS: `http://localhost:${WEB_PORT}`,
      },
    },
    {
      command: `npx vite build && npx vite preview --port ${WEB_PORT} --strictPort`,
      url: `http://localhost:${WEB_PORT}/login`,
      reuseExistingServer: false,
      timeout: 120_000,
      env: { ONX_API: `http://localhost:${API_PORT}` },
    },
  ],
})
