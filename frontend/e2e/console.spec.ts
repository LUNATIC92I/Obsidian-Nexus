import { expect, test, type Page } from '@playwright/test'
import { INITIAL_PASSWORD } from '../playwright.config'

const NEW_PASSWORD = 'E2e!Changed-Passw0rd-2'

// Every page of the console with the heading it must render.
const PAGES: [string, string][] = [
  ['/', 'Overview'], ['/command', 'Command Center'], ['/map', 'Global Threat Map'], ['/intel', 'Threat Intelligence'],
  ['/hunting', 'Threat Hunting'], ['/detection', 'Detection Engineering'], ['/network', 'Network Intelligence'],
  ['/cloud', 'Cloud Security'], ['/soc', 'SOC Operations'], ['/incidents', 'Incident Management'],
  ['/vulns', 'Vulnerability Management'], ['/pentest', 'Pentest Workspace'], ['/forensics', 'Digital Forensics'],
  ['/malware', 'Malware Analysis'], ['/agents', 'AI Agent Center'], ['/autonomous', 'Autonomous Operations'],
  ['/automation', 'Automation Workflows'], ['/tools', 'Tool Registry'], ['/reports', 'Reports Center'],
  ['/integrations', 'Integrations Hub'], ['/users', 'User Management'], ['/organisations', 'Organisations'], ['/audit', 'Audit Logs'], ['/settings', 'System Settings'],
]

function collectErrors(page: Page): string[] {
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(`pageerror ${page.url()}: ${e.message}`))
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console ${page.url()}: ${m.text()}`) })
  page.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 500) errors.push(`HTTP ${r.status()} ${r.url()}`) })
  return errors
}

async function signIn(page: Page, password: string) {
  await page.goto('/login')
  await page.fill('input[autocomplete=username]', 'admin')
  await page.fill('input[autocomplete=current-password]', password)
  await page.click('button:has-text("Sign in")')
}

test.describe.configure({ mode: 'serial' })

test('first sign-in forces a password change before anything else', async ({ page }) => {
  const errors = collectErrors(page)
  await signIn(page, INITIAL_PASSWORD)
  await expect(page).toHaveURL(/\/change-password$/)
  // other pages redirect back while the change is pending
  await page.goto('/soc')
  await expect(page).toHaveURL(/\/change-password$/)
  await page.fill('input[autocomplete=current-password]', INITIAL_PASSWORD)
  await page.locator('input[autocomplete=new-password]').nth(0).fill(INITIAL_PASSWORD)
  await page.locator('input[autocomplete=new-password]').nth(1).fill(INITIAL_PASSWORD)
  await page.click('button:has-text("Change password")')
  await expect(page.getByText('must differ from the current one')).toBeVisible()
  await page.locator('input[autocomplete=new-password]').nth(0).fill(NEW_PASSWORD)
  await page.locator('input[autocomplete=new-password]').nth(1).fill(NEW_PASSWORD)
  await page.click('button:has-text("Change password")')
  await expect(page).toHaveURL(/\/$/)
  await expect(page.locator('h1').first()).toHaveText('Overview')
  // the only expected failure is the deliberate 422 for reusing the current password
  expect(errors.filter((e) => !e.includes('status of 422'))).toEqual([])
})

test('all 24 pages render from live API data without errors', async ({ page }) => {
  const errors = collectErrors(page)
  await signIn(page, NEW_PASSWORD)
  await expect(page.locator('h1').first()).toHaveText('Overview')
  for (const [path, heading] of PAGES) {
    await page.goto(path)
    await expect(page.locator('h1').first(), path).toHaveText(heading)
    await page.waitForLoadState('networkidle')
  }
  expect(errors).toEqual([])
})

test('the threat map draws its canvas and labels demo data', async ({ page }) => {
  const errors = collectErrors(page)
  await signIn(page, NEW_PASSWORD)
  await expect(page.locator('h1').first()).toHaveText('Overview')
  await page.goto('/map')
  await expect(page.locator('canvas.maplibregl-canvas')).toBeVisible()
  await expect(page.getByText('DEMO', { exact: false }).first()).toBeVisible()
  expect(errors).toEqual([])
})
