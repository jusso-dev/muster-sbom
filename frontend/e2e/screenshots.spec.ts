import { test } from '@playwright/test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mockApi } from './fixtures';

/**
 * Regenerates the README screenshots in docs/screenshots/.
 * Run: npm run screenshots
 */
const outDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../docs/screenshots');
const shot = (name: string) => path.join(outDir, `${name}.png`);

test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1 (npm run screenshots) to regenerate README images');
test.use({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });

test('login', async ({ page }) => {
  await mockApi(page);
  await page.goto('/login');
  await page.getByRole('button', { name: /Alex Rivera/ }).waitFor();
  await page.screenshot({ path: shot('login') });
});

test('overview', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/');
  await page.getByRole('region', { name: 'Key metrics' }).waitFor();
  await page.screenshot({ path: shot('overview'), fullPage: true });
});

test('findings + detail', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/vulnerabilities');
  await page.getByText('CVE-2026-48710').first().waitFor();
  await page.screenshot({ path: shot('findings') });
  await page.getByText('CVE-2026-48710').first().click();
  await page.getByRole('dialog').waitFor();
  await page.screenshot({ path: shot('finding-detail') });
});

test('repositories', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/repositories');
  await page.getByText('Yarp.ReverseProxy').first().waitFor();
  await page.screenshot({ path: shot('repositories'), fullPage: true });
});

test('team reports', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/reports');
  await page.getByRole('heading', { level: 1, name: 'Team reports' }).waitFor();
  await page.waitForLoadState('networkidle');
  await page.screenshot({ path: shot('team-reports') });
});

test('project isolation settings', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/admin');
  await page.getByRole('tab', { name: /Project Access Isolation/ }).click();
  await page.getByText('FinTech').first().waitFor();
  await page.screenshot({ path: shot('project-isolation') });
});

test('mobile overview', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockApi(page, { persona: 'platform-lead' });
  await page.goto('/');
  await page.getByRole('region', { name: 'Key metrics' }).waitFor();
  await page.screenshot({ path: shot('mobile-overview') });
});

test('schedules', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'Schedules' }).click();
  await page.getByText('CVE and threat-intel sources').waitFor();
  await page.getByRole('button', { name: /Edit schedule for Fetch CVE data: FIRST EPSS/ }).click();
  await page.getByText(/Next runs:/).waitFor();
  await page.screenshot({ path: shot('schedules') });
});

test('cve sources and mttr', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/admin');
  await page.getByRole('tab', { name: /CVE sources/ }).click();
  await page.getByText('How MTTR is measured').waitFor();
  await page.screenshot({ path: shot('cve-sources'), fullPage: true });
});

test('fix verification', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/vulnerabilities?verification=Pending');
  await page.getByText('CVE-2024-35195').first().click();
  await page.getByRole('dialog').getByText('Remediation timeline').waitFor();
  await page.screenshot({ path: shot('fix-verification') });
});

test('siem', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'SIEM' }).click();
  await page.getByRole('button', { name: 'Test Sentinel (prod)' }).click();
  await page.getByText('Token source: Azure VM managed identity (IMDS)').waitFor();
  await page.screenshot({ path: shot('siem'), fullPage: true });
});

test('audit log', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'Audit log' }).click();
  await page.getByRole('button', { name: 'Verify chain' }).click();
  await page.getByText(/Chain intact/).waitFor();
  await page.screenshot({ path: shot('audit-log') });
});

test('sessions', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'Sessions' }).click();
  await page.getByText('This session').waitFor();
  await page.screenshot({ path: shot('sessions') });
});

test('api tokens', async ({ page }) => {
  await mockApi(page, { persona: 'admin' });
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'API tokens' }).click();
  await page.getByLabel('Token name').fill('release-gate (staging)');
  await page.getByRole('button', { name: 'Create token' }).click();
  await page.getByText('Copy it now — Muster stores only a hash.').waitFor();
  await page.screenshot({ path: shot('api-tokens'), fullPage: true });
});
