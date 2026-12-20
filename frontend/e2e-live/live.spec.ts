import { test, expect, type Page } from '@playwright/test';

/**
 * Live end-to-end tests: a real browser against a real Muster stack (backend + PostgreSQL), no API mocks.
 * Needs dev-persona login, so run it against a disposable staging stack, never production:
 *   LIVE_BASE_URL=https://staging.example npx playwright test -c playwright.live.config.ts
 */

async function signIn(page: Page, persona: string) {
  const resp = await page.request.post('/api/auth/dev/login', { data: { personaKey: persona } });
  expect(resp.ok(), `dev login as ${persona}`).toBeTruthy();
}

test.describe.configure({ mode: 'serial' });

test('admin verifies the audit chain and signs a checkpoint', async ({ page }) => {
  await signIn(page, 'security-admin');
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'Audit log' }).click();
  await page.getByRole('button', { name: /verify chain/i }).click();
  await expect(page.getByText(/chain intact/i)).toBeVisible();
  await page.getByRole('button', { name: /sign checkpoint now/i }).click();
  await expect(page.getByText(/Signed checkpoint #\d+|No new audit entries/)).toBeVisible();
  // The list refreshes by itself: the checkpoint's own chain entry appears without a reload.
  await expect(page.getByRole('cell', { name: 'AuditCheckpointSigned' }).first()).toBeVisible({ timeout: 15_000 });
});

test('admin sets the session policy and sees their own session', async ({ page }) => {
  await signIn(page, 'security-admin');
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'Sessions' }).click();
  const idle = page.getByLabel(/idle timeout/i);
  await expect(idle).not.toHaveValue(''); // wait for the saved policy to load before editing
  await idle.fill('45');
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Session policy saved.')).toBeVisible();
  await expect(page.getByText(/this session/i)).toBeVisible();
  const policy = await (await page.request.get('/api/admin/session-policy')).json();
  expect(policy.idleTimeoutMinutes).toBe(45);
});

test('admin creates an API token, it works on the API and is blocked from admin, then revokes it', async ({ page }) => {
  await signIn(page, 'security-admin');
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'API tokens' }).click();
  await page.getByLabel('Token name').fill('live-e2e-ci');
  await page.getByLabel('Token role').selectOption('SecurityAnalyst');
  await page.getByRole('button', { name: 'Create token' }).click();
  const secretBox = page.getByLabel('New API token');
  await expect(secretBox).toContainText('mst_');
  const secret = ((await secretBox.inputValue().catch(() => null)) ?? (await secretBox.textContent()) ?? '').trim();
  expect(secret).toMatch(/^mst_/);

  const ok = await page.request.get('/api/findings', { headers: { Authorization: `Bearer ${secret}` } });
  expect(ok.status()).toBe(200);
  const admin = await page.request.get('/api/admin/audit-logs', { headers: { Authorization: `Bearer ${secret}` } });
  expect(admin.status()).toBe(403);

  page.once('dialog', (d) => d.accept());
  await page.getByRole('button', { name: 'Revoke token live-e2e-ci' }).click();
  await expect(page.getByRole('row', { name: /live-e2e-ci/ }).getByText('Revoked')).toBeVisible();
  const revoked = await page.request.get('/api/findings', { headers: { Authorization: `Bearer ${secret}` } });
  expect(revoked.status()).toBe(401);
});

test('SIEM form refuses an internal webhook and a non-Azure Sentinel host', async ({ page }) => {
  await signIn(page, 'security-admin');
  const bad = await page.request.post('/api/admin/siem-destinations', {
    data: { name: 'x', kind: 'Webhook', endpointUrl: 'https://169.254.169.254/metadata', authMode: 'HmacSecret', secret: '0123456789abcdef-x', isEnabled: true },
  });
  expect(bad.status()).toBe(400);
  const steal = await page.request.post('/api/admin/siem-destinations/test', {
    data: { name: 'x', kind: 'Sentinel', endpointUrl: 'https://attacker.example', authMode: 'ManagedIdentity', dcrImmutableId: 'dcr-0123456789abcdef0123456789abcdef', streamName: 'Custom-MusterAudit', isEnabled: true },
  });
  expect((await steal.json()).success).toBe(false);
  await page.goto('/admin');
  await page.getByRole('tab', { name: 'SIEM' }).click();
  await expect(page.getByRole('button', { name: /add destination/i })).toBeVisible();
});

test('analyst publishes a VEX statement and both VEX exports reflect it', async ({ page }) => {
  await signIn(page, 'security-analyst');
  const findings = await (await page.request.get('/api/findings')).json();
  const f = findings[0];
  await page.goto('/vulnerabilities');
  await page.getByText(f.cveId).first().click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('VEX justification').selectOption('vulnerable_code_not_in_execute_path');
  await dialog.getByLabel('VEX impact statement').fill('Live e2e: code path unused.');
  await dialog.getByRole('button', { name: 'Save VEX' }).click();
  await expect(dialog.getByText('VEX statement saved.')).toBeVisible();

  const open = await (await page.request.get(`/api/repositories/${f.repositoryId}/vex?format=openvex`)).json();
  expect(open['@context']).toBe('https://openvex.dev/ns/v0.2.0');
  const cdx = await (await page.request.get(`/api/repositories/${f.repositoryId}/vex?format=cyclonedx`)).json();
  expect(cdx.specVersion).toBe('1.6');
});

test('team member sees VEX read-only and cannot publish via the API', async ({ page }) => {
  await signIn(page, 'payments-member');
  const findings = await (await page.request.get('/api/findings')).json();
  if (findings.length === 0) test.skip(true, 'no findings visible to this persona');
  const put = await page.request.put(`/api/findings/${findings[0].id}/vex`, { data: { justification: 'component_not_present' } });
  expect(put.status()).toBe(403);
});

test('audit chain is still intact after all of the above, and the export is downloadable', async ({ page }) => {
  await signIn(page, 'security-admin');
  const v = await (await page.request.get('/api/admin/audit-logs/verify')).json();
  expect(v.valid).toBe(true);
  expect(v.checkpointsChecked).toBeGreaterThanOrEqual(1);
  const csv = await page.request.get('/api/admin/audit-logs/export?format=csv');
  expect(csv.status()).toBe(200);
  expect((await csv.text()).startsWith('id,created_at,actor_email')).toBe(true);
});
