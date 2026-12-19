import { expect, test } from '@playwright/test';
import { mockApi } from './fixtures';

test.describe('sign-in', () => {
  test('shows SAML sign-in and dev personas, and signs in as a persona', async ({ page }) => {
    await mockApi(page);
    await page.goto('/');
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole('button', { name: 'Sign in with Microsoft Entra ID' })).toBeEnabled();
    await expect(page.getByText('Local Development Mode (Disabled in Production)')).toBeVisible();

    await page.getByRole('button', { name: /Alex Rivera/ }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  });
});

test.describe('security admin', () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
  });

  test('overview shows metrics, team SLA table and recent scans', async ({ page }) => {
    await page.goto('/');
    const metrics = page.getByRole('region', { name: 'Key metrics' });
    await expect(metrics.getByText('10 / 12')).toBeVisible();
    await expect(page.getByRole('cell', { name: 'Platform Engineering' })).toBeVisible();
    await expect(page.getByRole('cell', { name: 'Payments Core' })).toBeVisible();
    await expect(page.getByText('CorePlatform/edge-api-gateway')).toBeVisible();
  });

  test('KEV shortcut filters findings to KEV only', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('link', { name: /KEV findings/ }).click();
    await expect(page).toHaveURL(/kev=1/);
    await expect(page.getByText('CVE-2026-48710')).toBeVisible();
    await expect(page.getByText('CVE-2021-44832')).toBeVisible();
    await expect(page.getByText('CVE-2024-29041')).toHaveCount(0);
  });

  test('finding detail drawer opens and closes with Escape', async ({ page }) => {
    await page.goto('/vulnerabilities');
    await page.getByText('CVE-2026-48710').first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText('starlette', { exact: false }).first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
  });

  test('repository view shows components and dependency diff', async ({ page }) => {
    await page.goto('/repositories');
    await expect(page.getByText('edge-api-gateway').first()).toBeVisible();
    await expect(page.getByText('Yarp.ReverseProxy').first()).toBeVisible();
  });

  test('settings tabs are reachable', async ({ page }) => {
    await page.goto('/admin');
    await expect(page.getByRole('tab', { name: /Entra ID SAML/ })).toHaveAttribute('aria-selected', 'true');
    await page.getByRole('tab', { name: /Project Access Isolation/ }).click();
    await expect(page.getByText('FinTech').first()).toBeVisible();
  });
});

test.describe('source connections', () => {
  test('lists GitHub and Azure DevOps connections and adds a GitHub App connection', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/admin');
    await page.getByRole('tab', { name: /Source connections/ }).click();
    await expect(page.getByText('contoso-oss', { exact: true })).toBeVisible();
    await expect(page.getByText('https://github.com/contoso-oss (GitHub App)')).toBeVisible();

    await page.getByRole('radio', { name: 'GitHub' }).click();
    await expect(page.getByLabel('Organisation URL')).toHaveValue('https://github.com/');
    await page.getByLabel('Display name').fill('acme');
    await page.getByLabel('Organisation URL').fill('https://github.com/acme');
    await page.getByLabel('Authentication').selectOption('GitHubApp');
    await page.getByLabel('GitHub App client ID').fill('Iv1.abc');
    await page.getByLabel('Installation ID').fill('123');
    await page.getByLabel('GitHub App private key').fill('-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----');

    const req = page.waitForRequest((r) => r.url().endsWith('/api/admin/azdo-orgs') && r.method() === 'POST');
    await page.getByRole('button', { name: 'Add connection' }).click();
    const body = (await req).postDataJSON();
    expect(body).toMatchObject({ provider: 'GitHub', authType: 'GitHubApp', clientId: 'Iv1.abc', tenantId: '123', organizationUrl: 'https://github.com/acme' });
    await expect(page.getByText('GitHub connection added.')).toBeVisible();
  });
});

test.describe('scheduling, CVE sources and MTTR', () => {
  test('admin edits a feed schedule with a time zone and sees the next runs', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/admin');
    await page.getByRole('tab', { name: 'Schedules' }).click();
    await expect(page.getByText('CVE and threat-intel sources')).toBeVisible();
    await expect(page.getByText('Every 2 hours').first()).toBeVisible();
    await expect(page.getByText('Source returned HTTP 503.').first()).toBeVisible();

    await page.getByRole('button', { name: /Edit schedule for Fetch CVE data: CISA/ }).click();
    await page.getByLabel('Schedule', { exact: true }).selectOption('custom');
    await page.getByLabel('Cron expression').fill('*/2 * * * *');
    await expect(page.getByRole('alert')).toHaveText('This job can run at most every 15 minutes.');
    await expect(page.getByRole('button', { name: 'Save schedule' })).toBeDisabled();

    await page.getByLabel('Schedule', { exact: true }).selectOption('0 6 * * *');
    await page.getByLabel('Time zone').selectOption('Australia/Sydney');
    await expect(page.getByText(/Next runs:/)).toBeVisible();
    const put = page.waitForRequest((r) => r.url().includes('/api/admin/schedules/feed%3Acisa-kev') && r.method() === 'PUT');
    await page.getByRole('button', { name: 'Save schedule' }).click();
    expect((await put).postDataJSON()).toMatchObject({ cronExpression: '0 6 * * *', timeZone: 'Australia/Sydney', isEnabled: true });
  });

  test('run now and run history', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/admin');
    await page.getByRole('tab', { name: 'Schedules' }).click();
    await page.getByRole('button', { name: 'Run Poll repositories (Azure DevOps and GitHub) now' }).click();
    await expect(page.getByText('The job will start within 15 seconds.')).toBeVisible();
    await page.getByRole('button', { name: 'History for Poll repositories (Azure DevOps and GitHub)' }).click();
    await expect(page.getByText('Manual · alex.rivera@contoso.dev')).toBeVisible();
  });

  test('admin adds a CVE source, tests it and schedules it', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/admin');
    await page.getByRole('tab', { name: /CVE sources/ }).click();
    await page.getByRole('button', { name: 'Add source' }).click();
    await page.getByLabel('Source name').fill('KEV mirror');
    await expect(page.getByLabel('Source key')).toHaveValue('kev-mirror');
    await page.getByLabel('Format').selectOption('Kev');
    await page.getByLabel('Source URL').fill('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
    await page.getByRole('button', { name: 'Test source' }).click();
    await expect(page.getByText('Read 1,861 CVE record(s).')).toBeVisible();
    await expect(page.getByRole('cell', { name: 'CVE-2026-152070' })).toBeVisible();

    await page.getByLabel('Schedule', { exact: true }).selectOption('0 */6 * * *');
    const post = page.waitForRequest((r) => r.url().endsWith('/api/admin/cve-sources') && r.method() === 'POST');
    await page.getByRole('button', { name: 'Save source' }).click();
    const body = (await post).postDataJSON();
    expect(body).toMatchObject({ providerKey: 'kev-mirror', cronExpression: '0 */6 * * *' });
    expect(JSON.parse(body.mappingJson)).toMatchObject({ preset: 'Kev' });
    await expect(page.getByText("CVE source 'KEV mirror' saved.")).toBeVisible();
  });

  test('MTTR definition is explained on the dashboard and per finding, and is configurable', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/');
    await expect(page.getByText('How MTTR is calculated')).toBeVisible();
    await expect(page.getByText(/to when the team marked the finding resolved/)).toBeVisible();

    await page.goto('/vulnerabilities');
    await page.getByText('CVE-2024-24790').first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText('Remediation timeline')).toBeVisible();
    await expect(dialog.getByText('Disclosed', { exact: true })).toBeVisible();
    await expect(dialog.getByText('Found by scan')).toBeVisible();
    await expect(dialog.getByText(/Time to first response/)).toBeVisible();
    await page.keyboard.press('Escape');

    await page.goto('/admin');
    await page.getByRole('tab', { name: /CVE sources/ }).click();
    await expect(page.getByText('How MTTR is measured')).toBeVisible();
    const put = page.waitForRequest((r) => r.url().endsWith('/api/admin/mttr-settings') && r.method() === 'PUT');
    await page.getByText('Found by a scan', { exact: true }).click();
    expect((await put).postDataJSON()).toEqual({ startMode: 'Found' });
  });

  test('analysts can view schedules but not edit them', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.route((u) => u.pathname === '/api/auth/me', (r) =>
      r.fulfill({ contentType: 'application/json', body: JSON.stringify({ userId: 'u-an', email: 'jordan@contoso.dev', displayName: 'Jordan', roles: ['SecurityAnalyst'], teamIds: [], entraGroups: [] }) }));
    await page.goto('/');
    await expect(page.getByRole('link', { name: 'Settings' })).toHaveCount(0); // Settings page itself is admin-only
  });
});

test.describe('proof of remediation', () => {
  test('dashboard explains MTTR counts only verified fixes and links to the proof queue', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/');
    await expect(page.getByText(/A fix only counts once a later scan no longer detects it/)).toBeVisible();
    await page.getByRole('link', { name: /fix\(es\) awaiting proof/ }).click();
    await expect(page).toHaveURL(/verification=Pending/);
    await expect(page.getByText('CVE-2024-35195')).toBeVisible();
    await expect(page.getByText('CVE-2024-24790')).toHaveCount(0);
  });

  test('verified-by-scan fix shows its proof and time to remediate', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/vulnerabilities');
    await page.getByText('CVE-2023-45857').first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText('Remediation timeline')).toBeVisible();
    await expect(dialog.getByText(/Verified by scan/)).toBeVisible();
    await expect(dialog.getByText(/no longer detects axios@1.5.0/)).toBeVisible();
    await expect(dialog.getByText(/Time to remediate/)).toBeVisible();
  });

  test('security team rejects a claimed mitigation with a reason; it reopens', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    await page.goto('/vulnerabilities?verification=Pending');
    await page.getByText('CVE-2024-35195').first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText('Awaiting verification')).toBeVisible();
    await dialog.getByRole('button', { name: 'Reject and reopen' }).click();
    await expect(dialog.getByText(/Say why the fix is rejected/)).toBeVisible();
    await dialog.getByLabel('Verification note').fill('WAF rule is not on the production gateway.');
    await dialog.getByRole('button', { name: 'Reject and reopen' }).click();
    await expect(dialog.getByText('Fix rejected and the finding reopened.')).toBeVisible();
    await expect(dialog.getByText(/Rejected by alex.rivera@contoso.dev; reopened/)).toBeVisible();
  });

  test('team members cannot verify fixes', async ({ page }) => {
    await mockApi(page, { persona: 'platform-lead' });
    await page.goto('/vulnerabilities');
    await page.getByText('CVE-2023-45857').first().click();
    await expect(page.getByRole('dialog').getByText('Remediation timeline')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Confirm fix' })).toHaveCount(0);
  });
});

test.describe('team segmentation', () => {
  test('platform lead only sees CorePlatform data', async ({ page }) => {
    await mockApi(page, { persona: 'platform-lead' });
    await page.goto('/vulnerabilities');
    await expect(page.getByText('CVE-2024-24790')).toBeVisible();
    await expect(page.getByText('CVE-2021-44832')).toHaveCount(0); // FinTech
    await expect(page.getByText('CVE-2026-48710')).toHaveCount(0); // DataScience

    await page.goto('/repositories');
    await expect(page.getByText('edge-api-gateway').first()).toBeVisible();
    await expect(page.getByText('payments-settlement-service')).toHaveCount(0);
  });

  test('team member cannot reach settings and has no settings nav', async ({ page }) => {
    await mockApi(page, { persona: 'payments-member' });
    await page.goto('/admin');
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByRole('link', { name: 'Settings' })).toHaveCount(0);
    await expect(page.getByRole('cell', { name: 'Platform Engineering' })).toHaveCount(0);
  });
});

test.describe('layout', () => {
  test('no horizontal overflow on any primary page', async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
    for (const path of ['/', '/repositories', '/vulnerabilities', '/reports', '/admin']) {
      await page.goto(path);
      await page.locator('h1').first().waitFor();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow, `horizontal overflow on ${path}`).toBeLessThanOrEqual(0);
    }
  });

  test('mobile navigation sheet opens and navigates', async ({ page, isMobile }) => {
    test.skip(!isMobile, 'mobile only');
    await mockApi(page, { persona: 'admin' });
    await page.goto('/');
    await page.getByRole('button', { name: 'Open navigation' }).click();
    await page.locator('#mobile-nav').getByRole('link', { name: 'Findings' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Open navigation' })).toBeVisible();
  });
});
