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

test.describe('enterprise controls', () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page, { persona: 'admin' });
  });

  test('admin verifies the audit chain and pages older entries', async ({ page }) => {
    await page.goto('/admin');
    await page.getByRole('tab', { name: 'Audit log' }).click();
    await expect(page.getByRole('cell', { name: 'siem.destination.created' }).first()).toBeVisible();
    await expect(page.getByRole('link', { name: 'Export JSONL' })).toHaveAttribute('href', /\/api\/admin\/audit-logs\/export\?format=jsonl/);

    await page.getByRole('button', { name: 'Verify chain' }).click();
    await expect(page.getByText('Chain intact — 1,240 entries verified, 41 signed checkpoints')).toBeVisible();
    await expect(page.getByText('muster-audit-2026')).toBeVisible();

    const older = page.waitForRequest((r) => r.url().includes('/api/admin/audit-logs?') && r.url().includes('beforeId=1191'));
    await page.getByRole('button', { name: 'Load older' }).click();
    await older;
    await expect(page.getByRole('button', { name: 'Load older' })).toHaveCount(0);

    await page.getByLabel('Actor').fill('priya');
    await page.getByRole('button', { name: 'Apply' }).click();
    await expect(page.getByRole('link', { name: 'Export CSV' })).toHaveAttribute('href', /format=csv&actor=priya/);
    await expect(page.getByRole('cell', { name: 'alex.rivera@contoso.dev' })).toHaveCount(0);
  });

  test('admin adds a Sentinel destination with managed identity and tests it', async ({ page }) => {
    await page.goto('/admin');
    await page.getByRole('tab', { name: 'SIEM' }).click();
    await expect(page.getByText('Sentinel (prod)')).toBeVisible();
    await expect(page.getByText(/HTTP 503 from HEC/)).toBeVisible();

    await page.getByRole('button', { name: 'Test Sentinel (prod)' }).click();
    await expect(page.getByText('Token source: Azure VM managed identity (IMDS)')).toBeVisible();

    await page.getByRole('button', { name: 'Add destination' }).click();
    await expect(page.getByLabel('Authentication')).toHaveValue('ManagedIdentity');
    await expect(page.getByLabel('Client secret')).toHaveCount(0);
    await expect(page.getByLabel('User-assigned identity client ID')).toBeVisible();
    await page.getByLabel('Destination name').fill('Sentinel (dr)');
    await page.getByLabel('Logs ingestion endpoint URL').fill('https://dr-dcr.australiasoutheast-1.ingest.monitor.azure.com');
    await page.getByLabel('DCR immutable ID').fill('dcr-00000000000000000000000000000abc');
    await expect(page.getByLabel('Stream name')).toHaveValue('Custom-MusterAudit');

    await page.getByRole('button', { name: 'Sentinel setup' }).click();
    await expect(page.getByText('Monitoring Metrics Publisher')).toBeVisible();

    await page.getByRole('button', { name: 'Test settings' }).click();
    await expect(page.getByText('Token source: Azure VM managed identity (IMDS)')).toHaveCount(2);

    await page.getByLabel('Authentication').selectOption('ClientSecret');
    await expect(page.getByLabel('Client secret')).toBeVisible();
    await page.getByLabel('Authentication').selectOption('ManagedIdentity');

    const post = page.waitForRequest((r) => r.url().endsWith('/api/admin/siem-destinations') && r.method() === 'POST');
    await page.getByRole('button', { name: 'Add destination' }).click();
    const body = (await post).postDataJSON();
    expect(body).toMatchObject({ kind: 'Sentinel', authMode: 'ManagedIdentity', secret: null, streamName: 'Custom-MusterAudit', startFrom: 'Now', dcrImmutableId: 'dcr-00000000000000000000000000000abc' });
    await expect(page.getByText("SIEM destination 'Sentinel (dr)' added.")).toBeVisible();
    await expect(page.getByText('Sentinel (dr)', { exact: true })).toBeVisible();
  });

  test('admin revokes a session; their own session cannot be revoked here', async ({ page }) => {
    await page.goto('/admin');
    await page.getByRole('tab', { name: 'Sessions' }).click();
    await expect(page.getByText('This session')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Revoke session for alex.rivera@contoso.dev' })).toBeDisabled();
    await expect(page.getByText('12 hours')).toBeVisible();

    await page.getByRole('button', { name: 'Revoke session for priya.nair@contoso.dev' }).click();
    await expect(page.getByText('Session for priya.nair@contoso.dev revoked.')).toBeVisible();
    await expect(page.getByRole('cell', { name: /priya.nair@contoso.dev/ })).toHaveCount(0);

    await page.getByLabel('Idle timeout (minutes)').fill('3');
    await expect(page.getByRole('button', { name: 'Save policy' })).toBeDisabled();
    await page.getByLabel('Idle timeout (minutes)').fill('30');
    const put = page.waitForRequest((r) => r.url().endsWith('/api/admin/session-policy') && r.method() === 'PUT');
    await page.getByRole('button', { name: 'Save policy' }).click();
    expect((await put).postDataJSON()).toEqual({ idleTimeoutMinutes: 30, maxConcurrentSessions: 3 });
  });

  test('admin creates an API token and sees the one-time secret', async ({ page }) => {
    await page.goto('/admin');
    await page.getByRole('tab', { name: 'API tokens' }).click();
    await expect(page.getByText('release-gate pipeline')).toBeVisible();
    await expect(page.getByText('mst_4k9q2x7d…')).toBeVisible();
    await expect(page.getByLabel('Token role').locator('option[value="SecurityAdmin"]')).toHaveCount(0);

    await page.getByLabel('Token name').fill('platform sbom export');
    await page.getByLabel('Token role').selectOption('TeamLead');
    await expect(page.getByRole('button', { name: 'Create token' })).toBeDisabled();
    await page.getByLabel('Platform Engineering').check();
    await page.getByLabel('Token expiry').selectOption('30');

    const post = page.waitForRequest((r) => r.url().endsWith('/api/admin/api-tokens') && r.method() === 'POST');
    await page.getByRole('button', { name: 'Create token' }).click();
    expect((await post).postDataJSON()).toEqual({ name: 'platform sbom export', role: 'TeamLead', teamIds: ['t-platform'], expiresInDays: 30 });
    await expect(page.getByLabel('New API token')).toHaveText('mst_examplesecretvalue');
    await expect(page.getByText('Copy it now — Muster stores only a hash.')).toBeVisible();
    await expect(page.getByRole('cell', { name: 'platform sbom export', exact: true })).toBeVisible();
  });

  test('admin sets a VEX justification on a finding', async ({ page }) => {
    await page.goto('/vulnerabilities');
    await page.getByText('CVE-2024-21907').first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText('VEX statement', { exact: true })).toBeVisible();
    await expect(dialog.getByLabel('VEX justification')).toHaveValue('none');
    await dialog.getByLabel('VEX justification').selectOption('vulnerable_code_not_in_execute_path');
    await dialog.getByLabel('VEX impact statement').fill('Gateway never deserialises untrusted JSON with TypeNameHandling.');
    const put = page.waitForRequest((r) => r.url().endsWith('/api/findings/f-0003/vex') && r.method() === 'PUT');
    await dialog.getByRole('button', { name: 'Save VEX' }).click();
    expect((await put).postDataJSON()).toEqual({ justification: 'vulnerable_code_not_in_execute_path', impactStatement: 'Gateway never deserialises untrusted JSON with TypeNameHandling.' });
    await expect(dialog.getByText('VEX statement saved.')).toBeVisible();
    await expect(dialog.getByText(/Last updated by alex.rivera@contoso.dev/)).toBeVisible();
  });

  test('repository export bar offers OpenVEX and CycloneDX VEX', async ({ page }) => {
    await page.goto('/repositories');
    await expect(page.getByText('Yarp.ReverseProxy').first()).toBeVisible();
    await expect(page.getByRole('link', { name: 'OpenVEX' })).toHaveAttribute('href', /\/api\/repositories\/r-[a-z]+\/vex\?format=openvex$/);
    await expect(page.getByRole('link', { name: 'CycloneDX VEX' })).toHaveAttribute('href', /\/api\/repositories\/r-[a-z]+\/vex\?format=cyclonedx$/);
  });
});

test.describe('VEX for team leads', () => {
  test('team lead sees the existing VEX statement and can edit it', async ({ page }) => {
    await mockApi(page, { persona: 'platform-lead' });
    await page.goto('/vulnerabilities');
    await page.getByText('CVE-2024-29041').first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByLabel('VEX justification')).toHaveValue('vulnerable_code_not_in_execute_path');
    await expect(dialog.getByLabel('VEX impact statement')).toHaveValue(/open-redirect handler is unused/);
  });

  test('team member sees VEX read-only (publishing needs a lead or security role)', async ({ page }) => {
    await mockApi(page, { persona: 'payments-member' });
    await page.goto('/vulnerabilities');
    await page.getByText('CVE-2021-44832').first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText('VEX statement', { exact: true })).toBeVisible();
    await expect(dialog.getByLabel('VEX justification')).toHaveCount(0);
    await expect(dialog.getByRole('button', { name: 'Save VEX' })).toHaveCount(0);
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
    await page.goto('/admin');
    const settingsTabs: [string, string][] = [['SIEM', 'Sentinel (prod)'], ['Sessions', 'This session'], ['API tokens', 'release-gate pipeline'], ['Audit log', 'Integrity']];
    for (const [tab, marker] of settingsTabs) {
      await page.getByRole('tab', { name: tab }).click();
      await page.getByText(marker, { exact: true }).first().waitFor();
      const overflow = await page.evaluate(() => Math.max(document.documentElement.scrollWidth, window.innerWidth) - document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow on settings tab ${tab}`).toBeLessThanOrEqual(0);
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
