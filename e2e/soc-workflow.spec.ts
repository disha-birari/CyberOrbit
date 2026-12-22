import { test, expect } from '@playwright/test';

test.describe('CyberOrbit SOC Core E2E Workflows', () => {
  test('loads dashboard, opens demo login modal, navigates triage/incidents/reports, and verifies PDF export endpoint', async ({ page, request }) => {
    const health = await request.get('/healthz');
    expect(health.ok()).toBeTruthy();

    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(page.getByText('CyberOrbit', { exact: true })).toBeVisible({ timeout: 15_000 });

    // Open Login Modal via Sign In button if present and use Quick Demo Role Shortcut
    const signInBtn = page.getByRole('button', { name: /sign in/i });
    if (await signInBtn.isVisible()) {
      await signInBtn.click();
      await expect(page.getByText(/CyberOrbit SOC Authentication/i)).toBeVisible();
      await page.getByRole('button', { name: 'SOC_LEAD', exact: true }).click();
    }

    // Navigate to Alerts Console
    await page.getByRole('button', { name: /Alerts Console/i }).click();
    await expect(page.getByText(/Alerts Management Console/i)).toBeVisible();

    // Navigate to Incidents Center
    await page.getByRole('button', { name: /Incidents/i }).click();
    await expect(page.getByRole('heading', { name: 'Correlated Incidents Center' })).toBeVisible();
    await expect(page.getByText(/Configurable SOAR Playbooks/i)).toBeVisible();

    // Navigate to Sensors & Heartbeat Monitor
    await page.getByRole('button', { name: /Sensors/i }).click();
    await expect(page.getByText(/Connect Sensor Wizard/i)).toBeVisible();

    // Navigate to ML Model Ops & Explainability
    await page.getByRole('button', { name: /ML Ops/i }).click();
    await expect(page.getByText(/ML Model Ops & Explainability/i)).toBeVisible();

    // Navigate to Attack Replay & verify Forensics Replay (or Topology Graph + ATT&CK Matrix when data is present)
    await page.getByRole('button', { name: /Attack Replay/i }).click();
    const topologyHeading = page.getByText(/Interactive Attack Topology & Asset Graph/i);
    const emptyOrOfflineHeading = page.getByText(/Incident Forensics & Attack Sequence Replay|Forensics Telemetry Unavailable|No Security Incidents or Alerts Available for Replay/i).first();
    await expect(topologyHeading.or(emptyOrOfflineHeading).first()).toBeVisible({ timeout: 10_000 });
    if (await topologyHeading.isVisible()) {
      await expect(page.getByText(/MITRE ATT&CK Coverage Matrix/i)).toBeVisible();
    }

    // Navigate to Reports & verify PDF export endpoint
    await page.getByRole('button', { name: /Reports/i }).click();
    await expect(page.getByText(/Security Executive Reports/i)).toBeVisible();

    const headers: Record<string, string> = {};
    if (process.env.E2E_AUTH_TOKEN) {
      headers.Authorization = `Bearer ${process.env.E2E_AUTH_TOKEN}`;
    }
    const pdfResp = await request.post('/api/reports/export-pdf', {
      headers,
      data: { ai_analysis: 'E2E automated SOC report verification.' },
    });
    if (process.env.E2E_AUTH_TOKEN) {
      expect(pdfResp.status()).toBe(200);
      expect(pdfResp.headers()['content-type']).toContain('application/pdf');
    } else {
      // Either 200 (when ALLOW_UNAUTH_LOCAL_DEV=true) or 401 (RBAC auth enforced)
      expect([200, 401]).toContain(pdfResp.status());
      if (pdfResp.status() === 200) {
        expect(pdfResp.headers()['content-type']).toContain('application/pdf');
      }
    }
  });

  test('verifies role-based home layout and entity timeline drawer navigation', async ({ page }) => {
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(page.getByText('CyberOrbit', { exact: true })).toBeVisible({ timeout: 15_000 });

    // Switch to ANALYST role via login modal if Sign In button is present
    const signInBtn = page.getByRole('button', { name: /sign in/i });
    if (await signInBtn.isVisible()) {
      await signInBtn.click();
      await expect(page.getByText(/CyberOrbit SOC Authentication/i)).toBeVisible();
      await page.getByRole('button', { name: 'ANALYST', exact: true }).click();
    }

    // Analyst lands queue-first on role-home-analyst
    await expect(page.getByTestId('role-home-analyst')).toBeVisible({ timeout: 10_000 });

    // Navigate to Alerts Console and click an entity IP if any alert rows exist
    await page.getByRole('button', { name: /Alerts Console/i }).click();
    await expect(page.getByText(/Alerts Management Console/i)).toBeVisible();

    const firstIpButton = page.locator('table tbody tr td button').first();
    if (await firstIpButton.isVisible()) {
      await firstIpButton.click();
      await expect(page.getByTestId('entity-timeline')).toBeVisible({ timeout: 10_000 });
      await page.getByRole('button', { name: /Close entity dossier/i }).click();
    }

    // XSS hygiene check: inject HTML/script payload in search bar and confirm it never executes
    const searchInput = page.getByPlaceholder(/search/i).first();
    if (await searchInput.isVisible()) {
      await searchInput.fill('<img src=x onerror="window.__xssTriggered=true">');
      const xssTriggered = await page.evaluate(() => Boolean((window as any).__xssTriggered));
      expect(xssTriggered).toBe(false);
    }
  });
});
