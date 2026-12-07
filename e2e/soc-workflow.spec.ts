import { test, expect } from '@playwright/test';

test.describe('CyberOrbit SOC Core E2E Workflows', () => {
  test('loads dashboard, opens demo login modal, navigates triage/incidents/reports, and verifies PDF export endpoint', async ({ page, request }) => {
    const health = await request.get('/healthz');
    expect(health.ok()).toBeTruthy();

    await page.goto('/');
    await expect(page.getByText('CyberOrbit', { exact: true })).toBeVisible();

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
    await expect(page.getByText(/Correlated Incidents/i)).toBeVisible();

    // Navigate to Reports & verify PDF export endpoint
    await page.getByRole('button', { name: /Reports/i }).click();
    await expect(page.getByText(/Security Executive Reports/i)).toBeVisible();

    const pdfResp = await request.post('/api/reports/export-pdf', {
      data: { ai_analysis: 'E2E automated SOC report verification.' },
    });
    expect(pdfResp.status()).toBe(200);
    expect(pdfResp.headers()['content-type']).toContain('application/pdf');
  });
});
