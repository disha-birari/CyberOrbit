# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: soc-workflow.spec.ts >> CyberOrbit SOC Core E2E Workflows >> loads dashboard, opens demo login modal, navigates triage/incidents/reports, and verifies PDF export endpoint
- Location: e2e\soc-workflow.spec.ts:4:3

# Error details

```
Error: expect(received).toBe(expected) // Object.is equality

Expected: 200
Received: 401
```

# Page snapshot

```yaml
- generic [ref=e3]:
  - complementary [ref=e4]:
    - generic [ref=e5]:
      - generic [ref=e6]: CyberOrbit
      - generic [ref=e12]: Command Center
      - navigation [ref=e13]:
        - button "Overview" [ref=e14] [cursor=pointer]
        - button "Incidents" [ref=e21] [cursor=pointer]
        - button "Live Traffic" [ref=e25] [cursor=pointer]
        - button "Threat Intel" [ref=e29] [cursor=pointer]
        - button "Alerts Console" [ref=e33] [cursor=pointer]
      - generic [ref=e38]: Security Operations
      - navigation [ref=e39]:
        - button "Rules Engine" [ref=e40] [cursor=pointer]
        - button "Attack Replay" [ref=e43] [cursor=pointer]
        - button "Reports" [active] [ref=e48] [cursor=pointer]
    - button "SC Sarah Chen (SOC Lead) SOC_LEAD · Demo" [ref=e54] [cursor=pointer]:
      - generic [ref=e55]:
        - generic [ref=e56]: SC
        - generic [ref=e57]:
          - generic [ref=e58]: Sarah Chen (SOC Lead)
          - generic [ref=e59]: SOC_LEAD · Demo
  - main [ref=e62]:
    - generic [ref=e63]:
      - generic [ref=e64]:
        - generic [ref=e65]: OPERATIONS / INTELLIGENCE
        - heading "Security Executive Reports" [level=1] [ref=e66]
      - generic [ref=e67]:
        - generic [ref=e68]:
          - textbox "Search IP, node, or rule..." [ref=e72]
          - button "Run Simulation" [ref=e73] [cursor=pointer]
        - generic [ref=e77]: DATABASE OFFLINE
        - button "Open security notifications" [ref=e81] [cursor=pointer]
        - button "SC Sarah SOC_LEAD (DEMO)" [ref=e85] [cursor=pointer]:
          - generic [ref=e86]: SC
          - generic [ref=e87]: Sarah
          - generic [ref=e88]: SOC_LEAD (DEMO)
        - button "Sign In" [ref=e91] [cursor=pointer]
    - generic [ref=e97]: Loading module...
  - generic [ref=e98]: Reports loaded
```

# Test source

```ts
  1  | import { test, expect } from '@playwright/test';
  2  | 
  3  | test.describe('CyberOrbit SOC Core E2E Workflows', () => {
  4  |   test('loads dashboard, opens demo login modal, navigates triage/incidents/reports, and verifies PDF export endpoint', async ({ page, request }) => {
  5  |     const health = await request.get('/healthz');
  6  |     expect(health.ok()).toBeTruthy();
  7  | 
  8  |     await page.goto('/');
  9  |     await expect(page.getByText('CyberOrbit', { exact: true })).toBeVisible();
  10 | 
  11 |     // Open Login Modal via Sign In button if present and use Quick Demo Role Shortcut
  12 |     const signInBtn = page.getByRole('button', { name: /sign in/i });
  13 |     if (await signInBtn.isVisible()) {
  14 |       await signInBtn.click();
  15 |       await expect(page.getByText(/CyberOrbit SOC Authentication/i)).toBeVisible();
  16 |       await page.getByRole('button', { name: 'SOC_LEAD', exact: true }).click();
  17 |     }
  18 | 
  19 |     // Navigate to Alerts Console
  20 |     await page.getByRole('button', { name: /Alerts Console/i }).click();
  21 |     await expect(page.getByText(/Alerts Management Console/i)).toBeVisible();
  22 | 
  23 |     // Navigate to Incidents Center
  24 |     await page.getByRole('button', { name: /Incidents/i }).click();
  25 |     await expect(page.getByText(/Correlated Incidents/i)).toBeVisible();
  26 | 
  27 |     // Navigate to Reports & verify PDF export endpoint
  28 |     await page.getByRole('button', { name: /Reports/i }).click();
  29 |     await expect(page.getByText(/Security Executive Reports/i)).toBeVisible();
  30 | 
  31 |     const pdfResp = await request.post('/api/reports/export-pdf', {
  32 |       data: { ai_analysis: 'E2E automated SOC report verification.' },
  33 |     });
> 34 |     expect(pdfResp.status()).toBe(200);
     |                              ^ Error: expect(received).toBe(expected) // Object.is equality
  35 |     expect(pdfResp.headers()['content-type']).toContain('application/pdf');
  36 |   });
  37 | });
  38 | 
```