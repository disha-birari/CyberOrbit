# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: soc-workflow.spec.ts >> CyberOrbit SOC Core E2E Workflows >> loads dashboard, opens demo login modal, navigates triage/incidents/reports, and verifies PDF export endpoint
- Location: e2e\soc-workflow.spec.ts:4:3

# Error details

```
Error: locator.click: Error: strict mode violation: getByRole('button', { name: 'SOC_LEAD' }) resolved to 3 elements:
    1) <button id="operatorProfileBtn" class="w-full flex items-center justify-between p-1.5 rounded-xl hover:bg-white/5 transition-colors cursor-pointer text-left border border-transparent hover:border-white/10">…</button> aka getByRole('button', { name: 'SC Sarah Chen (SOC Lead)' })
    2) <button id="profileBtn" class="bg-white px-3.5 py-1.5 rounded-full text-xs font-bold text-[#253835] shadow-xs flex items-center gap-2 border border-[#d4deda]/60 cursor-pointer hover:bg-[#e3e9e6]/50 transition-colors">…</button> aka getByRole('button', { name: 'SC Sarah SOC_LEAD (DEMO)' })
    3) <button type="button" class="px-3 py-2 rounded-xl text-xs font-bold border cursor-pointer transition-all flex items-center justify-between bg-[#334d4a] text-white border-[#334d4a] hover:bg-[#253835]">…</button> aka getByRole('button', { name: 'SOC_LEAD', exact: true })

Call log:
  - waiting for getByRole('button', { name: 'SOC_LEAD' })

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
        - button "Reports" [ref=e48] [cursor=pointer]
    - button "SC Sarah Chen (SOC Lead) SOC_LEAD · Demo" [ref=e54] [cursor=pointer]:
      - generic [ref=e55]:
        - generic [ref=e56]: SC
        - generic [ref=e57]:
          - generic [ref=e58]: Sarah Chen (SOC Lead)
          - generic [ref=e59]: SOC_LEAD · Demo
  - main [ref=e62]:
    - generic [ref=e63]:
      - generic [ref=e64]:
        - generic [ref=e65]: SOC COMMAND / PRODUCTION
        - heading "Security Dashboard" [level=1] [ref=e66]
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
        - button "Sign In" [active] [ref=e91] [cursor=pointer]
    - generic [ref=e98]:
      - generic [ref=e107]:
        - generic [ref=e108]: "SOC Telemetry Offline:"
        - text: Supabase client is not configured.
      - button "Retry Sync" [ref=e109] [cursor=pointer]
    - generic [ref=e116]:
      - region "Service connectivity and telemetry freshness" [ref=e117]:
        - generic [ref=e118]:
          - generic [ref=e119]: Database
          - generic [ref=e125]: OFFLINE
        - generic [ref=e126]:
          - generic [ref=e127]: Realtime
          - generic [ref=e135]: OFFLINE
        - generic [ref=e136]:
          - generic [ref=e137]: Collector
          - generic [ref=e142]: NO_TELEMETRY
        - generic [ref=e143]:
          - generic [ref=e144]: Freshness
          - generic "No persisted events" [ref=e149]: NONE · No events
      - region "Key SOC telemetry metrics" [ref=e150]:
        - generic [ref=e151]:
          - generic [ref=e152]: Events / Sec (60s)
          - generic [ref=e160]: —eps
          - generic [ref=e161]: 0 events in 15m window
        - generic [ref=e162]:
          - generic [ref=e163]: Open Alerts (60m)
          - generic [ref=e167]: —
          - generic [ref=e168]:
            - text: 0 in last 60m ·
            - generic [ref=e169]: 0 CRIT
            - text: ·
            - generic [ref=e170]: 0 HIGH
            - text: · 0 mitigated
        - generic [ref=e171]:
          - generic [ref=e172]: Throughput & Flows
          - generic [ref=e176]: —Gbps
          - generic [ref=e177]: No flow samples · Single interval (baseline pending)
        - generic [ref=e178]:
          - generic [ref=e179]: Latest Event Timestamp
          - generic "No events recorded" [ref=e184]: —
          - generic [ref=e185]: "No events · Collector: NO_TELEMETRY"
      - generic [ref=e186]:
        - generic [ref=e188]:
          - generic [ref=e189]:
            - generic [ref=e190]:
              - heading "Traffic Analytics (UTC)" [level=2] [ref=e191]
              - paragraph [ref=e192]: Last 1 Hour (1m buckets) · Bit rate = (bytes_in + bytes_out) × 8 / (bucket_s × 10⁶)
            - generic [ref=e193]:
              - group "Traffic time window" [ref=e194]:
                - button "5m" [ref=e195] [cursor=pointer]
                - button "1h" [ref=e196] [cursor=pointer]
                - button "24h" [ref=e197] [cursor=pointer]
              - group "Traffic chart metric" [ref=e198]:
                - button "Mbps" [ref=e199] [cursor=pointer]
                - button "Packets" [ref=e200] [cursor=pointer]
                - button "Flows vs EVE" [ref=e201] [cursor=pointer]
                - button "Alerts" [ref=e202] [cursor=pointer]
              - button "PAUSED" [ref=e203] [cursor=pointer]
          - generic [ref=e210]:
            - generic [ref=e211]:
              - generic [ref=e212]: Packets
              - generic [ref=e213]: 0 pkts
            - generic [ref=e214]:
              - generic [ref=e215]: Flow Records
              - generic [ref=e216]: 0 flows
            - generic [ref=e217]:
              - generic [ref=e218]: EVE Events
              - generic [ref=e219]: 0 events
            - generic [ref=e220]:
              - generic [ref=e221]: Bucket Coverage
              - generic [ref=e222]: 0/60 active
          - generic [ref=e224]:
            - paragraph [ref=e232]: Traffic Metrics Offline
            - paragraph [ref=e233]: Supabase client is not configured.
          - generic [ref=e234]: "Source: none · Anchor: Live UTC"
        - generic [ref=e237]:
          - paragraph [ref=e245]: Threat Feed Offline
          - paragraph [ref=e246]: Supabase client is not configured.
      - generic [ref=e247]:
        - generic [ref=e248]:
          - generic [ref=e249]:
            - heading "Live Network Event Preview" [level=2] [ref=e250]
            - paragraph [ref=e254]: Newest persisted records from public.network_events (bounded preview)
          - button "Inspect Full Stream" [ref=e256] [cursor=pointer]
        - generic [ref=e260]:
          - paragraph [ref=e268]: Network Events Offline
          - paragraph [ref=e269]: Supabase client is not configured.
      - generic [ref=e270]:
        - generic [ref=e272]:
          - generic [ref=e273]:
            - generic [ref=e274]:
              - generic [ref=e275]: Priority Triage Stream
              - generic [ref=e276]: Recent detected alerts from public.alerts
            - generic [ref=e277]: SHOWING (0)
          - generic [ref=e279]:
            - paragraph [ref=e287]: Alerts Stream Offline
            - paragraph [ref=e288]: Supabase client is not configured.
        - generic [ref=e290]:
          - generic [ref=e291]:
            - generic [ref=e292]:
              - generic [ref=e293]:
                - generic [ref=e294]: Orbit AI Copilot
                - generic [ref=e299]: Security Assistant & Telemetry Correlator
              - generic [ref=e300]: ONLINE
            - generic [ref=e304]:
              - generic [ref=e305]: ORBIT AI
              - text: CyberOrbit SOC Assistant active. Realtime database telemetry monitoring engaged.
          - generic [ref=e306]:
            - generic [ref=e307]:
              - button "What is the priority item?" [ref=e308] [cursor=pointer]
              - button "Analyze gateway-01 SYN anomaly" [ref=e309] [cursor=pointer]
              - button "Generate WAF rule for HTTP Flood" [ref=e310] [cursor=pointer]
            - generic [ref=e311]:
              - textbox "Ask Orbit a question..." [ref=e312]
              - button [disabled] [ref=e313] [cursor=pointer]
  - generic [ref=e318]:
    - generic [ref=e319]:
      - generic [ref=e325]:
        - heading "CyberOrbit SOC Authentication" [level=2] [ref=e326]
        - paragraph [ref=e327]: Role-Based Access Control (RBAC) & RLS Security
      - button [ref=e328] [cursor=pointer]
    - generic [ref=e332]:
      - generic [ref=e333]: Quick Demo Role Shortcuts
      - generic [ref=e337]:
        - button "ADMIN" [ref=e338] [cursor=pointer]
        - button "SOC_LEAD" [ref=e342] [cursor=pointer]
        - button "ANALYST" [ref=e346] [cursor=pointer]
        - button "VIEWER (Read-Only)" [ref=e350] [cursor=pointer]
    - generic [ref=e354]:
      - button "Log In" [ref=e355] [cursor=pointer]
      - button "Create Account" [ref=e356] [cursor=pointer]
    - generic [ref=e357]:
      - generic [ref=e358]:
        - generic [ref=e359]: Work Email Address
        - textbox "analyst@cyberorbit.sec" [ref=e364]
      - generic [ref=e365]:
        - generic [ref=e366]: Password
        - textbox "••••••••••••" [ref=e371]
      - button "Authenticate & Sign In" [ref=e372] [cursor=pointer]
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
> 16 |       await page.getByRole('button', { name: 'SOC_LEAD' }).click();
     |                                                            ^ Error: locator.click: Error: strict mode violation: getByRole('button', { name: 'SOC_LEAD' }) resolved to 3 elements:
  17 |     }
  18 | 
  19 |     // Navigate to Alerts Console
  20 |     await page.getByRole('button', { name: /Alerts Console/i }).click();
  21 |     await expect(page.getByText(/Security Alerts/i)).toBeVisible();
  22 | 
  23 |     // Navigate to Incidents Center
  24 |     await page.getByRole('button', { name: /Incidents/i }).click();
  25 |     await expect(page.getByText(/Correlated Incidents/i)).toBeVisible();
  26 | 
  27 |     // Navigate to Reports & verify PDF export endpoint
  28 |     await page.getByRole('button', { name: /Reports/i }).click();
  29 |     await expect(page.getByText(/Executive Security Reports Suite/i)).toBeVisible();
  30 | 
  31 |     const pdfResp = await request.post('/api/reports/export-pdf', {
  32 |       data: { ai_analysis: 'E2E automated SOC report verification.' },
  33 |     });
  34 |     expect(pdfResp.status()).toBe(200);
  35 |     expect(pdfResp.headers()['content-type']).toContain('application/pdf');
  36 |   });
  37 | });
  38 | 
```