import { test, expect } from '@playwright/test';

test.describe('Accessibility & Phone-Width Layout Checks', () => {
  test('desktop view has landmark, lang attribute, labeled buttons/images, and data-source badge', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(page.getByText('CyberOrbit', { exact: true })).toBeVisible({ timeout: 15_000 });

    const lang = await page.locator('html').getAttribute('lang');
    expect(lang).toBeTruthy();

    await expect(page.locator('main#main-content')).toBeVisible();
    await expect(page.getByTestId('data-source-badge')).toBeVisible();

    const a11yIssues = await page.evaluate(() => {
      const issues: string[] = [];
      for (const img of Array.from(document.querySelectorAll('img'))) {
        if (!img.hasAttribute('alt')) {
          issues.push(`<img> missing alt: ${img.getAttribute('src') || '(no src)'}`);
        }
      }
      for (const btn of Array.from(document.querySelectorAll('button'))) {
        const style = window.getComputedStyle(btn);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        const label =
          btn.getAttribute('aria-label')?.trim() ||
          btn.getAttribute('title')?.trim() ||
          btn.textContent?.trim() ||
          '';
        if (!label) {
          issues.push(`Unlabeled <button>: ${btn.outerHTML.slice(0, 80)}`);
        }
      }
      for (const input of Array.from(document.querySelectorAll('input:not([type="hidden"])'))) {
        const style = window.getComputedStyle(input);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        const id = input.getAttribute('id');
        const hasLabelEl = id ? Boolean(document.querySelector(`label[for="${CSS.escape(id)}"]`)) : false;
        const label =
          input.getAttribute('aria-label')?.trim() ||
          input.getAttribute('aria-labelledby')?.trim() ||
          (hasLabelEl ? 'label' : '');
        if (!label) {
          issues.push(`Unlabeled <input>: ${input.outerHTML.slice(0, 80)}`);
        }
      }
      return issues;
    });

    expect(a11yIssues, `Accessibility issues found:\n${a11yIssues.join('\n')}`).toEqual([]);
  });

  test('phone width (390x844) renders without horizontal overflow', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(page.getByText('CyberOrbit', { exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('data-source-badge')).toBeVisible();

    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(
      overflow.scrollWidth,
      `Horizontal overflow on 390x844: scrollWidth=${overflow.scrollWidth} > clientWidth=${overflow.clientWidth}`
    ).toBeLessThanOrEqual(overflow.clientWidth + 2);
  });
});
