import { test, expect, VIEWPORTS, THEMES, TABS, loginQwrt, openTab, noHorizontalOverflow, shot } from '../fixtures';

// Matrix: 3 viewports x light / dark. Every page of the console must fit the
// viewport width (no horizontal scrolling), with zero console errors and zero
// uncaught exceptions (checked by the shared guard fixture).
for (const vp of VIEWPORTS) {
  for (const theme of THEMES) {
    test(`no horizontal overflow ${vp.w}x${vp.h} ${theme}`, async ({ page, stub }) => {
      await stub.reset();
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await loginQwrt(page, theme);
      if (theme === 'dark') {
        expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(true);
        await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
      }
      await noHorizontalOverflow(page, `${vp.w} ${theme} overview`);
      await shot(page, `home-${vp.w}x${vp.h}-${theme}`);
      for (const t of TABS) {
        await openTab(page, t);
        await noHorizontalOverflow(page, `${vp.w} ${theme} ${t}`);
      }
    });
  }
}
