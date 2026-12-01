import { test, expect, VIEWPORTS, loginQwrt, openTab, shot, contrasts } from '../fixtures';
import type { Page } from '@playwright/test';

// PR-UI-4 round 4 (P1-2): Argon-like light theme rules (white .cbi-section,
// tables and alerts, dark headings) injected into the host page. With the
// system scheme and data-theme disagreeing, the dark .hn-root must not leave
// light text on those white surfaces. Light + light is checked with the same
// rules: there the floor is the measured minimum at 30f5e8c (the head before
// the P1-2 fix), i.e. no regression; mismatch modes need >= 4.5 everywhere.

const ARGON_LIGHT = [
  '.cbi-section{background:#fff;color:#333}',
  'table,tr,td,th{background:#fff}',
  'h3{color:#333}',
  'code{background:#eee}',
  '.alert-message{background:#fff;color:#333}',
  '.notice{background:#e0f7fa !important}'
].join('\n');

/** Light + light minima per element at 30f5e8c with ARGON_LIGHT (same spec run on a 30f5e8c worktree). */
const LIGHT_BASELINE: Record<string, number> = {
  'config table td': 10.89, 'audit tables th/td': 4.53, 'section h3': 12.63, 'hn-hint': 4.69, summary: 4.69,
  code: 3.91, 'hn-tech pre': 4.69, 'VPS table th/td': 4.53, 'notice / alert-message': 10.89, 'snapshot section text': 4.69
};

const MODES = [
  { id: 'sysdark-light', login: 'light' as const, system: 'dark' as const, attr: 'light' },
  { id: 'syslight-dark', login: 'dark' as const, system: 'light' as const, attr: 'dark' },
  { id: 'light-light', login: 'light' as const, system: 'light' as const, attr: 'light' }
];

/** Rendered elements carrying their own text (a non-blank direct text node) in or under the selector;
 * buttons and form controls are theme-owned and excluded. Marks them with data-qa-c and returns the count. */
async function markText(page: Page, sel: string) {
  await page.evaluate(() => document.querySelectorAll('[data-qa-c]').forEach((n) => n.removeAttribute('data-qa-c')));
  // Resolved by Playwright (supports :has / :text-is), then walked in the page.
  return page.locator(sel).evaluateAll((roots) => {
    const out = new Set<Element>();
    for (const root of roots)
      for (const n of [root, ...Array.from(root.querySelectorAll('*'))]) {
        if (n.closest('button, select, option, input, textarea, .hn-tabs')) continue;
        if (!n.getClientRects().length) continue;
        if (Array.from(n.childNodes).some((c) => c.nodeType === 3 && (c.textContent || '').trim())) out.add(n);
      }
    out.forEach((n) => n.setAttribute('data-qa-c', ''));
    return out.size;
  });
}

/** Every text element of every target is measured; all violations are listed in one hard expect. */
async function check(page: Page, targets: [string, string][], tag: string, mins: Record<string, number>, floor: (name: string) => number, bad: string[]) {
  for (const [name, sel] of targets) {
    const n = await markText(page, sel);
    expect(n, `${tag} ${name}: no text found`).toBeGreaterThan(0);
    const r = await contrasts(page.locator('[data-qa-c]'));
    expect(r).toHaveLength(n);
    const need = floor(name);
    for (const x of r) if (!(x.ratio >= need)) bad.push(`${tag} ${name} "${x.text}" ${x.ratio} < ${need} (fg ${x.fg} on bg ${x.bg})`);
    const low = r.reduce((a, b) => (b.ratio < a.ratio ? b : a));
    mins[name] = Math.min(mins[name] ?? 99, low.ratio);
    test.info().annotations.push({ type: 'contrast-min', description: `${tag} ${name}: ${low.ratio} "${low.text}" (${low.fg} on ${low.bg})` });
  }
}

const OVERVIEW: [string, string][] = [
  ['config table td', '.hn-page[data-page="overview"] .cbi-section:has(> h3:text-is("配置与运行")) td'],
  ['audit tables th/td', '.hn-page[data-page="overview"] .cbi-section:has(> h3:is(:text-is("安全审计"), :text-is("策略审计（v4）"))) :is(th, td)'],
  ['section h3', '.hn-page[data-page="overview"] h3'],
  ['hn-hint', '.hn-page[data-page="overview"] .hn-hint'],
  ['summary', '.hn-page[data-page="overview"] summary'],
  ['code', '.hn-page[data-page="overview"] code'],
  ['notice / alert-message', '.hn-page[data-page="overview"] .alert-message']
];
const MAINT: [string, string][] = [
  ['section h3', '.hn-page[data-page="maint"] h3'],
  ['hn-hint', '.hn-page[data-page="maint"] .hn-hint'],
  ['summary', '.hn-page[data-page="maint"] summary, .hn-taskbar summary'],
  ['code', '.hn-page[data-page="maint"] code, .hn-taskbar code'],
  ['hn-tech pre', '.hn-taskbar .hn-tech pre'],
  ['VPS table th/td', '.hn-page[data-page="maint"] table.hn-vps :is(th, td)'],
  ['notice / alert-message', '.hn-page[data-page="maint"] .alert-message'],
  ['snapshot section text', '.hn-page[data-page="maint"] .cbi-section:has(> h3:text-is("快照与回滚"))']
];

for (const mm of MODES) {
  for (const vp of VIEWPORTS) {
    test(`C1-argon ${mm.id} ${vp.w}x${vp.h}: text on Argon-like white surfaces keeps contrast >= 4.5`, async ({ page, stub }) => {
      const size = `${vp.w}x${vp.h}`, mins: Record<string, number> = {};
      const floor = (name: string) => (mm.id === 'light-light' ? LIGHT_BASELINE[name] : 4.5), bad: string[] = [];
      await stub.reset();
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await loginQwrt(page, mm.login);
      await page.emulateMedia({ colorScheme: mm.system });
      await page.addStyleTag({ content: ARGON_LIGHT });
      await page.evaluate((t) => { document.documentElement.setAttribute('data-theme', t); document.body.classList.remove('dark'); }, mm.attr);
      expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(mm.system === 'dark');
      await expect(page.locator('html')).toHaveAttribute('data-theme', mm.attr);
      // The injected rules are live: a fresh .cbi-section outside .hn-root is white.
      expect(await page.evaluate(() => { const d = document.createElement('div'); d.className = 'cbi-section'; document.body.appendChild(d);
        const c = getComputedStyle(d).backgroundColor; d.remove(); return c; })).toBe('rgb(255, 255, 255)');
      // Overview, with a notice: audit_v4 refused -> 「无法读取策略审计」 notice (alert-message notice).
      await stub.set({ bizFail: { audit_v4: 'E_INTERNAL' } });
      await openTab(page, '概览');
      await expect(page.locator('.hn-page[data-page="overview"] .alert-message.notice')).toHaveCount(1);
      await page.locator('.hn-page[data-page="overview"] details.hn-fold').evaluateAll((ds) => ds.forEach((d) => ((d as HTMLDetailsElement).open = true)));
      await stub.set({ bizFail: {} });
      await check(page, OVERVIEW.filter(([n]) => n !== 'audit tables th/td' && n !== 'summary'), `${mm.id} ${size} overview(notice)`, mins, floor, bad);
      await openTab(page, '概览');
      await page.locator('.hn-page[data-page="overview"] details.hn-fold').evaluateAll((ds) => ds.forEach((d) => ((d as HTMLDetailsElement).open = true)));
      await check(page, OVERVIEW.filter(([n]) => n !== 'notice / alert-message'), `${mm.id} ${size} overview`, mins, floor, bad);
      if (mm.id !== 'light-light') await shot(page, `theme-mismatch-argonlike-${mm.id}-overview-${size}`);
      // Maintenance: a finished probe with its technical log opened, Nezha warnings alert, VPS table.
      await openTab(page, '维护与同步');
      await page.locator('.hn-page[data-page="maint"]').getByRole('button', { name: '连通性探测' }).click();
      await expect(page.locator('.hn-taskbar')).toHaveAttribute('data-phase', 'final', { timeout: 20_000 });
      await page.locator('.hn-taskbar details.hn-tech summary').click();
      await expect(page.locator('.hn-taskbar .hn-tech pre')).toBeVisible();
      await check(page, MAINT, `${mm.id} ${size} maint`, mins, floor, bad);
      if (mm.id !== 'light-light') await shot(page, `theme-mismatch-argonlike-${mm.id}-maint-${size}`);
      test.info().annotations.push({ type: 'contrast-summary', description: `${mm.id} ${size} ${JSON.stringify(mins)}` });
      expect(bad, `${mm.id} ${size}: text below the contrast floor`).toEqual([]);
    });
  }
}
