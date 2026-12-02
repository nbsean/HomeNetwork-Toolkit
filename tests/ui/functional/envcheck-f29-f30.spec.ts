// QA regression for UI-F29 / UI-F30 (PR #22 E6). Hard expects: both tests fail on the
// pre-fix hn.css / hn-app.js (1a94770, bf2b931) and pass after the fix.
// Reproduces the bootstrap light host in the stub: li{color:#808080} (= --text-color-medium)
// and --error-color-high:#f62b12 (bootstrap cascade.css), measured on the real OpenWrt 23.05.5 host.
import { test, expect, loginQwrt, openTab, contrasts, markText, rootVarColor } from '../fixtures';

const CARD = '.hn-page[data-page="overview"] .cbi-section:has(h3:text-is("运行环境"))';
const ENV = { schema_version: 1, state: 'bad', cache_state: 'present', stale: false, source: 'doctor_env', probe_state: 'done',
  checked_at: '2026-01-01T00:00:00Z', mem_available_kib: 131072, core: { version: 'v1.19.34', flavor: 'meta' },
  capabilities: { smart: 'supported', anytls_out: 'supported', anytls_in: 'supported', trojan_in: 'supported', hysteria2: 'supported', direct_nameserver: 'supported' },
  firewall: 'fw4', counts: { fatal: 2, warn: 1, info: 1 },
  checks: [ { code: 'core_missing', level: 'fatal' }, { code: 'dep_unzip_missing', level: 'info' }, { code: 'mem_low', level: 'warn' }, { code: 'uci_missing', level: 'fatal' } ] };

for (const bootstrapLike of [false, true]) {
  test(`UI-F29/F30 fatal rows localized + bad tone, contrast >= 4.5 (bootstrap-like host: ${bootstrapLike})`, async ({ page, stub }) => {
    await stub.reset({ env: ENV });
    await loginQwrt(page, 'light');
    if (bootstrapLike) await page.addStyleTag({ content: ':root{--text-color-medium:#808080;--error-color-high:#f62b12} li{color:var(--text-color-medium)}' });
    await openTab(page, '概览');
    const c = page.locator(CARD);
    await c.locator('details.hn-fold > summary').click();
    const fatal = c.locator('li[data-status="fatal"]');
    await expect(fatal).toHaveCount(2);
    for (const t of await fatal.allInnerTexts()) expect(t, 'UI-F29 level prefix localized').not.toMatch(/^fatal：/);
    expect(await fatal.first().evaluate((n) => getComputedStyle(n).color), 'UI-F29 fatal row uses --hn-bad').toBe(await rootVarColor(page, '--hn-bad'));
    await markText(page, CARD);
    for (const r of await contrasts(page.locator('[data-qa-c]')))
      expect(r.ratio, `UI-F29/F30 "${r.text}" fg ${r.fg} bg ${r.bg}`).toBeGreaterThanOrEqual(4.5);
  });
}
