import { test, expect, HOSTS, loginQwrt, openTab, noHorizontalOverflow, contrasts, markText, setHostBg, expectHostSync, callsOf, TABS, rootVarColor } from '../fixtures';
import type { Page } from '@playwright/test';

// PR-ENV-CHECK E6, independent QA extension of envcheck.spec.ts: the stub
// status call carries whole env objects (frozen schema_version 1) for every
// state incl. corrupt, a neutral skipped_low_mem probe, all 33 closed-set
// codes (fatal 6 / warn 16 / info 11), dns_ipv6_uci_mismatch and an unknown
// code. Labels, tones, counts, fold and contrast are asserted on light and
// dark hosts; 390 px: every label wraps inside the card. Synthetic data only.

const card = (page: Page) => page.locator('.hn-page[data-page="overview"] .cbi-section', { has: page.locator('h3', { hasText: '运行环境' }) });
const CARD_SEL = '.hn-page[data-page="overview"] .cbi-section:has(h3:text-is("运行环境"))';

// Closed code set and the LuCI labels (hn-app.js ENV_TEXT), by level.
const CODES: Record<string, [string, string][]> = {
  fatal: [
    ['core_exec_failed', '内核无法运行'], ['core_missing', '未找到内核'], ['openclash_config_missing', '缺少 OpenClash UCI 配置'],
    ['openclash_init_missing', '缺少 OpenClash 启动脚本'], ['openclash_not_installed', '未安装 OpenClash'], ['uci_missing', '缺少 uci']
  ],
  warn: [
    ['bash_missing', '缺少 bash'], ['ca_bundle_missing', '缺少 CA 证书'], ['core_version_old', '内核低于 v1.19.2'],
    ['core_version_unreadable', '无法读取内核版本'], ['curl_missing', '缺少 curl'], ['dns_ipv6_uci_mismatch', 'DNS IPv6 与 UCI 不一致'],
    ['firewall_none', '未识别防火墙'], ['intent_protocol_unsupported', '配置用到内核不支持的协议'], ['mem_low', '可用内存低于 24 MiB'],
    ['overlay_space_low', 'overlay 空间不足'], ['ruby_missing', '缺少 ruby'], ['ruby_yaml_missing', '缺少 ruby-yaml'],
    ['smart_enabled_unsupported', '已开 Smart 但内核不支持'], ['tmp_space_low', '/tmp 空间不足'], ['tproxy_module_missing', '缺少 TPROXY 模块'],
    ['ubus_missing', '缺少 ubus']
  ],
  info: [
    ['core_version_alpha', 'Alpha 内核，无版本号'], ['dep_dnsmasq_full_missing', '缺少 dnsmasq-full'], ['dep_ip_full_missing', '缺少 ip-full'],
    ['dep_jsonfilter_missing', '缺少 jsonfilter'], ['dep_kmod_tun_missing', '缺少 kmod-tun'], ['dep_unzip_missing', '缺少 unzip'],
    ['ip_missing', '缺少 ip'], ['netstat_ss_missing', '缺少 netstat / ss'], ['nslookup_missing', '缺少 nslookup'],
    ['openclash_version_untested', 'OpenClash 低于 0.48.002'], ['pkg_db_unreadable', '无法读取软件包库']
  ]
};
const LABEL: Record<string, string> = Object.fromEntries(Object.values(CODES).flat());
const UNKNOWN = 'qa_future_code_x';
const AT = '2026-01-01T00:00:00Z';
const CAPS_SUP = { smart: 'supported', anytls_out: 'supported', anytls_in: 'supported', trojan_in: 'supported', hysteria2: 'supported', direct_nameserver: 'supported' };
const CAPS_UNK = { smart: 'unknown', anytls_out: 'unknown', anytls_in: 'unknown', trojan_in: 'unknown', hysteria2: 'unknown', direct_nameserver: 'unknown' };

type Check = { code: string; level: string };
function present(state: string, checks: Check[], over: Record<string, unknown> = {}) {
  const sorted = [...checks].sort((a, b) => (a.code < b.code ? -1 : a.code > b.code ? 1 : 0));
  const n = (l: string) => sorted.filter((c) => c.level === l).length;
  return { schema_version: 1, state, cache_state: 'present', stale: false, source: 'doctor_env', probe_state: 'done', checked_at: AT,
    mem_available_kib: 131072, core: { version: 'v1.19.34', flavor: 'meta' }, capabilities: CAPS_SUP, firewall: 'fw4',
    counts: { fatal: n('fatal'), warn: n('warn'), info: n('info') }, checks: sorted, ...over };
}
const empty = (cache: 'missing' | 'corrupt') => ({ schema_version: 1, state: 'not_checked', cache_state: cache, stale: false, source: null,
  probe_state: 'not_run', checked_at: null, mem_available_kib: null, core: { version: null, flavor: 'unknown' }, capabilities: CAPS_UNK,
  firewall: 'unknown', counts: { fatal: 0, warn: 0, info: 0 }, checks: [] });

const c2 = (l: string) => CODES[l].slice(0, 2).map(([code]) => ({ code, level: l }));
const ALL: Check[] = [...Object.entries(CODES).flatMap(([l, cs]) => cs.map(([code]) => ({ code, level: l }))), { code: UNKNOWN, level: 'info' }];

// Every state, each with at least the listed check shapes.
const CASES = [
  { id: 'ok', env: present('ok', [], { probe_state: 'skipped_low_mem', mem_available_kib: 41000 }), tone: 'ok', text: '正常', f: 0, w: 0, core: 'v1.19.34 / meta', fw: 'fw4', at: AT },
  { id: 'warn', env: present('warn', [...c2('warn'), { code: 'dns_ipv6_uci_mismatch', level: 'warn' }, ...c2('info'), { code: UNKNOWN, level: 'info' }],
    { core: { version: null, flavor: 'alpha_smart' }, firewall: 'fw3' }), tone: 'warn', text: '有警告', f: 0, w: 3, core: '— / alpha_smart', fw: 'fw3', at: AT },
  { id: 'bad', env: present('bad', [...c2('fatal'), ...c2('warn'), ...c2('info'), { code: UNKNOWN, level: 'warn' }]), tone: 'bad', text: '有严重问题', f: 2, w: 3, core: 'v1.19.34 / meta', fw: 'fw4', at: AT },
  { id: 'not_checked', env: empty('missing'), tone: 'muted', text: '未检测', f: 0, w: 0, core: '— / unknown', fw: 'unknown', at: null },
  { id: 'corrupt', env: empty('corrupt'), tone: 'muted', text: '未检测', f: 0, w: 0, core: '— / unknown', fw: 'unknown', at: null }
] as const;

async function openOverview(page: Page, env: unknown, stub: { reset: (s: object) => Promise<void> }, theme: 'light' | 'dark' = 'light') {
  await stub.reset({ env });
  await loginQwrt(page, theme);
  await openTab(page, '概览');
  await expect(card(page)).toHaveCount(1);
}

for (const s of CASES) {
  test(`E6 QA ${s.id}: badge tone, F/W counts, core / firewall / time, folded, labels`, async ({ page, stub }) => {
    await openOverview(page, s.env, stub);
    const c = card(page);
    const badges = c.locator('.hn-env-head .hn-badge');
    await expect(badges).toHaveCount(3);
    await expect(badges.nth(0)).toHaveAttribute('data-tone', s.tone);
    await expect(badges.nth(0)).toHaveText(s.text);
    await expect(badges.nth(1)).toHaveText(`严重 ${s.f}`);
    await expect(badges.nth(1)).toHaveAttribute('data-tone', s.f ? 'bad' : 'muted');
    await expect(badges.nth(2)).toHaveText(`警告 ${s.w}`);
    await expect(badges.nth(2)).toHaveAttribute('data-tone', s.w ? 'warn' : 'muted');
    const rows = c.locator(':scope > table tr');
    await expect(rows.nth(0).locator('td').nth(1)).toHaveText(s.core);
    await expect(rows.nth(1).locator('td').nth(1)).toHaveText(s.fw);
    await expect(rows.nth(2).locator('td').nth(0)).toHaveText('检测时间（UTC）');
    if (s.at) await expect(rows.nth(2).locator('td').nth(1)).toHaveText(s.at);
    else await expect(rows.nth(2).locator('td').nth(1)).toHaveText('尚未检测（运行 homenet doctor --env 或同步后生成）');
    // Details folded by default; checks not visible until opened.
    const fold = c.locator('details.hn-fold');
    await expect(fold).toHaveCount(1);
    expect(await fold.evaluate((d) => (d as HTMLDetailsElement).open)).toBe(false);
    const checks = (s.env as { checks: Check[] }).checks;
    await expect(fold.locator('summary')).toHaveText(`检测明细（${checks.length} 项）`);
    await expect(fold.locator('summary')).toBeVisible();
    if (checks.length) await expect(fold.locator('li').first()).toBeHidden();
    await fold.locator('summary').click();
    await expect(fold).toHaveAttribute('open', '');
    const lis = fold.locator('ul.hn-findings > li');
    await expect(lis).toHaveCount(checks.length);
    for (let i = 0; i < checks.length; i++) {
      const k = checks[i], li = lis.nth(i);
      await expect(li).toHaveAttribute('data-status', k.level);
      await expect(li.locator('code')).toHaveText(k.code);
      // Known codes show the Chinese label, unknown codes fall back to the raw code.
      await expect(li).toContainText((LABEL[k.code] || k.code) + ' ');
    }
    // probe_state row: skipped_low_mem / not_run are neutral (no tone, state unaffected).
    const probe = fold.locator('table tr', { hasText: '能力探测' }).locator('td').nth(1);
    const ps = (s.env as { probe_state: string }).probe_state;
    await expect(probe).toHaveText({ done: '已探测', skipped_low_mem: '内存不足，已跳过', not_run: '未探测' }[ps]!);
    expect(await probe.evaluate((n) => getComputedStyle(n).color)).toBe(await c.locator('td').first().evaluate((n) => getComputedStyle(n).color));
    await expect(probe.locator('.hn-badge')).toHaveCount(0);
    const l = await stub.log();
    expect(callsOf(l, 'task_start_sync').length + callsOf(l, 'task_start_probe').length).toBe(0);
  });
}

test('E6 QA warn-level items use the amber token; dns_ipv6_uci_mismatch label and code', async ({ page, stub }) => {
  await openOverview(page, CASES[1].env, stub);
  const c = card(page);
  await c.locator('details.hn-fold > summary').click();
  const li = c.locator('li', { has: page.locator('code', { hasText: /^dns_ipv6_uci_mismatch$/ }) });
  await expect(li).toHaveText('警告：DNS IPv6 与 UCI 不一致 dns_ipv6_uci_mismatch');
  expect(await li.evaluate((n) => getComputedStyle(n).color)).toBe(await rootVarColor(page, '--hn-amber'));
  await expect(c.locator('li', { has: page.locator('code', { hasText: new RegExp(`^${UNKNOWN}$`) }) })).toHaveText(`提示：${UNKNOWN} ${UNKNOWN}`);
});

test('E6 QA stale result shows the 结果可能过期 warn badge', async ({ page, stub }) => {
  await openOverview(page, present('ok', [], { stale: true }), stub);
  const b = card(page).locator('.hn-env-head .hn-badge');
  await expect(b).toHaveCount(4);
  await expect(b.nth(3)).toHaveText('结果可能过期');
  await expect(b.nth(3)).toHaveAttribute('data-tone', 'warn');
});

for (const host of HOSTS) {
  test(`E6 QA all 33 codes + unknown: labels and contrast >= 4.5 on ${host.id}`, async ({ page, stub }) => {
    await openOverview(page, present('bad', ALL, { stale: true, probe_state: 'skipped_low_mem' }), stub, host.dark ? 'dark' : 'light');
    await setHostBg(page, host.bg, host.fg);
    await expectHostSync(page, host.dark, host.id);
    const c = card(page);
    await c.locator('details.hn-fold > summary').click();
    const lis = c.locator('ul.hn-findings > li');
    await expect(lis).toHaveCount(34);
    const texts = await lis.allInnerTexts();
    for (const [code, label] of Object.entries(LABEL)) {
      expect(label.length, `${code} label <= 24 chars`).toBeLessThanOrEqual(24);
      expect(texts.some((t) => t.includes(label + ' ' + code)), `${code} -> ${label}`).toBe(true);
    }
    expect(texts.some((t) => t.includes(`${UNKNOWN} ${UNKNOWN}`))).toBe(true);
    const n = await markText(page, CARD_SEL);
    expect(n).toBeGreaterThan(40);
    const rs = await contrasts(page.locator('[data-qa-c]'));
    for (const r of rs) expect(r.ratio, `${host.id} "${r.text}" fg ${r.fg} bg ${r.bg}`).toBeGreaterThanOrEqual(4.5);
  });
}

for (const theme of ['light', 'dark'] as const) {
  test(`E6 QA 390 px ${theme}: every label of the three levels wraps inside the card, no tab overflows`, async ({ page, stub }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await openOverview(page, present('bad', ALL, { stale: true }), stub, theme);
    const c = card(page);
    await c.locator('details.hn-fold > summary').click();
    const lis = c.locator('ul.hn-findings > li');
    await expect(lis).toHaveCount(34);
    const geo = await lis.evaluateAll((ns) => ns.map((n) => {
      const r = n.getBoundingClientRect(), cs = getComputedStyle(n);
      const kids = [n, ...Array.from(n.querySelectorAll('*'))].map((e) => e.getBoundingClientRect());
      return { level: n.getAttribute('data-status'), text: (n as HTMLElement).innerText, right: Math.max(...kids.map((k) => k.right)), left: r.left,
        sw: n.scrollWidth, cw: n.clientWidth, ws: cs.whiteSpace, to: cs.textOverflow, ov: cs.overflowX, lines: Math.round(r.height / parseFloat(cs.lineHeight || '20')) };
    }));
    const box = (await c.boundingBox())!;
    for (const level of ['fatal', 'warn', 'info']) expect(geo.filter((g) => g.level === level).length).toBeGreaterThanOrEqual(6);
    for (const g of geo) {
      expect(g.right, `"${g.text}" right edge`).toBeLessThanOrEqual(Math.min(390, box.x + box.width) + 0.5);
      expect(g.sw, `"${g.text}" scrollWidth`).toBeLessThanOrEqual(g.cw);
      expect(g.ws, `"${g.text}" white-space`).not.toMatch(/nowrap|pre$/);
      expect(g.to).not.toBe('ellipsis');
    }
    // The full label text is rendered (not clipped) for every known code.
    for (const [code, label] of Object.entries(LABEL)) expect(geo.some((g) => g.text.includes(label) && g.text.includes(code)), code).toBe(true);
    await noHorizontalOverflow(page, `390 ${theme} E6 open`);
    for (const t of TABS) {
      await openTab(page, t);
      await noHorizontalOverflow(page, `390 ${theme} ${t}`);
    }
  });
}
