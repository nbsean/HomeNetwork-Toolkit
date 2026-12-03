import { test as base, expect, Page, APIRequestContext, Locator } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';

export const USER = 'root';
export const PASS = 'qa-fixture-pw';
export const SHOTS = path.join(__dirname, 'test-results', 'screens');
export const TABS = ['概览', '线路与分流', '外部回连', '维护与同步'] as const;
export const VIEWPORTS = [
  { w: 390, h: 844 },
  { w: 800, h: 1280 },
  { w: 1440, h: 900 }
] as const;
export const THEMES = ['light', 'dark'] as const;
export type Theme = (typeof THEMES)[number];

export type Scenario = {
  pending?: boolean;
  stale?: boolean;
  aclDeny?: string[];
  accessInvalid?: boolean;
  faults?: Record<string, { kind: 'hang' | 'drop' | 'ubus' | 'delay'; ms?: number; status?: number }>;
  taskPolls?: number;
  missing?: string[];
  bizFail?: Record<string, string>;
  intentSet?: 'ok' | 'conflict' | 'validation';
  report?: 'clean' | 'warn' | 'fail' | 'stale';
  applyStale?: boolean;
  /** not_configured: succeeded + NEZHA_UNKNOWN reason not_configured; unknown: same with reason pull_budget. */
  nezhaPull?: 'ok' | 'timeout' | 'not_configured' | 'unknown';
  /** false: nezha_status.configured=false (enabled false, no VPS). */
  nezhaConfigured?: boolean;
  /** task_status started_at / finished_at of non-deploy tasks. */
  taskTimes?: 'both' | 'no_start' | 'no_finish';
  /** Non-deploy actions whose task ends timed_out with E_TIMEOUT. */
  timeoutActions?: string[];
  deploy?: 'ok' | 'imported' | 'failed' | 'timeout' | 'running' | 'pending_tx' | 'validation';
  deployReason?: string;
  deployPatReject?: boolean;
  deployErrors?: { path: string; code: string }[];
  noNodeModes?: boolean;
  emptyWhitelist?: boolean;
  reportNoGen?: boolean;
  /** status.env: a fixture state, or a whole env object sent verbatim. */
  env?: 'ok' | 'warn' | 'bad' | 'not_checked' | 'corrupt' | Record<string, unknown>;
};

export type LogEntry = { t: number; object: string; method: string; sid: string; params: Record<string, unknown>; reply?: string };
export type StubLog = { log: LogEntry[]; issued: string[]; writes: number };

export class Stub {
  constructor(private req: APIRequestContext) {}
  async reset(s: Scenario = {}) {
    expect((await this.req.post('/__ctl/reset', { data: s })).ok()).toBe(true);
  }
  async set(s: Scenario) {
    expect((await this.req.post('/__ctl/set', { data: s })).ok()).toBe(true);
  }
  async expire() {
    expect((await this.req.post('/__ctl/expire', { data: {} })).ok()).toBe(true);
  }
  async log(): Promise<StubLog> {
    return (await this.req.get('/__ctl/log')).json();
  }
}

type Fx = {
  stub: Stub;
  /** Console messages matching one of these are tolerated (network fault tests only). */
  allowConsole: RegExp[];
  guard: { external: string[]; consoleErrors: string[]; pageErrors: string[] };
};

// Every test: block and record any http(s) request that does not go to the
// local stub, and record console errors and uncaught page errors. All three
// lists must be empty when the test ends.
export const test = base.extend<Fx>({
  allowConsole: [[], { option: true }],
  stub: async ({ request }, use) => {
    const s = new Stub(request);
    await s.reset();
    await use(s);
  },
  guard: [
    async ({ context, page, allowConsole }, use) => {
      const g = { external: [] as string[], consoleErrors: [] as string[], pageErrors: [] as string[] };
      await context.route('**/*', (route) => {
        const u = new URL(route.request().url());
        const local = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
        if (/^https?:$/.test(u.protocol) && !local) {
          g.external.push(u.href);
          return route.abort('blockedbyclient');
        }
        return route.continue();
      });
      page.on('console', (m) => {
        if (m.type() === 'error' && !allowConsole.some((r) => r.test(m.text()))) g.consoleErrors.push(m.text());
      });
      page.on('pageerror', (e) => g.pageErrors.push(String(e)));
      await use(g);
      expect(g.external, 'non-local http(s) requests').toEqual([]);
      expect(g.pageErrors, 'uncaught page errors').toEqual([]);
      expect(g.consoleErrors, 'console.error messages').toEqual([]);
    },
    { auto: true }
  ]
});

export { expect };

export async function applyTheme(page: Page, theme: Theme) {
  await page.emulateMedia({ colorScheme: theme });
}

/** Open the OpenWrt 21.02 (LuCI 1 / fw3) host page (release mode) and wait for the login prompt. */
export async function openQwrt(page: Page, theme: Theme = 'light') {
  await applyTheme(page, theme);
  await page.goto(`/qwrt.html?theme=${theme}`);
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
  await expect(page.locator('.hn-login')).toBeVisible();
}

export async function submitLogin(page: Page, pass = PASS) {
  const box = page.locator('.hn-login');
  await box.getByLabel('用户名').fill(USER);
  await box.getByLabel('密码').fill(pass);
  await box.getByRole('button', { name: '登录' }).click();
}

/** Open the OpenWrt 21.02 (LuCI 1 / fw3) host, log in and wait for the overview page. */
export async function loginQwrt(page: Page, theme: Theme = 'light') {
  await openQwrt(page, theme);
  await submitLogin(page);
  await expect(page.locator('.hn-login')).toHaveCount(0);
  await expect(page.locator('.hn-page[data-page="overview"] h3').first()).toBeVisible();
}

export async function openTab(page: Page, title: string) {
  await page.locator('.hn-tabs a', { hasText: title }).click();
  const id = { 概览: 'overview', 线路与分流: 'routing', 外部回连: 'inbound', 维护与同步: 'maint' }[title];
  await expect(page.locator(`.hn-page[data-page="${id}"] h3`).first()).toBeVisible();
}

export async function noHorizontalOverflow(page: Page, label: string) {
  const m = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
  expect(m.sw, `${label}: scrollWidth ${m.sw} > innerWidth ${m.iw}`).toBeLessThanOrEqual(m.iw);
}

export async function shot(page: Page, name: string) {
  fs.mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true });
}

/** Screenshot of one element (scrolled into view). */
export async function elShot(loc: Locator, name: string) {
  fs.mkdirSync(SHOTS, { recursive: true });
  await loc.scrollIntoViewIfNeeded();
  await loc.screenshot({ path: path.join(SHOTS, `${name}.png`) });
}

/** Resolved rgb() of a .hn-root custom property (e.g. --hn-amber) in the current theme. */
export async function rootVarColor(page: Page, name: string) {
  return page.evaluate((v) => {
    const probe = document.createElement('span');
    probe.style.color = `var(${v})`;
    document.querySelector('.hn-root')!.appendChild(probe);
    const c = getComputedStyle(probe).color;
    probe.remove();
    return c;
  }, name);
}

/** PR-UI-4 technical log: every raw code is absent from the visible text of scope, present in a
 * closed details.hn-tech (no open attribute) and visible once the first fold is opened. */
export async function techLogFolded(scope: Locator, codes: string[], label: string) {
  const fold = scope.locator('details.hn-tech');
  await expect(fold.first(), `${label}: technical log fold`).toBeVisible();
  const n = await fold.count();
  for (let i = 0; i < n; i++) {
    await expect(fold.nth(i), `${label}: fold ${i} open by default`).not.toHaveAttribute('open');
    expect(await fold.nth(i).evaluate((d) => (d as HTMLDetailsElement).open)).toBe(false);
  }
  await expect(fold.first().locator('summary')).toHaveText('查看技术日志');
  const visible = await scope.innerText();
  for (const c of [...codes, '[homenet]', '[WARN]']) expect(visible, `${label}: ${c} visible outside the fold`).not.toContain(c);
  const folded = (await fold.allTextContents()).join('\n');
  for (const c of codes) expect(folded, `${label}: ${c} missing from the fold`).toContain(c);
  const f = fold.filter({ hasText: codes[0] }).first();
  await f.locator('summary').click();
  await expect(f).toHaveAttribute('open', '');
  const opened = await f.innerText(), inside = (await f.textContent()) || '';
  for (const c of codes) if (inside.includes(c)) expect(opened, `${label}: ${c} not shown after opening`).toContain(c);
  await expect(f.locator('code').first()).toBeVisible();
  await f.locator('summary').click();
  await expect(f).not.toHaveAttribute('open');
}

/** WCAG 2.x contrast of each matched element's text colour against its effective
 * background: the element's own and ancestors' backgrounds composited bottom-up
 * from the first opaque one (canvas white if none). Colours are normalised through
 * a 2D canvas so rgb(), rgba(), color(srgb ...) and color-mix results all parse. */
export async function contrasts(loc: Locator) {
  return loc.evaluateAll((ns) => {
    const cv = document.createElement('canvas'); cv.width = cv.height = 1;
    const cx = cv.getContext('2d', { willReadFrequently: true })!;
    const rgba = (c: string): number[] => {
      cx.clearRect(0, 0, 1, 1); cx.fillStyle = '#000'; cx.fillStyle = c; cx.fillRect(0, 0, 1, 1);
      const d = cx.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255];
    };
    const over = (top: number[], bot: number[]) => [0, 1, 2].map((i) => top[i] * top[3] + bot[i] * (1 - top[3])).concat(1);
    const lum = (c: number[]) => {
      const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
      return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
    };
    return ns.map((n) => {
      const layers: number[][] = [];
      for (let e: Element | null = n; e; e = e.parentElement) {
        const b = rgba(getComputedStyle(e).backgroundColor);
        if (b[3] > 0) layers.push(b);
        if (b[3] >= 1) break;
      }
      let bg = [255, 255, 255, 1];
      for (let i = layers.length - 1; i >= 0; i--) bg = over(layers[i], bg);
      const fg = over(rgba(getComputedStyle(n).color), bg);
      const a = lum(fg), b = lum(bg);
      return { text: (n.textContent || '').trim().slice(0, 24), fg: fg.slice(0, 3).map(Math.round).join(','), bg: bg.slice(0, 3).map(Math.round).join(','),
        ratio: Math.round(((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)) * 100) / 100 };
    });
  });
}

/** Rendered elements carrying their own text (a non-blank direct text node) in or under the selector;
 * buttons and form controls are theme-owned and excluded. Marks them with data-qa-c and returns the count. */
export async function markText(page: Page, sel: string) {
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

/** F10 host backgrounds: Stage 2 measured design light rgb(241,244,245), bootstrap light #fff,
 * design dark rgb(0,0,0), and a generic dark #111. dark = .hn-root must carry .hn-dark. */
export const HOSTS = [
  { id: 'host-fff', bg: '#ffffff', fg: '#222222', dark: false },
  { id: 'host-f1f4f5', bg: 'rgb(241, 244, 245)', fg: '#222222', dark: false },
  { id: 'host-000', bg: 'rgb(0, 0, 0)', fg: '#dddddd', dark: true },
  { id: 'host-111', bg: '#111111', fg: '#dddddd', dark: true }
] as const;
export type Host = (typeof HOSTS)[number];

/** Paint the host page background through body's style attribute (a live host change). */
export async function setHostBg(page: Page, bg: string, fg: string) {
  await page.evaluate(([b, f]) => { document.body.style.background = b; document.body.style.color = f; }, [bg, fg]);
}

/** .hn-root follows the host background: .hn-dark present iff dark (retried until the next frame). */
export async function expectHostSync(page: Page, dark: boolean, label: string) {
  const root = page.locator('.hn-root');
  await expect(root, `${label}: one .hn-root`).toHaveCount(1);
  if (dark) await expect(root, `${label}: .hn-dark`).toHaveClass(/(^|\s)hn-dark(\s|$)/);
  else await expect(root, `${label}: no .hn-dark`).not.toHaveClass(/(^|\s)hn-dark(\s|$)/);
}

export async function storageIsEmpty(page: Page) {
  const s = await page.evaluate(() => ({ ls: localStorage.length, ss: sessionStorage.length, ck: document.cookie }));
  expect(s).toEqual({ ls: 0, ss: 0, ck: '' });
}

/** The session id must not appear in the DOM, the URL or any storage. */
export async function sidNotExposed(page: Page, sid: string) {
  expect(sid).toMatch(/^[0-9a-f]{32}$/);
  const found = await page.evaluate((s) => {
    const hits: string[] = [];
    if (document.documentElement.outerHTML.includes(s)) hits.push('dom');
    const vals = Array.from(document.querySelectorAll('input,textarea,select')).map((n) => (n as HTMLInputElement).value);
    if (vals.some((v) => v.includes(s))) hits.push('form value');
    if (location.href.includes(s) || history.state && JSON.stringify(history.state).includes(s)) hits.push('url');
    for (const st of [localStorage, sessionStorage])
      for (let i = 0; i < st.length; i++) if ((st.getItem(st.key(i)!) || '').includes(s)) hits.push('storage');
    if (document.cookie.includes(s)) hits.push('cookie');
    return hits;
  }, sid);
  expect(found).toEqual([]);
  expect(page.url()).not.toContain(sid);
}

export function writesOf(l: StubLog, method?: string) {
  return l.log.filter((e) => e.object === 'homenet' && /^task_start_/.test(e.method) && (!method || e.method === method));
}

/** The 22 methods of the homenet rpcd plugin (U1: + task_start_vps_cleanup, Contract v2, admin) (rpcd ACL file). Since PR-UI-3
 * task_start_vps_deploy is a registered admin method used only by the one-click deploy dialog:
 * tests assert it is sent exactly once per explicit submit and never by page visits. */
export const REAL_METHODS = [
  'status', 'audit', 'snapshots', 'task_status', 'intent_get', 'secret_list', 'audit_v4', 'render_report', 'nezha_status',
  'task_start_probe', 'task_start_nezha_pull', 'task_start_sync', 'task_start_apply', 'task_start_rollback',
  'intent_set', 'secret_set', 'secret_delete', 'inbound_rotate', 'inbound_export', 'nezha_import', 'task_start_vps_deploy',
  'task_start_vps_cleanup'
] as const;

/** Methods the routing / inbound / Nezha pages call (pr-ui2-exec.yaml methods_called_by_new_pages). */
export const NEW_PAGE_METHODS = [
  'intent_get', 'intent_set', 'secret_set', 'secret_delete', 'audit_v4', 'render_report', 'task_start_sync', 'task_status',
  'task_start_apply', 'inbound_rotate', 'inbound_export', 'nezha_status', 'task_start_nezha_pull', 'nezha_import'
] as const;

/** The 7 shipped console scripts, in load order. */
export const SHIPPED_SCRIPTS = ['hn-core', 'hn-qr', 'hn-common', 'hn-orchestrate', 'hn-inbound', 'hn-nezha', 'hn-app']
  .map((f) => `/luci-static/resources/homenet/${f}.js`);

/** Synthetic credential canaries served by the stub. */
export const CANARY_OTC = 'qa-canary-otc-5d1e';
export const CANARY_EXPORT = 'qa-canary-export-9b2c';
export const GEN = 'g4-20260101T000000Z-0000000a';
/** Synthetic one-time deploy token (stub/server.js CANARY_PAT); the stub logs it only as a redaction marker. */
export const CANARY_PAT = 'nzp_qa-canary-deploy-7f3a0c';

/** rpcd ACL groups (hn-core.js REAL): methods a diag / read account is refused. */
export const ADMIN_ONLY = ['task_start_sync', 'task_start_apply', 'task_start_rollback', 'intent_set', 'secret_set', 'secret_delete',
  'inbound_rotate', 'inbound_export', 'nezha_import', 'task_start_vps_deploy', 'task_start_vps_cleanup'];
export const DIAG_DENY = ADMIN_ONLY;
export const READ_DENY = [...ADMIN_ONLY, 'task_start_probe', 'task_start_nezha_pull'];

export function homenetMethods(l: StubLog) {
  return [...new Set(l.log.filter((e) => e.object === 'homenet').map((e) => e.method))].sort();
}

export function callsOf(l: StubLog, method: string) {
  return l.log.filter((e) => e.object === 'homenet' && e.method === method);
}

export const modal = (page: Page, id: string) => page.locator(`.hn-overlay[data-modal="${id}"]`);

/** Occurrences of s in the whole DOM (markup, form values, text). */
export async function domCount(page: Page, s: string) {
  return page.evaluate((x) => {
    const html = document.documentElement.outerHTML.split(x).length - 1;
    const vals = Array.from(document.querySelectorAll('input,textarea,select'))
      .filter((n) => (n as HTMLInputElement).value.includes(x)).length;
    return html + vals;
  }, s);
}

/** Visible text of the page (including open dialogs) must not use the data-layer subscription key or the forbidden word. */
export async function wordingClean(page: Page, label: string) {
  const t = await page.evaluate(() => {
    const vals = Array.from(document.querySelectorAll('input,textarea')).map((n) => (n as HTMLInputElement).value);
    const opts = Array.from(document.querySelectorAll('option')).map((n) => n.textContent || '');
    return [document.body.innerText, ...vals, ...opts].join('\n');
  });
  expect(t.match(/airport|\u673a\u573a/gi), `${label}: forbidden wording in visible text`).toBeNull();
}

/** Page-injected recorder for object URLs created and revoked. */
export async function recordObjectUrls(page: Page) {
  await page.addInitScript(() => {
    const w = window as any;
    w.__qaUrls = { created: [] as string[], revoked: [] as string[] };
    const c = URL.createObjectURL.bind(URL), r = URL.revokeObjectURL.bind(URL);
    URL.createObjectURL = (o: any) => { const u = c(o); w.__qaUrls.created.push(u); return u; };
    URL.revokeObjectURL = (u: string) => { w.__qaUrls.revoked.push(u); return r(u); };
  });
}