import { test, expect, TABS, PASS, USER, openQwrt, loginQwrt, submitLogin, openTab, storageIsEmpty, sidNotExposed } from '../fixtures';

test('no persistent storage or cookie after login, tab switching and closing dialogs', async ({ page, stub }) => {
  await stub.reset();
  await openQwrt(page);
  await storageIsEmpty(page);
  await submitLogin(page);
  await expect(page.locator('.hn-page[data-page="overview"] h3').first()).toBeVisible();
  await storageIsEmpty(page);
  for (const t of TABS) {
    await openTab(page, t);
    await storageIsEmpty(page);
  }
  await openTab(page, '维护与同步');
  // Close the apply confirmation dialog (dismiss): nothing is sent, nothing stored.
  const seen: string[] = [];
  page.once('dialog', (d) => { seen.push(d.type()); d.dismiss(); });
  await page.getByRole('button', { name: '应用到现网' }).click();
  await expect.poll(() => seen).toEqual(['confirm']);
  await storageIsEmpty(page);
  const l = await stub.log();
  expect(l.log.filter((e) => e.method === 'task_start_apply')).toHaveLength(0);
  expect(l.issued).toHaveLength(1);
  await sidNotExposed(page, l.issued[0]);
  // The session id must not be reachable from the page's global objects either.
  const leaked = await page.evaluate((sid) => {
    const seen = new Set<unknown>();
    const hits: string[] = [];
    function walk(o: any, p: string, d: number) {
      if (!o || (typeof o !== 'object' && typeof o !== 'function') || seen.has(o) || d > 4) return;
      seen.add(o);
      for (const k of Object.keys(o)) {
        let v: any;
        try { v = o[k]; } catch { continue; }
        if (typeof v === 'string' && v.includes(sid)) hits.push(p + '.' + k);
        else walk(v, p + '.' + k, d + 1);
      }
    }
    walk((window as any).HomeNet, 'HomeNet', 0);
    return hits;
  }, l.issued[0]);
  expect(leaked).toEqual([]);
});

test('every request after login carries the session only in the JSON-RPC body', async ({ page, stub }) => {
  await stub.reset();
  const urls: string[] = [];
  page.on('request', (r) => urls.push(r.url()));
  await loginQwrt(page);
  for (const t of TABS) await openTab(page, t);
  const l = await stub.log();
  const sid = l.issued[0];
  expect(urls.filter((u) => u.includes(sid))).toEqual([]);
  const calls = l.log.filter((e) => !(e.object === 'session' && e.method === 'login'));
  expect(calls.length).toBeGreaterThan(0);
  expect(calls.every((e) => e.sid === sid)).toBe(true);
});

test('login password field is empty right after submit and after cancel', async ({ page, stub }) => {
  await stub.reset();
  await openQwrt(page);
  // Cancel first: the prompt is dismissed and the field is wiped immediately.
  let pw = await page.locator('.hn-login').getByLabel('密码').elementHandle();
  await page.locator('.hn-login').getByLabel('用户名').fill(USER);
  await pw!.fill('qa-cancelled-value');
  await page.locator('.hn-login').getByRole('button', { name: '取消' }).click();
  expect(await pw!.evaluate((n: HTMLInputElement) => n.value)).toBe('');
  // The console asks again when the first page needs data.
  await expect(page.locator('.hn-login')).toBeVisible();
  pw = await page.locator('.hn-login').getByLabel('密码').elementHandle();
  expect(await pw!.evaluate((n: HTMLInputElement) => n.type)).toBe('password');
  await page.locator('.hn-login').getByLabel('用户名').fill(USER);
  await pw!.fill(PASS);
  await page.locator('.hn-login').getByRole('button', { name: '登录' }).click();
  expect(await pw!.evaluate((n: HTMLInputElement) => n.value)).toBe('');
  await expect(page.locator('.hn-page[data-page="overview"] h3').first()).toBeVisible();
  const html = await page.evaluate(() => document.documentElement.outerHTML);
  expect(html).not.toContain(PASS);
  expect(html).not.toContain('qa-cancelled-value');
});

test('write-only credential component clears the DOM value on submit and cancel', async ({ page }) => {
  await page.goto('/__qa/harness.html');
  const got = await page.evaluate(() => {
    const HN = (window as any).HomeNet;
    const out: { submitted: string[]; cancelled: number } = { submitted: [], cancelled: 0 };
    const s = HN.createSecretInput(document, { label: 'QA 凭据', onSubmit: (v: string) => out.submitted.push(v.length + ''), onCancel: () => out.cancelled++ });
    document.getElementById('box')!.appendChild(s.node);
    (window as any).__qa = out;
    return true;
  });
  expect(got).toBe(true);
  const input = page.getByLabel('QA 凭据');
  await expect(input).toHaveAttribute('type', 'password');
  await input.fill('qa-canary-value-1');
  await page.getByRole('button', { name: '提交' }).click();
  expect(await input.inputValue()).toBe('');
  await input.fill('qa-canary-value-2');
  await page.getByRole('button', { name: '取消' }).click();
  expect(await input.inputValue()).toBe('');
  expect(await page.evaluate(() => (window as any).__qa)).toEqual({ submitted: ['17'], cancelled: 1 });
  expect(await page.evaluate(() => document.documentElement.outerHTML)).not.toMatch(/qa-canary-value/);
});
