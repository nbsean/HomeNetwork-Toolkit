import { test, expect, loginQwrt, openTab, submitLogin, shot } from '../fixtures';

// -32002 handling. Two different causes must be told apart:
//  (1) the session is still valid but the ACL refuses one method
//      -> no login prompt, session kept, the page says "no permission";
//  (2) the session itself is gone (session.access answers -32002 too)
//      -> login prompt, the old session id is dropped.

test('ACL denial with a valid session: no login prompt, session kept, page shows no permission', async ({ page, stub }) => {
  await stub.reset({ aclDeny: ['audit'] });
  await loginQwrt(page).catch(() => undefined);
  const audit = page.locator('.hn-page[data-page="overview"] .cbi-section', { hasText: '安全审计' });
  // Give the console the time a re-login prompt would need to show up.
  await page.waitForTimeout(1500);
  await expect(page.locator('.hn-login'), 'ACL denial must not open the login prompt').toHaveCount(0);
  await expect(audit).toContainText('无权');
  const l = await stub.log();
  expect(l.issued, 'exactly one session.login').toHaveLength(1);
  const sid = l.issued[0];
  const after = l.log.filter((e) => !(e.object === 'session' && e.method === 'login'));
  expect(after.every((e) => e.sid === sid), 'all calls keep the original session').toBe(true);
  // The rest of the console keeps working on the same session.
  await openTab(page, '维护与同步');
  await expect(page.locator('.hn-login')).toHaveCount(0);
  expect((await stub.log()).issued).toHaveLength(1);
});

test('ACL denial never loops: at most one extra login and a final no-permission answer', async ({ page, stub }) => {
  await stub.reset({ aclDeny: ['audit'] });
  await page.goto('/qwrt.html');
  await submitLogin(page);
  // Current or fixed behaviour: either no second prompt, or exactly one.
  const second = page.locator('.hn-login');
  await page.waitForTimeout(1000);
  if (await second.count()) await submitLogin(page);
  const audit = page.locator('.hn-page[data-page="overview"] .cbi-section', { hasText: '安全审计' });
  await expect(audit).toContainText('无权');
  await page.waitForTimeout(3000);
  await expect(page.locator('.hn-login')).toHaveCount(0);
  const l = await stub.log();
  expect(l.issued.length).toBeLessThanOrEqual(2);
  expect(l.log.filter((e) => e.object === 'homenet' && e.method === 'audit').length).toBeLessThanOrEqual(3);
});

test('expired session (-32002, session.access also -32002): login prompt and old sid cleared', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const old = (await stub.log()).issued[0];
  await stub.expire();
  await stub.set({ accessInvalid: true });
  const mark = (await stub.log()).log.length;
  await page.locator('.hn-tabs a', { hasText: '维护与同步' }).click();
  await expect(page.locator('.hn-login')).toBeVisible();
  await shot(page, 'relogin-prompt');
  await stub.set({ accessInvalid: false });
  await submitLogin(page);
  await expect(page.locator('.hn-login')).toHaveCount(0);
  await expect(page.locator('.hn-page[data-page="maint"] h3').first()).toBeVisible();
  const l = await stub.log();
  expect(l.issued).toHaveLength(2);
  const fresh = l.issued[1];
  expect(fresh).not.toBe(old);
  const loginAt = l.log.findIndex((e, i) => i >= mark && e.object === 'session' && e.method === 'login');
  expect(loginAt).toBeGreaterThan(mark - 1);
  const later = l.log.slice(loginAt + 1);
  expect(later.length).toBeGreaterThan(0);
  expect(later.filter((e) => e.sid === old), 'no request after re-login carries the old sid').toEqual([]);
  expect(later.every((e) => e.sid === fresh)).toBe(true);
});

test('wrong password: bounded retries, then the console reports login required', async ({ page, stub }) => {
  await stub.reset();
  await page.goto('/qwrt.html');
  for (let i = 0; i < 3; i++) {
    await expect(page.locator('.hn-login')).toBeVisible();
    if (i > 0) await expect(page.locator('.hn-login h3')).toContainText('登录失败');
    await submitLogin(page, 'wrong-' + i);
  }
  // One login round allows three attempts; the next data request opens a new
  // round. Cancelling it leaves the console in "login required".
  await expect(page.locator('.hn-login')).toBeVisible();
  await page.locator('.hn-login').getByRole('button', { name: '取消' }).click();
  await expect(page.locator('.hn-page[data-page="overview"]')).toContainText('需要登录');
  await page.waitForTimeout(1000);
  await expect(page.locator('.hn-login')).toHaveCount(0);
  const l = await stub.log();
  expect(l.issued).toHaveLength(0);
  expect(l.log.filter((e) => e.method === 'login')).toHaveLength(3);
});
