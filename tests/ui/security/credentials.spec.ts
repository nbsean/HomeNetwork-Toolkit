import { test, expect, loginQwrt, openTab, modal, callsOf, domCount, shot } from '../fixtures';
import type { Page } from '@playwright/test';

// Write-only credential field: unset -> configured (masked metadata only) ->
// editing (blank password inputs) -> configured / unset.

const CANARY = 'qa-canary-cred-31f7';

async function openSubEdit(page: Page, label = 'QA 订阅 A') {
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: label }).getByRole('button', { name: '编辑' }).click();
  return modal(page, 'edit').locator('.hn-cred');
}

test('configured: only masked metadata (host_masked, 8-char fingerprint, updated_at)', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const cred = await openSubEdit(page);
  await expect(cred).toHaveAttribute('data-state', 'configured');
  const meta = cred.locator('.hn-cred-meta');
  await expect(meta.locator('code')).toHaveText('q***.invalid');
  await expect(meta).toContainText('#1a2b3c4d');
  await expect(meta).not.toContainText('1a2b3c4d5e');
  await expect(meta.locator('.hn-time')).toContainText('2026-01-01T00:00:00Z');
  await expect(cred.locator('input, textarea')).toHaveCount(0);
  await expect(cred.getByRole('button', { name: /显示|查看|reveal/i })).toHaveCount(0);
  await shot(page, 'cred-configured');
});

test('editing: blank password input; DOM value empty right after save and after cancel', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const cred = await openSubEdit(page);
  await cred.getByRole('button', { name: '更换' }).click();
  await expect(cred).toHaveAttribute('data-state', 'editing');
  const input = cred.locator('input');
  await expect(input).toHaveCount(1);
  await expect(input).toHaveAttribute('type', 'password');
  await expect(input).toHaveValue('');
  // Cancel: the element handle keeps pointing at the detached node.
  let h = await input.elementHandle();
  await input.fill(CANARY + '-cancel');
  await cred.getByRole('button', { name: '取消' }).click();
  expect(await h!.evaluate((n: HTMLInputElement) => n.value)).toBe('');
  await expect(cred).toHaveAttribute('data-state', 'configured');
  expect(await domCount(page, CANARY)).toBe(0);
  // Save.
  await cred.getByRole('button', { name: '更换' }).click();
  h = await cred.locator('input').elementHandle();
  await cred.locator('input').fill(CANARY);
  await cred.getByRole('button', { name: '保存' }).click();
  expect(await h!.evaluate((n: HTMLInputElement) => n.value)).toBe('');
  await expect(cred.locator('.hn-cred-msg')).toContainText('已保存（不回显）');
  await expect(cred).toHaveAttribute('data-state', 'configured');
  expect(await domCount(page, CANARY)).toBe(0);
  const sets = callsOf(await stub.log(), 'secret_set');
  expect(sets).toHaveLength(1);
  expect(sets[0].params).toEqual({ ref: 'sub_main', type: 'url', value: CANARY });
});

test('referenced credential: delete disabled, referencing path shown; unreferenced credential can be deleted', async ({ page, stub }) => {
  await stub.reset();
  page.on('dialog', (d) => d.accept());
  await loginQwrt(page);
  const cred = await openSubEdit(page);
  await expect(cred.getByRole('button', { name: '删除' })).toBeDisabled();
  await expect(cred.locator('.hn-cred-used')).toContainText('订阅[0].subscription_ref');
  await cred.getByRole('button', { name: '删除' }).click({ force: true }).catch(() => undefined);
  expect(callsOf(await stub.log(), 'secret_delete')).toHaveLength(0);
  await modal(page, 'edit').getByRole('button', { name: '取消' }).click();

  // Unreferenced credential: secret_set on a new ref then delete it.
  // sub_spare is referenced but not stored: unset, no delete control at all.
  const c2 = await openSubEdit(page, 'QA 订阅 B');
  await expect(c2).toHaveAttribute('data-state', 'unset');
  await expect(c2.getByRole('button', { name: '删除' })).toHaveCount(0);
  await modal(page, 'edit').getByRole('button', { name: '取消' }).click();
  await page.locator('.hn-page[data-page="routing"] .hn-card', { hasText: '订阅' }).first().getByRole('button', { name: '+ 订阅' }).click();
  const add = modal(page, 'edit');
  await add.getByLabel('订阅地址凭据引用').fill('sub_extra');
  const c3 = add.locator('.hn-cred');
  await expect(c3).toHaveAttribute('data-state', 'unset');
  await c3.getByRole('button', { name: '设置' }).click();
  await c3.locator('input[type="password"]').fill(CANARY);
  await c3.getByRole('button', { name: '保存' }).click();
  await expect(c3).toHaveAttribute('data-state', 'configured');
  const del = c3.getByRole('button', { name: '删除' });
  await expect(del).toBeEnabled();
  await del.click();
  await expect(c3).toHaveAttribute('data-state', 'unset');
  await expect(c3.locator('.hn-cred-msg')).toContainText('已删除');
  expect(callsOf(await stub.log(), 'secret_delete').map((e) => e.params)).toEqual([{ ref: 'sub_extra' }]);
  expect(await domCount(page, CANARY)).toBe(0);
});
