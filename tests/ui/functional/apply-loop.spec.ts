import { test, expect, loginQwrt, openTab, shot, writesOf, callsOf, modal, GEN, techLogFolded } from '../fixtures';
import { startLoop } from './loop-helpers';
import type { Page } from '@playwright/test';

// Four-step "检查并生效" loop: intent_set{base_revision} -> task_start_sync
// (2 s polling) -> render_report{task_id} -> confirm -> task_start_apply{generation_id}.

const BAD = 'qa-invalid-value-77';

async function editGeneral(page: Page, value: string) {
  await openTab(page, '线路与分流');
  const routing = page.locator('.hn-page[data-page="routing"]');
  await routing.locator('.hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
  const ed = modal(page, 'edit');
  await ed.getByLabel('探活间隔（秒）').fill(value);
  await ed.getByRole('button', { name: '保存到草稿' }).click();
  await expect(ed).toHaveCount(0);
}

test('E_CONFLICT: prompts a refresh, nothing is merged or precheck started', async ({ page, stub }) => {
  await stub.reset({ intentSet: 'conflict' });
  await loginQwrt(page);
  await editGeneral(page, '600');
  const m = await startLoop(page);
  await expect(m).toContainText('E_CONFLICT');
  await expect(m).toContainText('请刷新');
  const before = callsOf(await stub.log(), 'intent_get').length;
  await m.getByRole('button', { name: '刷新' }).click();
  await expect(m).toHaveCount(0);
  await expect.poll(async () => callsOf(await stub.log(), 'intent_get').length).toBe(before + 1);
  const l = await stub.log();
  expect(callsOf(l, 'intent_set')).toHaveLength(1);
  expect(callsOf(l, 'intent_set')[0].params.base_revision).toBe(3);
  expect(writesOf(l)).toHaveLength(0);
  expect(await page.locator('body').innerText()).not.toMatch(/已生效|成功/);
});

test('E_VALIDATION: the field is located by errors[].path, only the code is shown, the value is not echoed', async ({ page, stub }) => {
  await stub.reset({ intentSet: 'validation' });
  await loginQwrt(page);
  await editGeneral(page, BAD);
  const m = await startLoop(page);
  await expect(m).toContainText('E_VALIDATION');
  await expect(m).toContainText('共 1 处');
  await m.locator('.hn-modal-close').click();
  const routing = page.locator('.hn-page[data-page="routing"]');
  const li = routing.locator('.hn-errs li[data-path="general.health_interval_s"]');
  await expect(li).toBeVisible();
  await expect(li.locator('code')).toHaveText('range');
  await expect(routing.locator('.hn-row.hn-field-error[data-path="general"]')).toHaveCount(1);
  // Re-open the dialog: the exact field row is marked with the code only.
  await routing.locator('.hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
  const row = modal(page, 'edit').locator('.cbi-value.hn-field-error');
  await expect(row).toHaveCount(1);
  await expect(row).toHaveAttribute('data-path', 'general.health_interval_s');
  await expect(row.locator('.hn-err-code')).toHaveText('range');
  // The rejected value appears nowhere in the page text (it stays only in the user's own input).
  expect(await page.locator('body').innerText()).not.toContain(BAD);
  await shot(page, 'loop-validation');
  expect(writesOf(await stub.log())).toHaveLength(0);
});

test('render_report with a fail: apply button disabled, no apply sent (three report tabs captured)', async ({ page, stub }) => {
  await stub.reset({ report: 'fail' });
  await loginQwrt(page);
  await editGeneral(page, '600');
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeVisible({ timeout: 20_000 });
  await expect(apply).toBeDisabled();
  await expect(m).toContainText('已禁止应用');
  await expect(m.locator('.hn-ack')).toHaveCount(0);
  const tabs = m.locator('.hn-subtabs [role="tab"]');
  await expect(tabs).toHaveText(['策略组变化', '代理与规则计数', '告警（2）']);
  for (const id of ['groups', 'counts', 'findings']) {
    await m.locator(`.hn-subtabs [data-tab="${id}"]`).click();
    await expect(m.locator(`.hn-subpanel[data-tab="${id}"]`)).toBeVisible();
    await shot(page, `report-fail-${id}`);
  }
  await expect(m.locator('.hn-findings li[data-status="fail"]')).toContainText('i1_cycle');
  await apply.click({ force: true }).catch(() => undefined);
  await expect(modal(page, 'apply-confirm')).toHaveCount(0);
  const l = await stub.log();
  expect(callsOf(l, 'render_report')).toHaveLength(1);
  expect(callsOf(l, 'task_start_sync')).toHaveLength(1);
  expect(callsOf(l, 'render_report')[0].params).toEqual({ task_id: 't-20260101T000000Z-00000001' });
  expect(callsOf(l, 'task_start_apply')).toHaveLength(0);
});

test('render_report with warn only: apply needs "我已知晓"', async ({ page, stub }) => {
  await stub.reset({ report: 'warn' });
  await loginQwrt(page);
  await editGeneral(page, '600');
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeVisible({ timeout: 20_000 });
  await expect(apply).toBeDisabled();
  const ack = m.locator('.hn-ack input[type="checkbox"]');
  await expect(m.locator('.hn-ack')).toContainText('我已知晓');
  await shot(page, 'report-warn-unchecked');
  await ack.check();
  await expect(apply).toBeEnabled();
  await m.locator('.hn-subtabs [data-tab="findings"]').click();
  await shot(page, 'report-warn-acknowledged');
  await ack.uncheck();
  await expect(apply).toBeDisabled();
  await ack.check();
  await apply.click();
  const cm = modal(page, 'apply-confirm');
  await expect(cm).toContainText(GEN);
  await cm.getByRole('button', { name: '确认应用' }).click();
  await expect(m.locator('.hn-step').last()).toContainText('应用结束', { timeout: 20_000 });
  expect(callsOf(await stub.log(), 'task_start_apply').map((e) => e.params)).toEqual([{ generation_id: GEN }]);
});

test('E_STALE on apply: asks for a new precheck and never re-sends without generation_id', async ({ page, stub }) => {
  await stub.reset({ report: 'clean', applyStale: true });
  await loginQwrt(page);
  await editGeneral(page, '600');
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeEnabled({ timeout: 20_000 });
  await apply.click();
  await modal(page, 'apply-confirm').getByRole('button', { name: '确认应用' }).click();
  await expect(m).toContainText('请重新预检');
  await techLogFolded(m.locator('.hn-step', { hasText: '预检结果已过期' }), ['E_STALE'], 'apply loop E_STALE');
  expect(await m.innerText()).not.toContain('E_STALE');
  await expect(m.getByRole('button', { name: '重新预检' })).toBeVisible();
  await page.waitForTimeout(4500);
  let l = await stub.log();
  const applies = callsOf(l, 'task_start_apply');
  expect(applies).toHaveLength(1);
  expect(applies[0].params).toEqual({ generation_id: GEN });
  expect(l.log.filter((e) => e.method === 'task_start_apply' && e.params.generation_id === undefined)).toEqual([]);
  await shot(page, 'loop-apply-stale');
  // The retry button re-runs the precheck only.
  const syncs = callsOf(l, 'task_start_sync').length;
  await m.getByRole('button', { name: '重新预检' }).click();
  await expect(m.locator('button[data-action="apply"]')).toBeVisible({ timeout: 20_000 });
  l = await stub.log();
  expect(callsOf(l, 'task_start_sync')).toHaveLength(syncs + 1);
  expect(callsOf(l, 'task_start_apply')).toHaveLength(1);
  expect(await m.innerText()).not.toMatch(/已生效|应用结束/);
});

test('E_STALE on render_report: asks for a new precheck, no apply', async ({ page, stub }) => {
  await stub.reset({ report: 'stale' });
  await loginQwrt(page);
  await editGeneral(page, '600');
  const m = await startLoop(page);
  await expect(m).toContainText('预检结果已过期，请重新预检。', { timeout: 20_000 });
  await techLogFolded(m.locator('.hn-step', { hasText: '预检结果已过期' }), ['E_STALE'], 'apply loop E_STALE');
  expect(await m.innerText()).not.toContain('E_STALE');
  await expect(m.getByRole('button', { name: '重新预检' })).toBeVisible();
  await expect(m.locator('button[data-action="apply"]')).toHaveCount(0);
  await page.waitForTimeout(3000);
  expect(callsOf(await stub.log(), 'task_start_apply')).toHaveLength(0);
});

// After E_STALE the earlier review is void: no apply control of the old
// report may stay usable, and a new precheck must leave exactly one apply
// button bound to the new report (a fail in the new report blocks apply).
test('E_STALE then re-precheck with a fail: no apply button of the old report stays enabled', async ({ page, stub }) => {
  await stub.reset({ report: 'clean', applyStale: true });
  await loginQwrt(page);
  await editGeneral(page, '600');
  const m = await startLoop(page);
  await expect(m.locator('button[data-action="apply"]')).toBeEnabled({ timeout: 20_000 });
  await m.locator('button[data-action="apply"]').click();
  await modal(page, 'apply-confirm').getByRole('button', { name: '确认应用' }).click();
  await expect(m).toContainText('预检结果已过期');
  await techLogFolded(m.locator('.hn-step', { hasText: '预检结果已过期' }), ['E_STALE'], 'apply loop E_STALE');
  expect(await m.innerText()).not.toContain('E_STALE');
  await expect(m.locator('button[data-action="apply"]:enabled'), 'old apply button still enabled after E_STALE').toHaveCount(0);
  await stub.set({ report: 'fail' });
  await m.getByRole('button', { name: '重新预检' }).click();
  await expect(m).toContainText('已禁止应用', { timeout: 20_000 });
  await expect(m.locator('button[data-action="apply"]')).toHaveCount(1);
  await expect(m.locator('button[data-action="apply"]:enabled')).toHaveCount(0);
  expect(callsOf(await stub.log(), 'task_start_apply')).toHaveLength(1);
});