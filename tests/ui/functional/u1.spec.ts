// U1 (v1.2.0, luci-app-homenet 1.0.0-17, zero Go change): Contract v2
// controls behind contract === 2, relay_spof behind the warn ack, apply
// downtime notice, APPLY_FAILED_RESTORED attribution, hy2 SNI rule, VPS
// cleanup with typed VPS id, active probe cooldown, UI-F32 bottom sheet.
// Synthetic stub data only.
import { test, expect, loginQwrt, openTab, shot, callsOf, modal, CANARY_PAT, noHorizontalOverflow } from '../fixtures';
import { startLoop } from './loop-helpers';
import { openDeploy } from './deploy-helpers';
import type { Page } from '@playwright/test';

async function pickWeak(page: Page) {
  await openTab(page, '线路与分流');
  const card = page.locator('.hn-preset');
  await expect(card).toBeVisible();
  await card.getByRole('radio', { name: /弱网/ }).check();
  return card;
}

test('U1 v1 backend: no v2 control appears and the v1 flows stay', async ({ page, stub }) => {
  await stub.reset({ contract: 1 });
  await loginQwrt(page);
  await expect(page.locator('.hn-probe')).toHaveCount(0);
  await openTab(page, '线路与分流');
  await expect(page.locator('.hn-preset')).toHaveCount(0);
  await openTab(page, '维护与同步');
  await expect(page.locator('.hn-cleanup-entry')).toHaveCount(0);
  await expect(page.getByRole('button', { name: '连通性探测' })).toBeVisible();
  const m = await openDeploy(page);
  await m.getByLabel('协议', { exact: true }).selectOption('hysteria2');
  await expect(m.getByLabel('SNI', { exact: true })).toBeHidden();
  expect(callsOf(await stub.log(), 'task_start_vps_cleanup')).toEqual([]);
});

test('U1 S2+S4: weak preset is sent via intent_set; relay_spof explained and apply blocked until the ack', async ({ page, stub }) => {
  await stub.reset({ contract: 2, report: 'spof' });
  await loginQwrt(page);
  await pickWeak(page);
  const m = await startLoop(page);
  const spof = m.locator('.hn-spof');
  await expect(spof).toBeVisible({ timeout: 20_000 });
  await expect(spof).toContainText('订阅前置 qa1');
  await expect(spof).toContainText('保持 fail-closed');
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeDisabled();
  await shot(page, 'u1-spof-unacked');
  const ack = m.locator('.hn-ack input[type="checkbox"]');
  await ack.check();
  await expect(apply).toBeEnabled();
  await ack.uncheck();
  await expect(apply).toBeDisabled();
  expect(callsOf(await stub.log(), 'intent_set')[0].params.intent.general.network_preset).toBe('weak');
});

test('U1 S5: confirm shows the downtime guidance; APPLY_FAILED_RESTORED shows the attribution panel', async ({ page, stub }) => {
  await stub.reset({ contract: 2, applyRestored: true });
  await loginQwrt(page);
  await pickWeak(page);
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeEnabled({ timeout: 20_000 });
  await apply.click();
  const cm = modal(page, 'apply-confirm');
  await expect(cm.locator('.hn-downtime')).toContainText('约 26–38 秒');
  await expect(cm.locator('.hn-downtime')).toContainText('约 13–19 秒');
  await shot(page, 'u1-apply-confirm');
  await cm.getByRole('button', { name: '确认应用' }).click();
  const p = m.locator('.hn-restored');
  await expect(p).toBeVisible({ timeout: 20_000 });
  await expect(p).toContainText('Proxies → QA-G-MAIN → qa-node-1');
  await expect(p).toContainText('sub_qa1：0 个节点 · HTTP 403');
  await shot(page, 'u1-apply-restored');
});

test('U1 S6: hy2 SNI rule errors, cert/pin warning, sent as typed', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await loginQwrt(page);
  const m = await openDeploy(page);
  await m.getByLabel('协议', { exact: true }).selectOption('hysteria2');
  const sni = m.getByLabel('SNI', { exact: true });
  await expect(sni).toBeVisible();
  await sni.fill('Edge_A..internal');
  await expect(m.locator('.hn-sni-msg .hn-err-code')).toHaveCount(3);
  await expect(m.locator('.hn-sni-warn')).toBeHidden();
  await sni.fill('qa-edge.internal');
  await expect(m.locator('.hn-sni-msg .hn-err-code')).toHaveCount(0);
  await expect(m.locator('.hn-sni-warn')).toBeVisible();
  await m.getByLabel('端口', { exact: true }).fill('24443');
  await m.getByLabel('节点名', { exact: true }).fill('qa_hy_1');
  await m.getByLabel('一次性部署令牌', { exact: true }).fill(CANARY_PAT);
  await m.locator('button[data-action="deploy"]').click();
  await expect(m.locator('.hn-deploy-result')).toBeVisible({ timeout: 20_000 });
  const sent = callsOf(await stub.log(), 'task_start_vps_deploy');
  expect(sent).toHaveLength(1);
  expect(sent[0].params.sni).toBe('qa-edge.internal');
  expect(sent[0].params.dest).toBe('');
});

test('U1 S6: VPS cleanup with typed VPS id; notes shown; confirm = String(vps_id); token gone', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await page.locator('.hn-cleanup-entry').getByRole('button', { name: 'VPS 清理…' }).click();
  const m = modal(page, 'vps-cleanup');
  for (const t of ['不会自动应用', '路由器侧已导入的节点需在 LuCI 手动删除', '不修改防火墙']) await expect(m).toContainText(t);
  const go = m.locator('button[data-action="cleanup"]');
  await expect(go).toBeDisabled();
  await expect(m).toContainText('输入 VPS 编号 1 以确认');
  await m.getByLabel('确认编号').fill('qa-nz-a');
  await expect(go).toBeDisabled();
  await m.getByLabel('确认编号').fill('1');
  await expect(go).toBeEnabled();
  await m.getByLabel('协议', { exact: true }).selectOption('hysteria2');
  await m.getByLabel('一次性部署令牌', { exact: true }).fill(CANARY_PAT);
  await shot(page, 'u1-cleanup-ready');
  await go.click();
  await expect(m.locator('.hn-deploy-result')).toContainText('仍有 1 个已导入的节点未被删除', { timeout: 20_000 });
  const sent = callsOf(await stub.log(), 'task_start_vps_cleanup');
  expect(sent.map((e) => e.params)).toEqual([{ vps_id: 1, mode: 'remove', protocol: 'hysteria2', confirm: '1', deploy_pat: '<redacted:canary>' }]);
  await expect(m.getByLabel('一次性部署令牌', { exact: true })).toHaveCount(0);
});

test('U1 S7: active probe sends scope active and shows the server cooldown countdown', async ({ page, stub }) => {
  await stub.reset({ contract: 2, probeCooldown: 3 });
  await loginQwrt(page);
  const b = page.locator('.hn-probe').getByRole('button', { name: '探测当前出口' });
  await b.click();
  const cd = page.locator('.hn-probe .hn-cool');
  await expect(cd).toContainText('秒后可再次探测');
  await expect(b).toBeDisabled();
  await shot(page, 'u1-probe-cooldown');
  await expect(cd).toHaveText('', { timeout: 6_000 });
  await expect(b).toBeEnabled();
  expect(callsOf(await stub.log(), 'task_start_probe').map((e) => e.params)).toEqual([{ scope: 'active' }]);
});

test('UI-F32: at 390 px the deploy dialog is a full-width bottom sheet with a sticky footer', async ({ page, stub }) => {
  await stub.reset({ contract: 2 });
  await page.setViewportSize({ width: 390, height: 844 });
  await loginQwrt(page);
  const m = await openDeploy(page);
  const box = (await m.locator('.hn-modal').boundingBox())!;
  expect(box.width).toBeGreaterThanOrEqual(389);
  expect(Math.round(box.y + box.height)).toBeGreaterThanOrEqual(843);
  const foot = (await m.locator('.hn-modal-foot').boundingBox())!;
  expect(foot.y + foot.height).toBeLessThanOrEqual(844.5);
  for (const b of await m.locator('.hn-modal-foot .btn').all()) expect((await b.boundingBox())!.height).toBeGreaterThanOrEqual(40);
  await noHorizontalOverflow(page, 'UI-F32 deploy 390');
  await shot(page, 'u1-f32-deploy-390');
});
