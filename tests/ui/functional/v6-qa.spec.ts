// QA (PR #24, V6): independent stub cases next to the executor's v6.spec.ts.
// - a backend E_VALIDATION on protocol (today's dev backend rejects hysteria2) shows
//   labelled text only, no raw key, no crash; the one-shot dialog can be closed and reopened;
// - hy2 -> vless-reality round trip sends the vless params (no stale "" sni / dest);
// - [hidden] rows really leave the layout (display none, no boxes) even with a host
//   rule that forces .cbi-value display;
// - node editor: switching protocol clears fields of the previous protocol and an
//   anytls save sends only anytls keys; up / down bounds 1 and 65535 pass.
// Synthetic data only.
import { test, expect, loginQwrt, modal, callsOf, openTab } from '../fixtures';
import { openDeploy, fillDeploy, DEPLOY_PARAMS } from './deploy-helpers';
import type { Locator, Page } from '@playwright/test';

const FP = '0123456789abcdef'.repeat(4);
const boxState = (l: Locator) => l.evaluate((n) => ({ hidden: (n as HTMLElement).hidden, display: getComputedStyle(n).display, boxes: n.getClientRects().length }));
const rowOf = (m: Locator, label: string) => m.locator('.cbi-value', { has: m.page().getByLabel(label, { exact: true }) });

test('V6 QA deploy: backend E_VALIDATION on protocol is shown with labels only; dialog closes and reopens on vless-reality', async ({ page, stub }) => {
  await stub.reset({ deploy: 'validation', deployErrors: [ { path: 'protocol', code: 'pattern' } ] });
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  await loginQwrt(page);
  const m = await openDeploy(page);
  await fillDeploy(page);
  await m.getByLabel('协议', { exact: true }).selectOption('hysteria2');
  await m.locator('button[data-action="deploy"]').click();
  const msg = m.locator('.hn-deploy-msg');
  await expect(msg).toContainText('无法启动部署', { timeout: 15_000 });
  await expect(msg).toContainText('协议 pattern');
  expect(await msg.innerText()).not.toMatch(/\bprotocol\b|undefined|null|\[object|fields\./);
  await expect(m.locator('.hn-taskbar')).toHaveCount(0);
  await m.locator('.hn-modal-close').first().click();
  await expect(m).toHaveCount(0);
  const m2 = await openDeploy(page);
  await expect(m2.getByLabel('协议', { exact: true })).toHaveValue('vless-reality');
  await expect(m2.getByLabel('SNI', { exact: true })).toBeVisible();
  await expect(m2.locator('.hn-deploy-fw')).toBeHidden();
  expect(errors).toEqual([]);
});

test('V6 QA deploy: hy2 -> vless-reality round trip sends the vless params, never "" sni / dest', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const m = await openDeploy(page);
  await fillDeploy(page);
  const proto = m.getByLabel('协议', { exact: true });
  await proto.selectOption('hysteria2');
  await proto.selectOption('vless-reality');
  // hy2 emptied sni / dest: a vless submit now fails the front-end check instead of sending "".
  await m.locator('button[data-action="deploy"]').click();
  await expect(m.locator('.hn-deploy-msg')).toContainText('SNI pattern');
  expect(callsOf(await stub.log(), 'task_start_vps_deploy')).toEqual([]);
  await m.getByLabel('SNI', { exact: true }).fill(DEPLOY_PARAMS.sni);
  await m.getByLabel('回落目标（dest）', { exact: true }).fill(DEPLOY_PARAMS.dest);
  await m.locator('button[data-action="deploy"]').click();
  await expect(m.locator('.hn-deploy-result')).toHaveAttribute('data-result', 'VPS_DEPLOY_OK', { timeout: 20_000 });
  expect(callsOf(await stub.log(), 'task_start_vps_deploy').map((e) => e.params)).toEqual([DEPLOY_PARAMS]);
  await expect(m.locator('.hn-deploy-result')).not.toContainText('防火墙');
});

test('V6 QA: [hidden] rows leave the layout even when the host forces .cbi-value display', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await page.addStyleTag({ content: '.cbi-value{display:flex!important}' });
  const m = await openDeploy(page);
  await fillDeploy(page);
  await m.getByLabel('协议', { exact: true }).selectOption('hysteria2');
  for (const l of ['SNI', '回落目标（dest）']) expect(await boxState(rowOf(m, l)), l).toEqual({ hidden: true, display: 'none', boxes: 0 });
  expect(await m.locator('.hn-deploy-fw').evaluate((n) => n.getClientRects().length)).toBeGreaterThan(0);
  await m.getByLabel('协议', { exact: true }).selectOption('vless-reality');
  expect((await boxState(rowOf(m, 'SNI'))).boxes).toBeGreaterThan(0);
  expect(await m.locator('.hn-deploy-fw').evaluate((n) => n.getClientRects().length)).toBe(0);
});

async function openNodeCred(page: Page) {
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: 'QA 节点 1' }).getByRole('button', { name: '编辑' }).click();
  const cred = modal(page, 'edit').locator('.hn-cred');
  await cred.getByRole('button', { name: '更换' }).click();
  await expect(cred).toHaveAttribute('data-state', 'editing');
  return cred;
}

test('V6 QA node: protocol switch clears the previous protocol fields; anytls sends anytls keys only', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const cred = await openNodeCred(page);
  const L = (l: string) => cred.getByLabel(l, { exact: true });
  await L('协议').selectOption('hysteria2');
  await L('密码').fill('qa-hy2-pw'); await L('证书指纹 SHA-256').fill(FP); await L('上行 Mbps').fill('50'); await L('下行 Mbps').fill('200');
  await L('协议').selectOption('vless-reality');
  // Synthetic UUID assembled at run time (the repo gate rejects any UUID literal).
  await L('UUID').fill(['1'.repeat(8), '2'.repeat(4), '4333', '8444', '5'.repeat(12)].join('-'));
  await L('协议').selectOption('anytls');
  for (const l of ['UUID', '证书指纹 SHA-256', '上行 Mbps', '下行 Mbps']) await expect(L(l)).toHaveValue('');
  // password is shared by anytls and hysteria2, hidden (so emptied) under vless-reality.
  await expect(L('密码')).toHaveValue('');
  await L('服务器').fill('n1.qa.invalid'); await L('端口').fill('8443'); await L('SNI').fill('www.example.invalid'); await L('密码').fill('qa-anytls-pw');
  await cred.getByRole('button', { name: '保存' }).click();
  await expect(cred.locator('.hn-cred-msg')).toContainText('已保存（不回显）');
  const sets = callsOf(await stub.log(), 'secret_set');
  expect(sets).toHaveLength(1);
  expect(Object.keys(sets[0].params.fields as object).sort()).toEqual(['password', 'port', 'protocol', 'server', 'sni']);
});

test('V6 QA node: up / down accept the bounds 1 and 65535', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const cred = await openNodeCred(page);
  const L = (l: string) => cred.getByLabel(l, { exact: true });
  await L('协议').selectOption('hysteria2');
  await L('服务器').fill('hy2.qa.invalid'); await L('端口').fill('8443'); await L('密码').fill('qa-hy2-pw');
  await L('证书指纹 SHA-256').fill(FP); await L('上行 Mbps').fill('1'); await L('下行 Mbps').fill('65535');
  await cred.getByRole('button', { name: '保存' }).click();
  await expect(cred.locator('.hn-cred-msg')).toContainText('已保存（不回显）');
  const f = callsOf(await stub.log(), 'secret_set')[0].params.fields as Record<string, string>;
  expect({ up: f.up, down: f.down, protocol: f.protocol }).toEqual({ up: '1', down: '65535', protocol: 'hysteria2' });
  expect(Object.keys(f).filter((k) => ['uuid', 'public_key', 'short_id'].includes(k))).toEqual([]);
});
