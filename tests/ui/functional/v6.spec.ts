// V6 (luci-app-homenet 1.0.0-16, zero Go change): deploy protocol select
// (vless-reality | hysteria2), hysteria2 node fields (fingerprint / up / down),
// UDP firewall reminder, UI-F31 (audit "unknown" rows in --hn-muted).
// Synthetic data only; the stub follows the PR-C contract (hy2: sni = dest = "").
import { test, expect, loginQwrt, openTab, modal, callsOf, contrasts, markText, noHorizontalOverflow, shot, elShot, HOSTS, setHostBg, expectHostSync, rootVarColor, CANARY_PAT } from '../fixtures';
import { openDeploy, fillDeploy, DEPLOY_PARAMS } from './deploy-helpers';
import type { Page } from '@playwright/test';

const FW = '需在 VPS 防火墙手动放行 UDP 端口；本工具不会修改防火墙';
const FP = '0123456789abcdef'.repeat(4);
const KEYS = ['auto_import', 'deploy_pat', 'dest', 'node_name', 'port', 'protocol', 'region', 'sni', 'vps_id'];

async function pickHy2(page: Page) {
  const m = await openDeploy(page);
  await fillDeploy(page);
  await m.getByLabel('协议', { exact: true }).selectOption('hysteria2');
  return m;
}

test('V6 deploy: protocol switch shows / hides sni and dest and the firewall reminder', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const m = await openDeploy(page);
  await fillDeploy(page);
  await expect(m.getByLabel('SNI', { exact: true })).toBeVisible();
  await expect(m.getByLabel('回落目标（dest）', { exact: true })).toBeVisible();
  await expect(m.locator('.hn-deploy-fw')).toBeHidden();
  await shot(page, 'v6-deploy-vless');
  await m.getByLabel('协议', { exact: true }).selectOption('hysteria2');
  await expect(m.getByLabel('SNI', { exact: true })).toBeHidden();
  await expect(m.getByLabel('回落目标（dest）', { exact: true })).toBeHidden();
  await expect(m.locator('.hn-deploy-fw')).toBeVisible();
  await expect(m.locator('.hn-deploy-fw')).toHaveText(FW);
  await shot(page, 'v6-deploy-hy2');
  // Back to vless-reality: rows return, emptied (hy2 cleared them).
  await m.getByLabel('协议', { exact: true }).selectOption('vless-reality');
  await expect(m.getByLabel('SNI', { exact: true })).toBeVisible();
  await expect(m.getByLabel('SNI', { exact: true })).toHaveValue('');
  await expect(m.locator('.hn-deploy-fw')).toBeHidden();
  expect(callsOf(await stub.log(), 'task_start_vps_deploy')).toEqual([]);
});

test('V6 deploy: hysteria2 sends the 9 keys with sni / dest "" (intercepted /ubus body); result shows the UDP port', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const bodies: string[] = [];
  page.on('request', (r) => { if (r.url().includes('/ubus') && r.postData()?.includes('task_start_vps_deploy')) bodies.push(r.postData()!); });
  const m = await pickHy2(page);
  await m.locator('button[data-action="deploy"]').click();
  await expect(m.locator('.hn-deploy-result')).toHaveAttribute('data-result', 'VPS_DEPLOY_OK', { timeout: 20_000 });
  expect(bodies).toHaveLength(1);
  const sent = JSON.parse(bodies[0]).params[3];
  expect(Object.keys(sent).filter((k) => k !== 'ubus_rpc_session').sort()).toEqual(KEYS);
  expect({ protocol: sent.protocol, sni: sent.sni, dest: sent.dest, port: sent.port, deploy_pat: sent.deploy_pat })
    .toEqual({ protocol: 'hysteria2', sni: '', dest: '', port: 24443, deploy_pat: CANARY_PAT });
  expect(callsOf(await stub.log(), 'task_start_vps_deploy').map((e) => e.params))
    .toEqual([{ ...DEPLOY_PARAMS, protocol: 'hysteria2', sni: '', dest: '' }]);
  const res = m.locator('.hn-deploy-result');
  await expect(res).toContainText(FW + '：udp/24443');
  await noHorizontalOverflow(page, 'hy2 deploy result');
  await elShot(m.locator('.hn-modal'), 'v6-deploy-hy2-result-fw');
});

test('V6 deploy: vless-reality submit is unchanged (exact params, no firewall reminder)', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const m = await openDeploy(page);
  await fillDeploy(page);
  await m.locator('button[data-action="deploy"]').click();
  await expect(m.locator('.hn-deploy-result')).toHaveAttribute('data-result', 'VPS_DEPLOY_OK', { timeout: 20_000 });
  expect(callsOf(await stub.log(), 'task_start_vps_deploy').map((e) => e.params)).toEqual([DEPLOY_PARAMS]);
  await expect(m.locator('.hn-deploy-result')).not.toContainText('防火墙');
});

async function openNodeCred(page: Page) {
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: 'QA 节点 1' }).getByRole('button', { name: '编辑' }).click();
  const cred = modal(page, 'edit').locator('.hn-cred');
  await cred.getByRole('button', { name: '更换' }).click();
  await expect(cred).toHaveAttribute('data-state', 'editing');
  return cred;
}

test('V6 node: hysteria2 shows password / fingerprint / up / down; vless-only fields hidden; protocol enum includes hysteria2', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const cred = await openNodeCred(page);
  const proto = cred.getByLabel('协议', { exact: true });
  await expect(proto.locator('option')).toHaveText(['vless-reality', 'anytls', 'hysteria2']);
  await expect(cred.getByLabel('UUID', { exact: true })).toBeVisible();
  await expect(cred.getByLabel('证书指纹 SHA-256', { exact: true })).toBeHidden();
  await proto.selectOption('hysteria2');
  for (const l of ['服务器', '端口', 'SNI', '密码', '证书指纹 SHA-256', '上行 Mbps', '下行 Mbps']) await expect(cred.getByLabel(l, { exact: true })).toBeVisible();
  for (const l of ['UUID', '公钥', 'short_id']) await expect(cred.getByLabel(l, { exact: true })).toBeHidden();
  await noHorizontalOverflow(page, 'node hy2 editor');
  await elShot(modal(page, 'edit').locator('.hn-modal'), 'v6-node-hy2-fields');
});

test('V6 node: fingerprint pre-check blocks upper case / colons; a valid hy2 node sends only hy2 keys', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  let cred = await openNodeCred(page);
  const fill = async (fp: string) => {
    await cred.getByLabel('协议', { exact: true }).selectOption('hysteria2');
    await cred.getByLabel('服务器', { exact: true }).fill('hy2.qa.invalid');
    await cred.getByLabel('端口', { exact: true }).fill('8443');
    await cred.getByLabel('密码', { exact: true }).fill('qa-synthetic-pw');
    await cred.getByLabel('证书指纹 SHA-256', { exact: true }).fill(fp);
    await cred.getByLabel('下行 Mbps', { exact: true }).fill('200');
    await cred.getByRole('button', { name: '保存' }).click();
  };
  for (const bad of [FP.toUpperCase(), FP.match(/../g)!.join(':')]) {
    await fill(bad);
    await expect(cred.locator('.hn-cred-msg')).toContainText('证书指纹 SHA-256 pattern');
    await cred.getByRole('button', { name: '更换' }).click();
  }
  expect(callsOf(await stub.log(), 'secret_set')).toEqual([]);
  await fill(FP);
  await expect(cred.locator('.hn-cred-msg')).toContainText('已保存（不回显）');
  const sets = callsOf(await stub.log(), 'secret_set');
  expect(sets).toHaveLength(1);
  expect(sets[0].params.fields).toEqual({ protocol: 'hysteria2', server: 'hy2.qa.invalid', port: '8443', password: 'qa-synthetic-pw', fingerprint: FP, down: '200' });
});

for (const host of [HOSTS[0], HOSTS[2]]) {
  test(`V6 contrast >= 4.5 and no overflow at 390 px (${host.id})`, async ({ page, stub }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await stub.reset();
    await loginQwrt(page, host.dark ? 'dark' : 'light');
    await setHostBg(page, host.bg, host.fg);
    await expectHostSync(page, host.dark, host.id);
    const m = await pickHy2(page);
    await noHorizontalOverflow(page, `${host.id} hy2 deploy form`);
    await markText(page, '.hn-overlay[data-modal="vps-deploy"] .hn-deploy-form');
    for (const r of await contrasts(page.locator('[data-qa-c]')))
      expect(r.ratio, `${host.id} "${r.text}" fg ${r.fg} bg ${r.bg}`).toBeGreaterThanOrEqual(4.5);
    await shot(page, `v6-deploy-hy2-390-${host.id}`);
    await m.locator('.hn-modal-close').click();
  });
}

test('UI-F31: audit "unknown" rows use --hn-muted, contrast >= 4.5 on a bootstrap-like light host', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page, 'light');
  await page.addStyleTag({ content: ':root{--text-color-medium:#808080} li{color:var(--text-color-medium)}' });
  // Inject one "unknown" finding into the rendered audit list (synthetic, same markup as hn-app.js).
  await openTab(page, '概览');
  await page.evaluate(() => {
    const ul = document.createElement('ul'); ul.className = 'hn-findings';
    const li = document.createElement('li'); li.setAttribute('data-status', 'unknown'); li.textContent = 'qa_unknown unknown：synthetic';
    ul.appendChild(li); ul.id = 'qa-f31'; document.querySelector('.hn-root .hn-page')!.appendChild(ul);
  });
  const li = page.locator('#qa-f31 li');
  expect(await li.evaluate((n) => getComputedStyle(n).color)).toBe(await rootVarColor(page, '--hn-muted'));
  const [r] = await contrasts(li);
  expect(r.ratio, `UI-F31 fg ${r.fg} bg ${r.bg}`).toBeGreaterThanOrEqual(4.5);
});
