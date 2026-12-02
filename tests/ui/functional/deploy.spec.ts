import { test, expect, loginQwrt, openTab, shot, writesOf, callsOf, modal, CANARY_PAT, READ_DENY, DIAG_DENY, techLogFolded } from '../fixtures';
import { startLoop } from './loop-helpers';
import { openDeploy, fillDeploy, submitDeploy, tokenHits, deployEntry, DEPLOY_PARAMS } from './deploy-helpers';
import type { Page } from '@playwright/test';

// PR-UI-3 one-click VPS deploy (task_start_vps_deploy, admin) plus the
// UI-F14 / F16 / F17 closures. The stub validates the backend's typed
// parameter whitelist and logs deploy_pat only as a redaction marker.

const dlg = (page: Page) => modal(page, 'vps-deploy');
const result = (page: Page) => dlg(page).locator('.hn-deploy-result');
const deploys = async (stub: { log: () => Promise<any> }) => callsOf(await stub.log(), 'task_start_vps_deploy');

for (const who of ['read', 'diag'] as const) {
  test(`${who} session: no one-click deploy entry is rendered at all`, async ({ page, stub }) => {
    await stub.reset({ aclDeny: who === 'read' ? READ_DENY : DIAG_DENY });
    await loginQwrt(page);
    await openTab(page, '维护与同步');
    // Positive control: the Nezha section itself rendered.
    await expect(page.locator('.hn-nezha-host table.hn-vps')).toBeVisible();
    await expect(deployEntry(page)).toHaveCount(0);
    await expect(page.locator('button[data-action="deploy"], .hn-overlay[data-modal="vps-deploy"]')).toHaveCount(0);
    expect(await page.locator('body').innerText()).not.toMatch(/一键部署|部署 VPS/);
    expect(await deploys(stub)).toEqual([]);
  });
}

test('admin session: the deploy entry is shown; form from whitelist and enums, protocol read-only, auto_import unchecked', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await expect(deployEntry(page).locator('h4')).toHaveText('一键部署 VPS 节点（管理员）');
  await expect(deployEntry(page).getByRole('button', { name: '一键部署 VPS 节点' })).toBeEnabled();
  const m = await openDeploy(page);
  await expect(m.getByLabel('目标服务器').locator('option')).toHaveText(['服务器 1', '服务器 2', '服务器 3']);
  await expect(m.getByLabel('地区').locator('option')).toHaveText(['QA-RA', 'QA-RB', 'QA-RC']);
  // V6: protocol is a closed select (vless-reality default | hysteria2), never free text.
  await expect(m.getByLabel('协议', { exact: true }).locator('option')).toHaveText(['vless-reality', 'hysteria2']);
  await expect(m.getByLabel('协议', { exact: true })).toHaveValue('vless-reality');
  expect(await m.getByLabel('协议', { exact: true }).evaluate((n) => n.tagName)).toBe('SELECT');
  await expect(m.locator('input:not([type="checkbox"]):not([type="password"]), select')).toHaveCount(7);
  await expect(m.getByLabel('自动导入')).not.toBeChecked();
  await expect(m.getByLabel('一次性部署令牌')).toHaveAttribute('type', 'password');
  expect(await deploys(stub)).toEqual([]);
});

test('deploy_pat: after submit no password input, the token is nowhere (DOM, attributes, storage, cookie, console, messages, task bar); one exact request', async ({ page, stub }) => {
  await stub.reset({ deploy: 'failed', deployReason: 'pat_scope_insufficient' });
  const consoleText: string[] = [];
  page.on('console', (msg) => consoleText.push(msg.text()));
  const bodies: string[] = [];
  page.on('request', (r) => { if (new URL(r.url()).pathname === '/ubus') bodies.push(r.postData() || ''); });
  await loginQwrt(page);
  await openDeploy(page);
  await fillDeploy(page);
  await expect(dlg(page).getByLabel('一次性部署令牌')).toHaveValue(CANARY_PAT);
  await dlg(page).locator('button[data-action="deploy"]').click();
  // Synchronously on submit: the token input is emptied and gone.
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(result(page)).toHaveAttribute('data-result', 'failed', { timeout: 20_000 });
  await expect(result(page)).toHaveText('部署失败：部署令牌缺少执行或写入权限（pat_scope_insufficient）');
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  expect(await tokenHits(page, CANARY_PAT)).toEqual([]);
  expect(await page.evaluate(() => ({ ls: localStorage.length, ss: sessionStorage.length, ck: document.cookie }))).toEqual({ ls: 0, ss: 0, ck: '' });
  expect(consoleText.filter((t) => t.includes(CANARY_PAT))).toEqual([]);
  for (const t of await page.locator('.hn-taskbar, .hn-deploy-msg, .alert-message').allInnerTexts()) expect(t).not.toContain(CANARY_PAT);
  // Exactly one request carried it (the submit); no later call repeats it.
  expect(bodies.filter((b) => b.includes(CANARY_PAT))).toHaveLength(1);
  expect(JSON.parse(bodies.find((b) => b.includes(CANARY_PAT))!).params[2]).toBe('task_start_vps_deploy');
  const l = await stub.log();
  expect(JSON.stringify(l)).not.toContain(CANARY_PAT);
  expect(callsOf(l, 'task_start_vps_deploy').map((e) => e.params)).toEqual([DEPLOY_PARAMS]);
  // Close: still nothing anywhere.
  await dlg(page).locator('.hn-modal-close').click();
  await expect(dlg(page)).toHaveCount(0);
  expect(await tokenHits(page, CANARY_PAT)).toEqual([]);
  await shot(page, 'deploy-after-close');
});

for (const code of ['VPS_DEPLOY_OK', 'VPS_DEPLOY_IMPORTED'] as const) {
  test(`${code}: guide to 「线路与分流」 only; zero task_start_sync / task_start_apply in all RPC calls`, async ({ page, stub }) => {
    const imported = code === 'VPS_DEPLOY_IMPORTED';
    await stub.reset({ deploy: imported ? 'imported' : 'ok' });
    await loginQwrt(page);
    const m = await openDeploy(page);
    await fillDeploy(page);
    if (imported) await m.getByLabel('自动导入').check();
    await m.locator('button[data-action="deploy"]').click();
    await expect(result(page)).toHaveAttribute('data-result', code, { timeout: 20_000 });
    await expect(result(page).locator('.alert-message')).toHaveText(imported
      ? '已部署并已导入，请前往『线路与分流』手动执行预检与应用'
      : '已部署（未导入），请前往『线路与分流』手动执行预检与应用');
    await expect(m.locator('.hn-deploy-stage')).toHaveText('阶段进度：5 / 5');
    const go = result(page).getByRole('button', { name: '前往「线路与分流」' });
    await expect(go).toBeVisible();
    await shot(page, `deploy-result-${imported ? 'imported' : 'ok'}`);
    let l = await stub.log();
    expect(callsOf(l, 'task_start_vps_deploy').map((e) => e.params)).toEqual([{ ...DEPLOY_PARAMS, auto_import: imported }]);
    expect(callsOf(l, 'task_start_sync')).toHaveLength(0);
    expect(callsOf(l, 'task_start_apply')).toHaveLength(0);
    await go.click();
    await expect(dlg(page)).toHaveCount(0);
    await expect(page.locator('.hn-page[data-page="routing"] h3').first()).toBeVisible();
    // Switching views starts nothing either.
    l = await stub.log();
    expect(writesOf(l).map((e) => e.method)).toEqual(['task_start_vps_deploy']);
    expect(callsOf(l, 'intent_set')).toHaveLength(0);
  });
}

test('auto_import default: unchecked and sent as false', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const m = await openDeploy(page);
  await expect(m.getByLabel('自动导入')).not.toBeChecked();
  await submitDeploy(page);
  await expect(result(page)).toHaveAttribute('data-result', 'VPS_DEPLOY_OK', { timeout: 20_000 });
  const d = await deploys(stub);
  expect(d).toHaveLength(1);
  expect(d[0].params.auto_import).toBe(false);
});

test('E_TIMEOUT: shown as 状态未知, never as failure or success', async ({ page, stub }) => {
  await stub.reset({ deploy: 'timeout' });
  await loginQwrt(page);
  await openDeploy(page);
  await submitDeploy(page);
  await expect(result(page)).toHaveAttribute('data-result', 'unknown', { timeout: 20_000 });
  await expect(result(page)).toContainText('状态未知');
  await techLogFolded(result(page), ['E_TIMEOUT'], 'deploy E_TIMEOUT');
  await expect(dlg(page).locator('.hn-taskbar .hn-task-state')).toHaveText('状态未知');
  await shot(page, 'deploy-result-timeout');
  // Neither a failure nor a success wording anywhere in the dialog.
  expect(await dlg(page).locator('.hn-modal-body').innerText()).not.toMatch(/失败|成功/);
  expect(callsOf(await stub.log(), 'task_start_sync').concat(callsOf(await stub.log(), 'task_start_apply'))).toEqual([]);
});

test('300 s client cap: polls every 2 s, stops after exactly 150 polls and shows 状态未知 (controlled clock)', async ({ page, stub }) => {
  test.setTimeout(180_000);
  await stub.reset({ deploy: 'running' });
  await page.clock.install({ time: new Date('2026-01-01T00:00:00Z') });
  await loginQwrt(page);
  await openDeploy(page);
  await fillDeploy(page);
  await page.clock.pauseAt(new Date('2026-01-01T01:00:00Z'));
  await dlg(page).locator('button[data-action="deploy"]').click();
  const polls = async () => callsOf(await stub.log(), 'task_status').length;
  // Poll k has been answered and rendered (the stub tags each tail with its poll number).
  const seen = (k: number) => expect(dlg(page).locator('.hn-task-log')).toHaveText(new RegExp(`qa poll ${k}$`));
  await seen(1);
  // 2 s cadence: nothing at 1999 ms, the next poll at 2000 ms.
  await page.clock.runFor(1999);
  expect(await polls()).toBe(1);
  await page.clock.runFor(1);
  await seen(2);
  await expect(dlg(page).locator('.hn-deploy-stage')).toHaveText('阶段进度：2 / 5');
  for (let k = 3; k <= 150; k++) {
    await page.clock.runFor(2000);
    await seen(k);
  }
  expect(await polls()).toBe(150);
  await expect(result(page)).toHaveAttribute('data-result', 'unknown');
  await expect(result(page)).toContainText('状态未知');
  // "stage 3/4:" in the tail counts as stage 4 (hn-nezha.js deployStage).
  await expect(dlg(page).locator('.hn-deploy-stage')).toHaveText('阶段进度：4 / 5');
  // Capped: no further polls however long the page waits.
  await page.clock.runFor(60_000);
  expect(await polls()).toBe(150);
  expect(await result(page).innerText()).not.toMatch(/成功|部署失败/);
  await shot(page, 'deploy-result-cap300');
  expect((await deploys(stub)).length).toBe(1);
});

test('VPS_DEPLOY_FAILED: the Chinese reason is shown with its code', async ({ page, stub }) => {
  await stub.reset({ deploy: 'failed', deployReason: 'vps_not_whitelisted' });
  await loginQwrt(page);
  await openDeploy(page);
  await submitDeploy(page);
  await expect(result(page)).toHaveAttribute('data-result', 'failed', { timeout: 20_000 });
  await expect(result(page)).toHaveText('部署失败：服务器不在白名单内（vps_not_whitelisted）');
  await shot(page, 'deploy-result-failed');
});

test('E_PENDING_TX: start refused is shown as the pending-transaction error, no task is tracked', async ({ page, stub }) => {
  await stub.reset({ deploy: 'pending_tx' });
  await loginQwrt(page);
  await openDeploy(page);
  await submitDeploy(page);
  await expect(dlg(page).locator('.hn-deploy-msg')).toHaveText('无法启动部署：存在未完成的事务，只允许回滚（E_PENDING_TX）');
  await expect(result(page)).toHaveCount(0);
  const l = await stub.log();
  expect(callsOf(l, 'task_start_vps_deploy')).toHaveLength(1);
  expect(callsOf(l, 'task_status')).toHaveLength(0);
  expect(await tokenHits(page, CANARY_PAT)).toEqual([]);
});

test('pending transaction: the deploy entry button is disabled, nothing is sent', async ({ page, stub }) => {
  await stub.reset({ pending: true });
  await loginQwrt(page);
  await openTab(page, '维护与同步');
  await expect(page.locator('.hn-txbar')).toBeVisible();
  await expect(deployEntry(page).getByRole('button', { name: '一键部署 VPS 节点' })).toBeDisabled();
  expect(await deploys(stub)).toEqual([]);
});

test('E_VALIDATION: Chinese field labels only, never the raw path', async ({ page, stub }) => {
  await stub.reset({ deploy: 'validation', deployErrors: [{ path: 'vps_id', code: 'enum' }, { path: 'odd.path[0]', code: 'pattern' }] });
  await loginQwrt(page);
  await openDeploy(page);
  await submitDeploy(page);
  const msg = dlg(page).locator('.hn-deploy-msg');
  await expect(msg).toHaveText('无法启动部署：校验未通过（E_VALIDATION）：目标服务器 enum，字段 pattern');
  const t = await msg.innerText();
  expect(t).not.toContain('vps_id');
  expect(t).not.toContain('odd.path');
  await shot(page, 'deploy-validation');
});

test('E_VALIDATION path=deploy_pat (token rejected by the backend): label 一次性部署令牌, raw path and token absent', async ({ page, stub }) => {
  await stub.reset({ deployPatReject: true });
  await loginQwrt(page);
  await openDeploy(page);
  await submitDeploy(page);
  const msg = dlg(page).locator('.hn-deploy-msg');
  await expect(msg).toHaveText('无法启动部署：校验未通过（E_VALIDATION）：一次性部署令牌 pattern');
  expect(await msg.innerText()).not.toContain('deploy_pat');
  expect(await tokenHits(page, CANARY_PAT)).toEqual([]);
  expect((await deploys(stub)).map((e) => e.params.deploy_pat)).toEqual(['<redacted:canary>']);
});

test('empty whitelist: submit disabled with a hint, nothing can be sent', async ({ page, stub }) => {
  await stub.reset({ emptyWhitelist: true });
  await loginQwrt(page);
  const m = await openDeploy(page);
  const go = m.locator('button[data-action="deploy"]');
  await expect(go).toBeDisabled();
  await expect(m.getByLabel('目标服务器')).toBeDisabled();
  await expect(m.locator('.hn-deploy-msg')).toContainText('服务器白名单为空');
  await fillDeploy(page);
  await go.click({ force: true });
  await shot(page, 'deploy-whitelist-empty');
  expect(await deploys(stub)).toEqual([]);
});

for (const how of ['button', 'overlay', 'escape'] as const) {
  test(`local check fails (bad port): token kept until closed by ${how}, then 0 copies in the DOM; nothing sent`, async ({ page, stub }) => {
    await stub.reset();
    await loginQwrt(page);
    const m = await openDeploy(page);
    await submitDeploy(page, { port: '80' });
    await expect(m.locator('.hn-deploy-msg')).toHaveText('校验未通过（E_VALIDATION）：端口 pattern');
    // Not submitted: the token may stay in its own input (and only there).
    await expect(m.getByLabel('一次性部署令牌')).toHaveValue(CANARY_PAT);
    expect(await deploys(stub)).toEqual([]);
    if (how === 'button') await m.locator('.hn-modal-close').click();
    if (how === 'overlay') await m.click({ position: { x: 3, y: 3 } });
    if (how === 'escape') await page.keyboard.press('Escape');
    await expect(dlg(page)).toHaveCount(0);
    await expect(page.locator('input[type="password"]')).toHaveCount(0);
    expect(await tokenHits(page, CANARY_PAT)).toEqual([]);
    expect(await deploys(stub)).toEqual([]);
  });
}

test('enums.node_modes missing (older backend): node mode select disabled with the upgrade hint; stored mode kept', async ({ page, stub }) => {
  await stub.reset({ noNodeModes: true });
  await loginQwrt(page);
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: 'QA 节点 1' }).getByRole('button', { name: '编辑' }).click();
  const ed = modal(page, 'edit');
  const sel = ed.getByLabel('模式', { exact: true });
  await expect(sel).toBeDisabled();
  await expect(ed.locator('.hn-field-off')).toHaveText('后端版本过旧，需升级 homenet ≥ 1.0.0-10');
  await shot(page, 'node-modes-missing-dialog');
  await ed.getByRole('button', { name: '保存到草稿' }).click();
  const m = await startLoop(page);
  await expect(m.locator('.hn-step').first()).toBeVisible();
  await expect.poll(async () => callsOf(await stub.log(), 'intent_set').length).toBe(1);
  const sent = callsOf(await stub.log(), 'intent_set')[0].params.intent as any;
  expect(sent.self_nodes[0].mode).toBe('direct');
});

test('enums.node_modes present: the mode select is enabled and offers exactly the enum', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: 'QA 节点 1' }).getByRole('button', { name: '编辑' }).click();
  const sel = modal(page, 'edit').getByLabel('模式', { exact: true });
  await expect(sel).toBeEnabled();
  expect(await sel.locator('option').evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value))).toEqual(['', 'direct', 'relay']);
  await expect(modal(page, 'edit').locator('.hn-field-off')).toHaveCount(0);
});

test('empty generation_id in the report: 应用 cannot be clicked, no task_start_apply', async ({ page, stub }) => {
  await stub.reset({ report: 'clean', reportNoGen: true });
  await loginQwrt(page);
  await openTab(page, '线路与分流');
  await page.locator('.hn-page[data-page="routing"] .hn-row', { hasText: '基础落地与全局' }).getByRole('button', { name: '编辑' }).click();
  await modal(page, 'edit').getByLabel('探活间隔（秒）').fill('600');
  await modal(page, 'edit').getByRole('button', { name: '保存到草稿' }).click();
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeVisible({ timeout: 20_000 });
  await expect(apply).toBeDisabled();
  await expect(m).toContainText('预检结果缺少代际（generation_id），已禁止应用');
  await apply.click({ force: true });
  await expect(modal(page, 'apply-confirm')).toHaveCount(0);
  await shot(page, 'apply-no-generation');
  const l = await stub.log();
  expect(callsOf(l, 'render_report')).toHaveLength(1);
  expect(callsOf(l, 'task_start_apply')).toHaveLength(0);
});

// Final-review P1 (round 2): the stub's host rule equals the backend's
// (deploy.go:118 validHost + vault.ValidDomain). The page's own pre-check is
// bypassed by calling api.startVpsDeploy directly.
test('backend host rule: sni / dest hosts with bad labels get E_VALIDATION (sni / dest) and create no task; a valid hyphenated host is accepted', async ({ page, stub }) => {
  await stub.reset();
  await loginQwrt(page);
  const base = { vps_id: 1, protocol: 'vless-reality', port: 24443, sni: 'qa-sni.invalid', dest: 'qa-dest.invalid:443',
    node_name: 'qa_node_1', region: 'QA-RA', auto_import: false, deploy_pat: CANARY_PAT };
  const cases = [{ sni: '-ab.example' }, { sni: 'a..example' }, { sni: 'example.' }, { dest: 'ab-.cd:443' }, { sni: 'a-b.example' }];
  const out = await page.evaluate(async ({ base, cases, pass }) => {
    const HN = (window as any).HomeNet;
    const api = HN.createApi(HN.pickTransport({ kind: 'qwrt', endpoint: '/ubus', onAuthRequired: () => ({ username: 'root', password: pass }) }));
    const res: unknown[] = [];
    for (const c of cases) {
      const r = await api.startVpsDeploy({ ...base, ...c });
      res.push(r.ok ? { ok: true, task_id: r.data.task_id, action: r.data.action } : { ok: false, code: r.code, errors: r.errors });
    }
    return res;
  }, { base, cases, pass: 'qa-fixture-pw' });
  expect(out).toEqual([
    { ok: false, code: 'E_VALIDATION', errors: [{ path: 'sni', code: 'pattern' }] },
    { ok: false, code: 'E_VALIDATION', errors: [{ path: 'sni', code: 'pattern' }] },
    { ok: false, code: 'E_VALIDATION', errors: [{ path: 'sni', code: 'pattern' }] },
    { ok: false, code: 'E_VALIDATION', errors: [{ path: 'dest', code: 'pattern' }] },
    // The first and only task: the four rejected calls created none.
    { ok: true, task_id: 't-20260101T000000Z-00000001', action: 'vps_deploy' }
  ]);
  const l = await stub.log();
  expect(callsOf(l, 'task_start_vps_deploy').map((e) => [e.params.sni, e.params.dest, e.reply])).toEqual([
    ['-ab.example', 'qa-dest.invalid:443', 'status 0'], ['a..example', 'qa-dest.invalid:443', 'status 0'],
    ['example.', 'qa-dest.invalid:443', 'status 0'], ['qa-sni.invalid', 'ab-.cd:443', 'status 0'],
    ['a-b.example', 'qa-dest.invalid:443', 'status 0']
  ]);
  expect(callsOf(l, 'task_status')).toEqual([]);
  expect(JSON.stringify(l)).not.toContain(CANARY_PAT);
  expect(await page.evaluate((x) => document.documentElement.outerHTML.includes(x), CANARY_PAT)).toBe(false);
});