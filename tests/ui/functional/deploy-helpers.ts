import { Page } from '@playwright/test';
import { expect, modal, openTab, CANARY_PAT } from '../fixtures';

/** Valid synthetic form values (backend whitelist rules, .invalid names only). */
export const DEPLOY_FORM = { port: '24443', sni: 'qa-sni.invalid', dest: 'qa-dest.invalid:443', node_name: 'qa_node_1' };

/** The exact params one valid submit must send (deploy_pat as logged by the stub: a redaction marker only). */
export const DEPLOY_PARAMS = {
  vps_id: 1, protocol: 'vless-reality', port: 24443, sni: DEPLOY_FORM.sni, dest: DEPLOY_FORM.dest,
  node_name: DEPLOY_FORM.node_name, region: 'QA-RA', auto_import: false, deploy_pat: '<redacted:canary>'
};

export const deployEntry = (page: Page) => page.locator('.hn-nezha-host .hn-deploy-entry');

/** Open "维护与同步" and the one-click deploy dialog (admin session). */
export async function openDeploy(page: Page) {
  await openTab(page, '维护与同步');
  await deployEntry(page).getByRole('button', { name: '一键部署 VPS 节点' }).click();
  const m = modal(page, 'vps-deploy');
  await expect(m).toBeVisible();
  return m;
}

/** Fill every field; values default to DEPLOY_FORM and the canary token. */
export async function fillDeploy(page: Page, over: Partial<typeof DEPLOY_FORM> & { pat?: string } = {}) {
  const m = modal(page, 'vps-deploy');
  const v = { ...DEPLOY_FORM, ...over };
  await m.getByLabel('端口', { exact: true }).fill(v.port);
  await m.getByLabel('SNI', { exact: true }).fill(v.sni);
  await m.getByLabel('回落目标（dest）', { exact: true }).fill(v.dest);
  await m.getByLabel('节点名', { exact: true }).fill(v.node_name);
  await m.getByLabel('一次性部署令牌', { exact: true }).fill(over.pat ?? CANARY_PAT);
  return m;
}

/** Fill and submit; returns the dialog. */
export async function submitDeploy(page: Page, over: Partial<typeof DEPLOY_FORM> & { pat?: string } = {}) {
  const m = await fillDeploy(page, over);
  await m.locator('button[data-action="deploy"]').click();
  return m;
}

/** Every place a token could survive in the page: markup and attributes, form values, storage, cookie. */
export async function tokenHits(page: Page, s: string) {
  return page.evaluate((x) => {
    const hits: string[] = [];
    if (document.documentElement.outerHTML.includes(x)) hits.push('markup');
    for (const n of Array.from(document.querySelectorAll('*')))
      for (const a of Array.from(n.attributes)) if (a.value.includes(x)) hits.push('attr ' + a.name);
    if (Array.from(document.querySelectorAll('input,textarea,select')).some((n) => (n as HTMLInputElement).value.includes(x))) hits.push('value');
    if ((document.body.innerText || '').includes(x)) hits.push('text');
    for (const st of [localStorage, sessionStorage])
      for (let i = 0; i < st.length; i++) if ((st.key(i) || '').includes(x) || (st.getItem(st.key(i)!) || '').includes(x)) hits.push('storage');
    if (document.cookie.includes(x)) hits.push('cookie');
    if (location.href.includes(x)) hits.push('url');
    return hits;
  }, s);
}
