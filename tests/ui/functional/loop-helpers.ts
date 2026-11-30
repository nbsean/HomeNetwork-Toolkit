import { Page } from '@playwright/test';
import { expect, modal } from '../fixtures';

/** Click "检查并生效" on the visible draft bar and wait for the review step. */
export async function startLoop(page: Page) {
  const bar = page.locator('.hn-draftbar:visible');
  await expect(bar).toBeVisible();
  await bar.getByRole('button', { name: '检查并生效' }).click();
  return modal(page, 'apply-loop');
}

/** Run the full loop on a clean report: review -> confirm -> apply ends. */
export async function runLoopToApply(page: Page) {
  const m = await startLoop(page);
  const apply = m.locator('button[data-action="apply"]');
  await expect(apply).toBeEnabled({ timeout: 20_000 });
  await apply.click();
  const cm = modal(page, 'apply-confirm');
  await expect(cm).toBeVisible();
  await cm.getByRole('button', { name: '确认应用' }).click();
  await expect(m.locator('.hn-step').last()).toContainText('应用结束', { timeout: 20_000 });
  await m.locator('.hn-modal-close').click();
  await expect(m).toHaveCount(0);
}
