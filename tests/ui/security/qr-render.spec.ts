import { test, expect, applyTheme, shot } from '../fixtures';
import jsQR from 'jsqr';

// Payloads covering versions 1..15: 8-bit and 16-bit length fields, single
// and multiple RS blocks, and the version information area (v7+). Synthetic
// text only.
const PAYLOADS = [
  'a',
  'HN-QA-0001',
  'x'.repeat(17),
  'x'.repeat(18),
  'qa://example.invalid/item?id=0001&k=' + 'z'.repeat(40),
  'y'.repeat(100),
  'w'.repeat(160),
  '中文负载-' + 'v'.repeat(200),
  'u'.repeat(300),
  't'.repeat(520)
];

async function mountQr(page: import('@playwright/test').Page, text: string, px: number) {
  return page.evaluate(([t, p]) => {
    const HN = (window as any).HomeNet;
    const box = document.getElementById('box')!;
    while (box.firstChild) box.removeChild(box.firstChild);
    const svg = HN.createQr(document, t, p);
    box.appendChild(svg);
    return svg.tagName.toLowerCase();
  }, [text, px] as const);
}

// Rasterise the mounted SVG in the page and hand the pixels to jsQR in Node.
async function rasterise(page: import('@playwright/test').Page, scale: number) {
  return page.evaluate(async (k) => {
    const svg = document.querySelector('#box svg') as SVGSVGElement;
    const size = Number(svg.getAttribute('viewBox')!.split(' ')[2]);
    const w = size * k;
    const clone = svg.cloneNode(true) as SVGSVGElement;
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clone.setAttribute('width', String(w));
    clone.setAttribute('height', String(w));
    const src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(clone));
    const img = new Image();
    await new Promise((ok, no) => { img.onload = ok; img.onerror = no; img.src = src; });
    const c = document.createElement('canvas');
    c.width = w; c.height = w;
    const g = c.getContext('2d')!;
    g.drawImage(img, 0, 0);
    const d = g.getImageData(0, 0, w, w).data;
    return { w, size, data: Array.from(d) };
  }, scale);
}

test('QR decodes back to the exact input (real decoder round trip, v1..v15)', async ({ page }) => {
  await page.goto('/__qa/harness.html');
  const failures: string[] = [];
  for (const text of PAYLOADS) {
    expect(await mountQr(page, text, 0)).toBe('svg');
    const r = await rasterise(page, 6);
    const code = jsQR(Uint8ClampedArray.from(r.data), r.w, r.w, { inversionAttempts: 'dontInvert' });
    if (!code || code.data !== text) failures.push(`${text.length} chars (v${(r.size - 8 - 17) / 4}): ${code ? 'decoded different text' : 'not decodable'}`);
  }
  expect(failures).toEqual([]);
});

test('QR in dark mode: white container, black modules, 4-module quiet zone', async ({ page }) => {
  await applyTheme(page, 'dark');
  await page.goto('/__qa/harness.html?theme=dark');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  expect(await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(true);
  await mountQr(page, 'qa://example.invalid/item?id=0001', 232);
  const css = await page.evaluate(() => {
    const svg = document.querySelector('#box svg')!;
    const rect = svg.querySelector('rect')!;
    const path = svg.querySelector('path')!;
    const vb = svg.getAttribute('viewBox')!.split(' ').map(Number);
    return {
      bg: getComputedStyle(svg).backgroundColor,
      rectFill: getComputedStyle(rect).fill,
      fg: getComputedStyle(path).fill,
      vb,
      d: path.getAttribute('d')!,
      body: getComputedStyle(document.body).backgroundColor
    };
  });
  expect(css.body).not.toBe('rgb(255, 255, 255)'); // the page really is dark
  expect(css.bg).toBe('rgb(255, 255, 255)');
  expect(css.rectFill).toBe('rgb(255, 255, 255)');
  expect(css.fg).toBe('rgb(0, 0, 0)');
  // Quiet zone from the viewBox and the module grid: viewBox = n + 8 and every
  // dark module lies inside [4, n + 4).
  const [x0, y0, vw, vh] = css.vb;
  expect([x0, y0, vw]).toEqual([0, 0, vh]);
  const n = vw - 8;
  expect((n - 17) % 4).toBe(0);
  const mods = [...css.d.matchAll(/M(\d+) (\d+)h1v1h-1z/g)].map((m) => [Number(m[1]), Number(m[2])]);
  expect(mods.length).toBeGreaterThan(0);
  expect(css.d.replace(/M\d+ \d+h1v1h-1z/g, '')).toBe('');
  const xs = mods.map((m) => m[0]), ys = mods.map((m) => m[1]);
  expect(Math.min(...xs)).toBe(4);
  expect(Math.min(...ys)).toBe(4);
  expect(Math.max(...xs)).toBe(n + 3);
  expect(Math.max(...ys)).toBe(n + 3);
  // Rendered pixels: the outer 4-module band is pure white, the finder corner is black.
  const r = await rasterise(page, 4);
  const k = 4, band = 4 * k;
  let nonWhite = 0;
  for (let y = 0; y < r.w; y++)
    for (let x = 0; x < r.w; x++) {
      if (x >= band && x < r.w - band && y >= band && y < r.w - band) continue;
      const i = (y * r.w + x) * 4;
      if (r.data[i] !== 255 || r.data[i + 1] !== 255 || r.data[i + 2] !== 255) nonWhite++;
    }
  expect(nonWhite).toBe(0);
  const corner = (band + 1) * r.w * 4 + (band + 1) * 4;
  expect(r.data.slice(corner, corner + 3)).toEqual([0, 0, 0]);
  await shot(page, 'qr-dark');
});
