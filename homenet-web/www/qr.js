/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Offline QR SVG encoder (ISO/IEC 18004 byte mode, ECC-L, V1-V14). Copied verbatim from the v1.3.0-ref visual mother template (lines 941-1200). White background, 4-module quiet zone, zero network. */
(function (g) {
'use strict';
  const OfflineQR = (function () {
    const EXP = new Uint8Array(512);
    const LOG = new Uint8Array(256);
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

    function mul(a, b) { return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]]; }

    function rsPoly(ecLen) {
      let p = [1];
      for (let i = 0; i < ecLen; i++) {
        const next = new Array(p.length + 1).fill(0);
        const f = EXP[i];
        for (let j = 0; j < p.length; j++) {
          next[j] ^= p[j];
          next[j + 1] ^= mul(p[j], f);
        }
        p = next;
      }
      return p;
    }

    function rsEncode(data, ecLen) {
      const g = rsPoly(ecLen);
      const out = new Uint8Array(ecLen);
      for (let i = 0; i < data.length; i++) {
        const factor = data[i] ^ out[0];
        for (let j = 0; j < ecLen - 1; j++) out[j] = out[j + 1];
        out[ecLen - 1] = 0;
        if (factor !== 0) {
          for (let j = 0; j < ecLen; j++) out[j] ^= mul(g[j + 1], factor);
        }
      }
      return out;
    }

    // [ecPerBlock, g1Count, g1Data, g2Count, g2Data, byteCap] (ECC-L)
    const VER = [
      null,
      [7,  1, 19,  0,  0,  17],
      [10, 1, 34,  0,  0,  32],
      [15, 1, 55,  0,  0,  53],
      [20, 1, 80,  0,  0,  78],
      [26, 1, 108, 0,  0, 106],
      [18, 2, 68,  0,  0, 134],
      [20, 2, 78,  0,  0, 154],
      [24, 2, 97,  0,  0, 192],
      [30, 2, 116, 0,  0, 230],
      [18, 2, 68,  2, 69, 271],
      [20, 4, 81,  0,  0, 321],
      [24, 2, 92,  2, 93, 367],
      [26, 4, 107, 0,  0, 425],
      [30, 3, 115, 1, 116, 458]
    ];

    const ALIGN = [
      null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
      [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
      [6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66]
    ];

    function formatBitsL(mask) {
      const data = (1 << 3) | mask;
      let d = data << 10;
      for (let i = 14; i >= 10; i--) if ((d >> i) & 1) d ^= (0x537 << (i - 10));
      return ((data << 10) | d) ^ 0x5412;
    }

    function versionBits(ver) {
      let d = ver << 12;
      for (let i = 17; i >= 12; i--) if ((d >> i) & 1) d ^= (0x1f25 << (i - 12));
      return (ver << 12) | d;
    }

    function utf8Bytes(str) {
      if (typeof TextEncoder !== 'undefined') return Array.from(new TextEncoder().encode(str));
      const res = [];
      for (let i = 0; i < str.length; i++) res.push(str.charCodeAt(i) & 0xff);
      return res;
    }

    function buildCodewords(bytes, ver) {
      const [ecPer, g1C, g1D, g2C, g2D] = VER[ver];
      const totalData = g1C * g1D + g2C * g2D;
      const bits = [];
      const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };
      push(4, 4);
      push(bytes.length, ver <= 9 ? 8 : 16);
      for (let i = 0; i < bytes.length; i++) push(bytes[i], 8);
      const maxBits = totalData * 8;
      for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
      while (bits.length % 8 !== 0) bits.push(0);
      const cw = [];
      for (let i = 0; i < bits.length; i += 8) {
        let b = 0;
        for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
        cw.push(b);
      }
      for (let p = 0; cw.length < totalData; p++) cw.push(p % 2 === 0 ? 0xec : 0x11);

      const blocks = [], ecs = [];
      let off = 0;
      for (let i = 0; i < g1C; i++) { const blk = cw.slice(off, off + g1D); off += g1D; blocks.push(blk); ecs.push(rsEncode(blk, ecPer)); }
      for (let i = 0; i < g2C; i++) { const blk = cw.slice(off, off + g2D); off += g2D; blocks.push(blk); ecs.push(rsEncode(blk, ecPer)); }
      const out = [];
      const maxD = Math.max(g1D, g2D);
      for (let i = 0; i < maxD; i++) { for (let b = 0; b < blocks.length; b++) if (i < blocks[b].length) out.push(blocks[b][i]); }
      for (let i = 0; i < ecPer; i++) { for (let b = 0; b < ecs.length; b++) out.push(ecs[b][i]); }
      return out;
    }

    function createBase(ver) {
      const n = 17 + 4 * ver;
      const mat = Array.from({ length: n }, () => new Uint8Array(n));
      const fix = Array.from({ length: n }, () => new Uint8Array(n));
      const set = (r, c, dark) => { if (r >= 0 && r < n && c >= 0 && c < n) { mat[r][c] = dark ? 1 : 0; fix[r][c] = 1; } };
      for (const [fr, fc] of [[0, 0], [0, n - 7], [n - 7, 0]]) {
        for (let dr = -1; dr <= 7; dr++) {
          for (let dc = -1; dc <= 7; dc++) {
            const dark = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 && (
              dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
            );
            set(fr + dr, fc + dc, dark);
          }
        }
      }
      const coords = ALIGN[ver];
      for (let i = 0; i < coords.length; i++) {
        for (let j = 0; j < coords.length; j++) {
          const r = coords[i], c = coords[j];
          if (fix[r][c]) continue;
          for (let dr = -2; dr <= 2; dr++) {
            for (let dc = -2; dc <= 2; dc++) set(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
          }
        }
      }
      for (let i = 8; i < n - 8; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
      set(n - 8, 8, 1);
      for (let i = 0; i <= 8; i++) { if (!fix[8][i]) set(8, i, 0); if (!fix[i][8]) set(i, 8, 0); }
      for (let i = n - 8; i < n; i++) { if (!fix[8][i]) set(8, i, 0); if (i >= n - 7 && !fix[i][8]) set(i, 8, 0); }
      if (ver >= 7) {
        const vb = versionBits(ver);
        for (let i = 0; i < 18; i++) {
          const bit = (vb >> i) & 1;
          const r = Math.floor(i / 3), c = n - 11 + (i % 3);
          set(r, c, bit); set(c, r, bit);
        }
      }
      return { n, mat, fix };
    }

    function placeBits(base, cw) {
      const { n, mat, fix } = base;
      let idx = 0, up = true;
      const total = cw.length * 8;
      for (let col = n - 1; col >= 1; col -= 2) {
        if (col === 6) col--;
        for (let step = 0; step < n; step++) {
          const r = up ? (n - 1 - step) : step;
          for (let dx = 0; dx < 2; dx++) {
            const c = col - dx;
            if (fix[r][c]) continue;
            let bit = 0;
            if (idx < total) { bit = (cw[idx >> 3] >> (7 - (idx & 7))) & 1; idx++; }
            mat[r][c] = bit;
          }
        }
        up = !up;
      }
    }

    function maskGrid(base, mask) {
      const { n, mat, fix } = base;
      const g = mat.map(row => new Uint8Array(row));
      for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
          if (fix[r][c]) continue;
          let inv = false;
          switch (mask) {
            case 0: inv = (r + c) % 2 === 0; break;
            case 1: inv = r % 2 === 0; break;
            case 2: inv = c % 3 === 0; break;
            case 3: inv = (r + c) % 3 === 0; break;
            case 4: inv = (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0; break;
            case 5: inv = ((r * c) % 2) + ((r * c) % 3) === 0; break;
            case 6: inv = (((r * c) % 2) + ((r * c) % 3)) % 2 === 0; break;
            case 7: inv = (((r + c) % 2) + ((r * c) % 3)) % 2 === 0; break;
          }
          if (inv) g[r][c] ^= 1;
        }
      }
      const fmt = formatBitsL(mask);
      const cols = [0, 1, 2, 3, 4, 5, 7, 8];
      for (let i = 0; i < 8; i++) g[8][cols[i]] = (fmt >> (14 - i)) & 1;
      const rows = [7, 5, 4, 3, 2, 1, 0];
      for (let i = 0; i < 7; i++) g[rows[i]][8] = (fmt >> (6 - i)) & 1;
      for (let i = 0; i < 7; i++) g[n - 1 - i][8] = (fmt >> (14 - i)) & 1;
      for (let i = 0; i < 8; i++) g[8][n - 8 + i] = (fmt >> (7 - i)) & 1;
      return g;
    }

    function score(g) {
      const n = g.length;
      let s = 0, dark = 0;
      for (let r = 0; r < n; r++) {
        let rr = 1, rc = 1;
        for (let c = 0; c < n; c++) {
          if (g[r][c]) dark++;
          if (c > 0) {
            if (g[r][c] === g[r][c - 1]) rr++; else { if (rr >= 5) s += 3 + (rr - 5); rr = 1; }
            if (g[c][r] === g[c - 1][r]) rc++; else { if (rc >= 5) s += 3 + (rc - 5); rc = 1; }
          }
          if (r < n - 1 && c < n - 1) {
            const b = g[r][c] + g[r][c + 1] + g[r + 1][c] + g[r + 1][c + 1];
            if (b === 0 || b === 4) s += 3;
          }
        }
        if (rr >= 5) s += 3 + (rr - 5);
        if (rc >= 5) s += 3 + (rc - 5);
      }
      s += Math.floor(Math.abs(Math.round((dark * 100) / (n * n)) - 50) / 5) * 10;
      return s;
    }

    function renderSVG(text) {
      const bytes = utf8Bytes(text);
      let ver = -1;
      for (let i = 1; i < VER.length; i++) { if (bytes.length <= VER[i][5]) { ver = i; break; } }
      if (ver === -1) return '<div style="color:#64748b;font-size:12px;">链接超出二维码长度上限，请点击下方按钮复制</div>';
      const cw = buildCodewords(bytes, ver);
      const base = createBase(ver);
      placeBits(base, cw);
      let best = null, bestS = Infinity;
      for (let m = 0; m < 8; m++) {
        const g = maskGrid(base, m);
        const sc = score(g);
        if (sc < bestS) { bestS = sc; best = g; }
      }
      const qz = 4; // 强制 4 模块白静区
      const dim = best.length + qz * 2;
      let path = '';
      for (let r = 0; r < best.length; r++) {
        for (let c = 0; c < best.length; c++) {
          if (best[r][c]) path += 'M' + (c + qz) + ',' + (r + qz) + 'h1v1h-1z';
        }
      }
      return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + dim + ' ' + dim + '" role="img" aria-label="纯本地离线客户端二维码">' +
        '<rect width="' + dim + '" height="' + dim + '" fill="#ffffff"/>' +
        '<path fill="#000000" d="' + path + '"/>' +
        '</svg>';
    }

    return { renderSVG };
  })();
g.OfflineQR = OfflineQR;
})(window);
