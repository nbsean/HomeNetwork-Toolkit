/* HomeNet offline QR (byte mode, ECC L, v1-15) -> SVG. GPL-3.0-or-later */
(function (R) {
	'use strict';
	var EC = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22],
		NB = [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6];

	function mul(x, y) {
		var z = 0;
		for (var i = 7; i >= 0; i--) {
			z = (z << 1) ^ ((z >>> 7) * 0x11D);
			z ^= ((y >>> i) & 1) * x;
		}
		return z;
	}
	function rs(data, n) {
		var d = [], r = [], i, j, k = 1;
		for (i = 0; i < n; i++) { d.push(0); r.push(0); }
		d[n - 1] = 1;
		for (i = 0; i < n; i++) {
			for (j = 0; j < n; j++) {
				d[j] = mul(d[j], k);
				if (j + 1 < n) d[j] ^= d[j + 1];
			}
			k = mul(k, 2);
		}
		data.forEach(function (b) {
			var f = b ^ r.shift();
			r.push(0);
			for (i = 0; i < n; i++) r[i] ^= mul(d[i], f);
		});
		return r;
	}
	function raw(v) {
		var r = (16 * v + 128) * v + 64, a;
		if (v >= 2) {
			a = Math.floor(v / 7) + 2;
			r -= (25 * a - 10) * a - 55;
			if (v >= 7) r -= 36;
		}
		return r >> 3;
	}
	function encode(text) {
		var bytes = Array.from(new TextEncoder().encode(String(text))), v, cap, bits = [], i, j;
		for (v = 1; v <= 15; v++) {
			cap = raw(v) - EC[v] * NB[v];
			if (4 + (v < 10 ? 8 : 16) + 8 * bytes.length <= cap * 8) break;
		}
		if (v > 15) return null;
		function put(x, n) { for (var k = n - 1; k >= 0; k--) bits.push(x >>> k & 1); }
		put(4, 4);
		put(bytes.length, v < 10 ? 8 : 16);
		bytes.forEach(function (b) { put(b, 8); });
		put(0, Math.min(4, cap * 8 - bits.length));
		put(0, (8 - bits.length % 8) % 8);
		var data = [];
		for (i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
		for (i = 0; data.length < cap; i++) data.push(i & 1 ? 0x11 : 0xEC);

		var nb = NB[v], total = raw(v), ns = nb - total % nb, sl = Math.floor(total / nb) - EC[v],
			blk = [], ecc = [], all = [], p = 0;
		for (i = 0; i < nb; i++) {
			var b = data.slice(p, p += sl + (i < ns ? 0 : 1));
			blk.push(b);
			ecc.push(rs(b, EC[v]));
		}
		for (j = 0; j <= sl; j++) blk.forEach(function (b) { if (j < b.length) all.push(b[j]); });
		for (j = 0; j < EC[v]; j++) ecc.forEach(function (e) { all.push(e[j]); });

		var n = v * 4 + 17, M = [], F = [];
		for (i = 0; i < n; i++) { M.push([]); F.push([]); }
		function set(x, y, d) { M[y][x] = !!d; F[y][x] = 1; }
		for (i = 0; i < n; i++) { set(6, i, i % 2 == 0); set(i, 6, i % 2 == 0); }
		[[3, 3], [n - 4, 3], [3, n - 4]].forEach(function (c) {
			for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
				var x = c[0] + dx, y = c[1] + dy, d = Math.max(Math.abs(dx), Math.abs(dy));
				if (x >= 0 && x < n && y >= 0 && y < n) set(x, y, d != 2 && d != 4);
			}
		});
		var al = [];
		if (v > 1) {
			var na = Math.floor(v / 7) + 2, st = Math.ceil((v * 4 + 4) / (na * 2 - 2)) * 2;
			for (i = 0, p = n - 7; i < na - 1; i++, p -= st) al.unshift(p);
			al.unshift(6);
		}
		al.forEach(function (ay, a) {
			al.forEach(function (ax, b) {
				if ((a == 0 && b == 0) || (a == 0 && b == al.length - 1) || (a == al.length - 1 && b == 0)) return;
				for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++)
					set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) != 1);
			});
		});
		function fmt(m) {
			var d = 8 | m, r = d, k;
			for (k = 0; k < 10; k++) r = (r << 1) ^ ((r >>> 9) * 0x537);
			var f = (d << 10 | r) ^ 0x5412;
			function g(q) { return f >>> q & 1; }
			for (k = 0; k < 6; k++) set(8, k, g(k));
			set(8, 7, g(6)); set(8, 8, g(7)); set(7, 8, g(8));
			for (k = 9; k < 15; k++) set(14 - k, 8, g(k));
			for (k = 0; k < 8; k++) set(n - 1 - k, 8, g(k));
			for (k = 8; k < 15; k++) set(8, n - 15 + k, g(k));
			set(8, n - 8, 1);
		}
		fmt(0);
		if (v >= 7) {
			var r = v;
			for (i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1F25);
			var vb = v << 12 | r;
			for (i = 0; i < 18; i++) {
				var bit = vb >>> i & 1, a = n - 11 + i % 3, c = Math.floor(i / 3);
				set(a, c, bit); set(c, a, bit);
			}
		}
		for (i = 0, p = n - 1; p >= 1; p -= 2) {
			if (p == 6) p = 5;
			for (var vt = 0; vt < n; vt++) for (j = 0; j < 2; j++) {
				var x = p - j, y = (p + 1) & 2 ? vt : n - 1 - vt;
				if (!F[y][x]) {
					M[y][x] = i < all.length * 8 && !!(all[i >>> 3] >>> (7 - (i & 7)) & 1);
					i++;
				}
			}
		}
			for (y = 0; y < n; y++) for (x = 0; x < n; x++)
			if (!F[y][x] && (x + y) % 2 == 0) M[y][x] = !M[y][x];
		M.fn = F;
		return M;
	}

	// White background, black modules, 4-module quiet zone on every theme.
	function svg(text) {
		var M = encode(text);
		if (!M) return null;
		var n = M.length + 8, d = '';
		M.forEach(function (row, y) {
			row.forEach(function (on, x) { if (on) d += 'M' + (x + 4) + ' ' + (y + 4) + 'h1v1h-1z'; });
		});
		return { size: n, path: d };
	}

	var HN = R.HomeNet = R.HomeNet || {};
	HN.qr = { encode: encode, svg: svg, rs: rs, BG: '#ffffff', FG: '#000000', QUIET: 4 };
	if (typeof module == 'object' && module.exports) module.exports = HN.qr;
}(typeof window != 'undefined' ? window : globalThis));
