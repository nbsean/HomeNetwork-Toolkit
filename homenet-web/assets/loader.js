// SPDX-License-Identifier: GPL-3.0-or-later
// Bundled by release-version.py. All three streams only contain static data.
const [size, offset, assetsLen, labelLen, end, length, split, enSize, enLength, repeats] = DATA_PARAMS;
const digits = new Uint8Array(127);
// Printable ASCII except double quote, slash, backslash and backtick.
for (let c = 32, n = 0; c < 127; c++) {
  if (c !== 34 && c !== 47 && c !== 92 && c !== 96) digits[c] = n++;
}
function decode(encoded, n) {
  const binary = new Uint8Array(n);
  for (let i = 0, j = 0, bits = 0, value = 0; i < encoded.length; i += 2) {
    value |= (digits[encoded.charCodeAt(i)] + 91 * digits[encoded.charCodeAt(i + 1)]) << bits;
    bits += 13;
    while (bits >= 8 && j < n) {
      binary[j++] = value;
      value >>>= 8;
      bits -= 8;
    }
  }
  return binary;
}
const binary = decode(DATA_B91, size);
const scratch = new Uint8Array(Math.max(assetsLen, length + labelLen - end));
const assets = tinf_uncompress(binary.subarray(0,offset), scratch.subarray(0,assetsLen));
const [groups, brands, rules] = JSON.parse(new TextDecoder().decode(assets));
// Expand labels in place. Each one- or two-byte input produces two bytes,
// so the output never catches unread input. The lookup table starts at length.
const start = length - end;
tinf_uncompress(binary.subarray(offset), scratch.subarray(start,start + labelLen));
const view = new DataView(scratch.buffer);
// Undo the lookup table's 16-bit deltas in the same scratch buffer.
for (let i = length + 2; i < start + labelLen; i += 2) {
  view.setUint16(i, view.getUint16(i - 2, true) + view.getUint16(i, true), true);
}
for (let i = start, j = 0; i < length; j += 2) {
  let v = scratch[i++];
  if (v >= 128) {
    const k = v < split ? v - 128 : (v - split) * 256 + scratch[i++];
    v = view.getUint16(length + k * 2, true);
  }
  view.setUint16(j, v, true);
}
// Keep only the dictionary text for later English lookup. Slices and the
// regexp's last input must not hold the entire page or scratch buffer alive.
const at = new Uint16Array(scratch.buffer, 0, length / 2).indexOf(0) * 2;
const decoder = new TextDecoder('utf-16le', {ignoreBOM:true});
const keyText = decoder.decode(scratch.subarray(at + 2,length));
function expand(decoder, scratch) {
  const keys = keyText.split('\0');
  let next = repeats, raw = '';
  // Single-use phrases occur in reading order after the numbered entries.
  function tokenText(token) {
    const code = token.charCodeAt(0);
    if (code === 1) return '","';
    if (code === 2) return '\\"';
    const index = code === 0xe000 ? next++ : code - 0xe001;
    if (index >= keys.length) throw Error('Invalid phrase');
    return keys[index];
  }
  // Streaming preserves surrogate pairs across chunk boundaries.
  for (let i = 0; i < at; i += 8192) {
    const end = Math.min(at, i + 8192);
    const text = decoder.decode(scratch.subarray(i,end), {stream:end < at});
    raw += text.replace(/[\x01\x02\ue000-\uf8ff]/g, tokenText);
  }
  return JSON.parse(raw);
}
const [messages, fragments] = expand(decoder, scratch);
// Append static rules to the local, parser-blocking sheet before the first render.
if (g.document) {
  const sheet = g.document.querySelector('link[rel="stylesheet"]').sheet;
  for (const rule of rules) {
    try { sheet.insertRule(rule, sheet.cssRules.length); }
    catch (e) { if (e.name !== 'SyntaxError') throw e; } // unsupported selector
  }
}
g.HomeNetFragments = fragments;
g.HomeNetMessages = messages;
// Hold only the compressed translations until the first English lookup.
function dictionary() {
  const keys = keyText.split('\0');
  const bytes = tinf_uncompress(decode(DATA_EN, enSize), new Uint8Array(enLength));
  const values = new TextDecoder().decode(bytes).split('\0');
  if (values.length !== keys.length) throw Error('Translation count');
  const dict = Object.create(null);
  for (let i = 0; i < keys.length; i++) dict[keys[i]] = values[i];
  return dict;
}
if (g.HomeNetI18n.deferDict) g.HomeNetI18n.deferDict(dictionary);
else g.HomeNetI18n.setDict(dictionary());
g.HomeNetServiceData = { serviceCatalog: groups.map(([name, entries]) => [name, entries.split(' ')]), brands };
