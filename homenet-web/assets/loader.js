// SPDX-License-Identifier: GPL-3.0-or-later
// Bundled by release-version.py. All three streams only contain static data.
const [size, offset, assetsLen, labelLen, end, length, split, enSize, enLength] = DATA_PARAMS;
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
for (let i = start, j = 0; i < length; j += 2) {
  let v = scratch[i++];
  if (v >= 128) {
    const k = v < split ? v - 128 : (v - split) * 256 + scratch[i++];
    v = view.getUint16(length + k * 2, true);
  }
  view.setUint16(j, v, true);
}
const text = new TextDecoder('utf-16le').decode(scratch.subarray(0,length));
const [messages, keys, fragments] = JSON.parse(text);
// Append static rules to the local, parser-blocking sheet before the first render.
if (g.document) {
  const sheet = g.document.querySelector('link[rel="stylesheet"]').sheet;
  for (const rule of rules) {
    try { sheet.insertRule(rule, sheet.cssRules.length); }
    catch (e) { if (e.name !== 'SyntaxError') throw e; } // unsupported selector
  }
}
for (const list of Object.values(fragments)) {
  for (let i = 0; i < list.length; i++) if (typeof list[i] === 'number') list[i] = keys[list[i]];
}
g.HomeNetFragments = fragments;
g.HomeNetMessages = messages;
// Hold only the compressed translations until the first English lookup.
function dictionary() {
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
