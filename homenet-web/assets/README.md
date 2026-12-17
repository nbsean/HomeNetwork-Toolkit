# Offline Web assets

Edit the JSON sources and app.css here. From the repository root, run
`python3 scripts/release-version.py --write-web`. This updates the two generated
files in www without contacting the network. The normal version preparation
also regenerates them. Keep catalog entries unique and preserve the spelling
of service IDs. The browser restores the initial UI synchronously. The first English lookup
unpacks the translation values once, from the same local file. All languages
remain available offline.

The decoder is tiny-inflate 1.0.3 under MIT. Its source is index.js with the
CommonJS export removed and the original license prepended. To reproduce
inflate.min.js, use the exact Terser version pinned in this directory's
package.json. Run the example from this directory after npm ci.
No npm dependency is installed on the router.

```js
const fs = require('node:fs');
const source = fs.readFileSync('inflate.js', 'utf8');
const header = source.slice(0, source.indexOf('*/') + 2);
require('terser').minify('(function(){' + source + 'return tinf_uncompress;})()', {
  sourceMap: false, compress: false, mangle: true, format: { comments: false }
}).then(result => fs.writeFileSync('inflate.min.js',
  header + '\nconst tinf_uncompress=' + result.code + '\n'));
```

The Python builder and loader.js share the data format. Each pair of
printable characters carries 13 bits. The first two DEFLATE streams
hold the service data and CSS, then the UI strings. The latter uses
a frequency table for non-ASCII UTF-16 units and expands in place.
The English dictionary uses a third stream. Test both the regular
loader and its eager fallback for an older lang.js when changing the format.

The theme and base layout remain in the blocking app.css. The rest of the
stylesheet is stored as complete CSS rules in the same compressed data bundle
and appended to the local stylesheet before rendering. Keep the base layout
before the first .topbar rule and regenerate both files together.

The English dictionary, decoded SVGs and grouped catalog are compared against
their source files by `node --test homenet-web/tests/lang.test.js`.

The offline QR encoder, WireGuard client importer and portable YAML generator
are maintained in qr.js, wireguard.js and client-profile.js here. lang.js
is the source of the translation runtime. Edit api.js, app.js, review.js
and page-*.js in this directory. The SDK uses generated copies in www.
The offline build collects static markup and labels from the app and pages
in markup.json. The data bundle reuses the dictionary index for matching
labels. The loader restores the literal strings before the app runs. Each
fragment list is keyed by the hash of the uncompressed strings.
Always regenerate and stage the page scripts and lang-en.js together.
Run these commands from the repository root on the build host. The final
command checks the generated JavaScript byte for byte. Never use real keys
in tests.

```sh
npm ci --prefix homenet-web/assets --ignore-scripts --no-audit --no-fund
node homenet-web/assets/build-offline.cjs
python3 scripts/release-version.py --write-web
node homenet-web/assets/build-offline.cjs --check
```
