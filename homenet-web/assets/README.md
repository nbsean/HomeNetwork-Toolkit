# Offline Web assets

Edit the JSON sources and app.css here. From the repository root, run
`python3 scripts/release-version.py --write-web`. This updates the two generated
files in www without contacting the network. The normal version preparation
also regenerates them. Keep catalog entries unique and preserve the spelling
of service IDs. The browser unpacks the JSON synchronously before rendering.

The decoder is tiny-inflate 1.0.3 under MIT. Its source is index.js with the
CommonJS export removed and the original license prepended. To reproduce
inflate.min.js, use Terser 5.44.1 in a temporary build environment, from this
directory. No npm dependency is installed on the router.

```js
const fs = require('node:fs');
const source = fs.readFileSync('inflate.js', 'utf8');
const header = source.slice(0, source.indexOf('*/') + 2);
require('terser').minify('(function(){' + source + 'return tinf_uncompress;})()', {
  compress: false, mangle: true, format: { comments: false }
}).then(result => fs.writeFileSync('inflate.min.js',
  header + '\nconst tinf_uncompress=' + result.code + '\n'));
```

The English dictionary, decoded SVGs and grouped catalog are compared against
their source files by `node --test homenet-web/tests/lang.test.js`.
