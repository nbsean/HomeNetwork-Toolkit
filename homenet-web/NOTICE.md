<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# homenet-web: licence notice

- **Licence:** GPL-3.0-or-later (`PKG_LICENSE` in the Makefile). Every source file carries an SPDX header.
- **Installed licence texts:** this package does not ship its own copy of the licence. `LICENSE` (the GPL text) and `THIRD_PARTY_NOTICES.md` are installed under `/usr/share/doc/homenet/` by the `homenet` package, which `homenet-web` depends on.
- **Third-party code and artwork:** the offline bundle includes tiny-inflate and service selector artwork. Their notices are in `assets/NOTICE.md`, installed as `/usr/share/doc/homenet-web/NOTICE.md`.
  - `www/qr.js` is a project-original offline QR SVG encoder. It is not derived from, and does not bundle, a third-party library.
  - The test-only tooling under `tests/` is never packaged. Its Playwright dev dependency is pinned in `tests/ui/package-lock.json`.
- **Contract:** the packaged console uses `/ubus` with uhttpd. The optional `homenet-serve` binary serves the same assets over REST/SSE. Both use the method definitions in `contracts/`.
