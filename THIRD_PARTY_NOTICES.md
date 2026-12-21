# Third-party notices

Shield is MIT-licensed (see `LICENSE`). It includes or is built from the following third-party work.
Dependencies installed by npm and pip carry their own licence files; the ones below need a note here because
Shield modifies, embeds or redistributes them.

| Component | Licence | How Shield uses it |
|---|---|---|
| [ts-mls](https://github.com/LukaJCB/ts-mls) 1.6.4, © 2025 Luka Jacobowitz | MIT | Patched by `frontend/patches/ts-mls+1.6.4.patch`; `frontend/src/e2ee/mls.js` mirrors a few lines of its internals. |
| [Font Awesome Free](https://fontawesome.com) solid icons | Icons CC BY 4.0, code MIT | Icons in the web and desktop apps. |
| Atkinson Hyperlegible Next and Mono, Doto, Geist Mono (via [Fontsource](https://fontsource.org)) | SIL Open Font License 1.1 | Bundled web fonts. |
| [Unicode confusables.txt](https://www.unicode.org/Public/security/latest/confusables.txt) | Unicode License v3 | Source data for the generated tables in `confusables.py` and the matching JS table. |

Other runtime dependencies (React, React Router, @noble/curves, @noble/hashes, @simplewebauthn/browser, Flask,
Werkzeug, cryptography, psycopg2, pyotp, qrcode, Pillow, geoip2, webauthn, Electron) are under MIT, BSD,
Apache-2.0 or LGPL (psycopg2) terms, as stated in their own packages.
