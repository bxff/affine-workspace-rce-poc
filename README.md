# AFFiNE workspace RCE PoC

PoC for AFFiNE 0.26.7. The demonstrated path is closed in current releases.

[Write-up](https://musaab.io/posts/2026/affine-desktop-xss-rce/) · [Video](https://www.youtube.com/watch?v=VDsDyleEAJ8)

Run `node server.js`, then paste `inject.js` into DevTools in a test workspace and refresh. The default writes a test file under `/tmp`; `--live` targets `~/.zshenv` and should only be used in a disposable VM.
