# Lathen wallets

| Wallet | Folder | |
| --- | --- | --- |
| Desktop | `wallet-desktop` | own node, built-in Tor, several wallets, Business; download under **Releases** |
| Web | `wallet-web` | https://wallet.lathens.org, and the panel on Lathen sites |
| Platform connector | `wallet-business` | accept payments on a server with a receive-only key |

All three run the same wallet core (`shielded-core/js/wallet-core`), shared with the `lathen-chain`
repository, and are restored from the same 24 words. Keys stay on your device.

## Download

Take the installer from **Releases** and compare its SHA-256 with `SHA256SUMS.txt` there:

    certutil -hashfile Lathen-Wallet-Setup-1.2.0.exe SHA256

The installer is not code-signed yet, so Windows shows "unknown publisher".

## Build it yourself

Node.js 22.

    npm ci --prefix privacy-research
    npm ci --prefix shielded-core
    node wallet-web/tools/vendor.mjs --check     # the served files match their sources
    cd wallet-desktop
    npm ci && node fetch-tor.mjs && npm run dist

## Tests

    npm test --prefix shielded-core
    npm test --prefix wallet-desktop             # starts the app; needs a desktop
    node --test wallet-business/tests/*.test.mjs

## Status

Pre-launch. Built with automated tests against real nodes and real proofs, and AI-assisted code
review. The source is open so you can check it yourself. To report a vulnerability, see `SECURITY.md`.
