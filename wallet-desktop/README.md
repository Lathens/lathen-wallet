# Lathen Wallet for the desktop

The shared wallet (`wallet-web/`, same core, same 24 words) in its own app, with a built-in node.

    npm install              # once
    node fetch-tor.mjs       # once: the Tor program, pinned by SHA-256
    npm start                # development window
    npm run dist             # stage, then build the Windows installer and portable app into dist/
    npm test                 # lib tests and the app end to end (real node, real proofs)

First start is a setup: own node or remote node or offline, through Tor, a proxy or directly, then the
wallet. **Nothing is contacted before it is finished, nor while disconnected** (`main.mjs` `link`;
asserted in `tests/app.test.mjs` with a counting proxy). Wallets are separate folders that can be
opened and closed (`lib/wallets.mjs`). The window is `ui/`; sending, swapping and exchanging use the
shared screens of `wallet-web/src/wallet-ui.js`.

macOS and Linux: the same configuration (`electron-builder --mac` / `--linux`), built on that system.

| Protection | Where |
| --- | --- |
| Only the released files run: each checked by SHA-256 against a hash pinned at build; the archive itself is checked by the executable | `lib/release.mjs`, `package.json` electronFuses |
| Sandboxed window, no Node, no other page, no permissions, no debugger in the packaged app | `main.mjs` |
| The window has no network: requests go through `/net/node` and `/net/media` only | `main.mjs`, `lib/settings.mjs` `upstream` |
| Built-in Tor (or any SOCKS5 proxy) for everything, no direct fallback; offline until asked | `lib/tor.mjs`, `main.mjs` `connect` |
| Own node: verifies every certificate and proof; with it on, reads never fall back to another node | `lib/node-process.mjs` |
| Records encrypted under the password or phrase, wrapped again by the system keychain, written atomically | `lib/store.mjs` |
| Locks on idle, sleep, screen lock, optionally on minimize; hidden from screen capture | `main.mjs` |
| Password to send (off, above an amount, always); wrong passwords slowed down; loosening a rule needs the password | `wallet-web/src/wallet-ui.js`, `key-worker.js` |

The own node fetches blocks over HTTPS from the configured address and submits payments there; it
opens no port to other computers. Code signing: set electron-builder's certificate variables
(`CSC_LINK`, `CSC_KEY_PASSWORD`) before `npm run dist`; without them Windows shows its
unknown-publisher warning.
