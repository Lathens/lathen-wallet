# Lathen platform connector

Accept XLH and tokens on your platform. The connector runs on your server, watches one address and
tells your platform when an order is paid. It holds a **receive-only key**: it can see and verify
payments to that address, and it cannot spend. Your 24 words and your private key stay in your wallet.

## Set up

1. In Lathen Wallet for the desktop: **Business**, make an address for the business, **Connect your
   platform**, **Export receive-only key**. Register the address so customers can pay its short form.
2. Put the file on your server as `receive-only.key` in this folder.
3. `node server.mjs` (Node.js 20 or newer). The first start writes `connector.json` with your API key
   and webhook secret.

Put your webhook address in `connector.json` as `"webhookUrl": "https://shop.example/lathen"`. Run
your own node and set `"nodeUrl"` to it for the most privacy; the connector verifies every block either way.

## Take a payment

    curl -X POST http://127.0.0.1:8787/v1/invoices -H "Authorization: Bearer $API_KEY" \
      -H "Content-Type: application/json" \
      -d '{"amount":"12.5","reference":"ORDER-1042","expiresInMinutes":60}'

Show the customer `link` (as text or a QR code). Any Lathen wallet fills in the address, the amount
and the reference. The reference travels encrypted inside the payment: nobody else can see it.

| Request | Answer |
| --- | --- |
| `POST /v1/invoices` `{ amount, asset?, reference?, description?, expiresInMinutes?, metadata? }` | the invoice; `asset` is `XLH` or a token's contract address |
| `GET /v1/invoices/<id>` | the invoice with `status`, `received`, `due` |
| `GET /v1/invoices?status=paid&reference=ORDER-1042` | newest first |
| `POST /v1/invoices/<id>/cancel` | stops waiting for it |
| `GET /v1/payments` | everything received, also without an invoice |
| `GET /v1/events`, `GET /v1/status` | what was announced; whether it is in sync |

`status` is `waiting`, `partial`, `paid`, `overpaid`, `expired` or `cancelled`. A payment counts once
it is in a block this connector verified; blocks are final.

## Webhooks

`invoice.paid`, `invoice.partial`, `invoice.overpaid`, `invoice.expired`, `invoice.cancelled` and
`payment.unmatched` are POSTed to your address and repeated until you answer 2xx (up to 24 hours
apart). Check the signature before trusting one:

    const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(req.headers["x-lathen-signature"]);
    const want = crypto.createHmac("sha256", WEBHOOK_SECRET).update(`${t}.${rawBody}`).digest("hex");
    const ok = Math.abs(Date.now() / 1000 - t) < 300 && crypto.timingSafeEqual(Buffer.from(v1), Buffer.from(want));

The same event can arrive twice: act once per `id`. Ship on `invoice.paid` or `invoice.overpaid`.

## What the receive-only key gives away

Whoever gets it can see payments into this address and their references, past and future. They cannot
move money, and they cannot see other addresses of your wallet. Change from sending out of the same
address is visible to it, so use this address for receiving only and move funds on from the wallet.
