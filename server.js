// OAQELI backend: Node 18+ / Express. Free hosting: Render, Railway or Fly.io free tiers.
// Setup: npm init -y && npm i express && PAYSTACK_SECRET=sk_test_xxx node server.js
// Never put the secret key in the app. It lives only here, as an environment variable.
const express = require('express'), crypto = require('crypto');
const app = express(), SK = process.env.PAYSTACK_SECRET, PS = 'https://api.paystack.co';
const ps = (path, method = 'GET', body) =>
  fetch(PS + path, { method, headers: { Authorization: 'Bearer ' + SK, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) }).then(r => r.json());

// Webhook needs the raw body to verify Paystack's signature
app.post('/webhooks/paystack', express.raw({ type: '*/*' }), (req, res) => {
  const sig = crypto.createHmac('sha512', SK).update(req.body).digest('hex');
  if (sig !== req.headers['x-paystack-signature']) return res.sendStatus(401);
  const ev = JSON.parse(req.body);
  if (ev.event === 'charge.success') { /* credit wallet ev.data.metadata.walletId by ev.data.amount/100 (idempotent on ev.data.reference) */ }
  if (ev.event === 'transfer.success' || ev.event === 'transfer.failed') { /* mark payout paid or refund the wallet */ }
  res.sendStatus(200);
});
app.use(express.json());
app.get('/health', (q, r) => r.send('ok'));
const fs = require('fs'), path = require('path');
const find = () => ['index.html', 'public/index.html'].map(p => path.join(__dirname, p)).find(p => fs.existsSync(p));
app.get('/', (q, r) => { const f = find(); f ? r.sendFile(f) : r.status(404).send('index.html not found. Files here: ' + fs.readdirSync(__dirname).join(', ')); });

// 1. Top up a wallet: returns a Paystack checkout link (card, mobile money, bank)
app.post('/api/topup', async (req, res) => {
  const { email, amount, currency = 'GHS', walletId } = req.body; // amount in main units
  res.json(await ps('/transaction/initialize', 'POST', { email, amount: Math.round(amount * 100), currency, metadata: { walletId } }));
});
// 2. Banks and mobile money providers for a country
app.get('/api/banks', async (req, res) => res.json(await ps(`/bank?country=${req.query.country || 'ghana'}&type=${req.query.type || ''}`)));
// 3. Check an account name before sending
app.get('/api/resolve', async (req, res) => res.json(await ps(`/bank/resolve?account_number=${req.query.account}&bank_code=${req.query.bank}`)));
// 4. Pay out to a bank account or mobile money number (use after CEO approval and accountant sign-off)
app.post('/api/payout', async (req, res) => {
  const { name, account, bank, type = 'ghipss', currency = 'GHS', amount, reason, reference } = req.body; // type 'mobile_money' for MoMo
  const r = await ps('/transferrecipient', 'POST', { type, name, account_number: account, bank_code: bank, currency });
  if (!r.status) return res.status(400).json(r);
  res.json(await ps('/transfer', 'POST', { source: 'balance', amount: Math.round(amount * 100), recipient: r.data.recipient_code, reason, reference }));
});
app.listen(process.env.PORT || 3000);
