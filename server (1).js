// OAQELI backend: Express + Postgres (Supabase) + Paystack. Balances live ONLY in the database and change ONLY through this server.
const express = require('express'), crypto = require('crypto'), fs = require('fs'), path = require('path');
const { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const app = express(), SK = process.env.PAYSTACK_SECRET, JS = process.env.JWT_SECRET, PS = 'https://api.paystack.co';
const db = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
(async () => {
  await db.query(`create table if not exists users(id serial primary key, email text unique not null, pw text not null, pin text, name text, country text, type text, biz text, state jsonb, created timestamptz default now())`);
  await db.query(`create table if not exists wallets(id serial primary key, user_id int references users(id), currency text not null, balance numeric(20,2) not null default 0 check(balance>=0), address text unique not null, master boolean default false, unique(user_id,currency))`);
  await db.query(`create table if not exists ledger(id serial primary key, user_id int, wallet_id int, descr text, amount numeric(20,2), currency text, dir int, status text default 'done', meta jsonb default '{}', created timestamptz default now())`);
  await db.query(`create index if not exists ledger_user on ledger(user_id, id desc)`);
  await db.query(`update users set state=null where state ? 'wallets'`); // one-time cleanup of old demo data
})().catch(e => console.error('DB setup error:', e.message));

const CUR = { Ghana: 'GHS', Nigeria: 'NGN', Kenya: 'KES', 'South Africa': 'ZAR', Senegal: 'XOF', 'United Kingdom': 'GBP', 'United States': 'USD', France: 'EUR', Canada: 'CAD' };
const ALLOWED = ['USD', 'EUR', 'GBP', 'GHS', 'NGN', 'KES', 'ZAR', 'CAD', 'XOF'];
const FEES = { transfer: .01, mobile: .01, bank: .01, global: .015, bill: 0, batch: 0 };
const m2 = n => Math.round(n * 100) / 100, cv = (a, f, t, R) => a / R[f] * R[t];
const addrGen = () => 'OAQ-' + [4, 4].map(n => Array.from({ length: n }, () => 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[crypto.randomInt(31)]).join('')).join('-');
const ps = (p, m = 'GET', b) => fetch(PS + p, { method: m, headers: { Authorization: 'Bearer ' + SK, 'Content-Type': 'application/json' }, body: b && JSON.stringify(b) }).then(r => r.json());
const tok = u => jwt.sign({ id: u.id, email: u.email }, JS, { expiresIn: '7d' });
const auth = (q, r, n) => { try { q.u = jwt.verify((q.headers.authorization || '').slice(7), JS); n(); } catch { r.status(401).json({ error: 'Please log in again' }); } };
const tries = {}, locked = k => (tries[k] || []).filter(t => Date.now() - t < 6e5).length >= 5, fail = k => (tries[k] = [...(tries[k] || []).filter(t => Date.now() - t < 6e5), Date.now()]);

let FX = { t: 0, r: null };
async function rates() {
  if (FX.r && Date.now() - FX.t < 6e4) return FX.r;
  const j = await fetch('https://open.er-api.com/v6/latest/USD').then(r => r.json()).catch(() => ({}));
  if (j.result !== 'success') { if (FX.r) return FX.r; throw 'Exchange rates are unavailable right now. Try again shortly.'; }
  FX = { t: Date.now(), r: j.rates }; return FX.r;
}
async function snapshot(c, uid) {
  const wallets = (await c.query('select id,currency,balance,address,master from wallets where user_id=$1 order by master desc,id', [uid])).rows.map(x => ({ id: x.id, c: x.currency, b: +x.balance, ad: x.address, master: x.master }));
  const tx = (await c.query('select descr,amount,currency,dir,created from ledger where user_id=$1 order by id desc limit 60', [uid])).rows.map(x => ({ d: x.descr, a: +x.amount, c: x.currency, dir: x.dir, t: +new Date(x.created) }));
  return { wallets, tx };
}

// Paystack webhook: the ONLY way money enters a wallet. Verified by signature, applied once per reference.
app.post('/webhooks/paystack', express.raw({ type: '*/*' }), async (req, res) => {
  if (crypto.createHmac('sha512', SK).update(req.body).digest('hex') !== req.headers['x-paystack-signature']) return res.sendStatus(401);
  const ev = JSON.parse(req.body), d = ev.data || {}, uid = d.metadata && d.metadata.userId;
  if (ev.event !== 'charge.success' || !uid) return res.sendStatus(200);
  const c = await db.connect();
  try {
    await c.query('begin');
    if (!(await c.query("select 1 from ledger where meta->>'ref'=$1", [d.reference])).rowCount) {
      const amt = d.amount / 100;
      let w = (await c.query('select * from wallets where user_id=$1 and currency=$2 for update', [uid, d.currency])).rows[0], add = amt;
      if (!w) { w = (await c.query('select * from wallets where user_id=$1 and master for update', [uid])).rows[0]; add = m2(cv(amt, d.currency, w.currency, await rates())); }
      await c.query('update wallets set balance=balance+$1 where id=$2', [add, w.id]);
      await c.query('insert into ledger(user_id,wallet_id,descr,amount,currency,dir,meta) values($1,$2,$3,$4,$5,1,$6)', [uid, w.id, 'Top-up via Paystack', add, w.currency, { k: 'topup', ref: d.reference }]);
    }
    await c.query('commit'); res.sendStatus(200);
  } catch (e) { await c.query('rollback'); console.error('webhook', e); res.sendStatus(500); } finally { c.release(); }
});
app.use(express.json({ limit: '5mb' }));
app.get('/health', (q, r) => r.send('ok'));
app.get('/api/rates', async (q, r) => { try { const R = await rates(); r.json({ rates: Object.fromEntries(ALLOWED.map(c => [c, R[c]])) }); } catch (e) { r.status(503).json({ error: String(e) }); } });

app.post('/api/signup', async (q, r) => {
  const { email = '', password = '', name, country, type, biz } = q.body;
  if (!/^\S+@\S+\.\S+$/.test(email) || password.length < 8) return r.status(400).json({ error: 'Use a valid email and an 8+ character password' });
  try {
    const u = (await db.query('insert into users(email,pw,name,country,type,biz) values($1,$2,$3,$4,$5,$6) returning id,email', [email.toLowerCase(), await bcrypt.hash(password, 10), name, country, type, biz])).rows[0];
    r.json({ token: tok(u) });
  } catch (e) { r.status(e.code === '23505' ? 409 : 500).json({ error: e.code === '23505' ? 'That email already has an account. Log in instead.' : 'Server error' }); }
});
app.post('/api/login', async (q, r) => {
  const email = (q.body.email || '').toLowerCase();
  if (locked(email)) return r.status(429).json({ error: 'Too many attempts. Try again in 10 minutes.' });
  const u = (await db.query('select * from users where email=$1', [email])).rows[0];
  if (!u || !(await bcrypt.compare(q.body.password || '', u.pw))) { fail(email); return r.status(401).json({ error: 'Wrong email or password' }); }
  r.json({ token: tok(u), state: u.state, hasPin: !!u.pin, profile: { name: u.name, country: u.country, type: u.type, biz: u.biz, email: u.email } });
});
app.post('/api/pin', auth, async (q, r) => {
  if (!/^\d{6}$/.test(q.body.pin || '')) return r.status(400).json({ error: 'PIN must be 6 digits' });
  await db.query('update users set pin=$1 where id=$2', [await bcrypt.hash(q.body.pin, 10), q.u.id]); r.json({ ok: true });
});
app.post('/api/pin/verify', auth, async (q, r) => {
  const k = 'pin' + q.u.id; if (locked(k)) return r.status(429).json({ ok: false, error: 'Too many wrong PINs. Try again in 10 minutes.' });
  const u = (await db.query('select pin from users where id=$1', [q.u.id])).rows[0];
  const ok = !!(u && u.pin && await bcrypt.compare(q.body.pin || '', u.pin)); if (!ok) fail(k); r.json({ ok });
});
app.put('/api/state', auth, async (q, r) => { const s = { ...q.body.state }; ['wallets', 'tx', 'AS', 'vaults'].forEach(k => delete s[k]); await db.query('update users set state=$1 where id=$2', [s, q.u.id]); r.json({ ok: true }); });
app.post('/api/init', auth, async (q, r) => {
  try {
    const u = (await db.query('select country from users where id=$1', [q.u.id])).rows[0];
    if (!(await db.query('select 1 from wallets where user_id=$1', [q.u.id])).rowCount) await db.query('insert into wallets(user_id,currency,address,master) values($1,$2,$3,true)', [q.u.id, CUR[u.country] || 'USD', addrGen()]);
    r.json(await snapshot(db, q.u.id));
  } catch (e) { console.error(e); r.status(500).json({ error: 'Server error' }); }
});
app.get('/api/me', auth, async (q, r) => r.json(await snapshot(db, q.u.id)));

// Every balance change goes through here: PIN re-checked, limits and fees applied by the server, all in one database transaction.
app.post('/api/op', auth, async (q, r) => {
  const o = q.body, uid = q.u.id, c = await db.connect();
  try {
    const u = (await c.query('select name,pin,type from users where id=$1', [uid])).rows[0], k = 'pin' + uid;
    if (o.t !== 'wallet') { if (locked(k)) throw 'Too many wrong PINs. Try again in 10 minutes.'; if (!(u.pin && await bcrypt.compare(o.pin || '', u.pin))) { fail(k); throw 'Wrong PIN'; } }
    await c.query('begin');
    const W = async id => { const w = (await c.query('select * from wallets where id=$1 and user_id=$2 for update', [id, uid])).rows[0]; if (!w) throw 'Wallet not found'; return w; };
    const post = async (w, descr, amt, dir, status, meta) => { await c.query('update wallets set balance=balance+$1 where id=$2', [dir * amt, w.id]); await c.query('insert into ledger(user_id,wallet_id,descr,amount,currency,dir,status,meta) values($1,$2,$3,$4,$5,$6,$7,$8)', [w.user_id, w.id, descr, amt, w.currency, dir, status || 'done', meta || {}]); };
    const lim = u.type === 'biz' ? [5e5, 2e6] : [1e3, 3e3];
    const limit = async (usd, R) => {
      if (usd > lim[0]) throw 'Over your per-transfer limit of $' + lim[0].toLocaleString();
      const d = (await c.query(`select currency,sum(amount) s from ledger where user_id=$1 and dir=-1 and created>now()-interval '1 day' and coalesce(meta->>'k','')<>'convert' group by currency`, [uid])).rows;
      if (d.reduce((s, x) => s + cv(+x.s, x.currency, 'USD', R), 0) + usd > lim[1]) throw 'Over your daily limit of $' + lim[1].toLocaleString();
    };
    const amt = m2(+o.amount);
    if (o.t === 'wallet') {
      if (!ALLOWED.includes(o.currency)) throw 'Currency not supported';
      if ((await c.query('select count(*) n from wallets where user_id=$1', [uid])).rows[0].n >= 5) throw 'You can have up to 5 wallets';
      await c.query('insert into wallets(user_id,currency,address) values($1,$2,$3)', [uid, o.currency, addrGen()]);
    } else if (o.t === 'convert') {
      if (!(amt > 0) || o.from === o.to) throw 'Check the wallets and amount';
      const [a, b] = [await W(o.from), await W(o.to)], R = await rates(), got = m2(cv(amt, a.currency, b.currency, R));
      await post(a, `Converted ${a.currency} to ${b.currency}`, amt, -1, 'done', { k: 'convert' }); await post(b, `Converted ${a.currency} to ${b.currency}`, got, 1, 'done', { k: 'convert' });
    } else if (o.t === 'transfer') {
      if (!(amt > 0) || !/^OAQ-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(o.to || '')) throw 'Check the address and amount';
      const a = await W(o.from), R = await rates(), fee = m2(amt * FEES.transfer);
      const b = (await c.query('select * from wallets where address=$1 for update', [o.to])).rows[0];
      if (!b) throw 'No OAQELI wallet has that address'; if (b.id === a.id) throw 'You cannot send to the same wallet';
      await limit(cv(amt, a.currency, 'USD', R), R);
      await post(a, 'Sent to ' + o.to, m2(amt + fee), -1, 'done', { k: 'transfer', fee });
      await post(b, 'Received from ' + u.name, m2(cv(amt, a.currency, b.currency, R)), 1, 'done', { k: 'transfer' });
    } else if (o.t === 'payout') {
      if (!(o.mode in FEES)) throw 'Unknown payment type';
      const a = await W(o.from), R = await rates();
      const base = o.base ? m2(cv(+o.base, o.baseCur, a.currency, R)) : amt;
      if (!(base > 0)) throw 'Enter an amount';
      const fee = m2(base * FEES[o.mode]), recv = CUR[o.country] || a.currency;
      await limit(cv(base, a.currency, 'USD', R), R);
      await post(a, o.desc || 'Payment', m2(base + fee), -1, 'queued', { k: 'payout', mode: o.mode, to: o.to, country: o.country, receive: m2(cv(base, a.currency, recv, R)), receiveCurrency: recv, fee });
    } else throw 'Unknown action';
    await c.query('commit'); r.json(await snapshot(c, uid));
  } catch (e) {
    await c.query('rollback').catch(() => {});
    if (typeof e !== 'string') console.error(e);
    r.status(400).json({ error: typeof e === 'string' ? e : e.code === '23514' ? 'Not enough balance in that wallet' : 'Something went wrong. Nothing was charged.' });
  } finally { c.release(); }
});

app.get('/api/banks', async (q, r) => r.json(await ps(`/bank?country=${q.query.country || 'ghana'}&type=${q.query.type || ''}`)));
app.post('/api/topup', auth, async (q, r) => {
  const { amount, currency = 'GHS' } = q.body;
  r.json(await ps('/transaction/initialize', 'POST', { email: q.u.email, amount: Math.round(amount * 100), currency, callback_url: process.env.APP_URL, metadata: { userId: q.u.id } }));
});
const find = () => ['index.html', 'public/index.html'].map(p => path.join(__dirname, p)).find(p => fs.existsSync(p));
app.get('/', (q, r) => { const f = find(); f ? r.sendFile(f) : r.status(404).send('index.html not found. Files here: ' + fs.readdirSync(__dirname).join(', ')); });
app.listen(process.env.PORT || 3000);
