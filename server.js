// OAQELI v2: every action is saved in Postgres and the app always shows what the database says.
const express=require('express'),crypto=require('crypto'),fs=require('fs'),path=require('path');
const {Pool}=require('pg'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken');
const app=express(),SK=process.env.PAYSTACK_SECRET,JS=process.env.JWT_SECRET,PS='https://api.paystack.co';
const db=new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false}});
(async()=>{for(const q of [
`create table if not exists users(id serial primary key,email text unique not null,pw text not null,pin text,name text,country text,type text,biz text,role text default 'Accountant',prefs jsonb default '{}',created timestamptz default now())`,
`create table if not exists wallets(id serial primary key,user_id int references users(id),currency text not null,balance numeric(20,2) not null default 0 check(balance>=0),address text unique not null,master boolean default false,unique(user_id,currency))`,
`create table if not exists ledger(id serial primary key,user_id int,wallet_id int,descr text,amount numeric(20,2),currency text,dir int,status text default 'done',meta jsonb default '{}',created timestamptz default now())`,
`create table if not exists items(id serial primary key,user_id int,kind text,data jsonb,created timestamptz default now())`,
`create index if not exists ledger_user on ledger(user_id,id desc)`,`create index if not exists items_user on items(user_id,kind)`])await db.query(q)})().catch(e=>console.error('DB setup error:',e.message));
const CUR={Ghana:'GHS',Nigeria:'NGN',Kenya:'KES','South Africa':'ZAR',Senegal:'XOF','United Kingdom':'GBP','United States':'USD',France:'EUR',Canada:'CAD'};
const ALLOWED=['USD','EUR','GBP','GHS','NGN','KES','ZAR','CAD','XOF'],FEES={transfer:.01,mobile:.01,bank:.01,global:.015,bill:0,batch:0};
const FALLBACK={USD:1,EUR:.92,GBP:.79,GHS:14.5,NGN:1550,KES:129,ZAR:18.4,CAD:1.38,XOF:605};
const m2=n=>Math.round(n*100)/100,cv=(a,f,t,R)=>a/R[f]*R[t];
const addrGen=()=>'OAQ-'+[4,4].map(n=>Array.from({length:n},()=>'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[crypto.randomInt(31)]).join('')).join('-');
const ps=(p,m='GET',b)=>fetch(PS+p,{method:m,headers:{Authorization:'Bearer '+SK,'Content-Type':'application/json'},body:b&&JSON.stringify(b)}).then(r=>r.json());
const tok=u=>jwt.sign({id:u.id,email:u.email},JS,{expiresIn:'7d'});
const auth=(q,r,n)=>{try{q.u=jwt.verify((q.headers.authorization||'').slice(7),JS);n()}catch{r.status(401).json({error:'Please log in again'})}};
const tries={},locked=k=>(tries[k]||[]).filter(t=>Date.now()-t<6e5).length>=5,fail=k=>(tries[k]=[...(tries[k]||[]).filter(t=>Date.now()-t<6e5),Date.now()]);
let FX={t:0,r:null};
async function rates(){if(FX.r&&Date.now()-FX.t<6e4)return FX.r;const j=await fetch('https://open.er-api.com/v6/latest/USD').then(r=>r.json()).catch(()=>({}));if(j.result!=='success'){if(FX.r)return FX.r;throw 'Exchange rates are unavailable right now. Try again shortly.'}FX={t:Date.now(),r:j.rates};return FX.r}
const wrap=h=>async(q,r)=>{const c=await db.connect();try{await c.query('begin');const out=await h(q,c);await c.query('commit');r.json(out||{ok:1})}catch(e){await c.query('rollback').catch(()=>{});if(typeof e!=='string')console.error(e);r.status(400).json({error:typeof e==='string'?e:e.code==='23514'?'Not enough balance in that wallet':e.code==='23505'?'That already exists':'Something went wrong. Nothing was changed.'})}finally{c.release()}};
const userOf=async(c,id)=>(await c.query('select * from users where id=$1',[id])).rows[0];
const checkPin=async(u,pin)=>{const k='pin'+u.id;if(locked(k))throw 'Too many wrong PINs. Try again in 10 minutes.';if(!(u.pin&&await bcrypt.compare(pin||'',u.pin))){fail(k);throw 'Wrong PIN'}};

async function run(c,u,o){ // all money movement happens here, inside one database transaction
  const uid=u.id,lim=u.type==='biz'?[5e5,2e6]:[1e3,3e3],amt=m2(+o.amount);
  const W=async id=>{const w=(await c.query('select * from wallets where id=$1 and user_id=$2 for update',[id,uid])).rows[0];if(!w)throw 'Wallet not found';return w};
  const post=async(w,d,a,dir,st,meta)=>{await c.query('update wallets set balance=balance+$1 where id=$2',[dir*a,w.id]);await c.query('insert into ledger(user_id,wallet_id,descr,amount,currency,dir,status,meta) values($1,$2,$3,$4,$5,$6,$7,$8)',[w.user_id,w.id,d,a,w.currency,dir,st||'done',meta||{}])};
  const limit=async(usd,R)=>{if(usd>lim[0])throw 'Over your per-transfer limit of $'+lim[0].toLocaleString();const d=(await c.query(`select currency,sum(amount) s from ledger where user_id=$1 and dir=-1 and created>now()-interval '1 day' and coalesce(meta->>'k','')<>'convert' group by currency`,[uid])).rows;if(d.reduce((s,x)=>s+cv(+x.s,x.currency,'USD',R),0)+usd>lim[1])throw 'Over your daily limit of $'+lim[1].toLocaleString()};
  if(o.t==='wallet'){if(!ALLOWED.includes(o.currency))throw 'Currency not supported';if((await c.query('select count(*) n from wallets where user_id=$1',[uid])).rows[0].n>=5)throw 'You can have up to 5 wallets';await c.query('insert into wallets(user_id,currency,address) values($1,$2,$3)',[uid,o.currency,addrGen()])}
  else if(o.t==='convert'){if(!(amt>0)||o.from==o.to)throw 'Check the wallets and amount';const a=await W(o.from),b=await W(o.to),R=await rates(),got=m2(cv(amt,a.currency,b.currency,R)),d=`Converted ${a.currency} to ${b.currency}`;await post(a,d,amt,-1,'done',{k:'convert'});await post(b,d,got,1,'done',{k:'convert'})}
  else if(o.t==='transfer'){if(!(amt>0)||!/^OAQ-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(o.to||''))throw 'Check the address and amount';const a=await W(o.from),R=await rates(),fee=m2(amt*FEES.transfer),b=(await c.query('select * from wallets where address=$1 for update',[o.to])).rows[0];if(!b)throw 'No OAQELI wallet has that address';if(b.id===a.id)throw 'You cannot send to the same wallet';await limit(cv(amt,a.currency,'USD',R),R);await post(a,'Sent to '+o.to,m2(amt+fee),-1,'done',{k:'transfer',fee});await post(b,'Received from '+u.name,m2(cv(amt,a.currency,b.currency,R)),1,'done',{k:'transfer'})}
  else if(o.t==='payout'){if(!(o.mode in FEES))throw 'Unknown payment type';const a=await W(o.from),R=await rates(),base=o.base?m2(cv(+o.base,o.baseCur,a.currency,R)):amt;if(!(base>0))throw 'Enter an amount';const fee=m2(base*FEES[o.mode]),recv=CUR[o.country]||a.currency;await limit(cv(base,a.currency,'USD',R),R);await post(a,o.desc||'Payment',m2(base+fee),-1,'queued',{k:'payout',mode:o.mode,to:o.to,country:o.country,receive:m2(cv(base,a.currency,recv,R)),receiveCurrency:recv,fee})}
  else throw 'Unknown action';
}
app.post('/webhooks/paystack',express.raw({type:'*/*'}),async(req,res)=>{ // the ONLY way money enters a wallet
  if(crypto.createHmac('sha512',SK).update(req.body).digest('hex')!==req.headers['x-paystack-signature'])return res.sendStatus(401);
  const ev=JSON.parse(req.body),d=ev.data||{},uid=d.metadata&&d.metadata.userId;if(ev.event!=='charge.success'||!uid)return res.sendStatus(200);
  const c=await db.connect();try{await c.query('begin');if(!(await c.query("select 1 from ledger where meta->>'ref'=$1",[d.reference])).rowCount){const amt=d.amount/100;let w=(await c.query('select * from wallets where user_id=$1 and currency=$2 for update',[uid,d.currency])).rows[0],add=amt;if(!w){w=(await c.query('select * from wallets where user_id=$1 and master for update',[uid])).rows[0];add=m2(cv(amt,d.currency,w.currency,await rates()))}await c.query('update wallets set balance=balance+$1 where id=$2',[add,w.id]);await c.query('insert into ledger(user_id,wallet_id,descr,amount,currency,dir,meta) values($1,$2,$3,$4,$5,1,$6)',[uid,w.id,'Top-up via Paystack',add,w.currency,{k:'topup',ref:d.reference}])}await c.query('commit');res.sendStatus(200)}catch(e){await c.query('rollback');console.error('webhook',e);res.sendStatus(500)}finally{c.release()}});
app.use(express.json({limit:'5mb'}));
app.get('/health',(q,r)=>r.send('ok'));
app.get('/status',async(q,r)=>{try{await db.query('select 1');r.json({server:'ok',database:'connected',paystackKey:!!SK,jwtSecret:!!JS})}catch(e){r.json({server:'ok',database:'ERROR: '+e.message,paystackKey:!!SK,jwtSecret:!!JS})}});

app.post('/api/signup',wrap(async(q,c)=>{const {email='',password='',name,country,type,biz,pin}=q.body;
  if(!/^\S+@\S+\.\S+$/.test(email)||password.length<8||!/^\d{6}$/.test(pin||'')||!name||!CUR[country]||(type==='biz'&&!biz))throw 'Fill every field: valid email, 8+ character password, 6-digit PIN';
  const u=(await c.query('insert into users(email,pw,pin,name,country,type,biz) values($1,$2,$3,$4,$5,$6,$7) returning id,email',[email.toLowerCase(),await bcrypt.hash(password,10),await bcrypt.hash(pin,10),name,country,type,biz||null])).rows[0];
  await c.query('insert into wallets(user_id,currency,address,master) values($1,$2,$3,true)',[u.id,CUR[country],addrGen()]);return {token:tok(u)}}));
app.post('/api/login',async(q,r)=>{const email=(q.body.email||'').toLowerCase();if(locked(email))return r.status(429).json({error:'Too many attempts. Try again in 10 minutes.'});
  const u=(await db.query('select * from users where email=$1',[email])).rows[0];
  if(!u||!(await bcrypt.compare(q.body.password||'',u.pw))||!(await bcrypt.compare(q.body.pin||'',u.pin||'x'))){fail(email);return r.status(401).json({error:'Wrong email, password or PIN'})}
  r.json({token:tok(u)})});
app.get('/api/all',auth,async(q,r)=>{try{const uid=q.u.id,u=await userOf(db,uid);if(!u)return r.status(401).json({error:'Please log in again'});
  const wallets=(await db.query('select id,currency,balance,address,master from wallets where user_id=$1 order by master desc,id',[uid])).rows.map(x=>({id:x.id,c:x.currency,b:+x.balance,ad:x.address,master:x.master}));
  const tx=(await db.query('select id,descr,amount,currency,dir,status,created from ledger where user_id=$1 order by id desc limit 200',[uid])).rows.map(x=>({id:x.id,d:x.descr,a:+x.amount,c:x.currency,dir:x.dir,s:x.status,t:+new Date(x.created)}));
  const items={};(await db.query('select id,kind,data from items where user_id=$1 order by id desc',[uid])).rows.forEach(x=>(items[x.kind]=items[x.kind]||[]).push({id:x.id,...x.data}));
  let rt=FALLBACK,live=true;try{rt=await rates()}catch{live=false}
  r.json({user:{name:u.name,email:u.email,country:u.country,type:u.type,biz:u.biz,role:u.role,hc:CUR[u.country],...(u.prefs||{})},wallets,tx,items,rates:rt,live})}catch(e){console.error(e);r.status(500).json({error:'Server error'})}});
app.patch('/api/profile',auth,wrap(async(q,c)=>{const b=q.body,u=await userOf(c,q.u.id),p={...(u.prefs||{})};['phone','note','color','logo'].forEach(k=>b[k]!==undefined&&(p[k]=String(b[k]).slice(0,k=='logo'?3e6:200)));
  await c.query('update users set name=coalesce($1,name),biz=coalesce($2,biz),role=coalesce($3,role),prefs=$4 where id=$5',[b.name||null,b.biz||null,['CEO','Accountant'].includes(b.role)?b.role:null,p,u.id])}));
app.post('/api/op',auth,wrap(async(q,c)=>{const u=await userOf(c,q.u.id);if(q.body.t!=='wallet')await checkPin(u,q.body.pin);await run(c,u,q.body)}));

const fix=(k,d)=>{d={...d};const n=x=>+d[x]||0;if(k==='staff')d.a=m2(n('base')+n('bonus')+n('allow')+n('ot')+n('comm')-n('tax')-n('pen'));else d.a=m2(+d.a);return d};
const okItem=(k,d)=>{if(!['vendor','staff','invoice'].includes(k)||!(d.n||d.c)||!(d.a>0))throw 'Add a name and an amount'};
app.post('/api/item',auth,wrap(async(q,c)=>{const d=fix(q.body.kind,q.body.data);okItem(q.body.kind,d);await c.query('insert into items(user_id,kind,data) values($1,$2,$3)',[q.u.id,q.body.kind,d])}));
app.put('/api/item/:id',auth,wrap(async(q,c)=>{const d=fix(q.body.kind,q.body.data);okItem(q.body.kind,d);if(!(await c.query('update items set data=$1 where id=$2 and user_id=$3 and kind=$4',[d,q.params.id,q.u.id,q.body.kind])).rowCount)throw 'Not found'}));
app.delete('/api/item/:id',auth,wrap(async(q,c)=>{await c.query('delete from items where id=$1 and user_id=$2',[q.params.id,q.u.id])}));
// approval workflow: Accountant submits -> CEO approves -> Accountant pays (money moves here, once)
app.post('/api/batch',auth,wrap(async(q,c)=>{const u=await userOf(c,q.u.id),k=q.body.kind;if(u.type!=='biz'||!['vendor','staff'].includes(k))throw 'Business accounts only';
  const rows=(await c.query('select id,data from items where user_id=$1 and kind=$2 and id=any($3::int[])',[u.id,k,q.body.ids||[]])).rows;if(!rows.length)throw 'Select at least one';
  const lines=rows.map(x=>({...x.data,item:x.id}));await c.query('insert into items(user_id,kind,data) values($1,$2,$3)',[u.id,'batch',{t:k==='staff'?'Payroll':'Vendor payments',lines,a:m2(lines.reduce((s,l)=>s+l.a,0)),s:'Pending',by:u.role,at:Date.now()}])}));
app.post('/api/batch/:id/:act',auth,wrap(async(q,c)=>{const u=await userOf(c,q.u.id),b=(await c.query("select * from items where id=$1 and user_id=$2 and kind='batch' for update",[q.params.id,u.id])).rows[0];if(!b)throw 'Not found';const d=b.data,a=q.params.act;
  if(a==='approve'||a==='reject'){if(u.role!=='CEO')throw 'Only the CEO can do this. Switch your role in Profile.';if(d.s!=='Pending')throw 'Already handled';if(a==='approve')await checkPin(u,q.body.pin);d.s=a==='approve'?'Approved':'Rejected'}
  else if(a==='pay'){if(u.role==='CEO')throw 'Final payment is made by the Accountant. Switch your role in Profile.';if(d.s!=='Approved')throw 'This batch is not approved yet';await checkPin(u,q.body.pin);
    (q.body.details||[]).forEach((x,i)=>d.lines[i]&&x&&(d.lines[i].d=String(x).slice(0,80)));await run(c,u,{t:'payout',mode:'batch',from:q.body.walletId,base:d.a,baseCur:CUR[u.country],desc:d.t+' B-'+b.id});d.s='Paid';d.ref='B-'+b.id}
  else throw 'Unknown action';await c.query('update items set data=$1 where id=$2',[d,b.id])}));

app.get('/api/banks',async(q,r)=>r.json(await ps(`/bank?country=${q.query.country||'ghana'}&type=${q.query.type||''}`)));
app.post('/api/topup',auth,async(q,r)=>{const {amount,currency='GHS'}=q.body;r.json(await ps('/transaction/initialize','POST',{email:q.u.email,amount:Math.round(amount*100),currency,callback_url:process.env.APP_URL,metadata:{userId:q.u.id}}))});
const find=()=>['index.html','public/index.html'].map(p=>path.join(__dirname,p)).find(p=>fs.existsSync(p));
app.get('/',(q,r)=>{const f=find();f?r.sendFile(f):r.status(404).send('index.html not found. Files here: '+fs.readdirSync(__dirname).join(', '))});
app.listen(process.env.PORT||3000);
