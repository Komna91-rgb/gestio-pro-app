'use strict';
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const db=require('./db');
const PORT=process.env.PORT||3000;
let q,q1,run,ins,tx;
const SCHEMA=`
CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,name TEXT,phone TEXT,email TEXT UNIQUE,pass TEXT,role TEXT DEFAULT 'merchant',reset_token TEXT,reset_exp BIGINT,created BIGINT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id BIGINT,exp BIGINT);
CREATE TABLE IF NOT EXISTS plans(code TEXT PRIMARY KEY,name TEXT,price INTEGER,active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS subscriptions(id BIGSERIAL PRIMARY KEY,user_id BIGINT,plan TEXT,status TEXT,start BIGINT,"end" BIGINT,note TEXT,created BIGINT);
CREATE TABLE IF NOT EXISTS sub_payments(id BIGSERIAL PRIMARY KEY,user_id BIGINT,plan TEXT,amount INTEGER,method TEXT,reference TEXT,status TEXT DEFAULT 'en_attente',created BIGINT,saspay_session_id TEXT,saspay_transaction_id TEXT,processed_at BIGINT);
CREATE TABLE IF NOT EXISTS products(id BIGSERIAL PRIMARY KEY,owner BIGINT,name TEXT,category TEXT,description TEXT,ref TEXT,buy INTEGER DEFAULT 0,price INTEGER DEFAULT 0,qty INTEGER DEFAULT 0,min_qty INTEGER DEFAULT 5,photo TEXT,created BIGINT);
CREATE TABLE IF NOT EXISTS stock_moves(id BIGSERIAL PRIMARY KEY,owner BIGINT,product_id BIGINT,delta INTEGER,reason TEXT,created BIGINT);
CREATE TABLE IF NOT EXISTS customers(id BIGSERIAL PRIMARY KEY,owner BIGINT,name TEXT,phone TEXT,created BIGINT);
CREATE TABLE IF NOT EXISTS sales(id BIGSERIAL PRIMARY KEY,owner BIGINT,customer_id BIGINT,subtotal INTEGER,discount INTEGER,total INTEGER,paid INTEGER,method TEXT,cost INTEGER,client_ref TEXT,created BIGINT,UNIQUE(owner,client_ref));
CREATE TABLE IF NOT EXISTS sale_items(id BIGSERIAL PRIMARY KEY,sale_id BIGINT,product_id BIGINT,name TEXT,qty INTEGER,price INTEGER,buy INTEGER);
CREATE TABLE IF NOT EXISTS debt_payments(id BIGSERIAL PRIMARY KEY,owner BIGINT,customer_id BIGINT,amount INTEGER,method TEXT,created BIGINT);
CREATE TABLE IF NOT EXISTS expenses(id BIGSERIAL PRIMARY KEY,owner BIGINT,category TEXT,amount INTEGER,description TEXT,date TEXT,created BIGINT);
CREATE TABLE IF NOT EXISTS support(id BIGSERIAL PRIMARY KEY,user_id BIGINT,subject TEXT,message TEXT,status TEXT DEFAULT 'ouvert',created BIGINT);
CREATE INDEX IF NOT EXISTS i_prod ON products(owner);CREATE INDEX IF NOT EXISTS i_cust ON customers(owner);
CREATE INDEX IF NOT EXISTS i_sales ON sales(owner,created);CREATE INDEX IF NOT EXISTS i_items ON sale_items(sale_id);
CREATE INDEX IF NOT EXISTS i_exp ON expenses(owner,created);CREATE INDEX IF NOT EXISTS i_sub ON subscriptions(user_id);
CREATE INDEX IF NOT EXISTS i_moves ON stock_moves(owner,product_id);CREATE INDEX IF NOT EXISTS i_debt ON debt_payments(customer_id);
`;
const now=()=>Date.now(), DAY=864e5;

// ---- Intégration SasPay ----
const SASPAY_API = 'https://api.saspay.me/api/v1';
const SASPAY_CHECKOUT_URL = `${SASPAY_API}/checkout-sessions/`;
const SASPAY_VERIFY_URL = (paymentId) => `${SASPAY_API}/payments/${paymentId}/verify/`;

const createSasPayCheckout = async ({amount, currency, reference, plan, userId, successUrl, cancelUrl, customerEmail, customerName, customerPhone}) => {
  const response = await fetch(SASPAY_CHECKOUT_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${process.env.SASPAY_SECRET_KEY}`
    },
    body: JSON.stringify({
      amount: String(amount),
      currency,
      description: `GESTIO PRO - ${plan}`,
      ...(customerEmail ? { customer_email: customerEmail } : {}),
      ...(customerName ? { customer_name: customerName } : {}),
      ...(customerPhone ? { customer_phone: customerPhone } : {}),
      metadata: { gestio_reference: reference, gestio_user_id: String(userId) },
      return_url: successUrl
    })
  });
  if (!response.ok) throw new Error(`SasPay checkout creation failed: ${response.status}`);
  return await response.json();
};

const verifyDirectSasPay = async (paymentId) => {
  const response = await fetch(SASPAY_VERIFY_URL(paymentId), {
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${process.env.SASPAY_SECRET_KEY}`
    }
  });
  if (!response.ok) return null;
  return await response.json();
};

const verifySasPaySignature = (rawBody, timestamp, signature, secret) => {
  if (!signature || !timestamp) return false;
  const expected = crypto.createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
  if (expected.length !== signature.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
};

// Protection contre les doublons en mémoire (complément de la protection DB)
const processedPayments = new Set(); // stocke 'userId:reference' des paiements déjà traités

const hash=(pw)=>{const s=crypto.randomBytes(16).toString('hex');return s+':'+crypto.scryptSync(pw,s,64).toString('hex')};
const verify=(pw,h)=>{const [s,k]=h.split(':');const a=Buffer.from(k,'hex'),b=crypto.scryptSync(pw,s,64);return a.length===b.length&&crypto.timingSafeEqual(a,b)};
class HttpErr extends Error{constructor(s,m){super(m);this.status=s}}
const bad=(m,s=400)=>{throw new HttpErr(s,m)};
const int=(v,min=0)=>{const n=Math.round(Number(v));if(!Number.isFinite(n)||n<min||n>2147483647)bad('Valeur numérique invalide');return n};
const str=(v,max=200)=>String(v??'').trim().slice(0,max);
const activeSub=(uid)=>q1(`SELECT * FROM subscriptions WHERE user_id=? AND status='actif' AND "end">? ORDER BY "end" DESC LIMIT 1`,uid,now());
const tries=new Map();const limited=(k)=>{const t=(tries.get(k)||[]).filter(x=>x>now()-9e5);tries.set(k,t);return t.length>=10};
const routes=[];const R=(m,p,o,h)=>routes.push({m,re:new RegExp('^'+p.replace(/:(\w+)/g,'(?<$1>[^/]+)')+'$'),o,h});
// o: 'pub' | 'user' (connecté) | 'write' (connecté + abonnement actif) | 'admin'
const newSession=async(uid)=>{const t=crypto.randomBytes(32).toString('hex');await run('INSERT INTO sessions VALUES(?,?,?)',t,uid,now()+30*DAY);return t};
R('GET','/api/health','pub',async()=>{await q1('SELECT 1 AS ok');return {ok:1}});
R('POST','/api/register','pub',async({body})=>{
  const name=str(body.name,100),phone=str(body.phone,30),email=str(body.email,150).toLowerCase(),pw=String(body.password||'');
  if(!name||!phone||!/^\S+@\S+\.\S+$/.test(email))bad('Nom, téléphone et e-mail valides requis');
  if(pw.length<8)bad('Mot de passe : 8 caractères minimum');
  if(await q1('SELECT 1 AS x FROM users WHERE email=?',email))bad('Cet e-mail est déjà utilisé',409);
  let id;try{id=await tx(async t=>{const uid=await t.ins("INSERT INTO users(name,phone,email,pass,created) VALUES(?,?,?,?,?)",name,phone,email,hash(pw),now());
    await t.run('INSERT INTO subscriptions(user_id,plan,status,start,"end",note,created) VALUES(?,?,?,?,?,?,?)',uid,'essai','actif',now(),now()+7*DAY,'Essai gratuit 7 jours',now());return uid})}
  catch(e){if(e.code==='23505')bad('Cet e-mail est déjà utilisé',409);throw e}
  return {token:await newSession(id)}});
R('POST','/api/login','pub',async({body,ip})=>{
  const email=str(body.email,150).toLowerCase();if(limited(ip+email))bad('Trop de tentatives, réessayez dans 15 minutes',429);
  const u=await q1('SELECT * FROM users WHERE email=?',email);
  if(!u||!verify(String(body.password||''),u.pass)){const k=ip+email;tries.set(k,[...(tries.get(k)||[]),now()]);bad('E-mail ou mot de passe incorrect',401)}
  return {token:await newSession(u.id)}});
R('POST','/api/logout','user',async({token})=>{await run('DELETE FROM sessions WHERE token=?',token);return {ok:1}});
R('POST','/api/forgot','pub',async({body})=>{
  const u=await q1('SELECT id FROM users WHERE email=?',str(body.email,150).toLowerCase());
  if(u){const t=crypto.randomBytes(24).toString('hex');await run('UPDATE users SET reset_token=?,reset_exp=? WHERE id=?',hash(t),now()+36e5,u.id);
    // À FAIRE : envoi réel par e-mail/SMS. En attendant, le lien apparaît dans les journaux du serveur.
    console.log(`[RÉINITIALISATION] ${body.email} -> /#/reset/${u.id}/${t}`)}
  return {ok:1,message:'Si ce compte existe, un lien de réinitialisation a été envoyé.'}});
R('POST','/api/reset','pub',async({body})=>{
  const u=await q1('SELECT * FROM users WHERE id=?',int(body.id));const pw=String(body.password||'');
  if(pw.length<8)bad('Mot de passe : 8 caractères minimum');
  if(!u||!u.reset_token||u.reset_exp<now()||!verify(String(body.token||''),u.reset_token))bad('Lien invalide ou expiré',400);
  await run('UPDATE users SET pass=?,reset_token=NULL,reset_exp=NULL WHERE id=?',hash(pw),u.id);await run('DELETE FROM sessions WHERE user_id=?',u.id);return {ok:1}});
R('GET','/api/me','user',async({user})=>{const [s,plans]=await Promise.all([activeSub(user.id),q('SELECT * FROM plans WHERE active=1 ORDER BY price')]);
  return {id:user.id,name:user.name,phone:user.phone,email:user.email,role:user.role,subscription:s||null,plans}});
// ---- CRUD générique, toujours filtré par owner = utilisateur connecté ----
const crud=(name,table,fields)=>{
  const names=fields.map(f=>f[0]),qi=names.indexOf('qty');
  const conv=(body,old)=>fields.map(([f,t,mx])=>body[f]===undefined&&old?old[f]:t==='n'?int(body[f]??(f==='min_qty'?5:0)):str(body[f],mx||500));
  R('GET',`/api/${name}`,'user',({user})=>q(`SELECT * FROM ${table} WHERE owner=? ORDER BY id DESC`,user.id));
  R('POST',`/api/${name}`,'write',async({user,body})=>{const v=conv(body);if(!v[0])bad('Le premier champ est obligatoire');
    return tx(async t=>{const id=await t.ins(`INSERT INTO ${table}(owner,${names.join(',')},created) VALUES(?,${names.map(()=>'?').join(',')},?)`,user.id,...v,now());
      if(table==='products'&&v[qi]>0)await t.run('INSERT INTO stock_moves(owner,product_id,delta,reason,created) VALUES(?,?,?,?,?)',user.id,id,v[qi],'Stock initial',now());
      return t.q1(`SELECT * FROM ${table} WHERE id=?`,id)})});
  R('PUT',`/api/${name}/:id`,'write',async({user,body,params})=>{const old=await q1(`SELECT * FROM ${table} WHERE id=? AND owner=?`,int(params.id),user.id);if(!old)bad('Introuvable',404);
    const v=conv(body,old);
    return tx(async t=>{await t.run(`UPDATE ${table} SET ${names.map(f=>f+'=?').join(',')} WHERE id=? AND owner=?`,...v,old.id,user.id);
      if(table==='products'&&v[qi]!==old.qty)await t.run('INSERT INTO stock_moves(owner,product_id,delta,reason,created) VALUES(?,?,?,?,?)',user.id,old.id,v[qi]-old.qty,'Ajustement manuel',now());
      return t.q1(`SELECT * FROM ${table} WHERE id=?`,old.id)})});
  R('DELETE',`/api/${name}/:id`,'write',async({user,params})=>{const r=await run(`DELETE FROM ${table} WHERE id=? AND owner=?`,int(params.id),user.id);if(!r.changes)bad('Introuvable',404);return {ok:1}});
};
crud('products','products',[['name','s',150],['category','s',80],['description','s',500],['ref','s',60],['buy','n'],['price','n'],['qty','n'],['min_qty','n'],['photo','s',200000]]);
crud('customers','customers',[['name','s',120],['phone','s',30]]);
crud('expenses','expenses',[['category','s',80],['amount','n'],['description','s',300],['date','s',10]]);
R('GET','/api/stock-moves','user',({user})=>q('SELECT m.*,p.name FROM stock_moves m LEFT JOIN products p ON p.id=m.product_id WHERE m.owner=? ORDER BY m.id DESC LIMIT 200',user.id));
// ---- Ventes (prix et stock vérifiés côté serveur ; idempotent via client_ref pour la synchro hors-ligne) ----
R('POST','/api/sales','write',async({user,body})=>{
  const ref=str(body.client_ref,60)||null;
  const dup=async()=>ref&&q1('SELECT id FROM sales WHERE owner=? AND client_ref=?',user.id,ref);
  const d0=await dup();if(d0)return {id:d0.id,duplicate:true};
  const raw=Array.isArray(body.items)?body.items:[];if(!raw.length)bad('Panier vide');
  const merged=new Map();for(const i of raw){const pid=int(i.product_id),qty=int(i.qty,1);merged.set(pid,(merged.get(pid)||0)+qty)}
  try{return await tx(async t=>{let sub=0,cost=0;const lines=[];
    for(const [pid,qty] of merged){const p=await t.q1('SELECT * FROM products WHERE id=? AND owner=? FOR UPDATE',pid,user.id);if(!p)bad('Produit introuvable');
      if(p.qty<qty)bad(`Stock insuffisant pour « ${p.name} » (reste ${p.qty})`,409);sub+=p.price*qty;cost+=p.buy*qty;lines.push({p,qty})}
    const discount=Math.min(int(body.discount||0),sub),total=sub-discount,method=str(body.method,30)||'Espèces';
    const paid=body.paid===undefined?total:Math.min(int(body.paid),total);const cid=body.customer_id?int(body.customer_id):null;
    if(cid&&!await t.q1('SELECT 1 AS x FROM customers WHERE id=? AND owner=?',cid,user.id))bad('Client introuvable');
    if(paid<total&&!cid)bad('Un client est requis pour une vente à crédit');
    const sid=await t.ins('INSERT INTO sales(owner,customer_id,subtotal,discount,total,paid,method,cost,client_ref,created) VALUES(?,?,?,?,?,?,?,?,?,?)',user.id,cid,sub,discount,total,paid,method,cost,ref,now());
    for(const {p,qty} of lines){await t.run('INSERT INTO sale_items(sale_id,product_id,name,qty,price,buy) VALUES(?,?,?,?,?,?)',sid,p.id,p.name,qty,p.price,p.buy);
      await t.run('UPDATE products SET qty=qty-? WHERE id=?',qty,p.id);await t.run('INSERT INTO stock_moves(owner,product_id,delta,reason,created) VALUES(?,?,?,?,?)',user.id,p.id,-qty,'Vente #'+sid,now())}
    return {id:sid,total,paid}})}
  catch(e){if(e.code==='23505'){const d=await dup();if(d)return {id:d.id,duplicate:true}}throw e}});
R('GET','/api/sales','user',async({user})=>{const rows=await q('SELECT s.*,c.name AS customer FROM sales s LEFT JOIN customers c ON c.id=s.customer_id WHERE s.owner=? ORDER BY s.id DESC LIMIT 200',user.id);
  if(!rows.length)return [];const items=await q(`SELECT * FROM sale_items WHERE sale_id IN (${rows.map(()=>'?').join(',')})`,...rows.map(r=>r.id));
  return rows.map(s=>({...s,items:items.filter(i=>i.sale_id===s.id)}))});
// ---- Dettes clients ----
const debtSQL=`SELECT c.*,COALESCE((SELECT SUM(total-paid) FROM sales WHERE customer_id=c.id),0)-COALESCE((SELECT SUM(amount) FROM debt_payments WHERE customer_id=c.id),0) AS due FROM customers c WHERE c.owner=?`;
R('GET','/api/debts','user',({user})=>q(debtSQL+' ORDER BY due DESC, c.id DESC',user.id));
R('GET','/api/customers/:id/history','user',async({user,params})=>{const c=await q1('SELECT * FROM customers WHERE id=? AND owner=?',int(params.id),user.id);if(!c)bad('Introuvable',404);
  const [sales,payments]=await Promise.all([q('SELECT * FROM sales WHERE customer_id=? ORDER BY id DESC',c.id),q('SELECT * FROM debt_payments WHERE customer_id=? ORDER BY id DESC',c.id)]);return {customer:c,sales,payments}});
R('POST','/api/customers/:id/payments','write',async({user,params,body})=>{
  const c=await q1(debtSQL+' AND c.id=?',user.id,int(params.id));if(!c)bad('Introuvable',404);const amt=int(body.amount,1);
  if(amt>c.due)bad(`Le remboursement dépasse la dette (${c.due} FCFA)`);
  await run('INSERT INTO debt_payments(owner,customer_id,amount,method,created) VALUES(?,?,?,?,?)',user.id,c.id,amt,str(body.method,30)||'Espèces',now());return {ok:1,due:c.due-amt}});
// ---- Tableau de bord : peu de requêtes (important avec une base distante) ----
R('GET','/api/dashboard','user',async({user})=>{
  const d0=new Date();d0.setHours(0,0,0,0);const today=d0.getTime(),start=today-59*DAY,N=60;
  const [sl,ex,sv,dt,low,top]=await Promise.all([
    q('SELECT ((created-?)/?)::int AS d,COUNT(*) AS n,SUM(total) AS ca,SUM(total-cost) AS margin FROM sales WHERE owner=? AND created>=? AND created<? GROUP BY 1',start,DAY,user.id,start,today+DAY),
    q('SELECT ((created-?)/?)::int AS d,SUM(amount) AS t FROM expenses WHERE owner=? AND created>=? AND created<? GROUP BY 1',start,DAY,user.id,start,today+DAY),
    q1('SELECT COALESCE(SUM(qty::bigint*buy),0)::float8 AS v FROM products WHERE owner=?',user.id),
    q1('SELECT (COALESCE((SELECT SUM(total-paid) FROM sales WHERE owner=?),0)-COALESCE((SELECT SUM(amount) FROM debt_payments WHERE owner=?),0))::float8 AS v',user.id,user.id),
    q('SELECT id,name,qty,min_qty FROM products WHERE owner=? AND qty<=min_qty ORDER BY qty',user.id),
    q('SELECT i.name,SUM(i.qty)::int AS qty,SUM(i.qty::bigint*i.price)::float8 AS revenue FROM sale_items i JOIN sales s ON s.id=i.sale_id WHERE s.owner=? AND s.created>=? GROUP BY i.name ORDER BY SUM(i.qty) DESC LIMIT 5',user.id,today-29*DAY)]);
  const B=[...Array(N)].map(()=>({sales:0,revenue:0,expenses:0,profit:0,margin:0}));
  for(const r of sl)if(B[r.d]){B[r.d].sales=r.n;B[r.d].revenue=r.ca;B[r.d].margin=r.margin}
  for(const r of ex)if(B[r.d])B[r.d].expenses=r.t;
  const per=(a,b)=>{const o={sales:0,revenue:0,expenses:0,margin:0};for(let i=a;i<=b;i++)for(const k in o)o[k]+=B[i][k];return {sales:o.sales,revenue:o.revenue,expenses:o.expenses,profit:o.margin-o.expenses}};
  const days=[];for(let i=N-14;i<N;i++)days.push({date:new Date(start+i*DAY).toISOString().slice(0,10),...per(i,i)});
  return {today:per(59,59),yesterday:per(58,58),week:per(53,59),prevWeek:per(46,52),month:per(30,59),prevMonth:per(0,29),days,stockValue:sv.v,debts:dt.v,lowStock:low,top}});
R('GET','/api/reports','user',async({user,query})=>{const from=new Date(query.from+'T00:00:00').getTime(),to=new Date(query.to+'T00:00:00').getTime()+DAY;if(!(from<to))bad('Période invalide');
  const [sales,expenses,top]=await Promise.all([
    q('SELECT s.id,s.created,s.total,s.paid,s.method,s.discount,s.cost FROM sales s WHERE owner=? AND created>=? AND created<? ORDER BY id',user.id,from,to),
    q('SELECT category,amount,description,date FROM expenses WHERE owner=? AND created>=? AND created<?',user.id,from,to),
    q('SELECT i.name,SUM(i.qty)::int AS qty,SUM(i.qty::bigint*i.price)::float8 AS revenue FROM sale_items i JOIN sales s ON s.id=i.sale_id WHERE s.owner=? AND s.created>=? AND s.created<? GROUP BY i.name ORDER BY SUM(i.qty) DESC LIMIT 10',user.id,from,to)]);
  return {sales,expenses,top}});
// ---- Abonnement (aucun paiement simulé : demande -> validation admin / prestataire) ----
R('GET','/api/subscription','user',async({user})=>{const [current,history,payments]=await Promise.all([activeSub(user.id),q('SELECT * FROM subscriptions WHERE user_id=? ORDER BY id DESC',user.id),q('SELECT * FROM sub_payments WHERE user_id=? ORDER BY id DESC',user.id)]);return {current:current||null,history,payments}});
R('POST','/api/subscription/request','user',async({user,body})=>{const p=await q1('SELECT * FROM plans WHERE code=? AND active=1',str(body.plan,20));if(!p)bad('Formule inconnue');
  const reference=`gestio_${user.id}_${p.code}_${Date.now()}`;
  const successUrl=`${process.env.PUBLIC_URL||'http://localhost:3000'}/#/abo?success=true&ref=${encodeURIComponent(reference)}`;
  const cancelUrl=`${process.env.PUBLIC_URL||'http://localhost:3000'}/#/abo?cancelled=true&ref=${encodeURIComponent(reference)}`;
  let checkout;
  try{checkout=await createSasPayCheckout({amount:p.price,currency:'XOF',reference,plan:p.code,userId:user.id,successUrl,cancelUrl,customerEmail:user.email,customerName:user.name,customerPhone:user.phone})}catch(e){bad(e.message,502)}
  await run('INSERT INTO sub_payments(user_id,plan,amount,method,reference,status,saspay_session_id,created) VALUES(?,?,?,?,?,?,?,?)',user.id,p.code,p.price,'SasPay',reference,'en_attente_saspay',checkout.session_id||checkout.id,now());
  return {ok:1,checkoutUrl:checkout.checkout_url||checkout.url,reference,paymentReference:reference}});
R('POST','/api/support','user',async({user,body})=>{if(!str(body.message))bad('Message requis');await run('INSERT INTO support(user_id,subject,message,created) VALUES(?,?,?,?)',user.id,str(body.subject,150),str(body.message,2000),now());return {ok:1}});
// ---- Administration ----
R('GET','/api/admin/overview','admin',async()=>{
  const [users,subs,payments,support,plans,m,a,s]=await Promise.all([
    q(`SELECT u.id,u.name,u.phone,u.email,u.created,(SELECT plan FROM subscriptions WHERE user_id=u.id AND status='actif' ORDER BY "end" DESC LIMIT 1) AS sub_plan,(SELECT "end" FROM subscriptions WHERE user_id=u.id AND status='actif' ORDER BY "end" DESC LIMIT 1) AS sub_end FROM users u WHERE role='merchant' ORDER BY id DESC`),
    q('SELECT s.*,u.name FROM subscriptions s JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 200'),
    q('SELECT p.*,u.name FROM sub_payments p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 200'),
    q('SELECT t.*,u.name FROM support t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 100'),q('SELECT * FROM plans ORDER BY price'),
    q1("SELECT COUNT(*) AS n FROM users WHERE role='merchant'"),q1(`SELECT COUNT(DISTINCT user_id) AS n FROM subscriptions WHERE status='actif' AND "end">?`,now()),q1('SELECT COUNT(*) AS n FROM sales')]);
  return {users:users.map(u=>({...u,sub:u.sub_plan?`${u.sub_plan} → ${new Date(u.sub_end).toLocaleDateString('fr-FR')}`:null})),subs,payments,support,plans,stats:{merchants:m.n,active:a.n,sales:s.n}}});
R('POST','/api/admin/subscriptions','admin',async({body})=>{const uid=int(body.user_id),days=int(body.days,1);if(!await q1('SELECT 1 AS x FROM users WHERE id=?',uid))bad('Utilisateur inconnu');
  const cur=await activeSub(uid),start=cur?cur.end:now();await run('INSERT INTO subscriptions(user_id,plan,status,start,"end",note,created) VALUES(?,?,?,?,?,?,?)',uid,str(body.plan,20)||'business','actif',now(),start+days*DAY,str(body.note,200)||'Activation/prolongation admin',now());return {ok:1}});
R('POST','/api/admin/suspend','admin',async({body})=>{await run("UPDATE subscriptions SET status='suspendu' WHERE user_id=? AND status='actif'",int(body.user_id));return {ok:1}});
R('POST','/api/admin/payments/:id','admin',async({params,body})=>{const p=await q1('SELECT * FROM sub_payments WHERE id=?',int(params.id));if(!p||p.status!=='en_attente')bad('Paiement introuvable ou déjà traité');
  return tx(async t=>{if(body.approve){const cur=await t.q1(`SELECT * FROM subscriptions WHERE user_id=? AND status='actif' AND "end">? ORDER BY "end" DESC LIMIT 1`,p.user_id,now());
      await t.run('INSERT INTO subscriptions(user_id,plan,status,start,"end",note,created) VALUES(?,?,?,?,?,?,?)',p.user_id,p.plan,'actif',now(),(cur&&cur.plan!=='essai'?cur.end:now())+30*DAY,'Paiement validé #'+p.id,now())}
    await t.run('UPDATE sub_payments SET status=? WHERE id=?',body.approve?'validé':'rejeté',p.id);return {ok:1}})});
R('PUT','/api/admin/plans/:code','admin',async({params,body})=>{await run('UPDATE plans SET name=COALESCE(?,name),price=COALESCE(?,price),active=COALESCE(?,active) WHERE code=?',body.name??null,body.price===undefined?null:int(body.price),body.active===undefined?null:body.active?1:0,params.code);return {ok:1}});
R('POST','/api/admin/support/:id','admin',async({params})=>{await run("UPDATE support SET status='résolu' WHERE id=?",int(params.id));return {ok:1}});
// ---- SasPay Webhook ----
R('GET','/api/sas-pay/webhook','pub',async()=>({ok:1,status:'webhook active'}));
R('POST','/api/sas-pay/webhook','pub',async({headers,raw})=>{
  headers=headers||{};
  const timestamp=headers['x-webhook-timestamp'];
  const signature=headers['x-webhook-signature'];
  const event=headers['x-webhook-event'];
  const isTest=event==='webhook.test'||event==='webhook.ping';
  if(isTest&&!signature)return {ok:1,received:true,event};
  if(!signature||!timestamp||!event)bad('Headers manquants',400);
  const nowTs=Math.floor(Date.now()/1000);
  if(Math.abs(nowTs-parseInt(timestamp))>300)bad('Horodatage hors tolérance',400);
  const secret=process.env.SASPAY_WEBHOOK_SECRET||'';
  if(!verifySasPaySignature(raw,timestamp,signature,secret))bad('Signature invalide',401);
  if(isTest)return {ok:1,received:true,event};
  if(event!=='transaction.success'&&event!=='transaction.failed'){console.log('[WEBHOOK DEBUG] Événement inconnu reçu :', event);bad('Événement inconnu',400);}
  const parsed=raw?JSON.parse(raw):{};
  const {id:txId,reference,amount,currency}=parsed.data||{};
  const numericAmount=parseInt(amount);
  if(!reference||!txId)bad('Données transaction manquantes',400);
  const payment=await q1('SELECT * FROM sub_payments WHERE reference=? AND status=?',reference,'en_attente_saspay');
  if(!payment)bad('Paiement introuvable ou déjà traité',404);
  if(payment.amount!==numericAmount||currency!=='XOF')bad('Montant ou devise non conforme',400);
  if(processedPayments.has(`${payment.user_id}:${reference}`))return {ok:1,alreadyProcessed:true};
  const newStatus=(event==='transaction.success')?'validé':'rejeté';
  const result=await tx(async t=>{
    const existing=await t.q1('SELECT * FROM sub_payments WHERE reference=? FOR UPDATE',reference);
    if(!existing)bad('Paiement disparu',500);
    if(existing.status==='validé')return {ok:1,alreadyActivated:true};
    if(existing.status==='rejeté')return {ok:1,alreadyRejected:true};
    await t.run('UPDATE sub_payments SET status=?,processed_at=?,saspay_transaction_id=? WHERE reference=?',newStatus,now(),txId,reference);
    if(newStatus==='validé'){
      const cur=await t.q1('SELECT * FROM subscriptions WHERE user_id=? AND status=\'actif\' AND "end">? ORDER BY "end" DESC LIMIT 1',payment.user_id,now());
      if(cur){
        const newEnd=cur.end+30*DAY;
        await t.run('UPDATE subscriptions SET "end"=? WHERE id=?',newEnd,cur.id);
        await t.run('UPDATE sub_payments SET note=? WHERE id=?',`Paiement SasPay renouvelé #${reference} — prolongé jusqu\'à ${new Date(newEnd).toLocaleDateString('fr-FR')}`,existing.id);
      }else{
        const startDate=now();const endDate=startDate+30*DAY;
        await t.run('INSERT INTO subscriptions(user_id,plan,status,start,"end",note,created) VALUES(?,?,?,?,?,?,?)',payment.user_id,payment.plan,'actif',startDate,endDate,`Paiement SasPay #${txId}`,now());
      }
    }
    processedPayments.add(`${payment.user_id}:${reference}`);
    return {ok:1,status:newStatus,subscriptionRenewed:Boolean(cur)};
  });
  return result;
});
R('GET','/api/sas-pay/verify/:transaction_id','pub',async({params})=>{
  const paymentId=params.transaction_id;
  const sasPayData=await verifyDirectSasPay(paymentId);
  if(!sasPayData)bad('Échec vérification directe',502);
  return {ok:1,data:sasPayData};
});
R('POST','/api/sas-pay/confirm/:transaction_id','user',async({params,user})=>{
  const payment=await q1('SELECT * FROM sub_payments WHERE (saspay_session_id=? OR saspay_transaction_id=?) AND user_id=? AND status=?',params.transaction_id,params.transaction_id,user.id,'en_attente_saspay');
  if(!payment)bad('Paiement SasPay en attente introuvable',404);
  const sasPayData=await verifyDirectSasPay(params.transaction_id);
  if(!sasPayData)bad('Échec vérification directe',502);
  const status=(sasPayData.status||'').toLowerCase()==='validé'||(sasPayData.status||'').toLowerCase()==='success'?'validé':'rejeté';
  return tx(async t=>{
    const existing=await t.q1('SELECT * FROM sub_payments WHERE (saspay_session_id=? OR saspay_transaction_id=?) AND user_id=? FOR UPDATE',params.transaction_id,params.transaction_id,user.id);
    if(existing.status!=='en_attente_saspay')return {ok:1,alreadyProcessed:true,status:existing.status};
    await t.run('UPDATE sub_payments SET status=?,processed_at=? WHERE id=?',status,now(),existing.id);
    let cur;
    if(status==='validé'){
      cur=await t.q1('SELECT * FROM subscriptions WHERE user_id=? AND status=\'actif\' AND "end">? ORDER BY "end" DESC LIMIT 1',user.id,now());
      if(cur){await t.run('UPDATE subscriptions SET "end"=? WHERE id=?',cur.end+30*DAY,cur.id);}
      else await t.run('INSERT INTO subscriptions(user_id,plan,status,start,"end",note,created) VALUES(?,?,?,?,?,?,?)',user.id,payment.plan,'actif',now(),now()+30*DAY,`Paiement SasPay #${params.transaction_id}`,now());
    }
    return {ok:1,status,subscriptionRenewed:Boolean(cur)}});
});
// ---- Serveur HTTP ----
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.json':'application/json','.svg':'image/svg+xml','.png':'image/png','.webmanifest':'application/manifest+json'};
const send=(res,s,o)=>{res.writeHead(s,{'Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Cache-Control':'no-store'});res.end(JSON.stringify(o))};
const server=http.createServer(async(req,res)=>{
  try{const url=new URL(req.url,'http://x');console.log('[WEBHOOK DEBUG] Requête entrante :', req.method, url.pathname);
    if(!url.pathname.startsWith('/api/')){const pub=path.join(__dirname,'public');let f=path.join(pub,url.pathname==='/'?'index.html':path.normalize(url.pathname).replace(/^(\.\.[\/\\])+/,''));
      if(!f.startsWith(pub)||!fs.existsSync(f)||fs.statSync(f).isDirectory())f=path.join(pub,'index.html');
      res.writeHead(200,{'Content-Type':MIME[path.extname(f)]||'application/octet-stream','X-Content-Type-Options':'nosniff'});return res.end(fs.readFileSync(f))}
    let raw='';for await(const c of req){raw+=c;if(raw.length>3e6)bad('Requête trop volumineuse',413)}
    const body=raw?JSON.parse(raw):{};const r=routes.find(r=>r.m===req.method&&r.re.test(url.pathname));if(!r)bad('Route inconnue',404);
    const ctx={body,raw,headers:req.headers,params:r.re.exec(url.pathname).groups||{},query:Object.fromEntries(url.searchParams),ip:req.headers['x-forwarded-for']?.split(',')[0].trim()||req.socket.remoteAddress};
    if(r.o!=='pub'){const token=(req.headers.authorization||'').replace('Bearer ','');const s=token&&await q1('SELECT * FROM sessions WHERE token=? AND exp>?',token,now());
      if(!s)bad('Session expirée, veuillez vous reconnecter',401);ctx.user=await q1('SELECT * FROM users WHERE id=?',s.user_id);ctx.token=token;
      if(!ctx.user)bad('Session expirée, veuillez vous reconnecter',401);
      if(r.o==='admin'&&ctx.user.role!=='admin')bad('Accès refusé',403);
      if(r.o==='write'&&ctx.user.role!=='admin'&&!activeSub(ctx.user.id))bad('Abonnement expiré : renouvelez pour continuer à enregistrer des données.',402)}
    const result = await r.h(ctx);
    if (url.pathname === '/api/sas-pay/webhook') console.log(`[WEBHOOK DEBUG] Traitement réussi pour ${url.pathname}, statut 200`);
    send(res, 200, result);
  }
  catch(e){
    const url=req.url?new URL(req.url,'http://x'):{pathname:''};
    if (url.pathname === '/api/sas-pay/webhook') {
      const status = e instanceof HttpErr ? e.status : 500;
      console.log(`[WEBHOOK DEBUG] Traitement échoué pour ${url.pathname}, statut ${status}, erreur: ${e.constructor.name}`);
      console.log('[WEBHOOK DEBUG] Motif détaillé :', e.message || String(e));
    }
    if(e instanceof HttpErr)send(res,e.status,{error:e.message});else if(e instanceof SyntaxError)send(res,400,{error:'JSON invalide'});else{console.error(e);send(res,500,{error:'Erreur interne du serveur'})}}
});
(async()=>{
  const d=await db.open();({q,q1,run,ins,tx}=d);await d.exec(SCHEMA);
  for(const [c,n,p] of [['starter','Starter',1500],['business','Business',3000],['premium','Premium',5000]])await run('INSERT INTO plans(code,name,price) VALUES(?,?,?) ON CONFLICT DO NOTHING',c,n,p);
  const ae=(process.env.ADMIN_EMAIL||'').trim().toLowerCase(),ap=process.env.ADMIN_PASSWORD||'';
  if(ae&&ap.length>=8){const u=await q1('SELECT id FROM users WHERE email=?',ae);
    if(u)await run("UPDATE users SET pass=?,role='admin' WHERE id=?",hash(ap),u.id);
    else await run("INSERT INTO users(name,phone,email,pass,role,created) VALUES('Administrateur','',?,?,'admin',?)",ae,hash(ap),now())}
  else console.warn('[ATTENTION] ADMIN_EMAIL / ADMIN_PASSWORD (8 caractères min.) absents : aucun compte administrateur.');
  await run('DELETE FROM sessions WHERE exp<?',now());setInterval(()=>run('DELETE FROM sessions WHERE exp<?',now()).catch(()=>{}),36e5).unref();

// Contrôle des variables SasPay (sans affichage des valeurs)
if(!process.env.SASPAY_WEBHOOK_SECRET)console.warn('[ATTENTION] SASPAY_WEBHOOK_SECRET manquant : les webhooks SasPay seront rejetés.');
if(!process.env.SASPAY_SECRET_KEY)console.warn('[ATTENTION] SASPAY_SECRET_KEY manquant : création de checkout SasPay indisponible.');
if(process.env.SASPAY_WEBHOOK_SECRET&&process.env.SASPAY_SECRET_KEY)console.log('[SasPay] Configuration intégration terminée.');

  server.listen(PORT,()=>console.log('GESTIO PRO (base PostgreSQL) sur http://localhost:'+PORT));
})().catch(e=>{console.error('\nERREUR AU DÉMARRAGE :',e.message,'\n');process.exit(1)});
