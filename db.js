'use strict';
// Couche base de données : PostgreSQL (Neon). Les requêtes s'écrivent avec des "?" ; ils sont convertis en $1, $2…
const conv=(sql)=>{let i=0;return sql.replace(/\?/g,()=>'$'+(++i))};
const fix=(v)=>typeof v==='bigint'?Number(v):v;
const fixRows=(rows)=>rows.map(r=>{const o={};for(const k in r)o[k]=fix(r[k]);return o});
function api(exec){
  const x=(sql,a)=>exec(conv(sql),a);
  return {
    q:async(sql,...a)=>fixRows((await x(sql,a)).rows),
    q1:async(sql,...a)=>fixRows((await x(sql,a)).rows.slice(0,1))[0],
    run:async(sql,...a)=>({changes:(await x(sql,a)).changes}),
    ins:async(sql,...a)=>fixRows((await x(sql+' RETURNING id',a)).rows)[0].id,
  };
}
exports.open=async()=>{
  const url=process.env.DATABASE_URL;
  if(!url)throw new Error("DATABASE_URL est vide. Ajoutez l'adresse de votre base Neon dans le fichier .env");
  if(url.startsWith('pglite:')){ // base de TEST en mémoire, uniquement pour les essais du développeur
    const {PGlite}=await import('@electric-sql/pglite');const pg=new PGlite(url.slice(7)||undefined);
    const mk=(c)=>(s,a)=>c.query(s,a).then(r=>({rows:r.rows,changes:r.affectedRows}));
    const o=api(mk(pg));o.exec=(s)=>pg.exec(s);o.tx=(fn)=>pg.transaction((t)=>fn(api(mk(t))));o.close=()=>pg.close();return o;
  }
  const {Pool,types}=require('pg');
  types.setTypeParser(20,(v)=>parseInt(v,10));   // bigint -> nombre
  types.setTypeParser(1700,(v)=>parseFloat(v));  // numeric -> nombre
  let cs=url;try{const u=new URL(url);u.searchParams.delete('channel_binding');cs=u.toString()}catch{}
  const pool=new Pool({connectionString:cs,max:5,idleTimeoutMillis:30000,connectionTimeoutMillis:20000});
  pool.on('error',(e)=>console.error('[base] connexion inactive fermée (normal avec Neon):',e.message));
  const mk=(c)=>(s,a)=>c.query(s,a).then(r=>({rows:r.rows,changes:r.rowCount}));
  const o=api(mk(pool));o.exec=(s)=>pool.query(s);o.close=()=>pool.end();
  o.tx=async(fn)=>{const c=await pool.connect();try{await c.query('BEGIN');const r=await fn(api(mk(c)));await c.query('COMMIT');return r}catch(e){try{await c.query('ROLLBACK')}catch{}throw e}finally{c.release()}};
  return o;
};
