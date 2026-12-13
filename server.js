const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),{WebSocketServer}=require('ws'),Database=require('better-sqlite3');
const DIR=process.env.DATA_DIR||path.join(__dirname,'data'),VD=path.join(DIR,'voice');fs.mkdirSync(VD,{recursive:true});
const db=new Database(path.join(DIR,'skygram.db'));db.pragma('journal_mode=WAL');
db.exec(`CREATE TABLE IF NOT EXISTS users(u TEXT PRIMARY KEY,h TEXT,s TEXT,name TEXT,tok TEXT,ts INTEGER);
CREATE TABLE IF NOT EXISTS msgs(id TEXT PRIMARY KEY,cid TEXT,frm TEXT,"to" TEXT,text TEXT,vid TEXT,vmime TEXT,ts INTEGER);
CREATE INDEX IF NOT EXISTS i1 ON msgs(frm,ts);CREATE INDEX IF NOT EXISTS i2 ON msgs("to",ts);`);
const Q={user:db.prepare('SELECT * FROM users WHERE u=?'),addU:db.prepare('INSERT INTO users VALUES(?,?,?,?,?,?)'),tok:db.prepare('UPDATE users SET tok=? WHERE u=?'),
 addM:db.prepare('INSERT INTO msgs VALUES(?,?,?,?,?,?,?,?)'),hist:db.prepare('SELECT id,cid,frm,"to",text,vid,ts FROM msgs WHERE frm=@u OR "to"=@u ORDER BY ts DESC LIMIT 500'),
 vm:db.prepare('SELECT vmime,frm,"to" FROM msgs WHERE vid=?')};
const ICE=process.env.TURN_URLS?[{urls:process.env.TURN_URLS.split(','),username:process.env.TURN_USER,credential:process.env.TURN_PASS}]:[];
const hash=(p,s)=>crypto.scryptSync(String(p),s,32).toString('hex'),nm=u=>String(u||'').toLowerCase().replace(/^@/,'');
const send=(w,o)=>{if(w&&w.readyState===1)w.send(JSON.stringify(o))};
const hits=new Map(),lim=(k,n,ms)=>{const t=Date.now(),a=(hits.get(k)||[]).filter(x=>t-x<ms);a.push(t);hits.set(k,a);return a.length>n};
setInterval(()=>{const t=Date.now();for(const[k,a]of hits)if(!a.some(x=>t-x<36e5))hits.delete(k)},6e5);
const ip=q=>String(q.headers['x-forwarded-for']||q.socket.remoteAddress).split(',')[0].trim();
const srv=http.createServer((q,r)=>{const u=new URL(q.url,'http://x');
 if(u.pathname.startsWith('/v/')){const id=path.basename(u.pathname),me=Q.user.get(nm(''))||db.prepare('SELECT u FROM users WHERE tok=?').get(u.searchParams.get('k')||'-'),m=/^[\w-]+$/.test(id)&&Q.vm.get(id);
  if(!me||!m||(m.frm!==me.u&&m.to!==me.u)){r.writeHead(403);return r.end()}
  r.writeHead(200,{'Content-Type':m.vmime,'Cache-Control':'private, max-age=86400'});return fs.createReadStream(path.join(VD,id)).pipe(r)}
 fs.readFile(path.join(__dirname,'index.html'),(e,d)=>{r.writeHead(e?404:200,{'Content-Type':'text/html; charset=utf-8'});r.end(e?'index.html not found':d)})});
const wss=new WebSocketServer({server:srv,maxPayload:3e6}),on=new Map();
wss.on('connection',(ws,req)=>{let me=null;const IP=ip(req);
 ws.on('message',raw=>{let m;try{m=JSON.parse(raw)}catch{return}
  if(m.t==='auth'){const u=nm(m.u);let r=Q.user.get(u);
   if(lim('a'+IP,20,6e5))return send(ws,{t:'err',e:'Слишком много попыток, подождите'});
   if(m.tok){if(!r||r.tok!==m.tok)return send(ws,{t:'err',e:'Сессия устарела, войдите снова'})}
   else{if(!/^[a-z0-9_]{3,20}$/.test(u)||String(m.p||'').length<6)return send(ws,{t:'err',e:'Логин: 3–20 символов a-z, 0-9, _; пароль от 6'});
    if(m.reg){if(r)return send(ws,{t:'err',e:'Этот логин занят'});if(lim('r'+IP,5,36e5))return send(ws,{t:'err',e:'Слишком много регистраций с этого адреса'});
     const s=crypto.randomBytes(8).toString('hex'),tok=crypto.randomBytes(16).toString('hex');Q.addU.run(u,hash(m.p,s),s,String(m.name||u).slice(0,30),tok,Date.now());r=Q.user.get(u)}
    else{if(!r||r.h!==hash(m.p,r.s))return send(ws,{t:'err',e:'Неверный логин или пароль'});if(!r.tok){r.tok=crypto.randomBytes(16).toString('hex');Q.tok.run(r.tok,u)}}}
   me=u;on.set(u,ws);return send(ws,{t:'ok',u,name:r.name,tok:r.tok,ice:ICE,msgs:Q.hist.all({u}).reverse().map(x=>({id:x.id,cid:x.cid,from:x.frm,to:x.to,text:x.text,vid:x.vid,ts:x.ts}))})}
  if(!me)return;
  if(m.t==='find'){const r=Q.user.get(nm(m.u));return send(ws,{t:'found',u:nm(m.u),name:r&&r.name})}
  if(m.t==='msg'){const to=nm(m.to);if(!Q.user.get(to)||(!m.text&&!m.voice))return;
   if(lim('m'+me,20,6e4))return send(ws,{t:'err',e:'Слишком часто, подождите минуту'});
   const id=crypto.randomUUID();let vid=null,vm=null;
   if(m.voice){const g=/^data:(audio\/[\w.+-]+)(?:;[^,]*)?;base64,(.+)$/.exec(String(m.voice));if(!g||g[2].length>2.5e6)return;vid=id;vm=g[1];fs.writeFileSync(path.join(VD,vid),Buffer.from(g[2],'base64'))}
   const x={id,cid:String(m.id||''),frm:me,to,text:String(m.text||'').slice(0,4000),vid,vmime:vm,ts:Date.now()};Q.addM.run(x.id,x.cid,x.frm,x.to,x.text,x.vid,x.vmime,x.ts);
   return send(on.get(to),{t:'msg',m:{id,cid:x.cid,from:me,to,text:x.text,vid,ts:x.ts},name:Q.user.get(me).name})}
  if(m.t==='sig')send(on.get(nm(m.to)),{t:'sig',from:me,name:Q.user.get(me).name,k:m.k,d:m.d});
 });
 ws.on('close',()=>{if(me&&on.get(me)===ws)on.delete(me)});
});
srv.listen(process.env.PORT||3000,()=>console.log('Skygram Live on',process.env.PORT||3000));
