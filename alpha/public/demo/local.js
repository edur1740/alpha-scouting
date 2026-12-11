/* Practice team: the app's server runs inside this page and keeps everything in this tab only. */
(function(){
const BASE={"scout-notes":"n","scout-users":"u","scout-config":"c","push-subs":"p","scout-spaces":"s","rate-limits":"r"};
const MEMORY_ONLY=new Set(["r"]); // wrong-password counts don't need saving
const mem=new Map(),etags=new Map();let tick=0;
let db=null,uid=null,mode="loading",readyRes;
const ready=new Promise(r=>readyRes=r);
const clone=v=>v==null?v:JSON.parse(JSON.stringify(v));
const bump=id=>etags.set(id,String(++tick));
const changeFns=[];let changeT=null;
const changed=()=>{clearTimeout(changeT);changeT=setTimeout(()=>changeFns.forEach(f=>{try{f()}catch(e){}}),400)};
const pfxOf=id=>id.slice(0,id.indexOf("-")).split("~")[0];

/* ---------- saving ---------- */
const LKEY="rockLocalStore";
function saveLocal(){try{sessionStorage.setItem(LKEY,JSON.stringify([...mem].filter(([k])=>!MEMORY_ONLY.has(pfxOf(k)))))}catch(e){}}
const busy=new Set(),again=new Set(),failed=new Set();
async function persist(id){
  if(MEMORY_ONLY.has(pfxOf(id)))return;
  if(mode==="local"){saveLocal();return}
  if(mode!=="db")return;
  if(busy.has(id)){again.add(id);return}
  busy.add(id);failed.delete(id);
  try{
    do{again.delete(id);const v=mem.get(id),ref=db.collection("data/users/"+uid).doc(id);
      if(v===undefined)await ref.delete();else await ref.set({j:JSON.stringify(v)})}while(again.has(id));
  }catch(e){console.error("save failed",id,e);failed.add(id)}
  finally{busy.delete(id)}
}
setInterval(()=>{if(mode==="db")[...failed].forEach(persist)},20000);
function applySnap(snap){
  const seen=new Set();let diff=false;
  for(const d of snap.docs){
    const id=d.id;seen.add(id);
    if(busy.has(id)||again.has(id)||failed.has(id))continue;
    let v;try{v=JSON.parse(d.data().j)}catch(e){continue}
    if(JSON.stringify(mem.get(id))!==JSON.stringify(v)){mem.set(id,v);bump(id);diff=true}
  }
  if(!(snap.metadata&&snap.metadata.fromCache))
    for(const id of [...mem.keys()])if(!seen.has(id)&&!MEMORY_ONLY.has(pfxOf(id))&&!busy.has(id)&&!again.has(id)&&!failed.has(id)){mem.delete(id);bump(id);diff=true}
  return diff;
}
async function boot(){
  mode="local";try{const raw=sessionStorage.getItem(LKEY);if(raw)for(const [k,v] of JSON.parse(raw)){mem.set(k,v);bump(k)}}catch(e){}readyRes();
}
boot();

/* ---------- the storage the server code expects ---------- */
window.__demoGetStore=({name})=>{
  const [base,space]=String(name).split("--");
  const p=(BASE[base]||"x")+(space?"~"+space:"")+"-";
  const id=k=>p+k;
  const read=(v,o)=>o&&o.type==="json"?(typeof v==="string"?(()=>{try{return JSON.parse(v)}catch(e){return v}})():clone(v)):(typeof v==="string"?v:JSON.stringify(v));
  const write=(k,v,o={})=>{
    const i=id(k);
    if(o.onlyIfNew&&mem.has(i))return {modified:false};
    if(o.onlyIfMatch!==undefined&&(!mem.has(i)||etags.get(i)!==o.onlyIfMatch))return {modified:false};
    mem.set(i,v);bump(i);persist(i);return {modified:true,etag:etags.get(i)};
  };
  return {
    async get(k,o){const v=mem.get(id(k));return v===undefined?null:read(v,o)},
    async getWithMetadata(k,o){const i=id(k),v=mem.get(i);return v===undefined?null:{data:read(v,o),etag:etags.get(i),metadata:{}}},
    async set(k,v,o){return write(k,typeof v==="string"?v:clone(v),o)},
    async setJSON(k,v,o){return write(k,clone(v),o)},
    async list(o={}){const pre=p+(o.prefix||"");return {blobs:[...mem.keys()].filter(x=>x.startsWith(pre)).map(x=>({key:x.slice(p.length)}))}},
    async delete(k){const i=id(k);if(mem.has(i)){mem.delete(i);bump(i);persist(i)}},
  };
};
// The R.O.C.K.'s team code from before team spaces, until its owner makes a new one.
window.Netlify={env:{get:k=>k==="TEAM_CODE"?(()=>{const v=mem.get("c-teamcode");return typeof v==="string"&&v?v:"rock144"})():""}};

/* ---------- requests from the app go to the server code, one at a time ---------- */
let queue=Promise.resolve();
const serial=f=>{const p=queue.then(f,f);queue=p.catch(()=>{});return p};
const ctx={ip:"this-device"};
const realFetch=window.fetch.bind(window);
window.fetch=async(input,init={})=>{
  const url=new URL(typeof input==="string"?input:input.url,location.href);
  if(url.origin===location.origin&&url.pathname==="/version.json")return new Response(JSON.stringify({v:"local-2"}),{headers:{"content-type":"application/json"}});
  if(url.origin!==location.origin||!url.pathname.startsWith("/api/"))return realFetch(input,init);
  await ready;
  const res=await serial(()=>window.__demoHandler(new Request(location.origin+url.pathname+url.search,{method:init.method||"GET",headers:init.headers,body:init.body}),ctx));
  return res;
};
window.LOCAL={ready,mode:()=>mode,empty:()=>![...mem.keys()].some(k=>k.startsWith("u-")),onChange:f=>changeFns.push(f),saving:()=>busy.size+again.size+failed.size};

})();
