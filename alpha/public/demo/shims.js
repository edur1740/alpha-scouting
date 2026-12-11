/* Demo build: runs the real app server inside the browser with made-up data. Nothing leaves this page. */
(function(){
const SHA_K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(msg){
  const l=msg.length,n=((l+9+63)>>6)<<6,m=new Uint8Array(n);m.set(msg);m[l]=0x80;
  const dv=new DataView(m.buffer);dv.setUint32(n-4,l*8>>>0);dv.setUint32(n-8,Math.floor(l/0x20000000));
  const H=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]),W=new Uint32Array(64);
  const r=(x,k)=>(x>>>k)|(x<<(32-k));
  for(let o=0;o<n;o+=64){
    for(let i=0;i<16;i++)W[i]=dv.getUint32(o+i*4);
    for(let i=16;i<64;i++){const a=W[i-15],b=W[i-2];W[i]=(W[i-16]+(r(a,7)^r(a,18)^(a>>>3))+W[i-7]+(r(b,17)^r(b,19)^(b>>>10)))>>>0}
    let [a,b,c,d,e,f,g,h]=H;
    for(let i=0;i<64;i++){const t1=(h+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+SHA_K[i]+W[i])>>>0,t2=((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c)))>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0}
    H[0]+=a;H[1]+=b;H[2]+=c;H[3]+=d;H[4]+=e;H[5]+=f;H[6]+=g;H[7]+=h;
  }
  const out=new Uint8Array(32),ov=new DataView(out.buffer);H.forEach((v,i)=>ov.setUint32(i*4,v));return out;
}
const te=new TextEncoder(),td=new TextDecoder();
class Buf extends Uint8Array{
  static from(x,enc){
    if(typeof x==="string"){
      if(enc==="hex"){const b=new Buf(x.length>>1);for(let i=0;i<b.length;i++)b[i]=parseInt(x.substr(i*2,2),16);return b}
      if(enc==="base64url"||enc==="base64"){const s=atob(x.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(x.length/4)*4,"="));const b=new Buf(s.length);for(let i=0;i<s.length;i++)b[i]=s.charCodeAt(i);return b}
      const u=te.encode(x);const b=new Buf(u.length);b.set(u);return b}
    const b=new Buf(x.length);b.set(x);return b}
  static concat(list){const b=new Buf(list.reduce((s,x)=>s+x.length,0));let o=0;for(const x of list){b.set(x,o);o+=x.length}return b}
  toString(enc){
    if(enc==="hex")return [...this].map(v=>v.toString(16).padStart(2,"0")).join("");
    if(enc==="base64url"||enc==="base64"){let s="";for(const v of this)s+=String.fromCharCode(v);const b=btoa(s);return enc==="base64"?b:b.replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")}
    return td.decode(this)}
}
const toBytes=x=>typeof x==="string"?te.encode(x):x;
function createHash(){let parts=[];const o={update(d){parts.push(toBytes(d));return o},digest(enc){const r=Buf.from(sha256(Buf.concat(parts)));return enc?r.toString(enc):r}};return o}
function createHmac(_alg,key){let k=toBytes(key);if(k.length>64)k=sha256(k);const kp=new Uint8Array(64);kp.set(k);
  const ip=kp.map(v=>v^0x36),op=kp.map(v=>v^0x5c);let parts=[];
  const o={update(d){parts.push(toBytes(d));return o},digest(enc){const inner=sha256(Buf.concat([ip,...parts]));const r=Buf.from(sha256(Buf.concat([op,inner])));return enc?r.toString(enc):r}};return o}
function randomBytes(n){const b=new Buf(n);crypto.getRandomValues(b);return b}
function scryptSync(pw,salt,len){let h=sha256(toBytes(salt+":"+pw));for(let i=0;i<200;i++)h=sha256(h);return Buf.from(h.slice(0,len))} // demo only: fast stand-in
function timingSafeEqual(a,b){let d=a.length^b.length;for(let i=0;i<a.length;i++)d|=a[i]^b[i];return d===0}
const noPush=()=>{throw new Error("Join alerts don't work in the demo")};
window.__demoCrypto={createHash,createHmac,randomBytes,scryptSync,timingSafeEqual,createPrivateKey:noPush,generateKeyPairSync:noPush,sign:noPush};
window.__DemoBuffer=Buf;
// in-memory stand-in for the app's storage
const stores={};
let tick=0;
window.__demoGetStore=({name})=>{const m=stores[name]||(stores[name]=new Map());return{
  async get(k,o){if(!m.has(k))return null;const v=m.get(k).v;return o?.type==="json"?JSON.parse(v):v},
  async getWithMetadata(k,o){if(!m.has(k))return null;const e=m.get(k);return{data:o?.type==="json"?JSON.parse(e.v):e.v,etag:e.etag,metadata:{}}},
  async set(k,v,o){if(o?.onlyIfNew&&m.has(k))return{modified:false};if(o?.onlyIfMatch!==undefined&&(!m.has(k)||m.get(k).etag!==o.onlyIfMatch))return{modified:false};const etag=String(++tick);m.set(k,{v,etag});return{modified:true,etag}},
  async setJSON(k,v,o){return this.set(k,JSON.stringify(v),o)},
  async list(o){return{blobs:[...m.keys()].filter(k=>!o?.prefix||k.startsWith(o.prefix)).map(key=>({key}))}},
  async delete(k){m.delete(k)}}};
// One request at a time (demo.js queues them), so a simple "current space" is enough here.
window.__demoAls={AsyncLocalStorage:class{constructor(){this.cur=undefined}getStore(){return this.cur}
  run(v,fn){const prev=this.cur;this.cur=v;let r;try{r=fn()}catch(e){this.cur=prev;throw e}
    if(r&&typeof r.then==="function")return r.finally(()=>{this.cur=prev});this.cur=prev;return r}}};
window.Netlify={env:{get:k=>({TEAM_CODE:"demo",ADMINS:"teamlead",TBA_KEY:"demo"})[k]}};
})();
