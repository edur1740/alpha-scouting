// In-memory stand-in for @netlify/blobs: get/set/list/delete, onlyIfNew, and etags with onlyIfMatch.
const stores={};let tick=0;
export function getStore({name}){const m=stores[name]||(stores[name]=new Map());return{
 async get(k,o){if(!m.has(k))return null;const v=m.get(k).v;return o?.type==="json"?JSON.parse(v):v},
 async getWithMetadata(k,o){if(!m.has(k))return null;const e=m.get(k);return{data:o?.type==="json"?JSON.parse(e.v):e.v,etag:e.etag,metadata:{}}},
 async set(k,v,o){if(o?.onlyIfNew&&m.has(k))return{modified:false};if(o?.onlyIfMatch!==undefined&&(!m.has(k)||m.get(k).etag!==o.onlyIfMatch))return{modified:false};
  await new Promise(r=>setTimeout(r,0)); // let other requests run in between, like a real network
  if(o?.onlyIfNew&&m.has(k))return{modified:false};if(o?.onlyIfMatch!==undefined&&(!m.has(k)||m.get(k).etag!==o.onlyIfMatch))return{modified:false};
  const etag=String(++tick);m.set(k,{v,etag});return{modified:true,etag}},
 async setJSON(k,v,o){return this.set(k,JSON.stringify(v),o)},
 async list(o){return{blobs:[...m.keys()].filter(k=>!o?.prefix||k.startsWith(o.prefix)).map(key=>({key}))}},
 async delete(k){m.delete(k)}}}
