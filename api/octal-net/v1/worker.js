import { DurableObject } from "cloudflare:workers";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Max-Age": "86400"
};
const json = (data, status=200) => new Response(JSON.stringify(data), {status, headers:{...cors,"Content-Type":"application/json","Cache-Control":"no-store"}});
const canonical = x => Array.isArray(x) ? `[${x.map(canonical).join(",")}]` : x && typeof x === "object" ? `{${Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canonical(x[k])).join(",")}}` : JSON.stringify(x);
const fromB64 = s => Uint8Array.from(atob(s), c=>c.charCodeAt(0));
const hex = b => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
async function verifySigned(body, jwk) {
  if (!body || typeof body.signature !== "string" || !jwk) return false;
  const {signature, ...payload} = body;
  try {
    const key = await crypto.subtle.importKey("jwk", jwk, {name:"ECDSA",namedCurve:"P-256"}, false, ["verify"]);
    return await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"}, key, fromB64(signature), new TextEncoder().encode(canonical(payload)));
  } catch { return false; }
}
async function validDeviceId(jwk, id) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(jwk)));
  return hex(digest) === id;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null,{status:204,headers:cors});
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/octal-net/v1/")) return json({error:"not_found"},404);
    const id = env.HUB.idFromName("octal-net-global-rendezvous");
    return env.HUB.get(id).fetch(request);
  }
};

export class RendezvousHub extends DurableObject {
  constructor(ctx, env) { super(ctx,env); this.ctx=ctx; this.env=env; }
  async sweep() {
    const now=Date.now();
    const peers=await this.ctx.storage.list({prefix:"peer:"});
    for (const [k,v] of peers) if (!v || v.expiresAt < now) await this.ctx.storage.delete(k);
    const signals=await this.ctx.storage.list({prefix:"signal:"});
    for (const [k,v] of signals) if (!v || v.expiresAt < now) await this.ctx.storage.delete(k);
    const nonces=await this.ctx.storage.list({prefix:"nonce:"});
    for (const [k,v] of nonces) if (!v || v.expiresAt < now) await this.ctx.storage.delete(k);
  }
  async fetch(request) {
    const url=new URL(request.url), path=url.pathname.replace("/api/octal-net/v1","");
    await this.sweep();
    if (path==="/health" && request.method==="GET") return json({service:"OCTAL-NET rendezvous",version:1,role:"ephemeral-signaling-only",dataPlane:false,computeBroker:false});
    if (path==="/checkin" && request.method==="POST") return this.checkin(request);
    if (path==="/peers" && request.method==="GET") return this.peers(url);
    if (path==="/signal" && request.method==="POST") return this.signal(request);
    if (path==="/signal/poll" && request.method==="POST") return this.poll(request);
    return json({error:"not_found"},404);
  }
  async consumeNonce(deviceId, nonce) { if(typeof nonce!=="string" || nonce.length<8 || nonce.length>128) return false; const key="nonce:"+deviceId+":"+nonce; if(await this.ctx.storage.get(key)) return false; await this.ctx.storage.put(key,{expiresAt:Date.now()+180000}); return true; }
  async checkin(request) {
    let b; try { b=await request.json(); } catch { return json({error:"invalid_json"},400); }
    if (JSON.stringify(b).length>20000) return json({error:"payload_too_large"},413);
    const now=Date.now();
    if (!b.deviceId || !b.publicJwk || !["full","light"].includes(b.mode) || !Number.isFinite(b.timestamp) || Math.abs(now-b.timestamp)>120000 || !Number.isFinite(b.expiresAt) || b.expiresAt<now || b.expiresAt>now+120000) return json({error:"invalid_checkin"},400);
    if (!await validDeviceId(b.publicJwk,b.deviceId) || !await verifySigned(b,b.publicJwk)) return json({error:"signature_invalid"},401);
    if(!await this.consumeNonce(b.deviceId,b.nonce)) return json({error:"replayed_or_invalid_nonce"},409);
    const key="peer:"+b.deviceId,old=await this.ctx.storage.get(key);
    if (old && now-old.timestamp<5000) return json({error:"rate_limited",retryAfterMs:5000-(now-old.timestamp)},429);
    const rec={deviceId:b.deviceId,publicJwk:b.publicJwk,label:String(b.label||"OCTAL peer").slice(0,64),mode:b.mode,capabilities:b.capabilities||{},availableCompute:b.availableCompute===true,availableStorage:b.availableStorage===true,timestamp:now,expiresAt:Math.min(b.expiresAt,now+90000)};
    await this.ctx.storage.put(key,rec);
    return json({accepted:true,deviceId:b.deviceId,expiresAt:rec.expiresAt,serverTime:now});
  }
  async peers(url) {
    const requester=url.searchParams.get("deviceId")||"";
    const all=await this.ctx.storage.list({prefix:"peer:"});
    const peers=[...all.values()].filter(p=>p.deviceId!==requester && p.expiresAt>Date.now()).map(p=>({deviceId:p.deviceId,publicJwk:p.publicJwk,label:p.label,mode:p.mode,capabilities:p.capabilities,availableCompute:p.availableCompute,availableStorage:p.availableStorage,timestamp:p.timestamp,expiresAt:p.expiresAt}));
    return json({peers,serverTime:Date.now(),ttlSeconds:90});
  }
  async signal(request) {
    let b; try { b=await request.json(); } catch { return json({error:"invalid_json"},400); }
    if (JSON.stringify(b).length>150000) return json({error:"signal_too_large"},413);
    const now=Date.now(), sender=await this.ctx.storage.get("peer:"+b.from), recipient=await this.ctx.storage.get("peer:"+b.to);
    if (!sender || sender.expiresAt<now || !recipient || recipient.expiresAt<now) return json({error:"peer_not_active"},404);
    if (!Number.isFinite(b.timestamp)||Math.abs(now-b.timestamp)>120000||!['offer','answer','candidate'].includes(b.kind)) return json({error:"invalid_signal"},400);
    if (!await verifySigned(b,sender.publicJwk)) return json({error:"signature_invalid"},401);
    if(!await this.consumeNonce(b.from,b.nonce)) return json({error:"replayed_or_invalid_nonce"},409);
    const key="signal:"+b.to+":"+now+":"+crypto.randomUUID();
    await this.ctx.storage.put(key,{...b,expiresAt:now+90000});
    return json({accepted:true,expiresAt:now+90000});
  }
  async poll(request) {
    let b; try { b=await request.json(); } catch { return json({error:"invalid_json"},400); }
    const now=Date.now(), peer=await this.ctx.storage.get("peer:"+b.deviceId);
    if (!peer || peer.expiresAt<now || !Number.isFinite(b.timestamp)||Math.abs(now-b.timestamp)>120000) return json({error:"peer_not_active"},401);
    if (!await verifySigned(b,peer.publicJwk)) return json({error:"signature_invalid"},401);
    if(!await this.consumeNonce(b.deviceId,b.nonce)) return json({error:"replayed_or_invalid_nonce"},409);
    const all=await this.ctx.storage.list({prefix:"signal:"+b.deviceId+":"});
    const messages=[...all.entries()].sort((a,b)=>a[1].timestamp-b[1].timestamp).slice(0,50);
    for (const [k] of messages) await this.ctx.storage.delete(k);
    return json({messages:messages.map(([,v])=>v),serverTime:now});
  }
}
