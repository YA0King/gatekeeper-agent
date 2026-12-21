import http from "node:http";
import { bindIdentity } from "../src/t3.js";
const page = `<!doctype html><title>T3 paste</title><h1>T3 paste to Codespace</h1><p>Clipboard content is sent only to this Codespace server and is never displayed.</p><button id="b" style="font-size:24px;padding:16px 24px">Paste from clipboard and run bindIdentity</button><pre id="s">ready</pre><script>
const s=document.getElementById("s");
document.getElementById("b").onclick=async()=>{
 s.textContent="reading clipboard...";
 try{
  const t=await navigator.clipboard.readText();
  s.textContent="clipboard length="+t.length+" submitting...";
  const r=await fetch("/submit",{method:"POST",headers:{"content-type":"text/plain"},body:t});
  s.textContent=await r.text();
 }catch(e){ s.textContent="clipboard error: "+e.name+" "+e.message; }
};
</script>`;
const server=http.createServer(async(req,res)=>{
 if(req.method==="GET"){res.writeHead(200,{"content-type":"text/html"});res.end(page);return;}
 if(req.method!=="POST"||req.url!=="/submit"){res.writeHead(404);res.end("not found");return;}
 let body=""; for await(const c of req) body+=c;
 let key=body.trim(); const hex=key.startsWith("0x")?key.slice(2):key;
 if(!/^[0-9a-fA-F]{64}$/.test(hex)){res.writeHead(400,{"content-type":"text/plain"});res.end("Invalid key format length="+key.length+" nothing submitted");return;}
 process.env.T3N_API_KEY=key; process.env.T3N_ENV="testnet"; delete process.env.ORG_DID; delete process.env.AGENT_DID;
 try{ const r=await bindIdentity(); const out="TENANT_DID="+r.tenantDid+"\nORG_DID="+r.orgDid+"\nAGENT_DID="+r.agentDid+"\n"; console.log(out); res.writeHead(200,{"content-type":"text/plain"}); res.end(out); }
 catch(e){ const msg=String((e&&e.message)||e).split(key).join("[redacted]"); console.error("bindIdentity failed:",msg); res.writeHead(500,{"content-type":"text/plain"}); res.end("bindIdentity failed: "+msg); }
 finally{ delete process.env.T3N_API_KEY; key=""; }
});
server.listen(3000,()=>console.log("PASTE_SERVER_LISTENING 3000"));
