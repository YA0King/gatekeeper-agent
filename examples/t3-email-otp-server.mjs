import http from "node:http";
const email="xvguanghan520@gmail.com";
let status="ready"; let result=""; let pending=null; let running=false;
const page=`<!doctype html><title>T3 email OTP</title><h1>T3 email OTP bindIdentity</h1><p>Environment testnet. Email: +xvguanghan520@gmail.com+ </p><button id="start" style="font-size:22px;padding:14px 20px">Send email OTP and create org/agent</button><p><label>One-time code <input id="otp" name="otp" autocomplete="one-time-code" inputmode="numeric" style="font-size:22px;padding:10px"></label> <button id="submit" style="font-size:22px;padding:12px 18px">Submit OTP</button></p><pre id="s">ready</pre><script>
const s=document.getElementById("s");
async function poll(){try{const r=await fetch("/status");s.textContent=await r.text();}catch(e){}}
setInterval(poll,2000);poll();
document.getElementById("start").onclick=async()=>{s.textContent="starting...";await fetch("/start",{method:"POST"});poll();};
document.getElementById("submit").onclick=async()=>{const i=document.getElementById("otp");const v=i.value;i.value="";await fetch("/otp",{method:"POST",headers:{"content-type":"text/plain"},body:v});poll();};
</script>`;
async function run(){
 if(running) return; running=true;
 try{
  status="loading SDK...";
  const sdk=await import("@terminal3/t3n-sdk");
  const env="testnet"; sdk.setEnvironment(env);
  const client=new sdk.T3nClient({trustAnchor:await sdk.resolveTrustAnchor(env),wasmComponent:await sdk.loadWasmComponent()});
  status="handshake..."; await client.handshake();
  status="requesting email OTP...";
  const did=await client.authenticate(sdk.createEmailOtpAuthInput({email,getOtpCode:()=>new Promise((resolve)=>{status="OTP_SENT waiting for code entry";pending=resolve;})}));
  const tenantDid=typeof did==="object"?(did.value??String(did)):did;
  status="authenticated tenant, creating organisation...";
  const org=await client.createOrganisation("Gatekeeper");
  const orgDid=typeof org==="object"?(org.value??String(org)):org;
  status="organisation created, creating agent...";
  const agent=await client.createAgent(orgDid,"Gatekeeper Agent");
  const agentDid=typeof agent.agentDid==="object"?(agent.agentDid.value??String(agent.agentDid)):agent.agentDid;
  result="TENANT_DID="+tenantDid+"\nORG_DID="+orgDid+"\nAGENT_DID="+agentDid+"\n";
  status="DONE"; console.log(result);
 }catch(e){ status="FAILED: "+String((e&&e.message)||e); console.error(status); }
 finally{ running=false; pending=null; }
}
const server=http.createServer(async(req,res)=>{
 if(req.method==="GET"&&req.url==="/"){res.writeHead(200,{"content-type":"text/html"});res.end(page);return;}
 if(req.method==="GET"&&req.url==="/status"){res.writeHead(200,{"content-type":"text/plain"});res.end(status+(result?"\n"+result:""));return;}
 if(req.method==="POST"&&req.url==="/start"){run();res.writeHead(200,{"content-type":"text/plain"});res.end("started");return;}
 if(req.method==="POST"&&req.url==="/otp"){let body="";for await(const c of req)body+=c;const code=body.trim();if(pending&&code){const resolve=pending;pending=null;status="OTP received length="+code.length+" verifying...";resolve(code);res.writeHead(200,{"content-type":"text/plain"});res.end("otp accepted");}else{res.writeHead(400,{"content-type":"text/plain"});res.end("no pending OTP");}return;}
 res.writeHead(404);res.end("not found");
});
server.listen(3000,()=>console.log("OTP_SERVER_LISTENING 3000"));
