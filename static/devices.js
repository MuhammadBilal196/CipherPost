"use strict";
const el = id => document.getElementById(id);
const token = el("devices").dataset.token;
const labels = {
  starting: ["Preparing transfer", "Generating fresh keys…"],
  listening: ["Waiting for a sender", "Send this invitation privately to the other computer. It works once."],
  connecting: ["Connecting", "Checking the connection and certificates…"],
  confirm: ["Incoming file", "Check the file name and size. Confirm the code with the sender using a trusted channel."],
  waiting: ["Waiting for approval", "Compare this code with the receiver before they accept. Keep this tab open."],
  sending: ["Sending encrypted file", "Keep both apps open until delivery is confirmed."],
  receiving: ["Receiving encrypted file", "The app checks each chunk before writing it to temporary storage."],
  saving: ["Finishing transfer", "Checking the receipt and recording the transfer…"],
  done: ["Transfer complete", "The receiver verified the sender’s signature, file length and SHA-256."],
  error: ["Transfer stopped", ""]
};
let state = {}, active = false, dismissed = "", refreshing = false;
const bytes = n => n < 1024 ? n + " bytes" : n < 1048576 ? (n/1024).toFixed(1)+" KiB" :
  n < 1073741824 ? (n/1048576).toFixed(1)+" MiB" : (n/1073741824).toFixed(2)+" GiB";
function problem(message="") {
  el("problem").textContent = message;
  el("problem").hidden = !message;
}
async function api(path, args={}) {
  const headers = new Headers(args.headers);
  headers.set("X-CipherPost",token);
  const response = await fetch("/devices/api/"+path, {...args,headers,cache:"no-store"});
  const data = await response.json().catch(()=>({error:"Reload CipherPost and try again."}));
  if (!response.ok) throw Error(data.error || "The request was rejected.");
  return data;
}
const post = (path, data) => api(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
function render(s) {
  state=s;
  const phase=s.stage;
  const idle=phase==="idle" || s.job===dismissed;
  const terminal=["done","error"].includes(phase);
  el("setup").hidden=!idle;
  el("session").hidden=idle;
  if (idle) return;
  el("title").textContent=labels[phase][0];
  el("side").textContent=s.role==="send"?"Sender":"Receiver";
  el("explain").textContent=s.error || labels[phase][1];
  el("invitation").hidden=!s.invite;
  if(el("invite").value!==(s.invite||"")) el("invite").value=s.invite||"";
  if(s.invite) el("expiry").textContent="Expires in "+Math.max(0,s.expires-Math.floor(Date.now()/1000))+" seconds";
  el("offer").hidden=!s.meta || phase==="error";
  el("compare").hidden=!["confirm","waiting"].includes(phase);
  el("verified").hidden=phase!=="done";
  el("cancel").hidden=terminal||phase==="saving";
  el("cancel").textContent=phase==="confirm"?"Decline":"Cancel";
  el("accept").hidden=phase!=="confirm";
  el("reset").hidden=!terminal;
  if (s.meta) {
    const m=s.meta;
    el("filename").textContent=m.filename;
    el("route").textContent=m.sender+" → "+m.receiver+"  ·  "+bytes(m.size)+"  ·  "+m.cipher+"  ·  "+m.method;
    el("code").textContent=(s.code||"").match(/.{1,4}/g)?.join(" ") || "";
    el("bar").value=phase==="done"?1:s.count/(m.size||1);
    el("progress").textContent=bytes(s.count)+" of "+bytes(m.size);
    el("hash").textContent=s.sha256||"";
    el("location").textContent=s.saved?"Saved in CipherPost / Inbox as "+s.saved:"";
  }
}
async function refresh(){
  if (refreshing) return;
  refreshing=true;
  try {render(await api("status"))}
  catch {problem("Cannot reach the local app. Keep it running and reload the page.")}
  finally {refreshing=false}
}
async function perform(work){
  if(active) return;
  active=true;
  problem();
  try {await work()} catch(e) {problem(e.message)}
  finally {active=false;await refresh()}
}
el("listen").onsubmit=e=>{
  e.preventDefault();
  el("copy").textContent="Copy invitation";
  perform(()=>post("listen",Object.fromEntries(new FormData(e.target))));
};
el("send-file").onsubmit=e=>{
  e.preventDefault();
  const fields=new FormData(e.target), file=fields.get("file");
  if(file.size>16*1024**3) return problem("Select a file up to 16 GiB.");
  const headers={"Content-Type":"application/octet-stream","X-CP-File":encodeURIComponent(file.name)};
  for(const key of ["name","invite","cipher","method"]) headers["X-CP-"+key]=encodeURIComponent(fields.get(key).trim());
  perform(()=>api("send",{method:"POST",headers,body:file}));
};
el("copy").onclick=async()=>{
  el("invite").select();
  try {await navigator.clipboard.writeText(el("invite").value);el("copy").textContent="Copied"}
  catch {el("copy").textContent="Select and copy the invitation above"}
};
for(const action of ["accept","cancel"]) el(action).onclick=async()=>{
  try {await post("action",{job:state.job,action});await refresh()} catch(e){problem(e.message)}
};
el("reset").onclick=()=>{
  dismissed=state.job;
  el("send-file").elements.invite.value="";
  el("send-file").elements.file.value="";
  problem();
  render(state);
};
async function poll(){
  await refresh();
  setTimeout(poll,active||!["idle","done","error"].includes(state.stage)?450:1400);
}
poll();
