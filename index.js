/* ============ CONFIG ============ */
const API = "/api"; // same host as GitHub Pages via Worker route. If using a separate api subdomain, set full URL e.g. "https://ctf-api.example.com/api"
/* ================================ */

const $ = (s,r=document)=>r.querySelector(s);
const uuidKey="ctf_uuid", nameKey="ctf_name";
/* storage that never throws (Safari private mode / blocked storage) — falls back to memory */
function makeStore(kind){
  const mem={}; let ok=true;
  try{ const s=window[kind]; s.setItem("__t","1"); s.removeItem("__t"); }catch(e){ ok=false; }
  return {
    get:(k)=>{ try{ return ok?window[kind].getItem(k):(mem[k]??null); }catch(e){ return mem[k]??null; } },
    set:(k,v)=>{ try{ if(ok) window[kind].setItem(k,v); else mem[k]=v; }catch(e){ mem[k]=v; } },
    del:(k)=>{ try{ if(ok) window[kind].removeItem(k); }catch(e){} delete mem[k]; },
  };
}
const store=makeStore("localStorage");
function newUuid(){
  if(crypto.randomUUID) return crypto.randomUUID();
  const b=crypto.getRandomValues(new Uint8Array(16)); b[6]=(b[6]&0x0f)|0x40; b[8]=(b[8]&0x3f)|0x80;
  const h=[...b].map(x=>x.toString(16).padStart(2,"0")).join("");
  return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
}
let UUID = store.get(uuidKey);
if(!UUID){ UUID = newUuid(); store.set(uuidKey,UUID); }
let NAME = store.get(nameKey) || "";
let STATE=null, CH=[], ICONS={}, LOCKED=false; // LOCKED: server says questions are hidden from this (unregistered) visitor
let OFFSET=0, LAST_PHASE="", BOARD_SIG="", CH_SIG="", holdTimer=0, lastFocus=null, lastFocusId="";
let LAST_SB=null, CH_PHASE="", CH_READY=false, chInFlight=0, CH_RETRY=0, LAST_CH_FETCH=0, pollTimer=0, SB_FALLBACK_UNTIL=0;
const serverNow=()=>Date.now()+OFFSET; // server-time clock (offset measured from /state)

async function api(path,opts={}){
  let r;
  try{ r = await fetch(API+path,{...opts,headers:{"Content-Type":"application/json",...(opts.headers||{})}}); }
  catch(e){ const er=new Error("network error"); er.status=0; er.data={}; throw er; }
  const j = await r.json().catch(()=>({error:"bad response"}));
  if(!r.ok){ const er=new Error(j.error||("HTTP "+r.status)); er.status=r.status; er.data=j; throw er; } // callers can read er.data (e.g. cooldown info)
  return j;
}
const fmt=(ms)=>{ if(ms<0)ms=0; const s=Math.floor(ms/1000); const h=Math.floor(s/3600),m=Math.floor(s%3600/60),ss=s%60;
  return [h,m,ss].map(x=>String(x).padStart(2,"0")).join(":"); };

function renderIdbar(){
  const bar=$("#idbar");
  if(NAME){
    bar.innerHTML=`<span class="who">playing as: <b>${esc(NAME)}</b></span>
      <button id="editName" class="ghost">Edit</button>
      <button id="delName" class="danger">Remove me</button>`;
    $("#editName").onclick=openEditModal;
    $("#delName").onclick=removeMe;
  }else{
    bar.innerHTML=`<div class="joinStack">
        <div class="row" style="gap:6px"><input type="text" id="nameIn" placeholder="pick a username" maxlength="24" />
        <button id="joinBtn" class="primary">Join</button></div>
        <input type="email" id="emailIn" placeholder="email (optional)" maxlength="120" />
        <span class="sub">winner? you'll need this to be notified — optional</span>
        <span class="sub" id="joinMsg"></span>
      </div>`;
    $("#joinBtn").onclick=()=>startJoin($("#nameIn").value,$("#emailIn").value);
    $("#nameIn").onkeydown=(e)=>{if(e.key==="Enter")startJoin($("#nameIn").value,$("#emailIn").value);};
    $("#emailIn").onkeydown=(e)=>{if(e.key==="Enter")startJoin($("#nameIn").value,$("#emailIn").value);};
  }
}
function startJoin(v,email){
  const name=(v||"").trim(); if(!name) return;
  if(STATE && STATE.code_required) openCodeModal(name,email);
  else promptName(name,"","",email);
}
function openCodeModal(name,email){
  const card=$("#modalCard");
  card.innerHTML=`
    <span class="x" id="close" role="button" tabindex="0" aria-label="Close">✕</span>
    <h2>Access code</h2>
    <div class="code-sub">Enter the code to join as <b>${esc(name)}</b>.</div>
    <div class="row code-sub"><input type="text" id="codeModalIn" placeholder="access code" autocomplete="off"/>
      <button class="primary" id="codeModalBtn">Join</button></div>
    <div class="msg" id="codeModalMsg"></div>`;
  $("#close").onclick=closeModal;
  const submit=()=>promptName(name,$("#codeModalIn").value,"#codeModalMsg",email);
  $("#codeModalBtn").onclick=submit;
  $("#codeModalIn").onkeydown=(e)=>{if(e.key==="Enter")submit();};
  openModal();
  $("#codeModalIn").focus();
}
async function promptName(v,code,errTarget,email){
  const name=(v||"").trim(); if(!name) return;
  try{
    const body={uuid:UUID,name,code:code||""};
    if(email!==undefined) body.email=(email||"").trim();
    const j=await api("/register",{method:"POST",body:JSON.stringify(body)});
    NAME=j.name; store.set(nameKey,NAME); renderIdbar(); loadBoard().catch(()=>{}); CH_SIG=""; loadChallenges().catch(()=>{});
    if(errTarget) closeModal();
  }catch(e){
    const m=errTarget?$(errTarget):$("#joinMsg");
    if(m){m.textContent=e.message;m.className=(errTarget?"msg":"sub")+" bad";} else alert(e.message);
  }
}
async function openEditModal(){
  let email="";
  try{ const j=await api("/me",{headers:{"X-Player-Id":UUID}}); email=j.email||""; }catch(e){}
  const card=$("#modalCard");
  card.innerHTML=`
    <span class="x" id="close" role="button" tabindex="0" aria-label="Close">✕</span>
    <h2>Edit your info</h2>
    <div class="code-sub">Username</div>
    <div class="row code-sub"><input type="text" id="editNameIn" maxlength="24" value="${esc(NAME)}"/></div>
    <div class="code-sub">Email (optional — so we can notify you if you win)</div>
    <div class="row code-sub"><input type="email" id="editEmailIn" maxlength="120" value="${esc(email)}"/></div>
    <div class="row" style="margin-top:14px"><button class="primary" id="editSaveBtn">Save</button></div>
    <div class="msg" id="editMsg"></div>`;
  $("#close").onclick=closeModal;
  $("#editSaveBtn").onclick=async()=>{
    const name=$("#editNameIn").value.trim(), em=$("#editEmailIn").value.trim();
    if(!name){ const m=$("#editMsg"); m.className="msg bad"; m.textContent="Pick a username."; return; }
    try{
      const j=await api("/register",{method:"POST",body:JSON.stringify({uuid:UUID,name,email:em})});
      NAME=j.name; store.set(nameKey,NAME); renderIdbar(); loadBoard().catch(()=>{}); CH_SIG=""; loadChallenges().catch(()=>{});
      closeModal();
    }catch(e){ const m=$("#editMsg"); m.className="msg bad"; m.textContent=e.message; }
  };
  openModal();
  $("#editNameIn").focus();
}
async function removeMe(){
  if(!confirm("Remove your username and all your solves?")) return;
  try{ await api("/unregister",{method:"POST",body:JSON.stringify({uuid:UUID})}); }
  catch(e){ if(e.status===403){ alert(e.message); return; } } // refused (event is live): keep the identity. Other errors still clear it locally.
  forgetIdentity();
}
function forgetIdentity(note){
  NAME=""; store.del(nameKey); BOARD_SIG=""; CH_SIG=""; renderIdbar(); loadChallenges().catch(()=>{});
  if(note){ const m=$("#joinMsg"); if(m){ m.textContent=note; m.className="sub bad"; } }
  loadBoard().catch(()=>{});
}
// Reconcile with the server so an admin rename/removal or a scoreboard reset can't leave a player stuck on a dead identity.
// Called only when our name is missing from the scoreboard (that's what a rename/removal/reset looks like), not on a timer.
// Only an explicit {registered:false} counts — a bare 404 (e.g. an older Worker without /me) never wipes anyone.
async function loadMe(){
  if(!NAME) return;
  try{
    const j=await api("/me",{headers:{"X-Player-Id":UUID}});
    if(j.name && j.name!==NAME){ NAME=j.name; store.set(nameKey,NAME); BOARD_SIG=""; renderIdbar(); if(LAST_SB) renderBoard(LAST_SB); }
  }catch(e){ if(e.data && e.data.registered===false) forgetIdentity("Your username was removed. Pick one again."); }
}

function phaseNow(){
  if(!STATE||!STATE.start||!STATE.end) return "unset";
  const t=serverNow();
  return t<STATE.start?"pre":t>STATE.end?"post":"live";
}
const fmtLocal=(ms)=>new Date(ms).toLocaleString(undefined,{dateStyle:"medium",timeStyle:"short"});
function paintClock(){
  if(!STATE) return;
  const p=phaseNow(), ph=$("#phase"), c=$("#clock"), lt=$("#localTime"), t=serverNow();
  ph.className="pill "+p;
  if(p==="pre"){ph.textContent="starts soon"; c.textContent=fmt(STATE.start-t); lt.textContent="["+fmtLocal(STATE.start)+"]";}
  else if(p==="live"){ph.textContent="LIVE"; c.textContent=fmt(STATE.end-t); lt.textContent="["+fmtLocal(STATE.end)+"]";}
  else if(p==="post"){ph.textContent="ended"; c.textContent="00:00:00"; lt.textContent="";}
  else{ph.textContent="not scheduled"; c.textContent="--:--:--"; lt.textContent="";}
}
async function loadState(){
  STATE=await api("/state");
  OFFSET=STATE.now-Date.now();
  $("#evname").textContent=STATE.name||"(unnamed event)";
  const lg=$("#sponsorLogo");
  if(STATE.sponsor_logo){ lg.src=STATE.sponsor_logo; lg.style.display="inline-block"; }
  else{ lg.removeAttribute("src"); lg.style.display="none"; }
  paintClock(); // a phase change this reveals (e.g. "End now") is picked up by tick()
}
// The 1 Hz clock runs locally (no network). A phase flip (start/end) reloads the challenges and the board: 2 calls.
function tick(){
  if(document.hidden||!STATE) return;
  const p=phaseNow();
  paintClock();
  if(p!==LAST_PHASE){ LAST_PHASE=p; STATE.phase=p; Promise.all([loadChallenges(),loadBoard()]).catch(()=>{}); schedulePoll(); }
}
// /scoreboard = leaderboard + chart + schedule + per-challenge solve counts in one edge-cached call.
// An older Worker without it (Pages can go live before the Worker deploy finishes) gets the old endpoints for 5 min.
async function fetchScoreboard(){
  if(Date.now()>=SB_FALLBACK_UNTIL){
    try{ return await api("/scoreboard"); }
    catch(e){ if(e.status!==404) throw e; SB_FALLBACK_UNTIL=Date.now()+300000; }
  }
  const [b,tl]=await Promise.all([api("/leaderboard"),api("/timeline").catch(()=>({}))]);
  const ev=tl.event&&tl.event.start?{name:STATE?STATE.name:"",start:tl.event.start,end:tl.event.end}:null;
  return {board:b.board, solves:tl.solves||[], event:ev, counts:null, legacy:true};
}
async function loadBoard(){
  const sb=await fetchScoreboard();
  LAST_SB=sb;
  renderBoard(sb);
  drawChart(sb);
  // the admin changed the schedule: re-read /state (uncached) rather than trust a cached copy of it
  if(STATE && sb.event && (sb.event.start!==STATE.start || sb.event.end!==STATE.end || sb.event.name!==STATE.name)) loadState().catch(()=>{});
  applyCounts(sb.counts);
  if(sb.legacy && Date.now()-LAST_CH_FETCH>30000) loadChallenges().catch(()=>{}); // old Worker: no counts, so poll the old way
  if(NAME && !sb.board.some(b=>b.name===NAME)) loadMe(); // renamed, removed or reset by the admin (or the cached board is a few seconds old)
}
function renderBoard(j){
  $("#lbTotal").textContent=j.board.length?" ("+j.board.length+")":"";
  const sig=NAME+"|"+JSON.stringify(j.board);
  if(sig===BOARD_SIG) return; BOARD_SIG=sig; // nothing changed: skip the table rebuild
  const tb1=$("#board1 tbody"), tb2=$("#board2 tbody"), tb3=$("#board3 tbody");
  tb1.innerHTML=""; tb2.innerHTML=""; tb3.innerHTML="";
  if(!j.board.length){
    tb1.innerHTML=`<tr><td colspan="3" class="sub" style="padding:14px">No players yet. Be the first — pick a username above.</td></tr>`;
    $("#board2").style.display="none"; $("#board3").style.display="none";
    return;
  }
  const third=Math.ceil(j.board.length/3);
  j.board.forEach((row,i)=>{
    const tr=document.createElement("tr");
    if(row.name===NAME) tr.className="me";
    const rc = i<3?("r"+(i+1)):"";
    tr.innerHTML=`<td class="rank ${rc}">${i+1}</td><td>${esc(row.name)}</td><td class="pts">${row.score}</td>`;
    (i<third?tb1:i<third*2?tb2:tb3).appendChild(tr);
  });
  $("#board2").style.display=tb2.children.length?"":"none";
  $("#board3").style.display=tb3.children.length?"":"none";
}
const SB_COLORS=["#37e0a0","#4aa3ff","#ffcf5c","#ff6b6b","#c792ea","#7fd1ff","#f78c6c","#82aaff","#c3e88d","#ff9cac"];
function fmtTick(ms){ const d=new Date(ms); const p=n=>String(n).padStart(2,"0");
  return `${p(d.getMonth()+1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; }
function niceMax(n){ if(n<=0)return 10; const mag=Math.pow(10,Math.floor(Math.log10(n)));
  const norm=n/mag; const step=norm<=1?1:norm<=2?2:norm<=5?5:10; return step*mag; }

function drawChart(sb){
  const solves=(sb.solves||[]).slice().sort((a,b)=>a.ts_ms-b.ts_ms);
  const byName=Object.create(null); // no prototype: a player named "constructor" or "toString" would otherwise break the chart
  solves.forEach(s=>{(byName[s.name]=byName[s.name]||[]).push(s);});
  const top=sb.board.filter(b=>b.solves>0).slice(0,10);
  $("#sbMsg").textContent = sb.board.length ? sb.board.length+" player"+(sb.board.length===1?"":"s") : "";
  drawWorm(top, byName, sb.event||{}, solves);
}
// Tile points follow other players' solves via the scoreboard's counts, so /challenges isn't polled.
function applyCounts(counts){
  if(!counts||!CH_READY||chInFlight) return;
  const has=(id)=>Object.prototype.hasOwnProperty.call(counts,id);
  if(Object.keys(counts).length!==CH.length||CH.some(c=>!has(c.id))){ loadChallenges().catch(()=>{}); return; } // a challenge was added or removed
  let changed=false;
  CH.forEach(c=>{
    if(c.initial===undefined) return;
    const n=counts[c.id], v=Math.max(c.minimum,c.initial-Math.max(0,c.decay)*n); // same formula as the Worker's currentValue()
    if(n!==c.solves||v!==c.value){ c.solves=n; c.value=v; changed=true; }
  });
  if(changed) renderChallenges();
}
function drawWorm(top, byName, event, allSolves){
  const svg=$("#sbChart");
  const W=900,H=340,padL=46,padR=100,padT=14,padB=34;
  svg.innerHTML="";
  $("#sbLegend").innerHTML="";
  if(!top.length || !allSolves.length){
    svg.innerHTML=`<text x="${W/2}" y="${H/2}" fill="#8090b3" font-family="monospace" font-size="13" text-anchor="middle">no scored solves yet</text>`;
    return;
  }
  const tsAll=allSolves.map(s=>s.ts_ms);
  const xMin=event.start||Math.min(...tsAll);
  const latest=Math.max(Date.now(),...tsAll);
  const xEnd=Math.max(xMin+1, event.end&&event.end>xMin?Math.min(event.end,latest):latest);
  const maxScore=niceMax(Math.max(...top.map(b=>b.score),1));
  const x=(ms)=>padL+((ms-xMin)/(xEnd-xMin||1))*(W-padL-padR);
  const xc=(ms)=>x(Math.max(xMin,Math.min(xEnd,ms))); // clamp to the visible window so solves from an older imported event don't push the line off-chart
  const y=(v)=>H-padB-(v/maxScore)*(H-padT-padB);

  let svgEls="";
  for(let i=0;i<=4;i++){
    const v=Math.round(maxScore*i/4);
    const yy=y(v);
    svgEls+=`<line x1="${padL}" y1="${yy}" x2="${W-padR}" y2="${yy}" stroke="#243049" stroke-width="1"/>`;
    svgEls+=`<text x="${padL-8}" y="${yy+4}" fill="#8090b3" font-family="monospace" font-size="11" text-anchor="end">${v}</text>`;
  }
  [xMin,(xMin+xEnd)/2,xEnd].forEach(t=>{
    svgEls+=`<text x="${x(t)}" y="${H-padB+18}" fill="#8090b3" font-family="monospace" font-size="11" text-anchor="middle">${fmtTick(t)}</text>`;
  });

  const labels=[];
  top.forEach((b,i)=>{
    const color=SB_COLORS[i%SB_COLORS.length];
    const pts=byName[b.name]||[];
    let cum=0; const path=[`M ${x(xMin)} ${y(0)}`];
    pts.forEach(s=>{
      path.push(`L ${xc(s.ts_ms)} ${y(cum)}`);
      cum+=s.points;
      path.push(`L ${xc(s.ts_ms)} ${y(cum)}`);
    });
    path.push(`L ${x(xEnd)} ${y(cum)}`);
    svgEls+=`<path d="${path.join(" ")}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>`;
    pts.forEach(s=>{
      let c2=0; for(const p of pts){ c2+=p.points; if(p===s)break; }
      svgEls+=`<circle cx="${xc(s.ts_ms)}" cy="${y(c2)}" r="2.5" fill="${color}"/>`;
    });
    const label=b.name.length>13?b.name.slice(0,12)+"…":b.name;
    labels.push({y:y(cum),color,label});
  });
  labels.sort((a,b)=>a.y-b.y);
  for(let i=1;i<labels.length;i++){
    if(labels[i].y-labels[i-1].y<13) labels[i].y=labels[i-1].y+13;
  }
  labels.forEach(l=>{ svgEls+=`<text x="${x(xEnd)+4}" y="${l.y+3}" fill="${l.color}" font-family="monospace" font-size="11">${esc(l.label)}</text>`; });
  svg.innerHTML=svgEls;

  $("#sbLegend").innerHTML=top.map((b,i)=>`<span style="display:inline-flex;align-items:center;gap:5px;margin-right:12px">
    <span style="width:10px;height:10px;border-radius:2px;background:${SB_COLORS[i%SB_COLORS.length]};display:inline-block"></span>${esc(b.name)} <span class="sub">(${b.score})</span></span>`).join("");
}

// Fetched on load, at start/end, after joining or solving, and on tab return; not polled.
async function loadChallenges(){
  let j;
  chInFlight++;
  try{ j=await api("/challenges",{headers:{"X-Player-Id":UUID}}); } // header, not ?uuid=: the id is the player's only credential and URLs end up in logs
  finally{ chInFlight--; }
  LAST_CH_FETCH=Date.now();
  CH=j.challenges; ICONS=j.icons||{}; LOCKED=!!j.locked; CH_PHASE=j.phase; CH_READY=true;
  // Right at the start or end this tab's clock can be a moment ahead of the server's. Nothing polls /challenges any
  // more, so ask again shortly instead of leaving the questions hidden until the next tab return.
  const want=STATE?phaseNow():"unset";
  if(want!=="unset" && j.phase!==want && CH_RETRY<5){ CH_RETRY++; setTimeout(()=>loadChallenges().catch(()=>{}),2000); } else CH_RETRY=0;
  renderChallenges();
}
function renderChallenges(){
  const note=$("#chNote"), cats=$("#cats"), icons=ICONS;
  const sig=CH_PHASE+"|"+(STATE?STATE.phase:"")+"|"+LOCKED+"|"+JSON.stringify(CH)+"|"+JSON.stringify(ICONS);
  if(sig===CH_SIG) return; CH_SIG=sig; // nothing changed: skip the DOM rebuild
  if(CH_PHASE==="pre"||CH_PHASE==="unset"){ note.textContent = CH_PHASE==="pre"?"Challenges unlock when the event starts.":"No event scheduled yet."; cats.innerHTML=""; $("#chTotal").textContent=""; return; }
  note.textContent="";
  $("#chTotal").textContent=" ("+CH.length+")";
  const groups=Object.create(null);
  CH.forEach(c=>{(groups[c.category]=groups[c.category]||[]).push(c);});
  cats.innerHTML="";
  Object.keys(groups).sort().forEach(cat=>{
    const div=document.createElement("div"); div.className="cat";
    const icon=icons[cat];
    div.innerHTML=`<h3>${icon?`<img src="${esc(icon)}" width="16" height="16" style="vertical-align:-3px;margin-right:6px"/>`:""}${esc(cat)}</h3><div class="tiles"></div>`;
    const tiles=$(".tiles",div);
    groups[cat].forEach(c=>{
      const t=document.createElement("div"); t.className="tile"+(c.solved?" solved":"");
      const noSolves=STATE&&STATE.phase==="live"&&c.solves===0;
      t.innerHTML=`<span class="t">${esc(c.title)}</span><span class="v"${noSolves?' style="color:var(--warn)"':""}>${c.value}</span>`;
      t.onclick=()=>openChallenge(c.id);
      t.setAttribute("role","button"); t.tabIndex=0;
      t.onkeydown=(e)=>{ if(e.key==="Enter"||e.key===" "){ e.preventDefault(); openChallenge(c.id); } };
      tiles.appendChild(t);
    });
    cats.appendChild(div);
  });
}
function openJoinNudge(){
  $("#modalCard").innerHTML=`
    <span class="x" id="close" role="button" tabindex="0" aria-label="Close">✕</span>
    <h2>🔒 Join to see the questions</h2>
    ${STATE&&STATE.phase==="post"
      ? `<div class="code-sub">The event has ended. Questions and answers are only available to players who joined before it ended.</div>`
      : `<div class="code-sub">Questions are only shown to registered players. Pick a username${STATE&&STATE.code_required?" and enter the access code":""} to play.</div>
    <div class="row code-sub"><button class="primary" id="nudgeGo">Pick a username</button></div>`}`;
  $("#close").onclick=closeModal;
  const go=$("#nudgeGo");
  if(go) go.onclick=()=>{ closeModal(); window.scrollTo({top:0,behavior:"smooth"}); const n=$("#nameIn"); if(n) n.focus(); };
  openModal();
  (go||$("#close")).focus();
}
function openChallenge(id){
  const c=CH.find(x=>x.id===id); if(!c) return;
  if(LOCKED){ openJoinNudge(); return; }
  const card=$("#modalCard");
  const hintCtl = c.has_hint ? (c.hint
      ? `<div class="hintbox"><div class="sub">Hint (unlocked)</div><div class="h">${esc(c.hint)}</div></div>`
      : `<div class="hintbox"><button id="hintBtn" class="ghost">Unlock hint (−${c.hint_cost} pts)</button></div>`) : "";
  const isPost = STATE && STATE.phase==="post";
  const noSolves = STATE && STATE.phase==="live" && c.solves===0;
  const ansCtl = `<div class="hintbox">
    <button id="showAns" class="ghost"${isPost?"":' disabled title="wait for the CTF to end"'}>Show answer</button>
    <div class="h" id="ansText" style="display:none"></div>
  </div>`;
  const catIcon=ICONS[c.category];
  card.innerHTML=`
    <span class="x" id="close" role="button" tabindex="0" aria-label="Close">✕</span>
    <div class="cat-lbl">${catIcon?`<img src="${esc(catIcon)}" width="25" height="25" style="vertical-align:-5px;margin-right:6px"/>`:""}${esc(c.category)}</div>
    <h3>${esc(c.title)}</h3>
    <div class="val"${noSolves?' style="color:var(--warn)"':""}>${c.value} pts · ${c.solves} solve(s)</div>
    <div class="prompt">${linkify(c.prompt)}</div>
    ${c.solved
      ? `<div class="msg ok">Solved ✓</div>`
      : `<div class="row"><input type="text" id="ans" placeholder="answer" autocomplete="off"/><button class="primary" id="sub">Submit</button></div>
         <div class="sub" id="att">${c.attempts_left} attempt(s) left</div>
         <div class="msg" id="m"></div>`}
    ${hintCtl}
    ${ansCtl}`;
  $("#close").onclick=closeModal;
  if(!c.solved){
    const inp=$("#ans");
    $("#sub").onclick=()=>doSubmit(c.id);
    inp.onkeydown=(e)=>{if(e.key==="Enter")doSubmit(c.id);};
    inp.focus();
    tickHoldoff(c);
  }
  if(c.has_hint && !c.hint){ $("#hintBtn").onclick=()=>doHint(c.id); }
  if(isPost){
    $("#showAns").onclick=async()=>{
      const btn=$("#showAns"), out=$("#ansText");
      btn.disabled=true; btn.textContent="Loading…";
      try{
        const sol=await solutionFor(c.id);
        out.innerHTML=linkify(sol||"(no solution recorded)");
        out.style.display="block";
        btn.style.display="none";
      }catch(e){ btn.disabled=false; btn.textContent="Show answer"; alert(e.message); }
    };
  }
  openModal();
  const a=$("#ans"); if(a) a.focus();
}
function tickHoldoff(c){ // one interval, cleared on close / next call (no stacked timers)
  clearInterval(holdTimer);
  const btn=$("#sub"); if(!btn) return;
  const until=c.holdoff_until||0;
  const upd=()=>{ const left=until-serverNow();
    if(left>0){ btn.disabled=true; btn.textContent="wait "+Math.ceil(left/1000)+"s"; }
    else{ btn.disabled=false; btn.textContent="Submit"; clearInterval(holdTimer); } };
  upd();
  holdTimer=setInterval(upd,250);
}
async function doSubmit(id){
  const m=$("#m"), att=$("#att"), inp=$("#ans");
  const answer=inp.value; if(!answer.trim()) return;
  try{
    const j=await api("/submit",{method:"POST",body:JSON.stringify({uuid:UUID,challenge_id:id,answer})});
    if(j.correct){
      m.className="msg ok"; m.textContent = j.scored?`Correct! +${j.points}`:"Correct (practice — event over, 0 pts)";
      const c=CH.find(x=>x.id===id); if(c){c.solved=true; renderChallenges();}
      await loadBoard(); // its counts update this tile's points; no /challenges refetch needed
      setTimeout(()=>{closeModal();},900);
    }else{
      m.className="msg bad";
      if(j.holdoff_until && (!j.attempts_left && j.attempts_left!==0)){ m.textContent="Too fast — wait for the timer."; }
      else{ m.textContent="Nope."; }
      if(j.attempts_left!=null){ att.textContent=j.attempts_left+" attempt(s) left"; }
      const c=CH.find(x=>x.id===id); if(c){c.holdoff_until=j.holdoff_until; tickHoldoff(c);}
    }
  }catch(e){
    const d=e.data||{}; m.className="msg bad";
    if(e.status===403 && /register/i.test(e.message)){
      if(!NAME) showNeedNamePopup(); else { forgetIdentity("Your username was removed. Pick one again."); closeModal(); }
      return;
    }
    if(d.attempts_left!==undefined && att) att.textContent=d.attempts_left+" attempt(s) left";
    if(d.holdoff_until){ m.textContent="Too fast — wait for the timer."; const c=CH.find(x=>x.id===id); if(c){ c.holdoff_until=d.holdoff_until; tickHoldoff(c); } }
    else m.textContent=e.message;
  }
}
async function doHint(id){
  try{
    const j=await api("/hint",{method:"POST",body:JSON.stringify({uuid:UUID,challenge_id:id})});
    const c=CH.find(x=>x.id===id); if(c){c.hint=j.hint;}
    openChallenge(id); await loadBoard();
  }catch(e){
    if(e.status===403 && /register/i.test(e.message)){
      if(!NAME) showNeedNamePopup(); else { forgetIdentity("Your username was removed. Pick one again."); closeModal(); }
      return;
    }
    alert(e.message);
  }
}
function openModal(){
  const m=$("#modal");
  // remember what opened the dialog — only the first time (unlocking a hint re-renders the already-open dialog)
  if(!m.classList.contains("open")){ lastFocus=document.activeElement; lastFocusId=(lastFocus&&lastFocus.dataset&&lastFocus.dataset.id)||""; }
  m.classList.add("open");
}
function showNeedNamePopup(){
  const card=$("#modalCard");
  card.innerHTML=`
    <span class="x" id="close" role="button" tabindex="0" aria-label="Close">✕</span>
    <h2>Pick a username first</h2>
    <div class="code-sub">You need to register a username before you can play.</div>
    <div class="row" style="margin-top:14px"><button class="primary" id="needNameOk">OK</button></div>`;
  $("#close").onclick=closeModal;
  $("#needNameOk").onclick=closeModal;
  openModal();
}
function closeModal(){
  clearInterval(holdTimer);
  $("#modal").classList.remove("open");
  let el=lastFocus;
  if((!el||!el.isConnected) && lastFocusId) el=document.querySelector('.tile[data-id="'+CSS.escape(lastFocusId)+'"]'); // the grid may have been rebuilt meanwhile
  if(el && el.focus) try{ el.focus(); }catch(e){}
}
$("#modal").onclick=(e)=>{ if(e.target.id==="modal") closeModal(); };
document.addEventListener("keydown",(e)=>{ if(e.key==="Escape") closeModal(); });
$("#modal").addEventListener("keydown",(e)=>{ if((e.key==="Enter"||e.key===" ") && e.target.id==="close"){ e.preventDefault(); closeModal(); } });

let SOLUTIONS_CACHE=null;
async function solutionFor(id){
  if(!SOLUTIONS_CACHE){
    const j=await api("/solutions",{headers:{"X-Player-Id":UUID}});
    SOLUTIONS_CACHE={}; j.solutions.forEach(s=>{SOLUTIONS_CACHE[s.id]=s.solution;});
  }
  return SOLUTIONS_CACHE[id];
}

function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function linkify(s){ // escape first, then link; stop at escaped quote/angle entities so they can never end up inside an href
  return esc(s).replace(/(https?:\/\/(?:(?!&(?:quot|#39|lt|gt);)\S)+)/g,'<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>'); }

// Full refresh (load and tab return): /state + /scoreboard + /challenges = 3 calls.
let LAST_REFRESH=0;
async function refresh(){
  LAST_REFRESH=Date.now();
  try{ await loadState(); LAST_PHASE=phaseNow(); await Promise.all([loadBoard(),loadChallenges()]); }catch(e){ console.error(e); }
  schedulePoll();
}
// The only timer that hits the network is the scoreboard, and its pace follows the phase: scores only move while
// live, and are frozen after the end. The clock ticks locally, and nothing polls while the tab is hidden.
const POLL_MS={live:15000,pre:60000,unset:60000,post:300000};
function schedulePoll(){
  clearTimeout(pollTimer);
  pollTimer=setTimeout(()=>{ (document.hidden?Promise.resolve():loadBoard()).catch(()=>{}).finally(schedulePoll); }, POLL_MS[phaseNow()]||60000);
}
renderIdbar();
refresh();
setInterval(tick,1000);
// Coming back to the tab refreshes at most once per 15 s. A class shares one IP, and each refresh is 3 API calls on
// that IP's rate-limit counter, so students flipping between research tabs and this one would add up fast.
// A start/end that happened while the tab was hidden still refreshes at once (tick() catches the phase flip).
const REFOCUS_MIN_MS=15000;
document.addEventListener("visibilitychange",()=>{ if(!document.hidden && Date.now()-LAST_REFRESH>REFOCUS_MIN_MS) refresh(); });
