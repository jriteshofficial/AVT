/* ================= AVT 5.4: Attack replay, CTF training, ATT&CK coverage, attacker dossiers, phone, Maya's briefing =================
   Replay plays an incident back from AVT's own records. Training runs on generated data that never becomes an incident.
   Coverage shows which ATT&CK techniques AVT has a rule for and which rules have actually fired.
   Dossiers profile an outside address from what AVT recorded. The phone can see alerts and decide waiting work orders.
   Motion stops in calm mode and with reduced motion. */
(function(){const addTo=(g,pages)=>{const G=GROUPS.find(x=>x[0]===g);if(G)pages.forEach(p=>{if(!G[2].includes(p))G[2].push(p)})};
 addTo("inc",["rpl"]);addTo("hunt",["atk"]);addTo("lab",["ctf","cov"]);addTo("set",["phone"]);
 Object.assign(PNAME,{rpl:"Attack replay",atk:"Attackers",ctf:"Training (CTF)",cov:"ATT&CK coverage",phone:"Phone"});
 if(typeof PPERM!=="undefined")Object.assign(PPERM,{rpl:"incidents.view",atk:"logs.view",ctf:"lab.view",cov:"lab.view",phone:"settings.view"});
 Object.assign(PAGEINFO,{rpl:["Attack replay","Play an incident back from start to finish like a short film: who came in, what they did, when AVT noticed and how the team answered.","Source: logs, alerts, sensor events, actions and notes AVT recorded"],
  atk:["Attackers","A profile of every outside address that touched you: where it is, what it tried, which tools it used, how long it stayed and how far it got.","Source: incidents, logs, sensors, honeypot and cached reputation"],
  ctf:["Training (CTF)","Practise like an analyst: AVT generates an attack in a training log, you investigate and answer. Points, hints and a leaderboard.","Source: generated training data (never real incidents)"],
  cov:["ATT&CK coverage","Which MITRE ATT&CK techniques AVT can detect, which rules have proven themselves, and where the gaps are. Run purple-team tests to prove more.","Source: AVT's detection rules, alert history and purple-team tests"],
  phone:["Phone","Get serious alerts on your phone and approve or reject waiting work orders from it.","Source: paired phones and the alert service you choose"]});
 const main=document.querySelector("main");["rpl","atk","ctf","cov","phone"].forEach(v=>{if(!$("v-"+v)){const s=document.createElement("section");s.className="v";s.id="v-"+v;main.appendChild(s)}});
 if(typeof applyRole==="function")try{applyRole()}catch(x){}})();
(function(){const _s=show;show=function(v){const r=_s.apply(this,arguments);try{({rpl:rpyOpen,atk:atkOpen,ctf:ctfOpen,cov:covOpen,phone:phnOpen})[page]&&({rpl:rpyOpen,atk:atkOpen,ctf:ctfOpen,cov:covOpen,phone:phnOpen})[page]()}catch(x){console.error(x)}return r}})();
const S4RED=()=>OX.reduced()||document.body.classList.contains("calm");
const S4SEV={critical:"var(--bad)",high:"var(--orange)",medium:"var(--warn)",low:"var(--signal)",info:"var(--mu)",ok:"var(--ok)"};
const s4dur=s=>s==null?"-":s<90?Math.round(s)+"s":s<5400?Math.round(s/60)+" min":Math.floor(s/3600)+" h "+Math.round(s%3600/60)+" min";
const s4t=t=>new Date(t*1000).toLocaleString([], {month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"});

/* ======================= 1. Attack replay ======================= */
let RPY={d:null,i:0,play:false,speed:1,timer:0,id:null,talk:false};
function rpyOpen(){const v=$("v-rpl");if(!v.dataset.built){v.dataset.built=1;OX.ph("rpl",...PAGEINFO.rpl);
  v.insertAdjacentHTML("beforeend",'<div class="p rp-pick"><label class="fl" for="rpSel">Incident</label><select id="rpSel" aria-label="Incident to replay"></select><button class="go" data-act="rpyLoad">Load replay</button><span class="mu" id="rpHint"></span></div><div id="rpBox"></div>');}
 const s=$("rpSel"),cur=RPY.id||sel||"";s.innerHTML=(S.incidents||[]).map(i=>'<option value="'+i.id+'"'+(String(i.id)===String(cur)?" selected":"")+'>#'+i.id+" "+e(i.title)+" ("+e(i.sev)+", "+e(i.status)+")</option>").join("")||'<option value="">No incidents yet</option>';
 $("rpHint").textContent=(S.incidents||[]).length?"":"Run a drill in Detection Lab to get something to replay.";
 if(RPY.id&&(!RPY.d||String(RPY.d.incident.id)!==String(RPY.id)))rpyLoad(RPY.id)}
ACT.rpyLoad=()=>rpyLoad($("rpSel").value);
ACT.incReplay=d=>{RPY.id=d.id;navTo("rpl")};
function rpyLoad(id){if(!id)return;RPY.id=id;rpyStop();NX.loading($("rpBox"),"Putting the story together...");api("x/replay?id="+encodeURIComponent(id)).then(d=>{RPY.d=d;RPY.i=0;rpyDraw()}).catch(er=>NX.error($("rpBox"),er))}
function rpyDraw(){const d=RPY.d,n=d.numbers,ev=d.events,dur=Math.max(1,d.duration);
 const STG=[["recon","Looking around"],["entry","Getting in"],["foothold","Taking hold"],["spread","Spreading"],["impact","Damage"]];
 const others=d.cast.filter(c=>c.kind==="device2");
 let svg='<svg viewBox="0 55 900 '+(others.length?300:215)+'" class="rp-svg" role="img" aria-label="Replay stage: attacker, device and AVT"><defs><radialGradient id="rpG" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="var(--nx-a,var(--ion))" stop-opacity=".35"/><stop offset="1" stop-color="var(--nx-a,var(--ion))" stop-opacity="0"/></radialGradient></defs>'+
  '<path id="rpP1" class="rp-wire" d="M150 170 C 300 90, 330 90, 450 170"/><path id="rpP2" class="rp-wire" d="M450 170 C 570 250, 620 250, 750 170"/><path id="rpP3" class="rp-wire act" d="M750 170 C 600 60, 300 60, 150 170"/>'+
  others.map((o,k)=>'<path class="rp-wire" d="M450 170 L '+(330+k*80)+' 300"/>').join("")+
  '<g class="rp-node att" id="rpNa"><circle cx="150" cy="170" r="62" fill="url(#rpG)"/><circle cx="150" cy="170" r="34" class="rp-c"/><path d="M134 158h32M134 170h32M134 182h32" class="rp-ico"/><text x="150" y="232" class="rp-l">'+e(d.cast[0].label)+'</text><text x="150" y="248" class="rp-s">'+e(d.cast[0].sub||"outside")+'</text></g>'+
  '<g class="rp-node dev" id="rpNd"><circle cx="450" cy="170" r="70" fill="url(#rpG)"/><circle cx="450" cy="170" r="40" class="rp-c"/><rect x="430" y="155" width="40" height="26" rx="3" class="rp-ico"/><path d="M440 188h20" class="rp-ico"/><text x="450" y="238" class="rp-l">'+e(d.cast[1].label)+'</text><text x="450" y="254" class="rp-s">'+e(d.cast[1].sub)+'</text></g>'+
  '<g class="rp-node avt" id="rpNv"><circle cx="750" cy="170" r="62" fill="url(#rpG)"/><circle cx="750" cy="170" r="34" class="rp-c"/><path d="M750 150l16 6v10c0 11-7 18-16 22-9-4-16-11-16-22v-10z" class="rp-ico"/><text x="750" y="232" class="rp-l">AVT</text><text x="750" y="248" class="rp-s">detection and response</text></g>'+
  others.map((o,k)=>'<g class="rp-node dev2"><circle cx="'+(330+k*80)+'" cy="305" r="14" class="rp-c"/><text x="'+(330+k*80)+'" y="338" class="rp-s">'+e(o.label)+"</text></g>").join("")+
  '<g id="rpFx"></g></svg>';
 const marks=ev.map((x,k)=>x.kind==="alert"||x.kind==="action"?'<i class="rp-m '+x.kind+'" style="left:'+(100*k/Math.max(1,ev.length-1)).toFixed(2)+'%;--c:'+(x.kind==="alert"?S4SEV[x.sev]||"var(--bad)":"var(--ok)")+'" title="'+e(x.text)+'"></i>':"").join("");
 $("rpBox").innerHTML=(d.simulated?'<p class="rp-sim">Sample data or a drill: this replay shows a simulated attack.</p>':"")+
  '<div class="rp-film p"><div class="rp-top"><div><span class="sev-'+e(d.incident.sev)+' rp-sev">'+e(d.incident.sev)+'</span><h2>#'+d.incident.id+" "+e(d.incident.title)+'</h2><span class="mu">'+e(d.incident.mitre||"")+" · "+e(d.incident.tactic||"")+'</span></div>'+
   '<div class="rp-nums"><span><b>'+s4dur(n.detect)+'</b>to detect</span><span><b>'+s4dur(n.contain)+'</b>to contain</span><span><b>'+n.alerts+'</b>alerts</span><span><b>'+s4dur(d.duration)+'</b>real time</span></div></div>'+
   '<div class="rp-stage">'+svg+'<div class="rp-cap" id="rpCap" aria-live="polite"></div></div>'+
   '<ol class="rp-kc">'+STG.map(([k,l])=>'<li data-s="'+k+'"><i></i><span>'+l+"</span></li>").join("")+'<li data-s="contain" class="ok"><i></i><span>Contained</span></li></ol>'+
   '<div class="rp-ctl"><button class="go rp-play" data-act="rpyToggle" id="rpPlay" aria-label="Play">Play</button><button class="sm" data-act="rpyStep" data-n="-1" aria-label="Previous event">Back</button><button class="sm" data-act="rpyStep" data-n="1" aria-label="Next event">Next</button>'+
   '<div class="rp-bar"><input type="range" id="rpR" min="0" max="'+Math.max(0,ev.length-1)+'" value="0" aria-label="Replay position">'+marks+'</div><select id="rpSp" aria-label="Speed"><option value="1">1x</option><option value="2">2x</option><option value="4">4x</option></select>'+
   '<label class="ck rp-talk"><input type="checkbox" id="rpTalk"'+(RPY.talk?" checked":"")+'> Maya narrates</label><a class="sm btn" href="/api/x/incpdf/'+d.incident.id+'" download>PDF report</a></div></div>'+
  '<div class="rp-low"><div class="p"><h3>Chapters</h3><ol class="rp-ch">'+d.chapters.map((c,k)=>'<li><button class="lnk2" data-act="rpyJump" data-t="'+c.t+'"><b>'+e(c.title)+'</b><small>'+e(c.text)+"</small></button></li>").join("")+'</ol></div>'+
  '<div class="p"><h3>Every record <small class="mu">('+ev.length+')</small></h3><ol class="rp-ev" id="rpEv">'+ev.map((x,k)=>'<li data-k="'+k+'" class="'+x.kind+'"><time>+'+s4dur(x.t)+'</time><i style="background:'+(S4SEV[x.sev]||"var(--mu)")+'"></i><span>'+e(x.text)+"</span></li>").join("")+'</ol><p class="mu">'+e(d.note)+"</p></div></div>";
 $("rpR").oninput=ev2=>{rpyStop();rpyGo(+ev2.target.value)};$("rpSp").onchange=ev2=>RPY.speed=+ev2.target.value;$("rpTalk").onchange=ev2=>RPY.talk=ev2.target.checked;
 rpyGo(0)}
function rpyGo(k){const d=RPY.d;if(!d||!d.events.length){$("rpCap").innerHTML="<b>No records</b><span>AVT has nothing recorded for this incident yet.</span>";return}
 k=Math.max(0,Math.min(d.events.length-1,k));const prev=RPY.i;RPY.i=k;const x=d.events[k];$("rpR").value=k;
 const ch=d.chapters.filter(c=>c.t<=x.t+0.01).pop()||d.chapters[0];
 const newCh=!RPY.lastCh||RPY.lastCh!==ch.title;RPY.lastCh=ch.title;
 $("rpCap").innerHTML='<b>'+e(ch.title)+'</b><span>'+e(ch.text)+'</span><em class="'+x.kind+'">+'+s4dur(x.t)+" · "+e(x.text)+"</em>";
 if(newCh&&RPY.talk&&RPY.play)speak(ch.title+". "+ch.text,true);
 const reached=new Set(d.stages.filter(s=>s.ts<=x.ts+0.01).map(s=>s.stage)),cont=d.events.slice(0,k+1).some(v=>v.kind==="action"&&/isolate|block_ip|disable_account|resolve/.test(v.action||""));
 document.querySelectorAll(".rp-kc li").forEach(li=>li.classList.toggle("on",li.dataset.s==="contain"?cont:reached.has(li.dataset.s)));
 const dv=$("rpNd");dv.classList.toggle("hot",reached.size>0&&!cont);dv.classList.toggle("safe",cont);$("rpNa").classList.toggle("hot",x.who==="attacker");
 document.querySelectorAll("#rpEv li").forEach(li=>li.classList.toggle("cur",+li.dataset.k===k));const li=document.querySelector('#rpEv li[data-k="'+k+'"]');if(li&&RPY.play)li.scrollIntoView({block:"nearest"});
 if(!S4RED()&&k!==prev){const path=x.who==="attacker"?"rpP1":x.kind==="alert"?"rpP2":x.kind==="action"||x.kind==="note"||x.kind==="assign"||x.kind==="evidence"?"rpP3":null;
  if(path){const col=x.kind==="action"?"var(--ok)":x.kind==="alert"?(S4SEV[x.sev]||"var(--bad)"):x.who==="attacker"?"var(--bad)":"var(--signal)";
   $("rpFx").insertAdjacentHTML("beforeend",'<circle r="7" fill="'+col+'" class="rp-pk"><animateMotion dur="0.9s" fill="freeze" path="'+$(path).getAttribute("d")+'"/><animate attributeName="opacity" values="1;1;0" dur="1s" fill="freeze"/></circle>');
   const fx=$("rpFx");while(fx.childNodes.length>14)fx.removeChild(fx.firstChild)}}}
function rpyStop(){RPY.play=false;clearTimeout(RPY.timer);const b=$("rpPlay");if(b){b.textContent="Play";b.setAttribute("aria-label","Play")}}
function rpyTick(){if(!RPY.play)return;const d=RPY.d;if(RPY.i>=d.events.length-1){rpyStop();return}
 const a=d.events[RPY.i],b=d.events[RPY.i+1],gap=Math.min(2.6,Math.max(0.45,Math.log10(1+(b.ts-a.ts))*1.1));rpyGo(RPY.i+1);RPY.timer=setTimeout(rpyTick,gap*1000/RPY.speed)}
ACT.rpyToggle=()=>{if(RPY.play)return rpyStop();if(RPY.i>=RPY.d.events.length-1)rpyGo(0);RPY.play=true;$("rpPlay").textContent="Pause";$("rpPlay").setAttribute("aria-label","Pause");RPY.lastCh=null;rpyTick()};
ACT.rpyStep=d=>{rpyStop();rpyGo(RPY.i+(+d.n))};
ACT.rpyJump=d=>{rpyStop();const k=RPY.d.events.findIndex(x=>x.t>=+d.t-0.01);rpyGo(k<0?0:k)};

/* ======================= 2. CTF training ======================= */
let CTF={run:null,timer:0,f:"",host:"",sev:""};
function ctfOpen(){const v=$("v-ctf");if(!v.dataset.built){v.dataset.built=1;OX.ph("ctf",...PAGEINFO.ctf);v.insertAdjacentHTML("beforeend",'<div id="ctfBox"></div>')}if(!CTF.run)ctfLobby()}
function ctfLobby(){clearInterval(CTF.timer);NX.loading($("ctfBox"),"Loading training...");api("x/ctf").then(L=>{
 $("ctfBox").innerHTML='<p class="ctf-rules mu">'+e(L.rules)+" "+e(L.note)+'</p><div class="ctf-grid">'+L.scenarios.map((s,k)=>'<article class="p ctf-card lv-'+e(s.level)+'" style="--i:'+k+'"><span class="ctf-lv">'+e(s.level)+'</span><h3>'+e(s.title)+'</h3><p>'+e(s.story)+'</p><small class="mu">'+s.questions+' questions</small>'+(can("lab.run")?'<button class="go" data-act="ctfStart" data-s="'+e(s.id)+'">Start</button>':'<p class="mu">Your role can look but not play.</p>')+"</article>").join("")+"</div>"+
  '<div class="ctf-low"><div class="p"><h3>Your runs</h3>'+(L.mine.length?'<table class="tbl"><tr><th>Scenario</th><th>Started</th><th>Score</th><th></th></tr>'+L.mine.map(r=>"<tr><td>"+e(r.scenario)+"</td><td>"+s4t(r.started)+"</td><td><b>"+r.score+"</b>"+(r.finished?"":" (in progress)")+'</td><td><button class="sm" data-act="ctfResume" data-id="'+r.id+'">'+(r.finished?"Review":"Continue")+"</button></td></tr>").join("")+"</table>":'<p class="mu">No runs yet.</p>')+"</div>"+
  '<div class="p"><h3>Leaderboard</h3>'+(L.board.length?'<ol class="ctf-board">'+L.board.map((b,k)=>'<li><span class="rk">'+(k+1)+"</span><b>"+e(b.name)+"</b><small>"+e(b.scenario)+" · "+s4dur(b.fastest)+"</small><em>"+b.best+"</em></li>").join("")+"</ol>":'<p class="mu">Finish a run to appear here.</p>')+"</div></div>"}).catch(er=>NX.error($("ctfBox"),er))}
ACT.ctfStart=d=>api("x/ctf/start","POST",{scenario:d.s}).then(ctfShow).catch(er=>toast("high","Could not start",er.message));
ACT.ctfResume=d=>api("x/ctf/"+d.id).then(ctfShow).catch(er=>toast("high","Could not open",er.message));
ACT.ctfBack=()=>{CTF.run=null;ctfLobby()};
function ctfShow(r){CTF.run=r;const hosts=[...new Set(r.log.map(l=>l.text.split(" ")[0]))].sort();
 $("ctfBox").innerHTML='<div class="ctf-head p"><div><span class="ctf-badge">Training</span><h2>'+e(r.title)+'</h2><p>'+e(r.story)+'</p></div><div class="ctf-score"><span><b id="ctfS">'+r.score+'</b>/ '+r.max+' points</span><span><b id="ctfT">0:00</b>elapsed</span><button class="sm" data-act="ctfBack">All scenarios</button></div></div>'+
  '<div class="ctf-play"><div class="p ctf-logp"><div class="ctf-tools"><input id="ctfF" placeholder="Search the log (try an address, a user or a word)" aria-label="Search the training log" value="'+e(CTF.f)+'"><select id="ctfH" aria-label="Host"><option value="">All hosts</option>'+hosts.map(h=>'<option'+(h===CTF.host?" selected":"")+">"+e(h)+"</option>").join("")+'</select><select id="ctfV" aria-label="Severity"><option value="">All lines</option><option value="warn"'+(CTF.sev==="warn"?" selected":"")+'>Warnings and worse</option></select><span class="mu" id="ctfN"></span></div><ol class="ctf-log" id="ctfL"></ol></div>'+
  '<div class="ctf-qs" id="ctfQ"></div></div>';
 ["ctfF","ctfH","ctfV"].forEach(id=>$(id).oninput=ctfFilter);ctfFilter();ctfQs();clearInterval(CTF.timer);
 const tick=()=>{const s=Math.round(((r.finished||Date.now()/1000))-r.started);if($("ctfT"))$("ctfT").textContent=Math.floor(s/60)+":"+String(s%60).padStart(2,"0")};tick();if(!r.finished)CTF.timer=setInterval(tick,1000)}
function ctfFilter(){const r=CTF.run;CTF.f=$("ctfF").value;CTF.host=$("ctfH").value;CTF.sev=$("ctfV").value;const f=CTF.f.trim().toLowerCase();
 const L=r.log.filter(l=>(!f||l.text.toLowerCase().includes(f))&&(!CTF.host||l.text.startsWith(CTF.host+" "))&&(!CTF.sev||l.sev!=="info"));
 const hi=t=>{const s=e(t);if(!f)return s;const i=t.toLowerCase().indexOf(f);return i<0?s:e(t.slice(0,i))+"<mark>"+e(t.slice(i,i+f.length))+"</mark>"+e(t.slice(i+f.length))};
 $("ctfL").innerHTML=L.slice(0,600).map(l=>'<li class="'+e(l.sev)+'"><span class="n">'+l.n+'</span><time>'+new Date(l.ts*1000).toLocaleTimeString()+"</time><code>"+hi(l.text)+"</code></li>").join("")||'<li class="mu">No line matches.</li>';
 $("ctfN").textContent=L.length+" of "+r.log.length+" lines"}
function ctfQs(){const r=CTF.run,done=!!r.finished;let h="";
 if(done){const solved=r.questions.filter(q=>q.solved).length;h+='<div class="p ctf-done"><div class="ctf-burst" aria-hidden="true">'+Array.from({length:18},(_,k)=>'<i style="--k:'+k+'"></i>').join("")+'</div><h3>'+(solved===r.questions.length?"Case closed":"Run finished")+'</h3><p><b>'+r.score+"</b> points"+(r.bonus?" including a "+r.bonus+"-point speed bonus":"")+". "+solved+" of "+r.questions.length+' answered.</p><button class="go" data-act="ctfStart" data-s="'+e(r.scenario)+'">Play again (new data)</button></div>'}
 h+=r.questions.map((q,k)=>'<div class="p ctf-q'+(q.solved?" ok":"")+'" style="--i:'+k+'"><span class="ctf-qn">'+(k+1)+'</span><b>'+e(q.q)+'</b>'+
  (q.solved||done?'<p class="ctf-a">'+(q.solved?"Solved: ":"Answer: ")+"<code>"+e(q.answer)+"</code></p><small>"+e(q.why)+"</small>":
   (q.kind==="choice"?'<div class="ctf-opts">'+q.opts.map(o=>'<label><input type="radio" name="q_'+q.id+'" value="'+e(o)+'"> '+e(o)+"</label>").join("")+"</div>":'<input class="ctf-in" id="qa_'+q.id+'" aria-label="Your answer" autocomplete="off">')+
   '<div class="row"><button class="sm go" data-act="ctfAns" data-q="'+q.id+'">Check</button>'+(q.hinted?"":'<button class="sm" data-act="ctfHint" data-q="'+q.id+'">Hint (-25)</button>')+(q.wrong?'<span class="ctf-wr">'+q.wrong+" wrong</span>":"")+"</div>"+(q.hint?'<p class="ctf-hint">'+e(q.hint)+"</p>":""))+"</div>").join("");
 if(!done)h+='<p><button class="sm" data-act="ctfGive">Give up and show answers</button></p>';
 $("ctfQ").innerHTML=h;document.querySelectorAll(".ctf-in").forEach(i=>i.onkeydown=ev=>{if(ev.key==="Enter")ACT.ctfAns({q:i.id.slice(3)})})}
ACT.ctfAns=d=>{const r=CTF.run,q=r.questions.find(x=>x.id===d.q);const v=q.kind==="choice"?(document.querySelector('input[name="q_'+d.q+'"]:checked')||{}).value:($("qa_"+d.q)||{}).value;
 if(!v)return toast("medium","Answer first",q.kind==="choice"?"Pick one option.":"Type your answer.");
 api("x/ctf/"+r.id+"/answer","POST",{q:d.q,answer:v}).then(n=>{const ok=n.result.ok;CTF.run=n;$("ctfS").textContent=n.score;ctfQs();toast(ok?"ok":"medium",ok?"Correct":"Not quite",ok?"+ points":"Try again: wrong answers cost 10 points.");if(n.finished){clearInterval(CTF.timer);speak(n.score+" points. Case closed.",true)}}).catch(er=>toast("high","Could not check",er.message))};
ACT.ctfHint=d=>api("x/ctf/"+CTF.run.id+"/answer","POST",{q:d.q,hint:true}).then(n=>{CTF.run=n;$("ctfS").textContent=n.score;ctfQs()});
ACT.ctfGive=()=>{if(!confirm("Show all answers and end this run?"))return;api("x/ctf/"+CTF.run.id+"/giveup","POST",{}).then(n=>{CTF.run=n;clearInterval(CTF.timer);ctfQs()})};

/* ======================= 3. ATT&CK coverage and purple team ======================= */
let COV={d:null,cell:null,poll:0};
function covOpen(){const v=$("v-cov");if(!v.dataset.built){v.dataset.built=1;OX.ph("cov",...PAGEINFO.cov);v.insertAdjacentHTML("beforeend",'<div id="covBox"></div>')}covLoad()}
function covLoad(){api("x/coverage").then(d=>{COV.d=d;covDraw()}).catch(er=>NX.error($("covBox"),er))}
function covRing(p,label,col){return'<div class="cv-ring" style="--p:'+p+';--c:'+col+'"><svg viewBox="0 0 36 36" aria-hidden="true"><circle cx="18" cy="18" r="15.9" class="bg"/><circle cx="18" cy="18" r="15.9" class="fg" pathLength="100" stroke-dasharray="'+p+' 100"/></svg><b>'+p+'%</b><span>'+e(label)+"</span></div>"}
function covDraw(){const d=COV.d,t=d.totals;const LBL={proven:"Proven",rule:"Rule, not yet proven",blind:"Rule, but no data",gap:"No rule"};
 $("covBox").innerHTML='<div class="cv-top"><div class="p cv-sum">'+covRing(t.pct,"have a rule","var(--nx-a,var(--ion))")+covRing(t.proven_pct,"proven by an alert or test","var(--ok)")+
  '<div class="cv-facts"><span><b>'+t.techniques+'</b>techniques</span><span><b>'+t.covered+'</b>with a rule</span><span><b>'+t.proven+'</b>proven</span><span><b>'+d.rules+'</b>AVT rules</span></div></div>'+
  '<div class="p cv-purple"><h3>Purple-team tests</h3><p class="mu">Each test sends a simulated attack through AVT and checks that the right rules fire within 75 seconds.</p><div class="cv-run">'+
   d.runnable.map(r=>'<button class="sm" data-act="covRun" data-s="'+e(r.id)+'"'+(can("lab.run")?"":" disabled")+'>'+e(r.name)+"</button>").join("")+'</div><ol class="cv-tests">'+(d.tests.length?d.tests.slice(0,6).map(x=>'<li class="'+e(x.result.split(" ")[0])+'"><b>'+e(x.scenario)+"</b><span>"+e(x.result)+"</span><small>"+s4t(x.ts)+(x.fired.length?" · fired: "+e(x.fired.join(", ")):"")+"</small></li>").join(""):'<li class="mu">No test run yet.</li>')+"</ol></div></div>"+
  '<div class="cv-leg">'+Object.entries(LBL).map(([k,l])=>'<span><i class="cv-'+k+'"></i>'+l+"</span>").join("")+'</div>'+
  '<div class="cv-wrap"><div class="cv-mx" role="table" aria-label="ATT&CK coverage matrix">'+d.matrix.map((c,ci)=>'<div class="cv-col" role="rowgroup" style="--i:'+ci+'"><div class="cv-h" role="row"><b>'+e(c.tactic)+'</b><span><i style="width:'+c.pct+'%"></i></span><small>'+c.covered+"/"+c.total+" · "+c.proven+' proven</small></div>'+
   c.cells.map(x=>'<button class="cv-c cv-'+x.state+'" role="cell" data-act="covCell" data-t="'+e(x.id)+'" aria-label="'+e(x.id+" "+x.name+": "+LBL[x.state])+'"><b>'+e(x.id)+"</b><span>"+e(x.name)+"</span></button>").join("")+"</div>").join("")+'</div></div>'+
  (d.atlas.length?'<p class="mu cv-atlas">AI attacks (MITRE ATLAS): '+d.atlas.map(a=>e(a.name)).join(", ")+".</p>":"")+'<div id="covCellD"></div><p class="mu">'+e(d.note)+"</p>";
 if(COV.cell)ACT.covCell({t:COV.cell});if(d.tests.some(x=>x.result==="running")){clearTimeout(COV.poll);COV.poll=setTimeout(()=>{if(page==="cov")covLoad()},4000)}}
ACT.covCell=dd=>{COV.cell=dd.t;let c=null,tac="";COV.d.matrix.forEach(m=>m.cells.forEach(x=>{if(x.id===dd.t){c=x;tac=m.tactic}}));if(!c)return;
 document.querySelectorAll(".cv-c").forEach(b=>b.classList.toggle("sel",b.dataset.t===dd.t));
 const advice={gap:"AVT has no rule for this. Add a connector that sees it, or a custom rule.",blind:"A rule exists but the data it needs is not arriving. Connect the source (see Rule drift in SOC Command).",rule:"A rule exists but has never fired here. Run a purple-team test or a drill to prove it works.",proven:"A rule for this fired here or passed a test."}[c.state];
 $("covCellD").innerHTML='<div class="p cv-det"><h3><a href="https://attack.mitre.org/techniques/'+e(c.id.replace(".","/"))+'/" target="_blank" rel="noopener noreferrer">'+e(c.id)+"</a> "+e(c.name)+' <small class="mu">'+e(tac)+'</small></h3><p>'+e(advice)+"</p>"+(c.rules.length?'<ul>'+c.rules.map(r=>"<li><b>"+e(r.name)+'</b> <span class="mu">'+e(r.source)+" · "+(r.fired?r.fired+" time(s) fired":"never fired")+"</span></li>").join("")+"</ul>":"")+"</div>"};
ACT.covRun=d=>api("x/purple","POST",{scenario:d.s}).then(r=>{toast("ok","Purple-team test started",r.note);covLoad()}).catch(er=>toast("high","Could not start the test",er.message));
LIVE.on("purple",()=>{if(page==="cov")covLoad()});

/* ======================= 4. Attacker dossiers ======================= */
let ATK={list:null,ip:null};
function atkOpen(){const v=$("v-atk");if(!v.dataset.built){v.dataset.built=1;OX.ph("atk",...PAGEINFO.atk);v.insertAdjacentHTML("beforeend",'<div class="atk-grid"><div class="atk-list" id="atkL"></div><div id="atkD" class="atk-d"></div></div>')}
 api("x/attackers?days=30").then(L=>{ATK.list=L;$("atkL").innerHTML='<div class="ph"><h3>Outside addresses <small class="mu">('+L.total+", last 30 days)</small></h3></div>"+(L.items.length?L.items.map((a,k)=>'<button class="atk-it lv-'+e(a.sev)+(a.ip===ATK.ip?" sel":"")+'" data-act="atkPick" data-ip="'+e(a.ip)+'" style="--i:'+k+'"><i></i><span><b>'+e(a.ip)+(a.blocked?' <em class="atk-bl">blocked</em>':"")+"</b><small>"+e(a.place||"place unknown")+"</small><small>"+a.incidents+" incident(s) · "+a.honeypot+" honeypot · "+NX.ago(a.last)+"</small></span></button>").join(""):'<p class="mu">No outside address has touched you in 30 days.</p>');
  if(!ATK.ip&&L.items[0])atkPick(L.items[0].ip);else if(ATK.ip)atkPick(ATK.ip)}).catch(er=>NX.error($("atkL"),er))}
ACT.atkPick=d=>atkPick(d.ip);
ACT.dossierFor=d=>{ATK.ip=d.ip;navTo("atk")};
function atkPick(ip){ATK.ip=ip;document.querySelectorAll(".atk-it").forEach(b=>b.classList.toggle("sel",b.dataset.ip===ip));NX.loading($("atkD"),"Building the profile...");
 api("x/dossier?ip="+encodeURIComponent(ip)).then(D=>{if(!D.found){$("atkD").innerHTML='<div class="p"><p class="mu">'+e(D.note)+"</p></div>";return}
  const TAC=["Reconnaissance","Resource Development","Initial Access","Execution","Persistence","Privilege Escalation","Defense Evasion","Credential Access","Discovery","Lateral Movement","Collection","Command and Control","Exfiltration","Impact"];
  const seen=new Set(D.techniques.map(t=>t.tactic)),mx=Math.max(1,...D.hours);
  $("atkD").innerHTML='<div class="p atk-card lv-'+e(D.level)+'"><div class="atk-hd"><div class="atk-av" aria-hidden="true"><svg viewBox="0 0 64 64"><path d="M32 4l24 14v28L32 60 8 46V18z"/><circle cx="32" cy="28" r="9"/><path d="M18 50c3-8 9-12 14-12s11 4 14 12"/></svg></div><div><span class="atk-lvl">'+e(D.level)+' threat</span><h2>'+e(D.ip)+"</h2><p>"+e(D.place||"Place unknown")+(D.simulated?' <em class="atk-sim">sample data</em>':"")+(D.blocked?' <em class="atk-bl">blocked</em>':"")+"</p></div>"+
   '<div class="atk-act"><button class="sm" data-act="huntFor" data-v="'+e(D.ip)+'">Hunt</button>'+(!D.blocked&&can("incidents.investigate")?'<button class="sm bad" data-act="atkBlock" data-ip="'+e(D.ip)+'">Block</button>':"")+"</div></div>"+
   '<div class="atk-stats"><span><b>'+s4t(D.first)+'</b>first seen</span><span><b>'+s4t(D.last)+'</b>last seen</span><span><b>'+s4dur(D.dwell)+'</b>stayed</span><span><b>'+D.counts.incidents+'</b>incidents</span><span><b>'+D.counts.honeypot+'</b>honeypot touches</span><span><b>'+D.counts.log_lines+'</b>log lines</span></div>'+
   '<h3>How far it got <small class="mu">'+(D.furthest?"furthest: "+e(D.furthest):"no technique recorded")+'</small></h3><ol class="atk-kc">'+TAC.map((t,k)=>'<li class="'+(seen.has(t)?"hit":k<D.stage?"past":"")+'" title="'+e(t)+'"><i></i><span>'+e(t)+"</span></li>").join("")+"</ol>"+
   '<div class="atk-cols"><div><h3>Techniques</h3>'+(D.techniques.length?'<ul class="atk-ul">'+D.techniques.map(t=>"<li><b>"+e(t.mitre)+'</b> <span class="mu">'+e(t.tactic||"")+"</span></li>").join("")+"</ul>":'<p class="mu">None recorded.</p>')+
   '<h3>Tools seen</h3>'+(D.tools.length?'<div class="atk-chips">'+D.tools.map(t=>"<span>"+e(t)+"</span>").join("")+"</div>":'<p class="mu">No tool names in the records.</p>')+
   '<h3>Accounts tried</h3>'+(D.accounts.length?'<div class="atk-chips">'+D.accounts.map(([u,n])=>"<span>"+e(u)+" <small>"+n+"</small></span>").join("")+"</div>":'<p class="mu">None recorded.</p>')+"</div>"+
   '<div><h3>Targets</h3>'+(D.targets.length?'<ul class="atk-ul">'+D.targets.map(t=>"<li><b>"+e(t.name)+"</b>"+(t.incidents?' <span class="mu">'+t.incidents+" incident(s)</span>":"")+"</li>").join(""):'<p class="mu">None recorded.</p>')+"</ul>"+
   '<h3>Active hours <small class="mu">(your local time)</small></h3><div class="atk-hrs" role="img" aria-label="Activity by hour of day">'+D.hours.map((h,k)=>'<i style="--h:'+(h/mx*100).toFixed(0)+'%" title="'+k+':00 · '+h+'"></i>').join("")+'</div><div class="atk-hx"><span>0</span><span>6</span><span>12</span><span>18</span><span>23</span></div>'+
   (Object.keys(D.reputation).length?'<h3>Reputation (cached)</h3><ul class="atk-ul">'+Object.entries(D.reputation).map(([k,v])=>"<li><b>"+e(k)+'</b> <span class="mu">'+e(JSON.stringify(v).slice(0,140))+"</span></li>").join("")+"</ul>":"")+"</div></div>"+
   (D.next.length?'<h3>Next steps</h3><ul class="atk-next">'+D.next.map(n=>"<li>"+e(n)+"</li>").join("")+"</ul>":"")+
   '<h3>Incidents</h3><ul class="atk-inc">'+D.incidents.map(i=>'<li><button class="lnk2" data-act="openInc" data-id="'+i.id+'"><i style="background:'+(S4SEV[i.sev]||"var(--mu)")+'"></i><b>#'+i.id+" "+e(i.title)+"</b><small>"+e(i.asset||"")+" · "+e(i.status)+" · "+s4t(i.ts)+"</small></button></li>").join("")+"</ul>"+
   '<p class="mu">'+e(D.note)+"</p></div>"}).catch(er=>NX.error($("atkD"),er))}
ACT.atkBlock=d=>{if(!confirm("Block "+d.ip+"? AVT adds it to the blocklist; with firewall enforcement on, the firewall blocks it too."))return;api("x/blockip","POST",{ip:d.ip}).then(()=>{toast("ok","Blocked",d.ip);atkOpen()}).catch(er=>toast("high","Could not block",er.message))};

/* ======================= 5. Phone ======================= */
function phnOpen(){const v=$("v-phone");if(!v.dataset.built){v.dataset.built=1;OX.ph("phone",...PAGEINFO.phone);v.insertAdjacentHTML("beforeend",'<div id="phnBox"></div>')}phnLoad()}
function phnLoad(){api("x/phone").then(P=>{const a=P.alerts,cfg={host:P.host,http:P.port},lan=cfg.host&&!/^(127\.|localhost)/.test(cfg.host);
 const st={connected:["ok","Connected"],failed:["bad","Failed"],not_tested:["warn","Not tested"]}[a.state]||["warn",a.state];
 $("phnBox").innerHTML='<div class="ph-grid"><div class="p ph-pair"><div class="ph-phone" aria-hidden="true"><div class="ph-scr"><i></i><i></i><i></i><b>Approve?</b></div></div><div><h3>Pair a phone</h3>'+
  (lan?'<p>Your phone opens AVT at the address below, on the same network or through your own VPN. It sees serious incidents and can approve or reject work orders that are waiting; it cannot start anything itself.</p>':
   '<p class="ph-warn">AVT is running on this computer only, so a phone cannot reach it. Start AVT with <code>--host 0.0.0.0</code> to allow devices on your network, ideally with accounts turned on.</p>')+
  '<label class="fl" for="phBase">Address your phone uses</label><div class="row"><input id="phBase" placeholder="http://192.168.1.20:'+e(cfg.http||8080)+'" value="'+e(a.base||"")+'"><button class="sm" data-act="phnBase">Save</button></div>'+
  (can("settings.manage")?'<button class="go" data-act="phnPair">Pair a phone</button>':'<p class="mu">Your role cannot pair phones.</p>')+'<div id="phCode"></div></div></div>'+
  '<div class="p"><h3>Alerts on your phone '+OX.chip(st[0],st[1])+'</h3><p class="mu">AVT sends a push through <a href="https://ntfy.sh" target="_blank" rel="noopener noreferrer">ntfy</a> (free app for Android and iPhone, or your own ntfy server). Subscribe to the topic in the app. Anyone who knows the topic can read it, so keep it random. Alerts contain the incident title and device, never passwords or keys.</p>'+
  '<label class="fl" for="phUrl">ntfy server</label><input id="phUrl" value="'+e(a.url)+'"><label class="fl" for="phTop">Topic</label><div class="row"><input id="phTop" value="'+e(a.topic)+'" placeholder="Make a random topic"><button class="sm" data-act="phnTopic">Random</button></div>'+
  '<label class="fl" for="phTok">Access token (only for a protected server)</label><input id="phTok" type="password" autocomplete="off" placeholder="'+(a.token?"Saved. Type to replace":"Optional")+'">'+
  '<div class="row"><label class="fl" for="phMin">Send incidents that are</label><select id="phMin">'+["critical","high","medium"].map(s=>'<option value="'+s+'"'+(a.min_sev===s?" selected":"")+">"+s+" or worse</option>").join("")+'</select><label class="ck"><input type="checkbox" id="phOrd"'+(a.orders!==false?" checked":"")+'> and approvals waiting</label></div>'+
  (a.error?'<p class="bd">Last test: '+e(a.error)+"</p>":"")+(can("settings.manage")?'<div class="row"><button class="go" data-act="phnSave">Save</button><button class="sm" data-act="phnTest">Send a test</button>'+(a.token?'<button class="sm" data-act="phnForget">Forget token</button>':"")+"</div>":"")+"</div></div>"+
  '<div class="p"><h3>Paired phones</h3>'+(P.items.length?'<table class="tbl"><tr><th>Name</th><th>Account</th><th>Paired</th><th>Last seen</th><th></th></tr>'+P.items.map(p=>"<tr><td><b>"+e(p.name)+"</b></td><td>"+e(p.user)+"</td><td>"+s4t(p.created)+"</td><td>"+(p.active?NX.ago(p.last):'<span class="mu">removed or expired</span>')+"</td><td>"+(p.active&&can("settings.manage")?'<button class="sm" data-act="phnRevoke" data-id="'+p.id+'">Remove</button>':"")+"</td></tr>").join("")+"</table>":'<p class="mu">No phone is paired.</p>')+"</div>"}).catch(er=>NX.error($("phnBox"),er))}
let phTimer,phEpoch=0;
const beforePhoneLeave=show;
show=function(v){const r=beforePhoneLeave.apply(this,arguments);if(page!=="phone"){phEpoch++;clearTimeout(phTimer);$("phCode")?.replaceChildren()}return r};
ACT.phnPair=async()=>{
 const epoch=++phEpoch;
 try{
  const c=await api("x/phone/pair","POST",{});if(epoch!==phEpoch||page!=="phone")return;
  const box=$("phCode");
  box.innerHTML='<div class="ph-code"><span>Open AVT on your phone and enter</span><b>'+e(c.code.slice(0,4)+" "+c.code.slice(4))+'</b><small>One use, expires in 10 minutes. Keep this code private.</small></div>';
  clearTimeout(phTimer);phTimer=setTimeout(()=>{if(epoch===phEpoch)box.textContent="Pairing code expired."},600000);
  let u;try{u=new URL(c.base||location.origin)}catch{}
  if(!u||!/^https?:$/.test(u.protocol)||/^(localhost|127\.|0\.0\.0\.0|\[::1?\])/.test(u.hostname)){
   box.append("Configure a phone-accessible AVT address first. Use HTTPS.");return
  }
  const link=u.origin+"/m",qr=qrcode(0,"M");qr.addData(link);qr.make();
  box.insertAdjacentHTML("afterbegin",'<div class="pairQr">'+qr.createSvgTag(4,16,"Phone sign-in address")+'<small>'+e(link)+'</small></div>');
  if(u.protocol!=="https:")box.append("This address does not use HTTPS. Use only on a trusted network.");
 }catch(er){toast("high","Pairing unavailable",er.message)}
};
ACT.phnBase=()=>api("x/phone/alerts","POST",{base:$("phBase").value}).then(()=>{toast("ok","Saved","");phnLoad()}).catch(er=>toast("high","Not saved",er.message));
ACT.phnTopic=()=>api("x/phone/alerts","POST",{new_topic:true}).then(phnLoad);
ACT.phnSave=()=>{const b={url:$("phUrl").value,topic:$("phTop").value,min_sev:$("phMin").value,orders:$("phOrd").checked};if($("phTok").value)b.token=$("phTok").value;api("x/phone/alerts","POST",b).then(()=>{toast("ok","Saved","Send a test to check the connection.");phnLoad()}).catch(er=>toast("high","Not saved",er.message))};
ACT.phnTest=()=>api("x/phone/test","POST",{}).then(a=>{toast(a.state==="connected"?"ok":"high",a.state==="connected"?"Sent":"Could not reach ntfy",a.error||"Check your phone.");phnLoad()});
ACT.phnForget=()=>api("x/phone/alerts","POST",{forget_token:true}).then(phnLoad);
ACT.phnRevoke=d=>{if(!confirm("Remove this phone? It stops working at once."))return;api("x/phone/revoke","POST",{id:d.id}).then(phnLoad)};

/* ======================= 6. Maya's briefing (dashboard) ======================= */
let BRF={d:null,open:false};
function brfMount(){const k=$("kpis");if(!k||$("brf"))return;k.insertAdjacentHTML("beforebegin",'<div class="brf" id="brf" aria-live="polite"></div>');brfLoad()}
function brfLoad(){api("x/briefing?hours=12").then(d=>{BRF.d=d;brfDraw()}).catch(()=>{})}
function brfDraw(){const d=BRF.d,b=$("brf");if(!b||!d)return;b.className="brf mood-"+d.mood+(BRF.open?" open":"");
 b.innerHTML='<button class="brf-bar" data-act="brfToggle" aria-expanded="'+BRF.open+'"><span class="brf-sun" aria-hidden="true"></span><b>'+e(d.hello)+'</b><span class="brf-sum">'+d.new+" new · "+d.open+" open · "+d.risks.length+' top risks</span><span class="brf-more">'+(BRF.open?"Hide":"Maya's briefing")+'</span></button>'+
  (BRF.open?'<div class="brf-body"><p>'+e(d.intro||d.text)+'</p><ol class="brf-risks">'+d.risks.map((r,k)=>'<li style="--i:'+k+'">'+(r.kind==="incident"?'<button class="lnk2" data-act="openInc" data-id="'+r.id+'">':"<span>")+'<i style="background:'+(S4SEV[r.sev]||"var(--mu)")+'"></i>'+e(r.text)+(r.kind==="incident"?"</button>":"</span>")+"</li>").join("")+'</ol><div class="row"><button class="go" data-act="brfPlay">Play briefing</button>'+
   (can("settings.manage")?'<label class="ck"><input type="checkbox" id="brOn"'+(d.cfg.on?" checked":"")+'> Every day at</label><input type="time" id="brT" value="'+e(d.cfg.time)+'" aria-label="Briefing time"><label class="ck"><input type="checkbox" id="brPh"'+(d.cfg.phone?" checked":"")+'> also to my phone</label><button class="sm" data-act="brfSave">Save</button>':"")+'</div><small class="mu">'+e(d.note)+"</small></div>":"")}
ACT.brfToggle=()=>{BRF.open=!BRF.open;brfDraw();if(BRF.open)brfLoad()};
ACT.brfPlay=()=>{if(BRF.d)speak(BRF.d.text,true)};
ACT.brfSave=()=>api("x/briefing","POST",{on:$("brOn").checked,time:$("brT").value,phone:$("brPh").checked}).then(()=>{toast("ok","Briefing saved","");brfLoad()}).catch(er=>toast("high","Not saved",er.message));
LIVE.on("briefing",ev=>{try{const d=JSON.parse(ev.data);toast("ok","Maya's briefing is ready",d.text.slice(0,140));BRF.open=true;brfLoad()}catch(x){}});
(function(){const _d=ovDraw;ovDraw=function(){const r=_d.apply(this,arguments);try{brfMount()}catch(x){}return r}})();

/* ======================= incident detail: replay and PDF buttons ======================= */
(function(){const _r=rDet;rDet=function(){const r=_r.apply(this,arguments);try{const t=document.querySelector("#idx53 .row");if(t&&!t.querySelector('[data-act="incReplay"]')){const id=$("idx53").dataset.id;
 t.insertAdjacentHTML("beforeend",'<button class="sm" data-act="incReplay" data-id="'+id+'">Replay</button>'+(can("reports.export")?'<a class="sm btn" href="/api/x/incpdf/'+id+'" download>PDF report</a>':""))}}catch(x){}return r}})();
