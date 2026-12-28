$("v-cc").insertAdjacentHTML("beforebegin",'<div id="apn" role="status" aria-live="polite"></div><div id="laybar"></div>');
let ORD={waiting:[],recent:[],count:0,admin:true},CONV=false,convIdle=0,TL=[],sayUntil=0,micErr=[],PROF=LS("avt_prof")||"all",LAY={},LAYE=false,apnSeen=0,AC=null,TEAMS=null,VCAT=null;
const bossName=()=>((A.settings.me||{}).name||"").trim()||"Boss",jname=()=>B.settings.mascot_name||"Assistant";

/* ---------- sound ---------- */
function chime(up){if(A.settings.voice.mode==="off")return;try{AC=AC||new (window.AudioContext||window.webkitAudioContext)();if(AC.state==="suspended")AC.resume();const t=AC.currentTime;[[up===false?660:520,0],[up===false?440:784,.12]].forEach(([f,d])=>{const o=AC.createOscillator(),g=AC.createGain();o.type="sine";o.frequency.value=f;g.gain.setValueAtTime(.0001,t+d);g.gain.exponentialRampToValueAtTime(.16,t+d+.02);g.gain.exponentialRampToValueAtTime(.0001,t+d+.24);o.connect(g);g.connect(AC.destination);o.start(t+d);o.stop(t+d+.26)});window._chimes=(window._chimes||0)+1}catch(x){}}
const _sp5=speak;speak=function(t,force){if(t&&A.settings.voice.mode!=="off")sayUntil=Date.now()+Math.min(70000,3000+String(t).length*90);return _sp5(t,force)};
const talking=()=>speaking()&&Date.now()<sayUntil;

/* ---------- conversation panel ---------- */
(function(){const b=$("avb"),h=b.querySelector("b");h.innerHTML='<span id="avn"></span><span id="tst"></span><button class="sm" data-act="talkEnd" id="tend">End conversation</button><button class="sm" data-act="avClose">Hide</button>';const L=document.createElement("div");L.id="tlog";L.setAttribute("aria-live","polite");h.after(L);$("avq").placeholder="Type here, or just talk"})();
function tAdd(who,text,extra){TL.push({who,text:String(text).slice(0,600)});if(TL.length>40)TL.shift();const d=document.createElement("div");d.className="tm "+who;d.textContent=text;if(extra)d.insertAdjacentHTML("beforeend",extra);const L=$("tlog");L.appendChild(d);while(L.children.length>40)L.firstChild.remove();L.scrollTop=L.scrollHeight;return d}
function talkState(){$("avn").textContent=jname();$("tst").textContent=CONV?(micOn?"Live conversation. Just talk, no need to say my name.":"Live conversation. Type below (the microphone is off)."):(micOn?'Say "'+jname()+'" to wake me, or click the orb.':"");$("tend").style.display=CONV?"":"none";$("core").dataset.c=CONV?"on":"";const hint=$("coreH");if(hint)hint.textContent=CONV?"Live conversation is on. Click the orb to end it.":"Click the orb to talk with "+jname()+"."}
const _bub5=bubble;bubble=function(t,ms){if(!t)return;_bub5(t,CONV?0:ms);const l=TL[TL.length-1];if(!l||l.who!=="ai"||l.text!==String(t).slice(0,600))tAdd("ai",t)};
function yesBoss(){const g="Yes?";bubble(g,5000);MayaSpeech.ack(g);convIdle=Date.now()}
function talkOpen(){$("avb").classList.add("on");if(CONV){talkState();return}CONV=true;convIdle=Date.now();if(!micOn)mic();else vstate("listening","Listening. Just talk.");chime();yesBoss();talkState()}
function talkEnd(quiet){const was=CONV;CONV=false;hush();sayUntil=0;if(micOn&&!A.settings.me.wake)mic();else if(micOn)vstate("listening",'Say "'+jname()+'" to wake me.');if(was&&quiet!==true)chime(false);talkState()}
ACT.talk=()=>{if(CONV){talkEnd();$("avb").classList.remove("on")}else talkOpen()};ACT.talkEnd=()=>talkEnd();
const _avc=ACT.avClose;ACT.avClose=()=>{_avc();if(CONV)talkEnd(true)};
(function(){const c=$("core");c.dataset.act="talk";c.setAttribute("role","button");c.tabIndex=0;c.setAttribute("aria-label","Talk with the assistant");c.onkeydown=ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();ACT.talk()}};const h=document.createElement("div");h.id="coreH";$("coreS").after(h)})();
setInterval(()=>{if(CONV&&!talking()&&!pend&&Date.now()-convIdle>60000){CONV=false;chime(false);if(micOn&&!A.settings.me.wake)mic();else if(micOn)vstate("listening",'Say "'+jname()+'" to wake me.');talkState()}},2000);

/* ---------- wake name: exact, trained, or close enough ---------- */
function lev(a,b){const m=[];for(let i=0;i<=a.length;i++)m[i]=[i];for(let j=1;j<=b.length;j++)m[0][j]=j;for(let i=1;i<=a.length;i++)for(let j=1;j<=b.length;j++)m[i][j]=Math.min(m[i-1][j]+1,m[i][j-1]+1,m[i-1][j-1]+(a[i-1]===b[j-1]?0:1));return m[a.length][b.length]}
function wakeHit(l){l=" "+l.toLowerCase().replace(/[.,!?]/g," ").replace(/\s+/g," ").trim()+" ";const W=wakeNames();for(const n of W)if(l.includes(" "+n+" ")||(n.length>=5&&l.includes(n)))return n;const w=l.trim().split(" "),c=w.map(x=>[x,x]).concat(w.slice(0,-1).map((x,i)=>[x+w[i+1],x+" "+w[i+1]]));for(const n of W){if(n.length<4||n.includes(" "))continue;for(const [j,raw] of c)if(j[0]===n[0]&&Math.abs(j.length-n.length)<=2&&(n.length>4||j.length>=n.length)&&lev(j,n)<=(n.length<=4?1:2))return raw}return null}
window.avtWake=wakeHit;

/* ---------- talk to the server ---------- */
DO.approvals=()=>ACT.approvals();DO.teams=()=>{show("cc");const p=$("teamP");if(p)p.scrollIntoView({behavior:"smooth",block:"center"})};
voiceCmd=function(t){t=(t||"").trim();if(!t)return Promise.resolve(null);tAdd("you",t);$("avb").classList.add("on");if(langCmd(t.toLowerCase())){convIdle=Date.now();return Promise.resolve({kind:"answer",say:"Language changed."})}
 const turn=MayaSpeech.turn();lastTalk=convT=convIdle=Date.now();vstate("thinking","Thinking...");
 return api("x/voice","POST",{text:t,lang:curLang().slice(0,2),history:TL.slice(-9,-1)}).then(r=>{if(!MayaSpeech.current(turn))return null;if(r&&r.note)r.say=(r.say?r.say+"\n":"")+r.note;handle(r);
   if(r&&r.kind==="confirm"){const m=$("tlog").lastElementChild;if(m)m.insertAdjacentHTML("beforeend",'<div class="row"><button class="go sm" data-act="vYes">Approve</button><button class="sm" data-act="vNo">Reject</button><button class="sm" data-act="approvals">Details</button></div>')}
   if(r&&r.bye)setTimeout(()=>{if(!MayaSpeech.current(turn))return;talkEnd(true);$("avb").classList.remove("on")},2600);return r}).catch(er=>{if(MayaSpeech.current(turn))bubble("I could not do that: "+er.message,12000);return null}).then(r=>{if(!MayaSpeech.current(turn))return r;MayaSpeech.complete(turn);convT=convIdle=Date.now();vstate(micOn?"listening":"idle",micOn?(CONV?"Listening. Just talk.":"Listening"):"");sync();loadOrders();return r})};
askAv=function(t){return voiceCmd(t)};
/* the yes/no bar steps aside after a while; the work order keeps waiting in Approvals */
const _sp55=setPend;let pendT=0;setPend=function(p){_sp55(p);clearTimeout(pendT);if(p)pendT=setTimeout(()=>{if(pend===p){_sp55(null);document.querySelectorAll("#tlog .row").forEach(x=>x.remove());loadOrders()}},45000)};
const _dec5=decide;decide=function(ok){document.querySelectorAll("#tlog .row").forEach(x=>x.remove());const p=_dec5(ok);if(p&&p.then)p.then(()=>{convIdle=Date.now();loadOrders()});return p};
heard=function(t,alts){let l=t.toLowerCase().trim();if(!l)return;if(pend){if(YES2.test(l))return decide(true);if(NO2.test(l))return decide(false)}
 let hit=wakeHit(l);if(!hit&&alts)for(const a of alts){const h=wakeHit(a);if(h){hit=h;t=a;l=a.toLowerCase();break}}
 if(!CONV&&!hit){vstate("listening",'I heard "'+t.trim().slice(0,50)+'". Say "'+jname()+'" first, or click the orb.');window._ign=(window._ign||0)+1;return}
 if(hit){if(!CONV){CONV=true;if(!MayaSpeech.cued())chime();$("avb").classList.add("on");talkState()}const i=l.indexOf(hit);if(i>=0&&!wakeNames().includes(hit))t=(t.slice(0,i)+t.slice(i+hit.length)).trim();const rest=l.replace(hit,"").replace(/\b(hey|hello|hi|ok|okay)\b/g,"").replace(/[^\p{L}\p{N}]/gu,"");if(!rest){magic();yesBoss();return}}
 magic();if(page==="ask")msg("you","You (voice)",t);return voiceCmd(t)};
window.avtHeard=(t,a)=>heard(t,a);
function startRec(auto){const R=window.SpeechRecognition||window.webkitSpeechRecognition;rec=new R();rec.continuous=true;rec.interimResults=true;rec.maxAlternatives=3;rec.lang=curLang();
 rec.onresult=ev=>{let fin="",inter="",alts=[];for(let i=ev.resultIndex;i<ev.results.length;i++){const r=ev.results[i];if(r.isFinal){fin+=r[0].transcript;for(let k=1;k<r.length;k++)alts.push(r[k].transcript)}else inter+=r[0].transcript}
  if(talking()){if(/\b(stop|quiet|enough|chup|bas)\b/i.test(fin+inter)||wakeHit(fin+inter)){hush();sayUntil=0;vstate("listening","Listening. Just talk.")}return}
  if(inter)vstate("listening",inter);if(fin){convIdle=Date.now();if(TRAIN)return TRAIN(fin);heard(fin,alts)}};
 rec.onend=()=>{if(micOn)setTimeout(()=>{if(micOn)try{rec.start()}catch(x){}},300)};
 rec.onerror=ev=>{if(ev.error==="no-speech"||ev.error==="aborted")return;const now=Date.now();micErr=micErr.filter(x=>now-x<60000);micErr.push(now);
  if((ev.error==="network"||ev.error==="audio-capture")&&micErr.length<=3){vstate("listening","Reconnecting the microphone...");return}
  micOn=false;CONV=false;micLabels();vstate("idle","");talkState();const why=ev.error==="not-allowed"||ev.error==="service-not-allowed"?"The microphone is blocked. Click the lock icon in the address bar, allow the microphone, then click the orb again.":"Speech recognition stopped ("+ev.error+"). It needs a working microphone and, in Chrome and Edge, an internet connection. You can still type to me.";
  if(auto===true&&!$("avb").classList.contains("on"))return;toast("bad","I cannot hear you",why);tAdd("ai",why)};
 try{rec.start();vstate("listening",CONV?"Listening. Just talk.":'Listening. Say "'+jname()+'" to wake me.')}catch(x){}}
mic=function(auto){const R=window.SpeechRecognition||window.webkitSpeechRecognition;
 if(!R){if(auto!==true){const m="This browser has no speech recognition. Use Chrome or Edge to talk; typing works everywhere.";toast("medium","No speech recognition in this browser",m);if($("avb").classList.contains("on"))tAdd("ai",m)}talkState();return}
 if(!window.isSecureContext){if(auto!==true)toast("bad","The microphone needs a secure page","Open AVT as http://localhost:8080 on this computer, or serve it over HTTPS.");talkState();return}
 micOn=!micOn;micLabels();if(!micOn){CONV=false;try{rec.stop()}catch(x){}vstate("idle","");talkState();return}
 startRec(auto);talkState()};
ACT.mic=()=>mic();
setLang=(function(o){return function(code,quiet){o(code,quiet);talkState()}})(setLang);

/* ---------- approvals ---------- */
(function(){const q=$("modeb").parentNode;q.insertAdjacentHTML("afterbegin",'<button class="sm" data-act="approvals" id="apb">Approvals</button>');$("nav").insertAdjacentHTML("beforebegin",'<div id="profB"><select id="profS" aria-label="Zone view" title="Show all zones or one zone"></select><button class="sm" data-act="layEdit" id="layb" title="Move or hide the panels on this page">Layout</button></div>');
 $("v-cc").querySelector(".ccg").insertAdjacentHTML("afterend",'<div class="p" id="ordP" style="display:none"><h2>Waiting for your approval <small id="ordN"></small></h2><div id="ordL"></div></div>');
 const ag=$("agG").closest(".p");ag.insertAdjacentHTML("beforebegin",'<div class="p" id="teamP"><h2>AI teams <small>'+'the Command team gives the orders, the Fix teams do the work, you approve</small></h2><div id="teamG"></div></div>');
 $("ccqk").insertAdjacentHTML("beforeend",'<button data-act="ccQuick" data-k="q">Fix the problems</button><button data-act="ccQuick" data-k="q">What is waiting for approval?</button>')})();
const stCls=s=>s==="done"?"dn":s==="rejected"||s==="expired"||s==="not needed any more"?"rj":"fl";
function oCard(o){const adm=ORD.admin;return '<div class="oc" data-o="'+e(o.oid)+'"><b>'+e(o.title)+"</b><small>"+e(o.origin)+" sent this to the "+e(o.team_name)+" ("+e(o.dept)+"), "+ago(o.ts)+"</small><ol>"+o.steps.map((s,k)=>"<li>"+e(s.text)+(s.choices?' <select data-k="'+k+'" aria-label="Decision for '+e(s.text)+'">'+s.choices.map(c=>"<option>"+e(c)+"</option>").join("")+"</select>":"")+"</li>").join("")+'</ol><div class="row"><button class="go sm" data-act="ordYes" data-o="'+e(o.oid)+'"'+(adm?"":" disabled")+'>Approve</button><button class="sm" data-act="ordNo" data-o="'+e(o.oid)+'"'+(adm?"":" disabled")+">Reject</button>"+(adm?"":'<span class="wn">Switch to Admin mode to decide.</span>')+"</div></div>"}
function oDone(o){return '<div class="oc '+stCls(o.status)+'"><b>'+e(o.title)+"</b><small>"+e(o.team_name)+", "+e(o.status)+(o.decided?" "+ago(o.decided):"")+"</small>"+(o.result?"<ol>"+o.result.map(r=>"<li>"+e(r.text)+': <span class="'+(r.ok===true?"ok":r.ok===false?"bd":"mu")+'">'+e(r.detail)+"</span></li>").join("")+"</ol>":"")+"</div>"}
function apHtml(){return "<p>"+e(jname())+" and the teams prepare the work. Nothing changes until you approve it here, in the notice at the top, or by saying yes.</p>"+(ORD.count?ORD.waiting.map(oCard).join(""):'<p class="ok">Nothing is waiting for you.</p>')+'<div class="row"><button class="sm" data-act="notifAsk">Show desktop notifications for new approvals</button><span class="mu" id="ntS"></span></div><h2>Recently decided</h2>'+(ORD.recent.length?ORD.recent.map(oDone).join(""):'<p class="mu">Nothing yet.</p>')}
ACT.approvals=()=>{drawer("Approvals",apHtml());ntState()};
function ntState(){const s=$("ntS");if(s)s.textContent=!("Notification" in window)?"Not supported in this browser.":Notification.permission==="granted"?"Desktop notifications are on.":Notification.permission==="denied"?"Blocked in the browser settings.":""}
ACT.notifAsk=()=>{if(!("Notification" in window))return ntState();Notification.requestPermission().then(ntState)};
function loadOrders(){return api("x/orders").then(o=>{ORD=o;const b=$("apb");b.textContent=o.count?"Approvals ("+o.count+")":"Approvals";b.classList.toggle("need",!!o.count);$("ordP").style.display=o.count?"":"none";$("ordN").textContent=o.count+" work order"+(o.count===1?"":"s");$("ordL").innerHTML=o.waiting.map(oCard).join("");
  if($("dr").classList.contains("on")&&$("drT").textContent==="Approvals"){const sel={};document.querySelectorAll("#drc select[data-k]").forEach(s=>sel[s.closest(".oc").dataset.o+":"+s.dataset.k]=s.value);$("drc").innerHTML=apHtml();ntState();document.querySelectorAll("#drc select[data-k]").forEach(s=>{const v=sel[s.closest(".oc").dataset.o+":"+s.dataset.k];if(v)s.value=v})}
  apNotice();if(TEAMS)loadTeams();return o}).catch(()=>{})}
function apNotice(){const n=$("apn"),w=ORD.waiting.filter(o=>String(o.oid)[0]==="o"),top=w[0];if(!top||top.id<=apnSeen){n.classList.remove("on");return}const simple=!top.steps.some(s=>s.choices);
 n.innerHTML="<span><b>"+e(bossName())+", "+(w.length>1?w.length+" work orders are":"a work order is")+" waiting for your approval.</b> "+e(top.origin)+" sent it to the "+e(top.team_name)+": "+e(top.title)+"</span>"+(simple&&ORD.admin?'<button class="go sm" data-act="ordYes" data-o="'+e(top.oid)+'">Approve</button><button class="sm" data-act="ordNo" data-o="'+e(top.oid)+'">Reject</button>':"")+'<button class="sm" data-act="approvals">'+(w.length>1||!simple?"Open Approvals":"Details")+'</button><button class="sm" data-act="apnHide" aria-label="Hide this notice">Later</button>';n.classList.add("on")}
ACT.apnHide=()=>{apnSeen=Math.max(0,...ORD.waiting.map(o=>o.id));$("apn").classList.remove("on")};
function ordDecide(id,ok,pick){return api("x/order","POST",{id,ok,pick}).then(r=>{if(pend&&pend.id===id)setPend(null);toast(ok?"ok":"medium",ok?"Approved":"Rejected",r.say||"");bubble(r.say,15000);speak(r.say,true);magic();loadOrders();sync();if(page==="web"&&typeof loadWeb==="function")loadWeb()}).catch(er=>{toast("bad","That did not work",er.message)})}
ACT.ordYes=(d,t)=>{const c=t.closest(".oc"),pick={};if(c)c.querySelectorAll("select[data-k]").forEach(s=>pick[s.dataset.k]=s.value);ordDecide(d.o,true,pick)};ACT.ordNo=d=>ordDecide(d.o,false);
function loadTeams(){return api("x/teams").then(T=>{TEAMS=T;$("teamG").innerHTML='<div class="tflow"><div class="tcol"><h3>Command team: finds and orders</h3>'+T.command.map((m,i)=>'<div class="tmem"><b>'+e(m.name)+(i?"":" (boss)")+"</b><small>"+e(m.role)+"</small></div>").join("")+'<div class="tmem"><b>'+T.finders+' finder agents</b><small>Server, network, Wi-Fi, security and more (listed below)</small></div></div><div class="tarr">work order</div><div class="tcol you"><h3>'+e(T.you)+': approves</h3><button class="'+(ORD.count?"go":"")+'" data-act="approvals">'+(ORD.count?ORD.count+" waiting for you":"Nothing waiting")+'</button></div><div class="tarr">approved</div><div class="tcol"><h3>Fix teams: do the work</h3><div class="tfix">'+T.fix.map(f=>'<div class="tf" data-w="'+(f.waiting?1:0)+'"><b>'+e(f.name)+"</b><small>"+e(f.dept)+"</small>"+e(f.does)+'<small>'+f.waiting+" waiting for you, "+f.done+" finished"+(f.last?". Last: "+e(f.last.title.slice(0,50))+" ("+e(f.last.status)+")":"")+"</small></div>").join("")+"</div></div></div>"}).catch(()=>{})}
const _lcc5=loadCC;loadCC=function(){_lcc5();loadTeams();talkState()};
/* heal dialog: the items that need a decision can go to the teams */
const _drw5=drawer;drawer=function(t,h){if(t==="Heal the system"&&h.includes("Needs your decision"))h=h.replace('<button data-act="drClose">Not now</button>','<button class="ai" data-act="healTeams">Send the decisions to the teams for my approval</button><button data-act="drClose">Not now</button>');_drw5(t,h)};
ACT.healTeams=()=>api("x/fix","POST",{text:"heal"}).then(r=>{handle(r);loadOrders().then(()=>ACT.approvals())}).catch(er=>toast("bad","That did not work",er.message));
/* live events */
(function(){function open(){LIVE.on("order",ev=>{const d=JSON.parse(ev.data);loadOrders();if(d.new){chime();toast("medium","Approval needed",d.title+" ("+d.team+")");if(d.origin==="Dispatcher"){const t=d.boss+", the Dispatcher sent a work order to the "+d.team+". It is waiting for your approval.";if(CONV||micOn){bubble(t+" "+d.title,15000);speak(t)}}
   try{if("Notification" in window&&Notification.permission==="granted"&&document.hidden)new Notification("AVT: approval needed",{body:d.title+" ("+d.team+")"})}catch(x){}}
  else if(d.done&&d.say&&!$("dr").classList.contains("on"))sync()});
  LIVE.on("layout",ev=>{const d=JSON.parse(ev.data);if(!LAYE&&(d.profile===PROF||d.profile==="all"))loadLayout()})}open()})();
LIVE.onResync(()=>loadOrders());setInterval(()=>{if(!document.hidden&&LIVE.state!=="open")loadOrders()},20000);   /* orders arrive as "order" events; poll only while the stream is down */

/* ---------- voices and models straight from the voice service ---------- */
(function(){const old=document.querySelector('#v_api [data-act="voicesLoad"]');if(old)old.closest(".row").outerHTML='<div class="row"><input id="v_q" placeholder="Search voices: name, accent, language" style="flex:1;min-width:10rem" aria-label="Search voices"><button class="sm go" data-act="voicesLoad">Load my voices</button><button class="sm" data-act="voicesLib" id="v_libb">Search the ElevenLabs Voice Library</button><button class="sm" data-act="modelsLoad">Load models</button></div><div id="v_now" class="mu"></div><div id="v_mods" class="chips"></div><div id="v_cat" class="vcat"></div>';
 $("v_q").onkeydown=ev=>{if(ev.key==="Enter")(VCAT&&VCAT.library?ACT.voicesLib:ACT.voicesLoad)()};$("v_kind").addEventListener("change",()=>{$("v_cat").innerHTML="";$("v_mods").innerHTML="";vNow()})})();
function vNow(){const v=A.settings.voice,k=$("v_kind").value;$("v_libb").style.display=k==="elevenlabs"?"":"none";$("v_now").textContent=v.mode==="api"?"Speaking with voice: "+(v.voice||"service default")+", model: "+(v.model||"service default")+". Pick a voice below to change it; it is saved and used at once.":""}
function vCat(r){VCAT=r;$("v_cat").innerHTML=r.items.length?r.items.map(v=>'<div class="vc" data-cur="'+(v.id===r.current&&!r.library?1:0)+'"><b>'+e(v.name)+"</b><small>"+e(v.tags||v.id)+'</small><div class="row"><button class="sm" data-act="vPrev" data-id="'+e(v.id)+'" data-url="'+e(v.preview||"")+'">Preview</button>'+(r.library?'<button class="sm go" data-act="vAdd" data-id="'+e(v.id)+'" data-owner="'+e(v.owner)+'" data-name="'+e(v.name)+'">Add and use</button>':'<button class="sm go" data-act="vUse" data-id="'+e(v.id)+'">'+(v.id===r.current?"In use":"Use this voice")+"</button>")+"</div></div>").join(""):'<p class="mu">No voices found.</p>';const s=$("v_stat");s.className="mu";s.textContent=r.note||""}
let voiceRevision=0,modelRequest=0,voiceRequest=0;
function clearCatalog(){voiceRevision++;VCAT=null;$("v_cat").replaceChildren();$("v_mods").replaceChildren();$("v_now").textContent="Load models for this connection."}
$("v_kind").addEventListener("change",()=>{clearCatalog();for(const id of ["v_url","v_key","v_voice","v_model"])$(id).value=""});
for(const id of ["v_url","v_key","v_model"])$(id).addEventListener("input",clearCatalog);
async function vSaveFirst(overrides={}){
 const v=A.settings.voice,kind=$("v_kind").value,url=$("v_url").value.trim(),key=$("v_key").value.trim();
 const voice={kind,url,name:$("v_name").value,rate:+$("v_rate").value,pitch:+$("v_pitch").value,mode:$("v_mode").value,voice:$("v_voice").value.trim(),model:$("v_model").value.trim(),...(key?{key}:{}),...overrides};
 if(kind==="openai"&&voice.model.startsWith("tts-1")&&["ballad","cedar","marin","verse"].includes(voice.voice)){
  if(!confirm("This model cannot use "+voice.voice+". Switch the voice to alloy?"))return false;
  voice.voice="alloy";
 }
 const rev=voiceRevision;
 if(key||Object.keys(voice).some(k=>voice[k]!==v[k])){
  const r=await saveAvt({voice});if(!r||rev!==voiceRevision)return false;
  $("v_key").value="";for(const k of ["mode","model","voice"])$("v_"+k).value=voice[k];
 }
 vNow();return rev===voiceRevision;
}
async function catalog(library){
 const req=++voiceRequest,rev=voiceRevision;
 if(!await vSaveFirst())return;
 const r=await call("x/voicecat","POST",{q:$("v_q").value,library});
 if(r&&rev===voiceRevision&&req===voiceRequest){vCat(r);vNow()}
}
ACT.saveVoice=async()=>{if(await vSaveFirst())toast("ok","Voice saved",A.settings.voice.mode)};
ACT.testVoice=async()=>{
 if(!await vSaveFirst())return;
 if(A.settings.voice.mode==="off")return toast("medium","Voice is off","Choose a voice source first.");
 if(A.settings.voice.mode==="api")return ACT.vPrev({id:A.settings.voice.voice,manual:true});
 hush();speak("Welcome to AVT. Your security briefing is ready.",true);
};
ACT.voicesLoad=()=>catalog(false);
ACT.voicesLib=()=>catalog(true);
ACT.modelsLoad=async()=>{
 const req=++modelRequest,rev=voiceRevision;
 if(!await vSaveFirst())return;
 const r=await call("x/voicemodels");
 if(!r||rev!==voiceRevision||req!==modelRequest)return;
 $("v_mods").innerHTML=r.items.map(m=>'<button data-act="vModel" data-id="'+e(m.id)+'" data-cur="'+(m.id===r.current?1:0)+'" title="'+e(m.tags||"")+'">'+e(m.name)+"</button>").join("")+
 '<small class="mu">'+(!r.items.length?"Enter the model ID supplied by your service.":r.source==="documented"?"Documented models. Access is unconfirmed.":"Provider catalog. Choose a model, then preview a voice.")+"</small>";
};
ACT.vPrev=async d=>{
 const s=$("v_stat"),library=!d.manual&&VCAT?.library,rev=voiceRevision;
 try{
  if(!await vSaveFirst({mode:"api"})||rev!==voiceRevision)return;
  if(library&&!d.url)throw new Error("This library entry has no sample.");
  const model=$("v_model").value;
  s.className="mu";s.textContent="Loading audio...";
  const played=await MayaSpeech.preview({voice:d.id,model,text:"Welcome to AVT. Your security briefing is ready."},library?d.url:null);
  if(rev!==voiceRevision)return;
  s.className=played?"ok":"mu";s.textContent=played?(library?"Playing the provider library demo.":"Playing "+d.id+" with "+(model||"the service default model")+"."):"Preview stopped.";
 }catch(er){s.className="bd";s.textContent="Preview failed. "+er.message}
};
ACT.vUse=async d=>{
 if(!await vSaveFirst({voice:d.id,mode:"api"}))return;
 if(VCAT&&!VCAT.library){VCAT.current=A.settings.voice.voice;vCat(VCAT)}
 vNow();toast("ok","Voice saved",A.settings.voice.voice);
};
ACT.vAdd=async d=>{const rev=voiceRevision;const r=await call("x/voiceadd","POST",{owner:d.owner,id:d.id,name:d.name},"Voice added to your ElevenLabs account");if(r&&rev===voiceRevision)await ACT.vUse({id:r.id})};
ACT.vModel=async d=>{
 if(!await vSaveFirst({model:d.id,mode:"api"}))return;
 voiceRevision++;$("v_q").value="";
 document.querySelectorAll("#v_mods button").forEach(b=>b.dataset.cur=b.dataset.id===d.id?1:0);
 $("v_cat").replaceChildren();VCAT=null;await ACT.voicesLoad();
};
const _fs5=fillSet;fillSet=function(){_fs5();vNow()};

/* ---------- department views and layouts that sync to every screen of that department ---------- */
const realKids=p=>[...p.children].filter(x=>!x.classList.contains("laytb"));
const byPath=(root,pp)=>{let el=root;if(pp==="")return el;for(const i of pp.split(".")){el=realKids(el)[+i];if(!el)return null}return el};
const pathOf=(el,root)=>{const p=[];while(el&&el!==root){p.unshift(realKids(el.parentNode).indexOf(el));el=el.parentNode}return p.join(".")};
function layApply(){document.querySelectorAll("section.v").forEach(sec=>{const pg=sec.id.slice(2),L=(LAY.pages||{})[pg]||{};sec.querySelectorAll("[data-lo]").forEach(x=>{x.style.order="";delete x.dataset.lo});sec.querySelectorAll(".layhid").forEach(x=>x.classList.remove("layhid"));sec.querySelectorAll(".layflex").forEach(x=>x.classList.remove("layflex"));sec.classList.remove("layflex");
  Object.entries(L.ord||{}).forEach(([pp,arr])=>{const par=byPath(sec,pp);if(!par)return;const K=realKids(par);if(K.length!==arr.length)return;arr.forEach((idx,pos)=>{const k=K[idx];if(k){k.style.order=pos;k.dataset.lo=1}});const disp=getComputedStyle(par).display;if(par===sec||disp==="block")par.classList.add("layflex")});
  (L.hidden||[]).forEach(pp=>{const x=byPath(sec,pp);if(x&&x!==sec)x.classList.add("layhid")})});
 document.querySelectorAll("#nav button").forEach(b=>b.style.display=(LAY.nav||[]).includes(b.dataset.v)&&!LAYE?"none":"")}
function loadLayout(boot){return api("x/layout/"+encodeURIComponent(PROF)).then(r=>{if(!r.ts&&PROF!=="all")return api("x/layout/all").then(a=>a.data);return r.data}).then(d=>{LAY=d||{};layApply();if(boot===true&&LAY.start&&$("v-"+LAY.start)&&!(LAY.nav||[]).includes(LAY.start))show(LAY.start)}).catch(()=>{})}
function layTools(){document.querySelectorAll(".laytb").forEach(x=>x.remove());if(!LAYE)return;const sec=$("v-"+page);if(!sec)return;sec.querySelectorAll(".p").forEach(p=>{if(p.style.display==="none"&&!p.classList.contains("layhid"))return;const tb=document.createElement("div");tb.className="laytb";tb.innerHTML='<button class="sm" data-act="layMv" data-d="-1">Move up</button><button class="sm" data-act="layMv" data-d="1">Move down</button><button class="sm" data-act="layHide">'+(p.classList.contains("layhid")?"Show":"Hide")+"</button>";p.appendChild(tb)})}
function layBar(){const nm=PROF==="all"?"all zones":PROF,pages=[...document.querySelectorAll("#nav button")].map(b=>[b.dataset.v,b.textContent.trim()]);$("laybar").innerHTML="<span>Editing the layout for <b>"+e(nm)+"</b>. Use the buttons on each panel.</span><details><summary>Menu and start page</summary><div><label for=\"lay_st\">Start page</label><select id=\"lay_st\">"+pages.map(p=>'<option value="'+p[0]+'"'+((LAY.start||"cc")===p[0]?" selected":"")+">"+e(p[1])+"</option>").join("")+"</select><p class=\"mu\">Pages shown in the menu:</p>"+pages.map(p=>'<label><input type="checkbox" data-nv="'+p[0]+'"'+((LAY.nav||[]).includes(p[0])?"":" checked")+(p[0]==="set"?" disabled":"")+">"+e(p[1])+"</label>").join("")+'</div></details><button class="go sm" data-act="laySave">Save for '+e(nm)+'</button><button class="sm" data-act="layReset">Back to the default layout</button><button class="sm" data-act="layCancel">Cancel</button>'}
ACT.layEdit=()=>{if(LAYE)return ACT.layCancel();LAYE=true;document.body.classList.add("layedit");$("apn").classList.remove("on");layApply();layBar();layTools()};
function layEnd(){LAYE=false;document.body.classList.remove("layedit");layTools();layApply()}
ACT.layCancel=()=>{layEnd();loadLayout()};
ACT.layMv=(d,t)=>{const p=t.closest(".p"),sec=$("v-"+page),par=p.parentNode,K=realKids(par),pg=LAY.pages=LAY.pages||{},L=pg[page]=pg[page]||{},pp=pathOf(par,sec);L.ord=L.ord||{};let arr=(L.ord[pp]&&L.ord[pp].length===K.length)?L.ord[pp].slice():K.map((_,i)=>i);const vis=i=>{const k=K[arr[i]];return k&&(k.offsetParent!==null||k.classList.contains("layhid"))};let i=arr.indexOf(K.indexOf(p)),j=i+ +d.d;while(j>=0&&j<arr.length&&!vis(j))j+=+d.d;if(j<0||j>=arr.length)return toast("medium","It is already at the "+(+d.d<0?"top":"bottom"),"");const x=arr.splice(i,1)[0];arr.splice(j,0,x);L.ord[pp]=arr;layApply();layTools();p.scrollIntoView({block:"nearest",behavior:"smooth"})};
ACT.layHide=(d,t)=>{const p=t.closest(".p"),sec=$("v-"+page),pg=LAY.pages=LAY.pages||{},L=pg[page]=pg[page]||{},pp=pathOf(p,sec);L.hidden=L.hidden||[];const i=L.hidden.indexOf(pp);if(i>=0)L.hidden.splice(i,1);else L.hidden.push(pp);layApply();layTools()};
ACT.laySave=()=>{LAY.start=$("lay_st").value;LAY.nav=[...document.querySelectorAll("#laybar [data-nv]")].filter(c=>!c.checked).map(c=>c.dataset.nv);if(LAY.nav.includes(LAY.start))LAY.nav=LAY.nav.filter(x=>x!==LAY.start);api("x/layout","POST",{profile:PROF,data:LAY}).then(r=>{LAY=r.data;layEnd();toast("ok","Layout saved for "+(PROF==="all"?"all zones":PROF),"Every screen that uses this view gets it within a moment.")}).catch(er=>toast("bad","That did not work",er.message))};
ACT.layReset=()=>{api("x/layout","POST",{profile:PROF,data:{}}).then(()=>{layEnd();return loadLayout()}).then(()=>toast("ok","Default layout restored","")).catch(er=>toast("bad","That did not work",er.message))};
const _show5=show;show=function(v){_show5(v);if(LAYE)layTools()};
function loadProfiles(){return api("x/profiles").then(r=>{const s=$("profS"),L=r.items.slice();if(PROF!=="all"&&!L.includes(PROF))L.push(PROF);s.innerHTML='<option value="all">All zones</option>'+L.map(d=>'<option value="'+e(d)+'"'+(d===PROF?" selected":"")+">"+e(d)+" zone</option>").join("")}).catch(()=>{})}
$("profS").onchange=ev=>{PROF=ev.target.value;LS("avt_prof",PROF);if(LAYE)layEnd();loadLayout();badges();sync();toast("ok",PROF==="all"?"Showing all zones":"Showing the "+PROF+" department","This screen remembers the choice.")};
const _rn5=render;render=function(){if(PROF!=="all"){const ids=new Set();S.assets=S.assets.filter(a=>a.dept===PROF&&ids.add(a.id));S.incidents=S.incidents.filter(i=>ids.has(i.asset_id));if(WF&&WF.users){const U=WF.users.filter(u=>u.dept===PROF);WF=Object.assign({},WF,{users:U,online:U.filter(u=>u.online).length,today:U.reduce((n,u)=>n+(u.today||0),0),total:U.reduce((n,u)=>n+(u.total||0),0)})}
  const op=S.incidents.filter(i=>i.status!=="resolved");S.stats=Object.assign({},S.stats,{assets:S.assets.length,online:S.assets.filter(a=>a.status==="online").length,open:op.length,critical:op.filter(i=>i.sev==="critical").length,isolated:S.assets.filter(a=>a.status==="quarantined").length})}
 _rn5()};
const _bd5=badges;badges=function(){_bd5();if(PROF!=="all")$("badges").insertAdjacentHTML("afterbegin",'<button class="sm" data-act="profAll" title="Click to show all zones">Department view: '+e(PROF)+"</button>")};
ACT.profAll=()=>{$("profS").value="all";$("profS").onchange({target:$("profS")})};

/* the parked avatar gets its own space under the menu, so it never sits on a menu button */
function fitAside(){const a=document.querySelector("aside");a.classList.remove("tight","tighter");a.style.paddingBottom=B.settings&&B.settings.mascot&&innerWidth>980?((A.settings.avatar.size||84)+28)+"px":"";if(innerWidth<=980)return;if(a.scrollHeight>a.clientHeight+2)a.classList.add("tight");if(a.scrollHeight>a.clientHeight+2)a.classList.add("tighter")}
const _look5=look;look=function(){_look5();fitAside()};addEventListener("resize",fitAside);
/* ---------- start ---------- */
const boot5=setInterval(()=>{if(!B.version||!A.settings.voice)return;clearInterval(boot5);look();talkState();loadOrders();loadTeams();loadProfiles();loadLayout(true);badges();setInterval(()=>{if(!document.hidden)loadProfiles()},300000)},160);
