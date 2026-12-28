/* ---------- AVT 1.3: voice control, real data, weather, clock ---------- */
const ICON={live:'<circle cx="12" cy="12" r="3"/><path d="M5.5 5.5a9 9 0 0 0 0 13M18.5 5.5a9 9 0 0 1 0 13"/>',inc:'<path d="M12 3 2 20h20Z"/><path d="M12 10v5M12 17.4v.2"/>',dev:'<rect x="3" y="5" width="18" height="11" rx="1.5"/><path d="M8 20h8M12 16v4"/>',wifi:'<path d="M2 9a15 15 0 0 1 20 0M5 13a10 10 0 0 1 14 0M8.5 16.5a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r=".8"/>',track:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 18.5 5.5"/>',web:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',log:'<path d="M5 6h14M5 10h14M5 14h9M5 18h12"/>',for:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6M8 10h4M10 8v4"/>',ask:'<circle cx="12" cy="12" r="4"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/>',cmd:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/>',health:'<path d="M12 21C5 16 3 12 3 8.5A4.5 4.5 0 0 1 12 6a4.5 4.5 0 0 1 9 2.5C21 12 19 16 12 21Z"/><path d="M7 12h3l1.5-3 2 5 1.5-2h2"/>',con:'<path d="M4 8h13l-3-3M20 16H7l3 3"/>',sec:'<path d="M12 2 4 5v6c0 5 3.5 9 8 11 4.5-2 8-6 8-11V5Z"/><path d="m9 12 2 2 4-4"/>',set:'<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>'};
document.querySelectorAll("#nav button").forEach(b=>{const i=b.querySelector("i");if(ICON[b.dataset.v])i.innerHTML='<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+ICON[b.dataset.v]+"</svg>"});
const ORB='<svg viewBox="0 0 100 100"><defs><radialGradient id="og"><stop offset="0" style="stop-color:#fff;stop-opacity:.95"/><stop offset=".4" style="stop-color:var(--calm)"/><stop offset="1" style="stop-color:var(--ai);stop-opacity:.05"/></radialGradient></defs><circle class="o3" cx="50" cy="50" r="46" fill="none" stroke="var(--calm)" stroke-width="1.2" stroke-dasharray="4 9"/><circle class="o2" cx="50" cy="50" r="38" fill="none" stroke="var(--ai)" stroke-width="2.2" stroke-dasharray="60 22"/><circle class="o1" cx="50" cy="50" r="26" fill="url(#og)"/></svg>';
const LS=(k,v)=>{try{if(v===undefined)return localStorage.getItem(k);localStorage.setItem(k,v)}catch(x){return null}};
document.body.appendChild($("avb"));const _show=show;show=function(v){const ch=v!==page;_show(v);if(ch)scrollTo(0,0)};
let CAMP={exam:{}},WX={on:false},pend=null,convT=0,quietUntil=0,TRAIN=null;
const _look=look;look=function(){_look();if(!A.settings.avatar.image&&LS("avt_look")==="orb")$("avi").innerHTML=ORB;badges();wxShow()};
function badges(){const L=[];if(B.settings.demo)L.push('<button class="sm" data-act="nav" data-v="set" title="Sample devices and simulated traffic are loaded. Turn off in Settings, Demo data.">Demo data on</button>');if(CAMP.exam&&CAMP.exam.active)L.push('<button class="sm" data-act="nav" data-v="set">Focus mode: '+Math.max(1,Math.round((CAMP.exam.until-Date.now()/1000)/60))+" min left</button>");$("badges").innerHTML=L.join("")}
function wxShow(){const w=WX,u=A.settings.display.unit==="F"?"F":"C";$("wx").textContent=w&&w.on?(w.error?"Weather: "+w.error:(u==="F"?w.f:w.c)+"°"+u+", "+w.text+", "+w.label):""}
function loadWx(){api("x/weather").then(w=>{WX=w;wxShow()}).catch(()=>{})}
function loadCamp(){return api("x/campus").then(c=>{CAMP=c;badges();return c}).catch(()=>{})}
setInterval(loadWx,600000);setInterval(()=>{if(!document.hidden)loadCamp()},60000);LIVE.onResync(()=>loadCamp());
/* voice engine */
const YES=/^(yes|yeah|yep|yup|confirm|confirmed|do it|go ahead|approve|approved|ok|okay|sure|haan)\b/,NO=/^(no|nope|cancel|stop|don't|do not|reject|never mind|nahi|nahin)\b/;
const wakeNames=()=>[(B.settings.mascot_name||"").toLowerCase()].concat(A.settings.me.aliases||[]).filter(Boolean);
const speaking=()=>!!(window.speechSynthesis&&speechSynthesis.speaking)||!!(window._aud&&!window._aud.paused&&!window._aud.ended);
setInterval(()=>{if(speaking())quietUntil=Date.now()+900},200);
function hush(){if(window.speechSynthesis)speechSynthesis.cancel();if(window._aud)window._aud.pause()}
function vstate(s,txt){$("av").dataset.v=s;const b=$("vbar");b.dataset.v=pend?"confirm":s;$("vtxt").textContent=pend?pend.label:(txt||"");b.classList.toggle("on",!!pend||s==="thinking"||s==="error")}
function setPend(p){pend=p;$("vyn").style.display=p?"":"none";vstate(micOn?"listening":"idle",micOn?"Listening":"")}
const DO={lock:()=>ACT.lockNow(),soundoff:()=>{hush();if(A.settings.voice.mode!=="off")ACT.voice()},micoff:()=>{if(micOn)mic()},theme:t=>saveAvt({display:{theme:t}}),dept:d=>ACT.dept({d}),user:u=>ACT.userInfo({u}),situation:()=>ACT.situation(),openInc:id=>{sel=+id;show("inc")}};
function handle(r){if(!r)return r;if(r.kind==="nav")show(r.page);if(r.do&&DO[r.do])DO[r.do](r.arg);if(r.kind==="confirm")setPend(r);if(r.say){bubble(r.say,r.kind==="confirm"?0:15000);speak(r.say,true)}return r}
function voiceCmd(t){t=(t||"").trim();if(!t)return Promise.resolve(null);lastTalk=convT=Date.now();vstate("thinking","Thinking...");return api("x/voice","POST",{text:t}).then(handle).catch(er=>{bubble("I could not do that: "+er.message);return null}).then(r=>{convT=Date.now();vstate(micOn?"listening":"idle",micOn?"Listening":"");sync();return r})}
function decide(ok){if(!pend)return;const id=pend.id;setPend(null);return api("x/voiceok","POST",{id,ok}).then(r=>{handle(r);if(page==="ask")msg("ai",B.settings.mascot_name,r.say);sync();if(page==="web")loadWeb()}).catch(er=>{bubble(er.message);speak(er.message,true)})}
ACT.vYes=()=>decide(true);ACT.vNo=()=>decide(false);
askAv=function(t){return voiceCmd(t)};
heard=function(t){const l=t.toLowerCase().trim();if(!l)return;if(pend){if(YES.test(l))return decide(true);if(NO.test(l))return decide(false)}
 if(!wakeNames().some(n=>l.includes(n))&&Date.now()-convT>20000)return;magic();if(page==="ask")msg("you","You (voice)",t);return voiceCmd(t)};
window.avtHeard=t=>heard(t);
const micLabels=()=>["micb","micb2","micb3"].forEach(i=>$(i).textContent=micOn?"Mic on":"Mic");
mic=function(auto){const R=window.SpeechRecognition||window.webkitSpeechRecognition;
 if(!R){if(auto!==true)toast("medium","No speech recognition in this browser","Use Chrome or Edge for voice commands. Typing to the assistant works everywhere.");return}
 if(!window.isSecureContext){if(auto!==true)toast("bad","The microphone needs a secure page","Open AVT as http://localhost:8080 on this computer, or serve it over HTTPS.");return}
 micOn=!micOn;micLabels();if(!micOn){try{rec.stop()}catch(x){}vstate("idle","");return}
 rec=new R();rec.continuous=true;rec.interimResults=true;rec.lang=LS("avt_lang")||"en-US";
 rec.onresult=ev=>{let fin="",inter="";for(let i=ev.resultIndex;i<ev.results.length;i++){const r=ev.results[i];if(r.isFinal)fin+=r[0].transcript;else inter+=r[0].transcript}
  if(Date.now()<quietUntil){if(/\b(stop|quiet|enough)\b/i.test(fin+inter))hush();return}
  if(inter)vstate("listening",inter);if(fin){if(TRAIN)return TRAIN(fin);heard(fin)}};
 rec.onend=()=>{if(micOn)setTimeout(()=>{if(micOn)try{rec.start()}catch(x){}},350)};
 rec.onerror=ev=>{if(ev.error==="no-speech"||ev.error==="aborted")return;micOn=false;micLabels();vstate("idle","");if(auto===true)return;if(ev.error==="not-allowed"||ev.error==="service-not-allowed")toast("bad","Microphone blocked","Allow the microphone for this page in your browser, then press Mic.");else toast("bad","Speech recognition stopped","The browser reported: "+ev.error+". It needs a working microphone and, in Chrome and Edge, an internet connection.")};
 try{rec.start();vstate("listening",'Listening. Say "'+B.settings.mascot_name+'" and your request.')}catch(x){}};
ACT.mic=()=>mic();
/* wake-name training */
ACT.trainWake=()=>{const name=B.settings.mascot_name,got=[];if(!micOn)mic();toast("aii","Voice training",'Say "'+name+'" three times, with a short pause between.');$("vbar").classList.add("on");$("vtxt").textContent='Training 0 of 3: say "'+name+'"';
 TRAIN=t=>{t=String(t).toLowerCase().replace(/[^a-z0-9 ]/g,"").trim();if(!t)return;got.push(t.split(" ").slice(0,3).join(" "));$("vtxt").textContent="Training "+got.length+" of 3";if(got.length<3)return;TRAIN=null;
  const al=[...new Set((A.settings.me.aliases||[]).concat(got))].filter(a=>a!==name.toLowerCase()).slice(-12);saveAvt({me:{aliases:al,wake:true}},"Voice training saved").then(()=>{fillSet();vstate(micOn?"listening":"idle",micOn?"Listening":"");speak("Thank you. I will answer when you say my name.",true)})};
 setTimeout(()=>{if(TRAIN&&got.length<3){TRAIN=null;toast("medium","Training stopped","I did not hear three samples. Check the microphone and try again.")}},30000)};
window.avtTrain=t=>TRAIN&&TRAIN(t);
ACT.clearWake=()=>saveAvt({me:{aliases:[]}},"Learned pronunciations forgotten").then(()=>fillSet());
/* assistant page: typed commands go through the same engine */
const _ask=ask;ask=function(t){t=t||$("q").value;if(!t)return;if($("ctx").value)return _ask(t);$("q").value="";msg("you","You",t);const w=msg("ai",B.settings.mascot_name,"...");
 voiceCmd(t).then(r=>{w.lastChild.textContent=r?(r.say||(r.kind==="nav"?"Opened.":"Done.")):"I could not do that.";if(r&&r.kind==="confirm"){const y=document.createElement("div");y.className="row";y.innerHTML='<button class="go" data-act="vYes">Yes, do it</button><button data-act="vNo">No, cancel</button>';w.appendChild(y)}$("chat").scrollTop=1e9})};
/* settings: clock, weather, voice, campus rules, keys */
const _fill2=fillSet;fillSet=function(){_fill2();const a=A.settings;$("c_clock").value=a.display.clock;$("c_unit").value=a.display.unit;$("c_city").value=a.weather.city||"";$("c_wx").textContent=a.weather.on?"Showing weather for "+a.weather.label:"Weather is hidden.";
 $("vc_lang").value=LS("avt_lang")||"en-US";$("vc_look").value=LS("avt_look")||"wizard";$("vc_al").textContent=(a.me.aliases||[]).length?"Learned ways you say the name: "+a.me.aliases.join(", "):"No learned pronunciations yet.";
 $("ai_hint").textContent=a.ai.hint?"A key is saved (ends with "+a.ai.hint+").":"No key saved.";$("v_hint").textContent=a.voice.hint?"A voice key is saved (ends with "+a.voice.hint+").":(a.ai.hint&&a.voice.kind==="openai"?"No voice key saved: the AI connection key will be used.":"No voice key saved.");
 loadCamp().then(c=>{if(!c)return;$("cr_quota").value=c.quota_mb;$("cr_qon").checked=c.quiet_on;$("cr_qf").value=c.quiet_from;$("cr_qt").value=c.quiet_to;$("ex_dept").innerHTML='<option value="">All Wi-Fi users</option>'+c.depts.map(d=>"<option>"+e(d)+"</option>").join("");$("ex_dept").value=c.exam.dept||"";$("ex_allow").value=(c.exam.allow||[]).join(", ");$("ex_st").textContent=c.exam.active?"Focus mode is ON for "+(c.exam.dept||"all Wi-Fi users")+" until "+hms(c.exam.until)+".":"Focus mode is off."})};
["c_clock","c_unit"].forEach(i=>$(i).addEventListener("change",()=>saveAvt({display:{clock:$("c_clock").value,unit:$("c_unit").value}},"Saved").then(()=>{tick();render();wxShow()})));
ACT.wxSave=()=>call("x/city","POST",{city:$("c_city").value}).then(r=>{if(!r)return;toast("ok",r.label?"Weather on for "+r.label:"Weather hidden","");api("x/avt").then(a=>{A.settings=a.settings;fillSet();loadWx()})});
ACT.wxOff=()=>{$("c_city").value="";ACT.wxSave()};
$("vc_lang").addEventListener("change",()=>{LS("avt_lang",$("vc_lang").value);toast("ok","Listening language saved","");if(micOn){mic();mic()}});
$("vc_look").addEventListener("change",()=>{LS("avt_look",$("vc_look").value);look();toast("ok","Assistant look changed","")});
ACT.campSave=()=>saveAvt({campus:{quota_mb:+$("cr_quota").value||0,quiet_on:$("cr_qon").checked,quiet_from:+$("cr_qf").value||0,quiet_to:+$("cr_qt").value||0}},"Network policies saved");
ACT.examStart=()=>call("x/exam","POST",{dept:$("ex_dept").value,minutes:+$("ex_min").value||60,allow:$("ex_allow").value.split(",").map(s=>s.trim()).filter(Boolean)},"Focus mode started").then(r=>{if(r){CAMP=r;badges();fillSet()}});
ACT.examStop=()=>call("x/exam","POST",{stop:true},"Focus mode stopped").then(r=>{if(r){CAMP=r;badges();fillSet()}});
const keyRm=w=>call("x/keyrm","POST",{which:w},"Saved key removed").then(r=>{if(r){A.settings=r.settings;fillSet();sync()}});
ACT.aiKeyRm=()=>keyRm("ai");ACT.voiceKeyRm=()=>keyRm("voice");
ACT.voicesLoad=()=>call("x/voices").then(r=>{if(!r)return;$("v_list").innerHTML=r.items.map(v=>'<option value="'+e(v.id)+'">'+e(v.name)+"</option>").join("");toast("ok",r.items.length+" voice(s) loaded","Click the voice field and pick one"+(r.key_from?". Using the "+r.key_from+".":""));$("v_voice").focus()});
const _sv=ACT.saveVoice;ACT.saveVoice=()=>{_sv();setTimeout(()=>api("x/avt").then(a=>{A.settings=a.settings;if(page==="set")fillSet()}).catch(()=>{}),700)};
/* start-up */
const bootT2=setInterval(()=>{if(!B.version)return;clearInterval(bootT2);look();loadWx();loadCamp();if(A.settings.me.wake&&!micOn&&LS("avt_micoff")!=="1")mic(true)},150);
