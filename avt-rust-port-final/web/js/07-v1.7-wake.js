/* ---------- v1.7: no self-listening, wake test, lighter chat, time machine map ---------- */
let REC_HOLD=false,lastSaid="",saidEnd=0,lastBusy=0,WLAB=null;
const normW=t=>String(t).toLowerCase().replace(/[^\p{L}\p{N} ]/gu," ").replace(/\s+/g," ").trim();
/* Browser recognition stays available for interruptions. Realtime owns its own microphone. */
function recPause(){if(REC_HOLD)return;REC_HOLD=true;try{if(rec)rec.abort()}catch(x){}if(micOn)vstate("speaking","Speaking. The microphone is paused so I do not hear myself.")}
function recResume(){if(!REC_HOLD)return;REC_HOLD=false;saidEnd=Date.now();if(!micOn)return;try{rec.start();vstate("listening",CONV?"Listening. Just talk.":'Listening. Say "'+jname()+'" to wake me.')}catch(x){startRec(true)}}
setInterval(()=>{$("avb").classList.toggle("say",speaking())},150);
window.avtHold=()=>REC_HOLD;
const _bs7=bspeak;bspeak=function(t){if(window._aud&&!window._aud.paused)window._aud.pause();return _bs7(t)};
const _sp7=speak;speak=function(t,force){if(t&&A.settings.voice.mode!=="off"&&(force||Date.now()-lastSpoke>=9000))lastSaid=normW(t);return _sp7(t,force)};
function isEcho(t){
 const line=normW(t);
 if(!lastSaid||!line||(!speaking()&&Date.now()-saidEnd>1600))return false;
 if((" "+lastSaid+" ").includes(" "+line+" "))return true;
 const words=line.split(" ").filter(w=>w.length>2);
 return words.length>=3 && words.filter(w=>(" "+lastSaid+" ").includes(" "+w+" ")).length/words.length>=.7;
}
const _hd7=heard;heard=function(t,alts){if(isEcho(t)){window._echo=(window._echo||0)+1;return}return _hd7(t,alts)};window.avtHeard=(t,a)=>heard(t,a);
const _talk7=ACT.talk;ACT.talk=()=>{if(speaking()){hush();sayUntil=0;$("avb").classList.add("on");return}_talk7()};
/* 2. listen by itself when the microphone is already allowed */
const _mic7=ACT.mic;ACT.mic=()=>{_mic7();LS("avt_micoff",micOn?"":"1")};
const boot7=setInterval(()=>{if(!B.version||!A.settings.voice)return;clearInterval(boot7);setTimeout(()=>{try{if(micOn||LS("avt_micoff")==="1"||!navigator.permissions)return;navigator.permissions.query({name:"microphone"}).then(p=>{if(p.state==="granted"&&!micOn)mic(true)}).catch(()=>{})}catch(x){}},1500)},200);
/* 3. wake test and training */
let WL={tries:0,hits:0};
function wlNote(t,c){$("wl_live").className=c||"";$("wl_live").textContent=t}
function wlChips(){const al=A.settings.me.aliases||[];$("wl_al").innerHTML='<span class="chip" style="padding-right:.6rem">'+e(jname())+"</span>"+al.map(a=>'<span class="chip">'+e(a)+'<button data-act="wlDrop" data-a="'+e(a)+'" aria-label="Remove '+e(a)+'">&times;</button></span>').join("")}
function wlOpen(){WL={tries:0,hits:0};$("wl_list").innerHTML="";$("wl_score").textContent="";$("wl_how").textContent='Press Start listening and say "'+jname()+'" the way you normally would, a few times. You see what the browser heard and whether it would wake me. If it heard something else, press "Make this wake me".';wlNote("");wlChips();$("wlab").classList.add("on");$("wl_go").textContent="Start listening";$("wl_go").focus()}
function wlHear(fin,alts,inter){if(!fin){if(inter)wlNote("I hear: "+inter,"mu");return}let hit=wakeHit(fin.toLowerCase());if(!hit&&alts)for(const a of alts){if(wakeHit(a.toLowerCase())){hit=wakeHit(a.toLowerCase());break}}
 WL.tries++;if(hit)WL.hits++;const said=normW(fin),short=said.split(" ").slice(0,3).join(" ");wlNote(hit?'"'+fin.trim()+'" woke me.':'"'+fin.trim()+'" did not wake me.',hit?"ok":"wn");if(hit&&typeof chime==="function")chime();
 $("wl_score").textContent="Woke me "+WL.hits+" of "+WL.tries+" time"+(WL.tries===1?"":"s")+".";const d=document.createElement("div");d.innerHTML="<span>"+e(fin.trim())+' &middot; <b class="'+(hit?"ok":"wn")+'">'+(hit?"woke me (matched "+e(hit)+")":"did not wake me")+"</b></span>"+(hit||!short?"":'<button class="sm go" data-act="wlTeach" data-a="'+e(short)+'">Make this wake me</button>');$("wl_list").prepend(d);while($("wl_list").children.length>6)$("wl_list").lastChild.remove()}
window.avtLab=(t,a)=>WLAB&&WLAB(t,a||[],"");
ACT.wakeLab=()=>wlOpen();
ACT.wlStart=()=>{if(WLAB){WLAB=null;$("wl_go").textContent="Start listening";wlNote("Stopped.","mu");return}WLAB=wlHear;$("wl_go").textContent="Stop listening";if(!micOn)mic();if(!micOn){wlNote("The microphone could not start in this browser. Use Chrome or Edge on http://localhost, and allow the microphone.","bd");return}wlNote('Listening. Say "'+jname()+'".',"mu")};
ACT.wlClose=()=>{WLAB=null;$("wlab").classList.remove("on");if(micOn)vstate("listening",CONV?"Listening. Just talk.":'Listening. Say "'+jname()+'" to wake me.')};
ACT.wlTeach=(d,t)=>{const al=[...new Set((A.settings.me.aliases||[]).concat([d.a]))].filter(a=>a!==jname().toLowerCase()).slice(-12);saveAvt({me:{aliases:al,wake:true}},'"'+d.a+'" now wakes me').then(r=>{if(!r)return;t.remove();wlChips();if(typeof fillSet==="function")fillSet()})};
ACT.wlDrop=d=>{saveAvt({me:{aliases:(A.settings.me.aliases||[]).filter(a=>a!==d.a)}},"Removed").then(r=>{if(r){wlChips();if(typeof fillSet==="function")fillSet()}})};
document.addEventListener("keydown",ev=>{if(ev.key==="Escape"&&$("wlab").classList.contains("on"))ACT.wlClose()});$("wlab").addEventListener("click",ev=>{if(ev.target.id==="wlab")ACT.wlClose()});
(function(){const b=document.querySelector('[data-act="trainWake"]');if(b)b.insertAdjacentHTML("beforebegin",'<button class="go" data-act="wakeLab">Test and train wake-up</button>');if(b)b.classList.remove("go")})();
/* 4. conversation panel: smaller, adjustable transparency */
(function(){const b=$("avb"),hide=b.querySelector('[data-act="avClose"]');hide.insertAdjacentHTML("beforebegin",'<button class="sm" data-act="avOpt" aria-expanded="false" id="avob">Look</button>');
 const o=document.createElement("div");o.id="avo";o.innerHTML='<label for="avg">See-through</label><input id="avg" type="range" min="0" max="65" step="5"><span id="avgv"></span><button class="sm" data-act="avBig" id="avbg">Larger</button>';b.appendChild(o);
 const set=v=>{v=Math.max(0,Math.min(65,+v||0));b.style.setProperty("--glass",(100-v)+"%");$("avg").value=v;$("avgv").textContent=v+"%"};set(LS("avt_glass")===null?20:LS("avt_glass"));$("avg").oninput=ev=>{set(ev.target.value);LS("avt_glass",ev.target.value)};
 if(LS("avt_big")==="1"){b.classList.add("big");$("avbg").textContent="Smaller"}})();
ACT.avOpt=()=>{const on=$("avb").classList.toggle("opt");$("avob").setAttribute("aria-expanded",on)};
ACT.avBig=()=>{const on=$("avb").classList.toggle("big");LS("avt_big",on?"1":"");$("avbg").textContent=on?"Smaller":"Larger"};
const _ta7=tAdd;tAdd=function(who,text,extra){const d=_ta7(who,text,extra);if(who==="ai"&&d){d.classList.add("new");setTimeout(()=>d.classList.remove("new"),1300)}return d};
const _show7=show;show=function(v){_show7(v);if(v==="ask")$("avb").classList.remove("on")};
/* 5. a voice list never shows voices of another service */
$("v_kind").addEventListener("change",()=>{$("v_cat").innerHTML="";$("v_mods").innerHTML="";window._vAuto=null;if(typeof VCAT!=="undefined")VCAT=null});
/* 6. charts: glow under the line, soft area for one series, a node on every measurement */
const _lc7=lineChart;lineChart=function(title,T,series,fmt){let h=_lc7(title,T,series,fmt),k=0;const one=series.length===1,gid="g"+Math.random().toString(36).slice(2,8);
 h=h.replace(/<polyline fill="none" stroke="([^"]+)" stroke-width="2" stroke-linejoin="round" points="([^"]*)"\/>/g,(m,c,pts)=>{const P=pts.trim().split(" ").filter(Boolean);if(P.length<2)return m;const x0=P[0].split(",")[0],x1=P[P.length-1].split(",")[0];
  const area=one?'<defs><linearGradient id="'+gid+'" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="'+c+'" stop-opacity=".28"/><stop offset="1" stop-color="'+c+'" stop-opacity="0"/></linearGradient></defs><polygon fill="url(#'+gid+')" points="'+x0+",168 "+pts+" "+x1+',168"/>':"";
  const nodes=P.length<=60?P.map(p=>{const q=p.split(",");return'<circle class="nd" cx="'+q[0]+'" cy="'+q[1]+'" r="2.2" fill="'+c+'"/>'}).join(""):"";k++;
  return area+'<polyline class="gl" fill="none" stroke="'+c+'" stroke-width="7" stroke-linejoin="round" stroke-linecap="round" points="'+pts+'"/>'+m+nodes});return h};
/* 7. time machine: activity strip, map of the moment, side-by-side lists */
let TM={r:null,f:null,bar:null};
(function(){$("v-tm").innerHTML='<div class="p"><h2>Time machine <small id="tmN"></small></h2><p class="mu">Pick a moment. AVT shows what it recorded in the ten minutes before and after. Click the strip to jump.</p><div class="row"><input id="tmT" type="datetime-local" step="1" style="width:auto" aria-label="Moment"><button class="go" data-act="tmGo">Show that moment</button><button data-act="tmStep" data-s="-600">10 min earlier</button><button data-act="tmStep" data-s="600">10 min later</button><button data-act="tmNow">Now</button></div><div id="tmStrip" role="img" aria-label="Log activity over 24 hours"></div><div class="tmleg"><span><i style="background:var(--c1s)"></i>Log lines per 15 minutes</span><span><i style="background:var(--warn)"></i>Warnings and critical lines</span><span><i style="background:var(--bad)"></i>Incident began</span><span><i style="background:var(--tx)"></i>Selected moment</span></div></div><div class="tmg"><div class="p"><h2>Map of that moment <small id="tmF"></small></h2><div id="tmNet"></div><div class="tmleg"><span><i style="background:var(--calm)"></i>Device, normal lines</span><span><i style="background:var(--warn)"></i>Device with warnings</span><span><i style="background:var(--bad)"></i>Device with critical lines or an incident</span><span><i style="background:var(--ai)"></i>Wi-Fi access point</span></div></div><div class="p"><div class="tmt" id="tmTiles"></div><div id="tmR"></div></div></div><div class="tmg"><div class="p"><h2>Log lines <small id="tmLn"></small></h2><div class="scroll" id="tmLogs" style="max-height:24rem"></div></div><div class="p" id="tmSide"></div></div>'})();
function tmStrip(){const d=TM.bar,box=$("tmStrip");if(!d){box.innerHTML="";return}const W=960,H=74,n=d.buckets.length,bw=W/n,mx=Math.max(1,...d.buckets.map(b=>b.n)),sel=TM.r?TM.r.ts:0,X=t=>(t-d.start)/(d.end-d.start)*W;
 let g="";d.buckets.forEach((b,i)=>{if(!b.n)return;const h=Math.max(2,b.n/mx*50),hw=b.bad?Math.max(2,b.bad/mx*50):0,hot=sel>=b.t&&sel<b.t+900?" hot":"";g+='<rect class="b'+hot+'" x="'+(i*bw+1).toFixed(1)+'" y="'+(60-h).toFixed(1)+'" width="'+(bw-2).toFixed(1)+'" height="'+h.toFixed(1)+'" rx="1.5"><title>'+dt(b.t)+": "+b.n+" log lines, "+b.bad+" warnings or critical</title></rect>"+(hw?'<rect class="w" x="'+(i*bw+1).toFixed(1)+'" y="'+(60-hw).toFixed(1)+'" width="'+(bw-2).toFixed(1)+'" height="'+hw.toFixed(1)+'" rx="1.5"/>':"")});
 d.incidents.forEach(i=>{g+='<circle cx="'+X(i.ts).toFixed(1)+'" cy="5" r="3.5" fill="var(--bad)" stroke="var(--s1)" stroke-width="1"><title>'+dt(i.ts)+": "+e(i.title)+"</title></circle>"});
 if(sel>=d.start&&sel<=d.end)g+='<line x1="'+X(sel).toFixed(1)+'" x2="'+X(sel).toFixed(1)+'" y1="0" y2="60" stroke="var(--tx)" stroke-width="1.5"/>';
 for(let k=0;k<=4;k++)g+='<text x="'+(k*W/4)+'" y="72" font-size="10" fill="var(--mu)" text-anchor="'+(k===0?"start":k===4?"end":"middle")+'">'+hms(d.start+k*(d.end-d.start)/4).slice(0,5)+"</text>";
 box.innerHTML='<svg viewBox="0 0 '+W+" "+H+'" preserveAspectRatio="none">'+'<line x1="0" x2="'+W+'" y1="60" y2="60" stroke="var(--line)"/>'+g+"</svg>";
 box.onclick=ev=>{const rc=box.getBoundingClientRect();tmShow(d.start+(ev.clientX-rc.left)/rc.width*(d.end-d.start))}}
function tmNet(){const r=TM.r,box=$("tmNet"),A2={},rank={info:0,ok:0,warn:1,crit:2};r.logs.forEach(l=>{const a=A2[l.asset]=A2[l.asset]||{n:0,s:0,inc:0};a.n++;a.s=Math.max(a.s,rank[l.sev]||0)});r.incidents.forEach(i=>{const a=A2[i.asset]=A2[i.asset]||{n:0,s:0,inc:0};a.inc++;a.s=2});
 const aps={};r.users.forEach(u=>{aps[u.ap||"?"]=(aps[u.ap||"?"]||0)+1});const dev=Object.keys(A2).sort((a,b)=>A2[b].n+A2[b].inc*50-A2[a].n-A2[a].inc*50).slice(0,12).sort(),ap=Object.keys(aps).sort().slice(0,6);
 if(!dev.length&&!ap.length){box.innerHTML='<p class="mu">Nothing was recorded around this moment.</p>';return}
 const W=680,H=380,cx=W/2,cy=H/2,col=["var(--calm)","var(--warn)","var(--bad)"],mx=Math.max(1,...dev.map(d=>A2[d].n));let lk="",nd="",i=0;
 const put=(name,ang,rad,c,rr,sub,key)=>{const x=cx+Math.cos(ang)*rad,y=cy+Math.sin(ang)*rad*.78,left=x<cx-8,dim=TM.f&&TM.f!==key?" dim":"",mxp=cx+Math.cos(ang+.35)*rad*.5,myp=cy+Math.sin(ang+.35)*rad*.39,path="M"+cx+" "+cy+" Q"+mxp.toFixed(1)+" "+myp.toFixed(1)+" "+x.toFixed(1)+" "+y.toFixed(1);
  lk+='<path class="lk'+dim+'" d="'+path+'" stroke-width="'+(1+rr/6).toFixed(1)+'"/>'+(dim?"":'<circle class="pulse" r="2" fill="'+c+'"><animateMotion dur="'+(2.4+(i%5)*.5)+'s" begin="'+(i%4)*.4+'s" repeatCount="indefinite" path="'+path+'"/></circle>');i++;
  nd+='<g class="nn'+dim+'" tabindex="0" role="button" data-k="'+e(key)+'" aria-label="'+e(name+", "+sub)+'"><circle cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="'+rr+'" fill="'+c+'" stroke="var(--s1)" stroke-width="2"/><text x="'+(x+(left?-rr-5:rr+5)).toFixed(1)+'" y="'+(y-1).toFixed(1)+'" text-anchor="'+(left?"end":"start")+'">'+e(name.length>18?name.slice(0,17)+"…":name)+'</text><text class="mu2" x="'+(x+(left?-rr-5:rr+5)).toFixed(1)+'" y="'+(y+10).toFixed(1)+'" text-anchor="'+(left?"end":"start")+'">'+e(sub)+"</text><title>"+e(name+": "+sub)+"</title></g>"};
 dev.forEach((d,k)=>{const a=A2[d];put(d,-Math.PI/2+(k+.5)/dev.length*Math.PI*2,ap.length?118:150,col[a.s],6+Math.round(a.n/mx*7),a.n+" line"+(a.n===1?"":"s")+(a.inc?", "+a.inc+" incident"+(a.inc===1?"":"s"):""),d)});
 ap.forEach((p,k)=>put(p,-Math.PI/2+(k+.25)/ap.length*Math.PI*2,210,"var(--ai)",6,aps[p]+" user"+(aps[p]===1?"":"s")+" online","ap:"+p));
 box.innerHTML='<svg viewBox="0 0 '+W+" "+H+'" role="group" aria-label="Devices and access points active at that moment">'+lk+'<g class="nn" tabindex="0" role="button" data-k="" aria-label="Show everything"><circle cx="'+cx+'" cy="'+cy+'" r="17" fill="var(--s2)" stroke="var(--calm)" stroke-width="2"/><text x="'+cx+'" y="'+(cy+3.5)+'" text-anchor="middle" font-weight="600">AVT</text></g>'+nd+"</svg>";
 box.querySelectorAll(".nn").forEach(n=>{const go=()=>{const k=n.dataset.k;TM.f=k&&!k.startsWith("ap:")&&TM.f!==k?k:null;tmNet();tmLogs()};n.onclick=go;n.onkeydown=ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();go()}}})}
function tmLogs(){const r=TM.r,L=TM.f?r.logs.filter(l=>l.asset===TM.f):r.logs;$("tmLn").textContent=TM.f?L.length+" from "+TM.f:L.length+" within 10 minutes";$("tmF").innerHTML=TM.f?"showing "+e(TM.f)+' <button class="sm" data-act="tmAll">Show everything</button>':"click a device to see only its lines";$("tmLogs").innerHTML=L.map(line).join("")||'<p class="mu">No log lines around that moment.</p>'}
ACT.tmAll=()=>{TM.f=null;tmNet();tmLogs()};
tmShow=function(ts){$("tmT").value=toLocal(new Date(ts*1000));$("tmN").textContent="loading...";return Promise.all([api("x/timemachine","POST",{ts}),api("x/tmbar","POST",{ts})]).then(([r,bar])=>{TM={r,bar,f:null};$("tmN").textContent="records kept since "+(r.first?dt(r.first):"now");const m=r.metrics;
 $("tmTiles").innerHTML="<div><b>"+r.incidents.length+"</b><span>incidents active</span></div><div><b>"+r.users.length+"</b><span>Wi-Fi users online</span></div><div><b>"+r.logs.length+"</b><span>log lines within 10 min</span></div><div><b>"+(m?m.cpu+"%":"-")+"</b><span>processor</span></div><div><b>"+(m?m.devs:"-")+"</b><span>devices online</span></div><div><b>"+r.actions.length+"</b><span>admin actions</span></div>";
 $("tmR").innerHTML="<h2>Incidents active then</h2>"+(r.incidents.map(i=>'<div class="ic s-'+e(i.sev)+'" data-act="openInc" data-id="'+i.id+'"><span class="sev '+e(i.sev)+'">'+e(i.sev)+"</span> "+e(i.title)+' <span class="mu">'+e(i.asset)+", began "+dt(i.ts)+"</span></div>").join("")||'<p class="mu">None.</p>');
 $("tmSide").innerHTML="<h2>Wi-Fi users online then</h2>"+(r.users.length?"<p>"+r.users.map(u=>e(u.user)+' <span class="mu">('+e(u.ap)+")</span>").join(", ")+"</p>":'<p class="mu">None recorded.</p>')+"<h2>Admin actions</h2>"+(r.actions.map(a=>'<div class="ln"><b>'+hms(a.ts)+"</b> "+e(a.what)+" from "+e(a.ip)+"</div>").join("")||'<p class="mu">None.</p>');
 tmStrip();tmNet();tmLogs()}).catch(fail)};
