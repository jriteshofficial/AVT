/* ---------- v2.0: Maya with real tools, live snapshot, smart interruptions ---------- */
RT.lv={in:0,out:0};RT.echo=0;RT.seg=null;RT.out=false;RT.drop=new Set();RT.lat=[];
(function(){$("rtmute").insertAdjacentHTML("beforebegin",'<span id="rtlat" title="Time from the end of your sentence to Maya\'s first sound"></span>')})();
/* microphone and speaker levels, 20 times a second */
function rtRms(a){if(!a)return 0;const b=new Uint8Array(a.fftSize);a.getByteTimeDomainData(b);let s=0;for(const v of b){const d=(v-128)/128;s+=d*d}return Math.sqrt(s/b.length)}
setInterval(()=>{if(!RT.on)return;const an=RT.an||{};RT.lv.in=RT.muted?0:rtRms(an.in);RT.lv.out=rtRms(an.out);
 if(RT.out&&!RT.seg)RT.echo=RT.echo*.9+RT.lv.in*.1;
 const g=RT.seg;if(g){g.peak=Math.max(g.peak,RT.lv.in);if(g.during&&!g.barged&&RT.cfg&&RT.cfg.barge==="smart"&&Date.now()-g.t>=100&&g.peak>rtThr())rtBarge()}},50);
window.avtLevels=v=>{Object.assign(RT.lv,v)};
function rtThr(){return Math.max(.06,RT.echo*2.5)}
function rtBarge(){const g=RT.seg;if(g)g.barged=true;rtSend({type:"response.cancel"});rtSend({type:"output_audio_buffer.clear"});if(RT.aud)RT.aud.muted=true;if(RT.ai)RT.ai.classList.add("cut");RT.ai=null;RT.out=false;rtState("user")}
function rtReal(g){if(!g)return true;if(!g.during)return true;if(g.barged)return true;return RT.cfg&&RT.cfg.barge==="off"&&g.peak>rtThr()}
/* what Maya's tools do in the browser */
const WRITE_HINT={simulate:1,compare_responses:1,notify_it:1};
rtTool=async function(name,cid,args){if(RT.calls[cid])return;RT.calls[cid]=1;let a={},out;try{a=JSON.parse(args||"{}")}catch(x){}
 try{
  if(name==="end_conversation"){setTimeout(()=>{if(RT.on){talkEnd(true);$("avb").classList.remove("on")}},2500);out={ok:true}}
  else if(name==="clear_conversation"){$("tlog").innerHTML="";TL.length=0;out={ok:true,note:"Transcript cleared. The conversation starts fresh."};setTimeout(()=>{if(RT.on){rtClose();RT.calls={};rtStart(true)}},1800)}
  else if(name==="avt_decide"){if(pend){const id=pend.id;setPend(null);const r=await api("x/voiceok","POST",{id,ok:!!a.approve});if(r&&r.do&&DO[r.do])DO[r.do](r.arg);out={result:(r&&r.say)||"Done."}}else{const r=await api("x/voice","POST",{text:a.approve?"yes":"no"});out={result:(r&&r.say)||"Nothing was waiting for approval."}}sync()}
  else if(name==="avt_action"||name==="avt_command"){const r=await api("x/voice","POST",{text:String(a.text||"").slice(0,400)});if(r.kind==="nav")show(r.page);if(r.do&&DO[r.do])DO[r.do](r.arg);if(r.kind==="confirm")setPend(r);out={answer:r.say||"",needs_approval:r.kind==="confirm"||/waiting for your approval/i.test(r.say||"")};sync()}
  else{const r=await api("x/maya/tool","POST",{name,args:a});out=r.result;RT.toolMs=r.ms;const res=r.result||{};if(res.page&&!res.error)show(res.page);if(res.open_url&&!res.error)window.open(res.open_url,"_blank","noopener");if(WRITE_HINT[name])sync()}
 }catch(er){out={error:String(er.message||er)}}
 rtSend({type:"conversation.item.create",item:{type:"function_call_output",call_id:cid,output:JSON.stringify(out).slice(0,12000)}});rtSend({type:"response.create"})};
/* events */
rtEvent=function(m){const t=m.type,smart=RT.cfg&&RT.cfg.barge!=="any";RT.last=Date.now();
 if(t==="input_audio_buffer.speech_started"){RT.seg={t:Date.now(),peak:RT.lv.in,during:RT.out,barged:false};if(!smart){if(RT.aud)RT.aud.muted=true;if(RT.ai&&RT.state==="speaking")RT.ai.classList.add("cut");RT.ai=null;rtState("user")}else if(!RT.out)rtState("user")}
 else if(t==="input_audio_buffer.speech_stopped"){RT.tStop=Date.now();if(!RT.seg||!RT.seg.during||RT.seg.barged)rtState("thinking")}
 else if(t==="input_audio_buffer.committed"){if(!smart)return;const g=RT.seg;RT.seg=null;if(rtReal(g)){if(RT.out){RT.queued=true}else rtSend({type:"response.create"})}else{RT.drop.add(m.item_id);rtSend({type:"conversation.item.delete",item_id:m.item_id});RT.echoDropped=(RT.echoDropped||0)+1;if(RT.state==="user"||RT.state==="thinking")rtState(RT.out?"speaking":"listening")}}
 else if(t==="response.created"){if(RT.aud)RT.aud.muted=false;RT.ai=null}
 else if(t==="output_audio_buffer.started"){RT.out=true;if(RT.aud)RT.aud.muted=false;rtState("speaking");if(RT.tStop){const ms=Date.now()-RT.tStop;RT.tStop=0;RT.lat.push(ms);if(RT.lat.length>20)RT.lat.shift();$("rtlat").textContent="replied in "+(ms/1000).toFixed(1)+" s"}}
 else if(t==="output_audio_buffer.stopped"||t==="output_audio_buffer.cleared"){RT.out=false;if(RT.state==="speaking")rtState(RT.muted?"muted":"listening");if(RT.queued){RT.queued=false;rtSend({type:"response.create"})}}
 else if(t==="response.output_audio_transcript.delta"||t==="response.audio_transcript.delta"){if(RT.state!=="user"){if(RT.state!=="speaking")rtState("speaking");rtAi(m.delta||"")}}
 else if(t==="response.output_audio_transcript.done"||t==="response.audio_transcript.done"){if(RT.ai&&m.transcript&&!RT.ai.classList.contains("cut"))RT.ai.textContent=m.transcript;if(RT.ai)TL.push({who:"ai",text:RT.ai.textContent.slice(0,600)});RT.ai=null}
 else if(t==="conversation.item.input_audio_transcription.completed"){if(RT.drop.has(m.item_id))return;const tx=(m.transcript||"").trim();if(tx)tAdd("me",tx)}
 else if(t==="response.function_call_arguments.done")rtTool(m.name,m.call_id,m.arguments);
 else if(t==="response.done"){const o=(m.response&&m.response.output)||[];o.forEach(i=>{if(i.type==="function_call")rtTool(i.name,i.call_id,i.arguments)});if(m.response&&m.response.status==="failed"){const er=m.response.status_details&&m.response.status_details.error;tAdd("ai","OpenAI could not answer: "+((er&&er.message)||"unknown reason")+".")}if(RT.state==="thinking")rtState(RT.muted?"muted":"listening")}
 else if(t==="error"){const msg=(m.error&&m.error.message)||"";if(/session\.update|unknown parameter|invalid/i.test(msg)&&!RT.warned){RT.warned=1;console.warn("AVT realtime: "+msg)}else if(msg&&!/cancel|no active response|not found/i.test(msg))tAdd("ai","OpenAI reported a problem: "+msg)}};
/* keep Maya's picture of the network fresh while the call runs */
setInterval(()=>{if(!RT.on||!RT.dc||RT.dc.readyState!=="open")return;api("x/maya/snapshot").then(r=>{if(RT.on)rtSend({type:"session.update",session:{type:"realtime",instructions:r.instructions}})}).catch(()=>{})},20000);
const _rs10=rtStart;rtStart=function(again){RT.seg=null;RT.out=false;RT.queued=false;RT.echo=0;if(!again)RT.drop=new Set();$("rtlat").textContent="";return _rs10(again)};
/* settings: speed and interruptions */
(function(){const g=$("rt_idle").closest(".g");g.insertAdjacentHTML("beforeend",'<div><label class="fl" for="rt_speed">Response speed</label><select id="rt_speed"><option value="fast">Fast: answers as soon as you pause</option><option value="balanced">Balanced</option><option value="patient">Patient: waits longer for you to finish</option></select></div><div><label class="fl" for="rt_barge">Interrupting Maya</label><select id="rt_barge"><option value="smart">Smart: only when you clearly speak (best with speakers)</option><option value="any">Any sound stops her (best with headphones)</option><option value="off">Never: she always finishes</option></select></div>')})();
const _rf10=rtFill;rtFill=function(){_rf10();if($("rt_speed")){$("rt_speed").value=RTS.speed||"fast";$("rt_barge").value=RTS.barge||"smart"}};
const _rv10=rtVals;rtVals=function(){return Object.assign(_rv10(),{speed:$("rt_speed").value,barge:$("rt_barge").value})};
if(RTS&&RTS.speed)rtFill();
