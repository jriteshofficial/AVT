/* One playback owner for notifications, assistant answers and voice previews. */
const MayaSpeech=(()=>{
 let active=null,generation=0,busy=false,cue=0,interrupted=0;
 const queue=[],current=n=>generation===n,cued=()=>Date.now()-cue<1600;
 function release(item,error){
  if(active!==item)return;
  active=null;
  clearTimeout(item.timer);item.controller.abort();
  if(item.audio){
   item.audio.onended=item.audio.onerror=null;
   item.audio.pause();if(window._aud===item.audio)window._aud=null;
  }
  if(item.url)URL.revokeObjectURL(item.url);
  if(item.utterance){item.utterance.onend=item.utterance.onerror=null;window.speechSynthesis?.cancel()}
  saidEnd=Date.now();sayUntil=0;
  if(error&&error.name!=="AbortError"){
   if(item.preview)item.reject(error);
   else vErr(error.message||"Speech unavailable",false);
  }else item.resolve?.(!error);
  queueMicrotask(drain);
 }
 function deadline(x,ms){clearTimeout(x.timer);x.timer=setTimeout(()=>release(x,new Error("Voice timed out")),ms)}
 async function drain(){
  if(active||busy)return;
  const x=queue.shift();if(!x)return;
  const v=A.settings.voice;
  if(RT.on||(!x.preview&&v.mode==="off")){x.resolve?.(false);queueMicrotask(drain);return}
  active=x;x.controller=new AbortController();
  const end=()=>release(x);
  const start=()=>{lastSaid=normW(x.text);sayUntil=Date.now()+120000;deadline(x,120000)};
  try{
   if(!x.preview&&(x.local||v.mode!=="api")){
    if(!window.speechSynthesis){end();return}
    const u=x.utterance=new SpeechSynthesisUtterance(x.text),lang=curLang(),voices=speechSynthesis.getVoices();
    const selected=voices.find(a=>a.name===v.name)||voices.find(a=>a.lang===lang);
    u.lang=lang;if(selected)u.voice=selected;
    u.rate=Math.max(.5,Math.min(2,(v.rate||1)*(MOOD?.rate||1)));
    u.pitch=Math.max(0,Math.min(2,(v.pitch??1)*(MOOD?.pitch||1)));
    u.onend=end;u.onerror=ev=>release(x,new Error(ev.error||"Browser speech failed"));
    start();speechSynthesis.speak(u);return;
   }
   deadline(x,30000);
   let src;
   {
    const headers={"Content-Type":"application/json"},key=SS("avt_adm");if(key)headers["X-AVT-Admin"]=key;
    const r=await fetch("/api/x/"+(x.sample?"voiceprev":x.preview?"ttsprev":"tts"),{method:"POST",headers,body:JSON.stringify(x.sample?{url:x.sample}:x.body||{text:x.text}),signal:x.controller.signal});
    if(!r.ok)throw new Error((await r.json().catch(()=>({}))).error||"Voice request failed ("+r.status+")");
    const blob=await r.blob();if(active!==x)return;
    if(!blob.size)throw new Error("Empty voice response");
    window._lastTts=blob.size;window._vErr="";src=x.url=URL.createObjectURL(blob);
   }
   if(active!==x)return;
   const audio=x.audio=window._aud=new Audio(src);
   audio.onended=end;audio.onerror=()=>release(x,new Error("Cannot play the returned audio"));
   start();await audio.play();if(active===x)x.resolve?.(true);
  }catch(err){release(x,err)}
 }
 hush=function(){
  generation++;busy=false;
  for(const x of queue.splice(0))x.resolve?.(false);
  if(active)release(active,new DOMException("Stopped","AbortError"));
  sayUntil=0;
 };
 function post(text,local=false){
  if(!text||A.settings.voice.mode==="off"||RT.on)return;
  text=String(text).replace(/\n- /g,". ").slice(0,700);
  if(active?.text===text||queue.some(x=>x.text===text))return;
  if(queue.length>=24)queue.shift();
  queue.push({text,local});lastSpoke=Date.now();drain();
 }
 speak=text=>post(text);
 bspeak=text=>post(text,true);
 const toggle=ACT.voice;ACT.voice=(...args)=>{hush();return toggle(...args)};
 function input(fin,inter,alts=[]){
  const text=normW(fin||inter);if(!text||isEcho(text))return;
  const stop=/^(stop|quiet|enough|chup|bas|stop talking)$/.test(text);
  const wake=wakeNames().some(n=>(" "+text+" ").includes(" "+normW(n)+" "));
  if(active||busy||stop){hush();interrupted=Date.now();vstate("idle","")}
  if(stop)return;
  if(wake&&!CONV&&!cued()){cue=Date.now();chime()}
  if(!fin)return;
  convIdle=Date.now();
  if(pend&&Date.now()-interrupted<1600&&(YES2.test(text)||NO2.test(text)))return;
  return heard(fin,alts);
 }
 return {current,cued,input,turn(){hush();busy=true;return generation},complete(n){if(current(n)){busy=false;drain()}},
  ack(t){hush();post(t,true)},
  preview(body,sample){hush();return new Promise((resolve,reject)=>{queue.push({preview:true,body,sample,resolve,reject,text:body.text});drain()})}};
})();
