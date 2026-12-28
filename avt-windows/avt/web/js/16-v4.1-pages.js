/* ================= AVT 4.1: one page header for every page, with purpose and data source ================= */
const PAGEINFO={
 inc:["Incidents","Every detection AVT raised, newest first. Select one for its evidence, timeline, MITRE technique, playbook and response options.","Source: AVT detection rules on the logs it receives"],
 dev:["Devices","Devices on your network: found by discovery or added by you. Edit, isolate or remove them; isolation needs approval.","Source: network discovery (ARP, ping), your entries, connected systems"],
 live:["Live map","Where devices are and how they are doing right now, by building and department.","Source: device inventory and live updates"],
 wifi:["Wi-Fi users","Who is on the Wi-Fi and how much data they use. Per-user data needs accounting messages from your Wi-Fi controller.","Source: RADIUS accounting and this computer's Wi-Fi adapter"],
 track:["Signal tracker","Signal strength of nearby devices over time. Distance is a rough estimate; there is no direction.","Source: this computer's Wi-Fi adapter"],
 web:["Web filter","Block websites for the network at DNS level and see what was blocked.","Source: AVT's DNS filter"],
 hub:["Connected systems","Other systems AVT watches: status pages, JSON APIs and systems that push data to AVT.","Source: the systems you connect"],
 con:["Connect","How to send logs and data to AVT: syslog, the ingest API, Windows events, Wi-Fi accounting.","Source: setup instructions; the ingest key is shown only to roles that may change settings"],
 cc:["Command center","Maya's agents and teams: what they found, the work orders they propose, and what waits for approval.","Source: agent runs on AVT's own data"],
 tp:["Threat prediction","Possible next steps of an attacker from what AVT has seen. Paths are hypotheses, not observed compromises.","Source: incidents, topology and rules"],
 tw:["Digital twin","Test what-if scenarios on a copy of your network. Results are simulations and are labelled as such.","Source: a snapshot of your inventory"],
 ev:["Evidence","Evidence items with SHA-256 hashes, read-only copies and a hash-chained chain of custody.","Source: collected incident data and uploads"],
 for:["Forensics","Case files: timeline, evidence and actions of an incident, ready to export.","Source: incidents, logs and evidence"],
 tm:["Time machine","Replay the network as it was at an earlier moment.","Source: stored logs and incidents"],
 log:["Logs","Search raw log lines by day and text.","Source: syslog, the ingest API, Windows and Linux logs"],
 gd:["AI Security","What each AI agent may do, and every tool call they made.","Source: the agent permission table and the tool-call audit"],
 ask:["Maya","Ask about incidents, devices, risks and reports. Maya uses AVT's own tools and says when data is simulated.","Source: AVT's structured tools; outside AI only when configured"],
 an:["Analytics","Trends of incidents, devices and traffic over time.","Source: stored incidents, logs and metrics"],
 sec:["Platform protection","Admin PIN (single-user mode), ingest key and the older change log.","Source: AVT settings"],
 set:["Settings","Organization, look, voice, AI connection, demo data and permissions.","Source: AVT settings; keys are stored encrypted"],
 health:["Health","Self-check of AVT: workers, database, sensors and disk.","Source: AVT's own checks"],
 cmd:["Console","Type AVT commands. Changes need the matching permission and are recorded.","Source: AVT command engine"],
 ti:["Threat intelligence","Detection rules with their MITRE techniques, blocked addresses and address lookups.","Source: AVT rules and lookups; outside feeds are in EVOLVE"],
 lab:["Detection lab","Run safe drills on synthetic events and measure time to detect.","Source: drills you run"],
 rep:["Reports","Incident, evidence and summary reports to print or save as PDF.","Source: incidents, evidence and audit records"]
};
(function(){for(const [id,[t,p,s]] of Object.entries(PAGEINFO)){const v=$("v-"+id);if(!v||v.querySelector(":scope>.nx-ph"))continue;
 const h=document.createElement("div");h.className="nx-ph";h.innerHTML="<div><h1>"+e(t)+"</h1><p>"+e(p)+'</p></div><span class="src">'+e(s)+"</span>";v.prepend(h)}})();
/* incidents: an empty list says what to do next instead of only "No incidents yet" */
const _rList41=rList;rList=function(){_rList41();if(!S.incidents.length)$("il").innerHTML='<div class="nx-empty-inc" role="status"><b>No incidents yet.</b>AVT raises an incident when a detection rule matches a log line it receives.<span>To see one now, run a safe drill in the Detection lab, or connect a log source under Network Intelligence → Connect.</span><span><button class="sm" data-act="nav" data-v="lab">Open the Detection lab</button> <button class="sm" data-act="nav" data-v="con">Connect a log source</button></span></div>'};
if(typeof S!=="undefined"&&S.incidents)rList();
