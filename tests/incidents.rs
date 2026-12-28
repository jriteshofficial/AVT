//! What happens when an incident opens
mod common;
use common::{Avt, wait};
use serde_json::json;
use std::time::{Duration, Instant};

/// A capture with one web request
fn capture(request: &str) -> Vec<u8> {
    let mut tcp = vec![0xc0, 0x01, 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0];
    tcp.extend(request.as_bytes());
    let mut p = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0];
    p.extend((20 + tcp.len() as u16).to_be_bytes());
    p.extend([0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, 9, 45, 155, 205, 233]);
    p.extend(tcp);
    let mut out = vec![];
    for n in [0xa1b2c3d4, 0x0004_0002, 0, 0, 65535, 1, 1_796_000_000, 0, p.len() as u32, p.len() as u32] {
        out.extend(n.to_le_bytes());
    }
    out.extend(p);
    out
}
const MALWARE: &[u8] = b"MZ sekurlsa::logonpasswords vssadmin delete shadows /all";

#[test]
fn analysis_incidents_alert_people() {
    let avt = Avt::open("alerts");
    avt.post("/api/x/phone/alerts", json!({"url": avt.hook, "topic": "phone-topic", "min_sev": "high"}));
    assert_eq!(avt.post("/api/x/phone/test", json!({}))["state"], "connected");
    avt.post("/api/x/oncall/save", json!({"on": true, "min_sev": "high", "contacts": [{"name": "Asha", "tier": 1, "telegram": "1"}]}));
    let (_, file) = avt.analyse("file", "invoice.pdf.exe", MALWARE);
    let (_, cap) = avt.analyse("pcap", "lab.pcap", &capture("GET /tool.exe HTTP/1.1\r\nHost: evil.example\r\nUser-Agent: curl/8\r\n\r\n"));
    for iid in [file, cap] {
        wait("the alert", || avt.sent("/webhook", &format!("\"incident\": {iid},")));
        wait("the phone message", || avt.sent("/phone-topic", &format!("Incident #{iid} ")));
        wait("the on-call page", || avt.escalation(iid));
        wait("the work order", || avt.get("/api/x/orders")["waiting"].as_array().unwrap().iter().any(|o| o["title"].as_str().unwrap().contains(&format!("incident #{iid}:"))).then_some(()));
    }
}

#[test]
fn autopilot_leaves_captures_to_a_person() {
    let avt = Avt::open("autopilot");
    avt.post("/api/x/settings", json!({"autopilot": "auto"}));
    let (_, iid) = avt.analyse("pcap", "lab.pcap", &capture("GET /tool.exe HTTP/1.1\r\nHost: evil.example\r\n\r\n"));
    wait("the alert", || avt.sent("/webhook", &format!("\"incident\": {iid},")));
    std::thread::sleep(Duration::from_millis(1500));
    let state = avt.get("/api/state");
    let i = state["incidents"].as_array().unwrap().iter().find(|i| i["id"] == iid).unwrap();
    assert_eq!((&i["status"], &i["actions"]), (&json!("open"), &json!([])), "the first address in a capture is often the victim");
}

#[test]
fn routing_gives_new_incidents_an_owner() {
    let avt = Avt::open("routing");
    avt.post("/api/x/load", json!({"auto": true}));
    avt.post("/api/x/oncall/save", json!({"on": true, "min_sev": "high", "contacts": [{"name": "Asha", "tier": 1, "telegram": "1"}]}));
    let asset = avt.get("/api/state")["assets"][0]["name"].clone();
    avt.post("/api/x/oncall/beat", json!({}));
    let state = avt.post("/api/ingest", json!({"asset": asset, "msg": "lsass memory read by mimikatz sekurlsa::logonpasswords"}));
    assert_eq!(state["ok"], true);
    let iid = avt.get("/api/state")["incidents"][0]["id"].as_i64().expect("an incident");
    let owner = wait("an owner", || avt.get("/api/x/assignments").get(iid.to_string()).cloned());
    assert_eq!(owner["auto"], true);
    // nobody has looked yet, so on-call must keep waiting for a person (it checks every 10 seconds)
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(12) {
        avt.post("/api/x/oncall/beat", json!({}));
        if let Some(s) = avt.escalation(iid) {
            assert_eq!(s, "pending", "routing is not an answer from a person");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert_eq!(avt.escalation(iid).as_deref(), Some("pending"));
    // an incident from an analysis is routed the same way
    let (_, iid) = avt.analyse("file", "invoice.pdf.exe", MALWARE);
    wait("an owner", || avt.get("/api/x/assignments").get(iid.to_string()).cloned());
}

#[test]
fn captures_never_keep_login_headers() {
    let avt = Avt::open("headers");
    for (header, kept) in [("Basic YWRtaW46SHVudGVyMlNlY3JldA==", "Basic ***"), ("Bearer eyJhbGciSecretToken", "Bearer ***"), ("JustASecretKey", "***")] {
        let (r, _) = avt.analyse("pcap", "lab.pcap", &capture(&format!("GET /tool.exe HTTP/1.1\r\nHost: a.example\r\nAuthorization: {header}\r\n\r\n")));
        assert_eq!(r["http"][0]["auth"], kept);
        let saved = avt.get(&format!("/api/x/analyse/{}", r["id"])).to_string();
        assert!(!saved.contains(header.rsplit(' ').next().unwrap()), "{saved}");
        assert_eq!(saved.contains("clear text (HTTP Basic)"), header.starts_with("Basic"));
    }
}
