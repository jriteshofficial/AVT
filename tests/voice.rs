//! Local-only provider doubles. No accounts or external calls.
mod common;
use common::Avt;
use serde_json::{json, Value};

#[test]
fn previews_send_the_exact_model_and_voice() {
    let avt = Avt::open("preview");
    let url = format!("{}/speech", avt.hook);
    avt.post("/api/x/avtset", json!({"voice":{"kind":"custom","url":url,"mode":"api"}}));
    for (model, voice) in [("alpha", "iris"), ("beta", "violet")] {
        let (status, _, _) = avt.raw("POST", "/api/x/ttsprev", "", json!({"text":"Preview", "model":model, "voice":voice}));
        assert_eq!(status, 200);
        let message = avt.sent("/speech", voice).unwrap();
        let payload: Value = serde_json::from_str(&message[message.find('{').unwrap()..]).unwrap();
        assert_eq!(payload["model"], model);
        assert_eq!(payload["voice"], voice);
    }
}

#[test]
fn incompatible_voice_does_not_silently_change_model() {
    let avt = Avt::open("catalog");
    avt.post("/api/x/avtset", json!({"voice":{"kind":"openai","model":"tts-1","mode":"api","url":""}}));
    let cat = avt.post("/api/x/voicecat", json!({"q":""}));
    let voices = cat["items"].as_array().unwrap();
    assert!(voices.iter().any(|v| v["id"] == "alloy"));
    assert!(!voices.iter().any(|v| v["id"] == "marin"));
    let (status, _, body) = avt.raw("POST", "/api/x/ttsprev", "", json!({"model":"tts-1", "voice":"marin"}));
    assert!(status >= 400 && body.contains("incompatible"));
}

#[test]
fn saving_blank_sid_preserves_call_settings() {
    let avt = Avt::open("oncall-config");
    let post = |d| avt.post("/api/x/oncall/save", d);
    post(json!({"twilio":{"sid":"AC-local-test", "public_url":"https://avt.lab.test"}}));
    let config = post(json!({"twilio":{"sid":""}}));
    assert_eq!(config["twilio"]["sid"], true);
}

#[test]
fn endpoint_change_clears_the_previous_connection() {
    let avt = Avt::open("change-service");
    avt.post("/api/x/avtset", json!({"ai":{"provider":"openai","key":"dummy-for-test"},"voice":{"kind":"openai","key":"dummy-for-test","model":"tts-1","voice":"alloy"}}));
    let settings = avt.post("/api/x/avtset", json!({"ai":{"url":"https://local.invalid/v1"},"voice":{"kind":"custom"},"display":{"theme":"nebula"}}));
    assert_eq!(settings["settings"]["display"]["theme"], "nebula");
    assert_eq!(settings["settings"]["voice"]["model"], "");
    assert_eq!(settings["settings"]["voice"]["voice"], "");
    let conn = avt.get("/api/x/avt");
    for key in ["ai", "voice"] {
        let value = &conn["settings"][key]["key"];
        assert!(value == false || value == "");
    }
}