//! avt_voice.py: the ONE place where a voice key travels from Settings to the provider.
//!
//! Flow:  Settings page -> POST /api/x/avtset -> net::save() stores voice.key in the database (never in source code)
//!        -> cfg() below reads and cleans it -> tts() sends it (ElevenLabs: xi-api-key header; OpenAI style: Authorization: Bearer).
use crate::fetch::{self, Ask};
use crate::http::Reply;
use crate::nextgen::post;
use crate::py::*;
use crate::{bail, net, rx};
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/voice.json")).unwrap());
const EL_URL: &str = "https://api.elevenlabs.io";
const OPENAI: &str = "https://api.openai.com/v1";

fn listed(list: &str, v: &str) -> bool {
    T.arr(list).iter().any(|x| x.as_str() == Some(v))
}
/// Remove what copy-paste adds: spaces, line breaks, quotes, 'Bearer ', a header name, and the ******** placeholder.
pub fn clean_key(k: &str) -> String {
    let k: String = k.chars().filter(|c| !c.is_whitespace() && !matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}')).collect();
    let k = rx!(i r"^(xi-api-key[:=]|authorization[:=]|bearer)").replace(&k, "");
    k.trim_matches(['"', '\'', '`']).trim_start_matches(['*', '\u{2022}']).into()
}
fn looks(k: &str) -> &'static str {
    match k {
        "" => "empty",
        k if k.starts_with("sk_") => "elevenlabs",
        k if k.starts_with("sk-ant") => "anthropic",
        k if k.starts_with("sk-") => "openai",
        k if rx!(r"\A[0-9a-f]{32}\z").is_match(k) => "elevenlabs (old style)",
        _ => "unknown",
    }
}
/// Effective voice settings. The AI-connection key is reused ONLY for OpenAI-style speech, never for ElevenLabs.
pub fn cfg() -> (Value, &'static str) {
    let s = net::get();
    let mut v = s.g("voice").clone();
    v.put("key", clean_key(&or_s(v.g("key"))));
    v.put("voice", pystr(v.g("voice")).trim());
    v.put("url", pystr(v.g("url")).trim());
    let mut src = if v.t("key") { "voice key" } else { "" };
    if v.s("kind") == "openai" && looks(v.s("key")) == "elevenlabs" && !v.t("url") {
        v.put("kind", "elevenlabs");
    }
    let ai = clean_key(s.g("ai").s("key"));
    if v.s("kind") == "openai" && !v.t("key") && looks(&ai) == "openai"
        && matches!(s.g("ai").s("provider"), "auto" | "openai")
        && ["", OPENAI].contains(&s.g("ai").s("url").trim_end_matches('/'))
        && ["", OPENAI].contains(&v.s("url").trim_end_matches('/')) {
        v.put("key", ai);
        src = "AI connection key";
    }
    (v, src)
}
/// Turn a provider error into a sentence that says what to fix. The provider's own message is kept in full.
fn explain(kind: &str, e: &Ex) -> Ex {
    let Some((code, body)) = e.http.as_deref() else {
        return Ex::value(format!("AVT could not reach the {kind} voice service ({}: {e}). Check the internet connection and the address.", e.name));
    };
    let (mut msg, mut pcode) = (cut(body, 400).to_string(), String::new());
    if let Ok(j) = loads(body) {
        let d = if j.has("detail") { j.g("detail") } else if j.has("error") { j.g("error") } else { &j };
        if d.is_object() {
            pcode = ["code", "status", "type"].iter().map(|k| or_s(d.g(k))).find(|s| !s.is_empty()).unwrap_or_default();
            msg = cut(&if d.t("message") { pystr(d.g("message")) } else { pystr(d) }, 400).into();
        } else {
            msg = cut(&pystr(d), 400).into();
        }
    }
    let hint = if kind == "elevenlabs" {
        if body.contains("invalid_api_key") || *code == 401 {
            " What to do: in ElevenLabs open Developers > API Keys, create a new key and copy the long secret that starts with sk_ (it is shown only once). The key's name or its ID in the list is not the key. Paste it under Settings > Voice > API key and press Save voice."
        } else if body.contains("missing_permissions") {
            " What to do: edit the key in ElevenLabs and allow Text to Speech."
        } else if body.contains("voice_not_found") || *code == 404 {
            " What to do: the Voice ID is wrong. Press Load voices and pick one, or copy the ID from the voice's menu in ElevenLabs."
        } else if body.contains("quota") {
            " What to do: the ElevenLabs character quota is used up."
        } else {
            ""
        }
    } else if *code == 401 {
        " What to do: the service rejected the API key. Paste it again under Settings > Voice."
    } else {
        ""
    };
    Ex::value(format!("The {kind} voice service refused the request (HTTP {code}{}): {msg}{hint}", if pcode.is_empty() { pcode } else { format!(", {pcode}") }))
}
/// Compatibility suggestions for the diagnostics UI. Speech requests must match these settings.
pub fn fit(mut v: Value) -> Value {
    let (m, vo, kind) = (v.s("model").to_string(), v.s("voice").to_string(), v.s("kind").to_string());
    if (kind == "elevenlabs" && !m.is_empty() && !m.starts_with("eleven_")) || (kind == "openai" && m.starts_with("eleven_") && ["", OPENAI].contains(&v.s("url").trim_end_matches('/'))) {
        v.put("model", "");
    }
    if kind == "openai" && ["", OPENAI].contains(&v.s("url").trim_end_matches('/')) {
        let low = vo.to_lowercase();
        v.put("voice", if !vo.is_empty() && !listed("OPENAI_VOICES", &low) { "alloy" } else { &low });
        if listed("OPENAI_NEW", v.s("voice")) && v.s("model").starts_with("tts-1") {
            v.put("model", "gpt-4o-mini-tts");
        }
    }
    v
}
fn base(v: &Value, default: &str) -> String {
    if v.t("url") { v.s("url") } else { default }.trim_end_matches('/').into()
}
fn or<'a>(v: &'a str, d: &'a str) -> &'a str {
    if v.is_empty() { d } else { v }
}
/// Speech for a text, as an audio answer
pub fn tts(text: &str, voice: &Value, model: &Value) -> R<Reply> {
    let (mut v, _) = cfg();
    let text = cut(text, 900);
    for (k, n) in [("voice", voice), ("model", model)] {
        if truthy(n) {
            v.put(k, cut(pystr(n).trim(), 80));
        }
    }
    let actual = fit(v.clone());
    if actual.g("model") != v.g("model") || actual.s("voice") != v.s("voice") && actual.s("voice") != v.s("voice").to_lowercase() {
        bail!("This model and voice are incompatible. Choose a supported voice or change the speech model.");
    }
    let v = actual;
    if net::get().g("voice").s("mode") != "api" {
        bail!("API voice is not enabled");
    }
    let (kind, key) = (v.s("kind"), v.s("key"));
    if kind != "custom" && key.is_empty() {
        bail!("No voice API key is saved yet. Paste it under Settings > Voice > API key, then press Save voice.");
    }
    let bearer = format!("Bearer {key}");
    let auth: &[(&str, &str)] = if key.is_empty() { &[] } else { &[("Authorization", &bearer)] };
    let r = match kind {
        "elevenlabs" => {
            if !v.t("voice") {
                bail!("No ElevenLabs Voice ID is saved. Type it under Settings > Voice > Voice name or ID (or press Load voices), then Save voice.");
            }
            post(&format!("{}/v1/text-to-speech/{}", base(&v, EL_URL), quote(v.s("voice"), "")), &json!({"text": text, "model_id": or(v.s("model"), "eleven_multilingual_v2")}), &[("xi-api-key", key), ("Accept", "audio/mpeg")], 40.0)
        }
        "openai" => post(&format!("{}/audio/speech", base(&v, OPENAI)), &json!({"model": or(v.s("model"), "gpt-4o-mini-tts"), "voice": or(v.s("voice"), "alloy"), "input": text}), auth, 40.0),
        _ => {
            if !v.t("url") {
                bail!("Set the voice API address in Settings > Voice.");
            }
            post(v.s("url"), &json!({"text": text, "voice": v.g("voice"), "model": v.g("model")}), auth, 40.0)
        }
    };
    let r = r.map_err(|e| if e.is_value() { e } else { explain(kind, &e) })?;
    let ct = or(r.h("Content-Type"), "audio/mpeg").split(';').next().unwrap().to_string();
    Ok(Reply::bytes(r.body, &ct))
}
fn el(path: &str, v: &Value, body: Option<Value>) -> R {
    let u = format!("{}{path}", base(v, EL_URL));
    let a = match &body {
        Some(b) => Ask::post(&u, dumps(b), 25.0),
        None => Ask::get(&u, 25.0),
    };
    fetch::open(a.head("xi-api-key", v.s("key")).head("User-Agent", "AVT/1.5").head("Content-Type", "application/json"))?.json()
}
fn joined(v: Vec<String>) -> String {
    cut(&v.into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", "), 110).into()
}
fn tags(d: &Value) -> String {
    let desc = if d.t("descriptive") { d.g("descriptive") } else { d.g("description") };
    joined([d.g("gender"), d.g("age"), d.g("accent"), d.g("language"), desc, d.g("use_case")].iter().map(|v| or_s(v)).collect())
}
static PREVIEWS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

/// Every voice the saved key can use, straight from the provider. library=true searches the public ElevenLabs Voice Library.
pub fn voices(search: &str, library: bool) -> R {
    let r = voices0(cut(search.trim(), 60), library)?;
    let mut p = PREVIEWS.lock().unwrap();
    if p.len() > 3000 {
        p.clear();
    }
    p.extend(r.arr("items").iter().map(|i| i.s("preview").to_string()).filter(|u| u.starts_with("https://") || u.starts_with("http://127.0.0.1")));
    Ok(r)
}
fn voices0(search: &str, library: bool) -> R {
    let (v, src) = cfg();
    let low = search.to_lowercase();
    let cur = fit(v.clone()).g("voice").clone();
    if v.s("kind") == "openai" && !["", OPENAI].contains(&v.s("url").trim_end_matches('/')) {
        return Ok(json!({"kind":"openai","items":[],"note":"Enter a voice ID supported by this custom endpoint."}));
    }
    if v.s("kind") == "openai" {
        let items: Vec<Value> = T.arr("OPENAI_VOICES").iter().filter_map(|n| n.as_str()).filter(|n| n.contains(&low) && !(v.s("model").starts_with("tts-1") && listed("OPENAI_NEW", n)))
            .map(|n| json!({"id": n, "name": capitalize(n), "tags": if listed("OPENAI_NEW", n) { "newer voice, needs gpt-4o-mini-tts" } else { "works with every OpenAI speech model" }, "preview": ""})).collect();
        return Ok(json!({"kind": "openai", "key_from": src, "current": cur, "items": items, "note": "OpenAI has a fixed set of voices and no API to list them, so this is the documented list."}));
    }
    if v.s("kind") != "elevenlabs" {
        return Ok(json!({"kind": "custom", "key_from": "", "current": cur, "items": [], "note": "A custom voice service has no voice list. Type the voice name by hand."}));
    }
    if !v.t("key") {
        bail!("Paste and save your ElevenLabs API key first.");
    }
    let go = || -> R {
        if library {
            let q = if search.is_empty() { [("page_size", "60"), ("featured", "true")] } else { [("page_size", "60"), ("search", search)] };
            let j = el(&format!("/v1/shared-voices?{}", urlencode(&q)), &v, None)?;
            let items: Vec<Value> = j.arr("voices").iter().map(|i| Ok(json!({"id": i.need("voice_id")?, "owner": i.str_or("public_owner_id", ""), "name": i.str_or("name", ""), "tags": tags(i), "preview": or_s(i.g("preview_url")), "free": i.t("free_users_allowed")}))).collect::<R<_>>()?;
            return Ok(json!({"kind": "elevenlabs", "library": true, "current": cur, "items": items, "note": "These are public Voice Library voices. Press Add to put one into your ElevenLabs account, then it can speak here. Some need a paid ElevenLabs plan."}));
        }
        let (mut items, mut tok): (Vec<Value>, String) = Default::default();
        for _ in 0..5 {
            let mut q = vec![("page_size", "100"), ("search", search)];
            if !tok.is_empty() {
                q.push(("next_page_token", &tok));
            }
            let j = match el(&format!("/v2/voices?{}", urlencode(&q)), &v, None) {
                Err(e) if items.is_empty() && e.http.as_ref().is_some_and(|h| h.0 == 404) => {
                    let mut j = el("/v1/voices", &v, None)?;
                    j.put("has_more", false);
                    j
                }
                r => r?,
            };
            for i in j.arr("voices") {
                let id = i.need("voice_id")?;
                let labels = std::iter::once(i.str_or("category", "")).chain(i.g("labels").as_object().into_iter().flatten().map(|(_, v)| or_s(v))).collect();
                items.push(json!({"id": id, "name": if i.has("name") { i.g("name") } else { id }, "tags": joined(labels), "preview": or_s(i.g("preview_url"))}));
            }
            tok = or_s(j.g("next_page_token"));
            if !j.t("has_more") || tok.is_empty() {
                break;
            }
        }
        if !search.is_empty() {
            let hit: Vec<Value> = items.iter().filter(|i| format!("{} {}", i.s("name"), i.s("tags")).to_lowercase().contains(&low)).cloned().collect();
            if !hit.is_empty() {
                items = hit;
            }
        }
        let note = format!("{} voice(s) in your ElevenLabs account.", items.len());
        Ok(json!({"kind": "elevenlabs", "key_from": src, "current": cur, "items": items, "note": note}))
    };
    go().map_err(|e| if e.is_value() { e } else { Ex::value(format!("{} (A key limited to Text to Speech cannot list voices. Give the key the Voices permission, or type the Voice ID by hand.)", explain("elevenlabs", &e))) })
}
/// Play a provider's own voice sample. Only addresses that the voice list itself returned are fetched.
pub fn preview(url: &str) -> R<Reply> {
    if !PREVIEWS.lock().unwrap().contains(url) {
        bail!("Load the voice list again, then press Preview.");
    }
    let mut a = Ask::get(url, 25.0).head("User-Agent", "AVT/1.5");
    a.max = 3_000_000;
    let r = fetch::open(a).map_err(|e| Ex::value(format!("The sample could not be downloaded ({}).", e.name)))?;
    let ct = or(r.h("Content-Type"), "audio/mpeg").split(';').next().unwrap().to_string();
    Ok(Reply::bytes(r.body, &ct))
}
/// Speech models the saved key can use, straight from the provider.
pub fn models() -> R {
    let (v, _) = cfg();
    let cur = fit(v.clone()).s("model").to_string();
    match v.s("kind") {
        "elevenlabs" => {
            if !v.t("key") {
                bail!("Paste and save your ElevenLabs API key first.");
            }
            let j = el("/v1/models", &v, None).map_err(|e| explain("elevenlabs", &e))?;
            let can = |m: &&Value| !m.has("can_do_text_to_speech") || m.t("can_do_text_to_speech");
            let items: Vec<Value> = j.as_array().into_iter().flatten().filter(can).map(|m| json!({"id": m.g("model_id"), "name": if m.has("name") { m.g("name") } else { m.g("model_id") }, "tags": cut(&or_s(m.g("description")), 120)})).collect();
            Ok(json!({"kind": "elevenlabs", "current": or(&cur, "eleven_multilingual_v2"), "items": items}))
        }
        "openai" => {
            let official = ["", OPENAI].contains(&v.s("url").trim_end_matches('/'));
            let mut items: Vec<String> = if official { T.arr("OPENAI_MODELS").iter().map(pystr).collect() } else { vec![] };
            let mut source = if official { "documented" } else { "manual" };
            if v.t("key") {
                let u = format!("{}/models", base(&v, OPENAI));
                if let Ok(j) = fetch::open(Ask::get(&u, 20.0).head("Authorization", &format!("Bearer {}", v.s("key"))).head("User-Agent", "AVT/1.5")).and_then(|r| r.json()) {
                    let mut live: Vec<String> = j.arr("data").iter().map(|m| m.s("id").to_string()).filter(|m| m.contains("tts")).collect();
                    live.sort();
                    if !live.is_empty() {
                        live.dedup();
                        items = live;
                        source = "provider";
                    }
                }
            }
            Ok(json!({"kind": "openai", "source": source, "current": or(&cur, "gpt-4o-mini-tts"), "items": items.iter().map(|m| json!({"id": m, "name": m, "tags": ""})).collect::<Vec<_>>()}))
        }
        _ => Ok(json!({"kind": "custom", "current": cur, "items": []})),
    }
}
/// Copy a public Voice Library voice into the user's ElevenLabs account so the API may speak with it.
pub fn add_shared(owner: &Value, vid: &Value, name: &Value) -> R {
    let (v, _) = cfg();
    if v.s("kind") != "elevenlabs" || !v.t("key") {
        bail!("Choose ElevenLabs and save its API key first.");
    }
    let (owner, vid) = (pystr(owner), pystr(vid));
    let good = |s: &str| rx!(r"\A[A-Za-z0-9]{8,80}\z").is_match(s);
    if !good(&owner) || !good(&vid) {
        bail!("That voice cannot be added.");
    }
    let name = if truthy(name) { pystr(name) } else { "AVT voice".into() };
    let j = el(&format!("/v1/voices/add/{owner}/{vid}"), &v, Some(json!({"new_name": cut(&name, 60)})))
        .map_err(|e| Ex::value(format!("{} (Adding library voices needs a key with the Voices permission, and some voices need a paid plan.)", explain("elevenlabs", &e))))?;
    Ok(json!({"id": if j.t("voice_id") { j.g("voice_id").clone() } else { vid.into() }}))
}
/// What AVT will actually send, without revealing the key, plus the problems it can see.
pub fn diag(live: bool) -> Value {
    let s = net::get();
    let raw = s.g("voice");
    let (v, src) = cfg();
    let k = v.s("key");
    let n = k.chars().count();
    let mut p: Vec<String> = vec![];
    if raw.s("mode") != "api" {
        p.push("Voice source is not 'A voice API'. Choose it and press Save voice.".into());
    }
    if raw.t("key") && raw.s("key") != k {
        p.push("The saved key contained extra characters (spaces, quotes or the ******** placeholder). AVT now removes them automatically.".into());
    }
    if v.s("kind") != "custom" && k.is_empty() {
        p.push("No voice API key is saved.".into());
    }
    if v.s("kind") == "elevenlabs" {
        let l = looks(k);
        if matches!(l, "openai" | "anthropic") {
            p.push(format!("The saved key looks like an {l} key (it starts with {}), not an ElevenLabs key. ElevenLabs keys start with sk_ (underscore).", cut(k, 6)));
        }
        if l == "unknown" {
            p.push(format!("The saved key is {n} characters and does not start with sk_. ElevenLabs secret keys start with sk_ and are about 51 characters. A 20-character value is usually a Voice ID or a key ID, not the key."));
        }
        if !v.t("voice") {
            p.push("No Voice ID is saved.".into());
        }
        if looks(v.s("voice")) == "elevenlabs" {
            p.push("The Voice ID field contains something that looks like an API key. The two fields may be swapped.".into());
        }
        if v.t("url") && !v.s("url").contains("elevenlabs") {
            p.push(format!("The address is {}, which is not ElevenLabs. Leave it empty to use {EL_URL}.", v.s("url")));
        }
    }
    let f = fit(v.clone());
    if f.s("model") != v.s("model") {
        p.push(format!("The saved model '{}' belongs to another voice service. AVT uses this service's default model instead. Pick a model from the list to remove this note.", v.s("model")));
    }
    if f.s("voice") != v.s("voice") && v.s("kind") == "openai" {
        p.push(format!("The saved voice '{}' is not an OpenAI voice, so AVT speaks with '{}'. Pick a voice from the list.", v.s("voice"), f.s("voice")));
    }
    let (addr, model) = match f.s("kind") {
        "elevenlabs" => (EL_URL, "eleven_multilingual_v2"),
        "openai" => (OPENAI, "gpt-4o-mini-tts"),
        _ => ("", ""),
    };
    let live = if !live { Value::Null } else {
        match tts("Test.", &Value::Null, &Value::Null) {
            Ok(r) => json!({"ok": true, "detail": format!("The service returned {} bytes of {}. The key and voice work.", if let crate::http::Body::Bytes(b) = &r.body { b.len() } else { 0 }, r.ctype)}),
            Err(e) => json!({"ok": false, "detail": e.msg}),
        }
    };
    json!({"mode": raw.g("mode"), "provider": f.g("kind"), "provider_saved": raw.g("kind"), "address": or(f.s("url"), addr), "header": if f.s("kind") == "elevenlabs" { "xi-api-key" } else { "Authorization: Bearer" },
        "key_saved": !k.is_empty(), "key_from": src, "key_length": n, "key_starts": cut(k, 3), "key_ends": tail(k, 4), "key_looks_like": looks(k), "voice": f.g("voice"), "model": or(f.s("model"), model), "problems": p, "live": live})
}
