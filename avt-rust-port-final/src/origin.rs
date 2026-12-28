//! avt_origin.py: where an outside address really sits in the path to AVT, told honestly. A VPN or proxy cannot be unmasked
//! from the server side; this only uses signals that are real (provider flags, cached reputation, network owner, logged hops).
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{bail, geo, ipaddr, plus, q, q1, rx, ui};
use regex::Regex;
use std::sync::LazyLock;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/origin.json")).unwrap());
static FWD: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("FWD")));

fn geo_of(ip: &str) -> Value {
    let g = plus::intel_cached(ip).g("geo").clone();
    if !g.g("lat").is_null() || g.t("isp") || g.t("org") { g } else { geo::offline(ip).unwrap_or(json!({})) }
}
fn cached(ip: &str, src: &str) -> R {
    Ok(q1!("SELECT data, ts FROM ioc_cache WHERE value=? AND src=?", ip, src)?.map_or(Value::Null, |r| loads_or(r.s("data"), Value::Null)))
}
/// The network owner's name; a bare AS number only when there is nothing better
fn owner_of(geo: &Value, abuse: &Value, vt: &Value) -> String {
    let names = [geo.g("isp"), geo.g("org"), geo.g("as"), abuse.g("isp"), vt.g("network")];
    let named = names.into_iter().filter(|s| truthy(s)).map(pystr).find(|s| !rx!(r"\AAS?\d+\z").is_match(s.trim()));
    named.unwrap_or_else(|| if vt.t("as_owner") { pystr(vt.g("as_owner")) } else { or_s(geo.g("as")) })
}
fn is_public(ip: &str) -> bool {
    ipaddr::ip(ip).is_ok_and(|a| !(ipaddr::is_private(a) || a.is_loopback() || ipaddr::is_link_local(a) || a.is_multicast() || ipaddr::is_reserved(a) || a.is_unspecified()))
}
/// Honest origin read for one address: tor, vpn, hosting, mobile, direct or internal
fn classify(ip: &str) -> R {
    let ip = ip.trim();
    if ipaddr::ip(ip).is_err() {
        bail!("Enter an IP address.");
    }
    let doc = ui::is_doc(ip);
    if !is_public(ip) && !doc {
        return Ok(json!({"ip": ip, "type": "internal", "label": "Inside the network", "masked": false, "owner": "", "signals": ["This is a private or local address, not an outside source."]}));
    }
    let (geo, abuse, vt) = (geo_of(ip), cached(ip, "abuse")?, cached(ip, "vt")?);
    let owner = owner_of(&geo, &abuse, &vt);
    let lo = owner.to_lowercase();
    let (mut sig, mut t, mut masked): (Vec<String>, &str, bool) = (vec![], "unknown", false);
    if abuse.t("tor") {
        (t, masked) = ("tor", true);
        sig.push("AbuseIPDB lists this as a Tor exit node.".into());
    }
    if geo.t("proxy") {
        masked = true;
        t = if t == "tor" { t } else { "vpn" };
        sig.push("The geolocation provider flags this address as a proxy or VPN.".into());
    }
    if geo.t("hosting") && !matches!(t, "tor" | "vpn") {
        (t, masked) = ("hosting", true);
        sig.push("The geolocation provider flags this as a hosting or datacenter range.".into());
    }
    let usage = or_s(abuse.g("usage"));
    if !usage.is_empty() && t == "unknown" {
        let u = usage.to_lowercase();
        if ["data center", "hosting", "transit"].iter().any(|k| u.contains(k)) {
            (t, masked) = ("hosting", true);
        }
        sig.push(format!("AbuseIPDB usage type: {usage}."));
    }
    let known = |list: &str| T.arr(list).iter().any(|k| lo.contains(k.as_str().unwrap()));
    if t == "unknown" && !lo.is_empty() {
        if known("VPN_OWNERS") {
            (t, masked) = ("vpn", true);
            sig.push(format!("The network owner ({owner}) is a known VPN provider."));
        } else if known("HOSTING_OWNERS") {
            (t, masked) = ("hosting", true);
            sig.push(format!("The network owner ({owner}) is a hosting or cloud provider, not a consumer line."));
        } else if known("MOBILE_HINT") || geo.t("mobile") {
            t = "mobile";
            sig.push(format!("The network owner ({owner}) looks like a mobile carrier."));
        }
    }
    if t == "unknown" && geo.t("mobile") {
        t = "mobile";
        sig.push("The geolocation provider flags this as a mobile network.".into());
    }
    if t == "unknown" {
        t = "direct";
        if doc {
            sig.push("This is a sample address used by demo data; it has no real network owner.".into());
            sig.push("In demo data this stands in for a direct connection.".into());
        } else {
            sig.push(format!("No VPN, proxy or Tor signal. This looks like a direct connection from {}, but AVT cannot be certain.", if owner.is_empty() { "an ordinary network" } else { &owner }));
        }
    }
    let label = match t {
        "tor" => "Tor exit — true origin hidden",
        "vpn" => "VPN / proxy — true origin hidden",
        "hosting" => "Hosting / datacenter — likely a relay",
        "mobile" => "Mobile carrier network",
        _ => "No proxy signal (possible direct connection)",
    };
    let parts = [geo.g("city"), geo.g("regionName"), geo.g("country")];
    let text = parts.iter().filter(|p| truthy(p)).map(|p| pystr(p)).collect::<Vec<_>>().join(", ");
    let place = json!({"city": parts[0], "region": parts[1], "country": parts[2], "cc": geo.g("country_code"), "lat": geo.g("lat"), "lon": geo.g("lon"), "text": if text.is_empty() { "Place unknown" } else { &text }});
    Ok(json!({"ip": ip, "type": t, "label": label, "masked": masked, "owner": owner, "place": place, "forwarded": forwarded_for(ip)?,
        "services": {"geo_proxy": geo.t("proxy"), "geo_hosting": geo.t("hosting"), "tor": abuse.t("tor"), "abuse_usage": if usage.is_empty() { Value::Null } else { usage.into() }, "has_reputation": truthy(&abuse) || truthy(&vt)},
        "signals": sig, "note": if masked { "This is where the relay sits, not where the attacker is." } else { "This is the connecting address's own location, as far as AVT can tell." },
        "honest": "AVT cannot reveal the real address behind a VPN, proxy or Tor relay; no server-side tool can. It shows the relay, flags it, and surfaces any earlier hop that is actually recorded in the logs."}))
}
/// Earlier addresses that appear with this one in a forwarding chain in the logs or incidents. A hostile proxy can forge
/// them, so they are shown, not trusted.
fn forwarded_for(ip: &str) -> R<Vec<String>> {
    let (mut out, like): (Vec<String>, String) = (vec![], format!("%{ip}%"));
    let mut rows = q!("SELECT msg FROM logs WHERE msg LIKE ? ORDER BY id DESC LIMIT 200", like)?;
    rows.extend(q!("SELECT evidence msg FROM incidents WHERE evidence LIKE ? ORDER BY ts DESC LIMIT 100", like)?);
    for r in &rows {
        for m in FWD.captures_iter(r.s("msg")) {
            for hop in rx!(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").find_iter(&m[1]).map(|h| h.as_str()) {
                if hop != ip && !out.iter().any(|o| o == hop) && (ui::is_doc(hop) || is_public(hop)) {
                    out.push(hop.into());
                }
            }
        }
    }
    out.truncate(8);
    Ok(out)
}
/// Give each attack-map point a compact origin read, from cached data only, so the map can badge VPN, Tor and hosting.
pub fn enhance_points(points: &mut [Value]) {
    for p in points {
        let ips: Vec<String> = p.arr("ips").iter().map(pystr).collect();
        let Some(c) = ips.first().and_then(|ip| classify(ip).ok()) else { continue };
        p.put("origin", json!({"type": c.g("type"), "label": c.g("label"), "masked": c.g("masked"), "owner": c.g("owner")}));
        let mut fwd = vec![];
        for hop in ips.iter().flat_map(|ip| forwarded_for(ip).unwrap_or_default()) {
            if !fwd.contains(&hop) {
                fwd.push(hop);
            }
        }
        fwd.truncate(6);
        if !fwd.is_empty() {
            p.put("forwarded", fwd);
        }
    }
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if m != "GET" || !s.starts_with(&["api", "x", "origin"]) {
        return Ok(None);
    }
    ok(classify(&if d.t("ip") { pystr(d.g("ip")) } else { s.get(3).unwrap_or(&"").to_string() })?)
}
