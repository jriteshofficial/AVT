//! avt_cloud.py: cloud activity connectors. AWS CloudTrail through the LookupEvents API (Signature Version 4) and the Azure
//! Activity Log through the Azure Monitor REST API. Rules look for the changes attackers make in a cloud account.
use crate::auth::hmac_sha256;
use crate::connect::{Send, emit, http, when};
use crate::py::*;
use crate::uconn::alert;
use crate::{db, rx};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/cloud.json")).unwrap());
/// Every rule below, for the ATT&CK coverage map
pub fn rule_list() -> &'static [Value] {
    T.arr("RULE_LIST")
}
type Rule = (&'static str, String, &'static str, &'static str, &'static str);
type Synced = R<(i64, Value)>;
fn rule(id: &'static str, name: impl Into<String>, sev: &'static str, mitre: &'static str, tactic: &'static str) -> Option<Rule> {
    Some((id, name.into(), sev, mitre, tactic))
}
fn low_json(v: &Value) -> String {
    if truthy(v) { dumps_sorted(v).to_lowercase() } else { "{}".into() }
}
fn plain_ip(ip: &str) -> &str {
    if rx!(r"\A[\d.:a-fA-F]+\z").is_match(ip) { ip } else { "" }
}
fn or<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() { b } else { a }
}

// ------------------------------------------------------------------ AWS Signature Version 4
/// The Authorization header value. Header names are lower case and include host and x-amz-date.
#[allow(clippy::too_many_arguments)]
fn sigv4(method: &str, path: &str, query: &[(&str, &str)], headers: &[(&str, &str)], body: &[u8], ak: &str, sk: &str, region: &str, service: &str, amz: &str) -> String {
    let date = &amz[..8];
    let mut hs: Vec<(&str, String)> = headers.iter().map(|(k, v)| (*k, v.split_whitespace().collect::<Vec<_>>().join(" "))).collect();
    hs.sort();
    let mut query = query.to_vec();
    query.sort();
    let q = query.iter().map(|(k, v)| format!("{}={}", quote(k, "-_.~"), quote(v, "-_.~"))).collect::<Vec<_>>().join("&");
    let names = hs.iter().map(|h| h.0).collect::<Vec<_>>().join(";");
    let canon = [method, &quote(or(path, "/"), "/-_.~"), &q, &hs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect::<String>(), &names, &sha256(body)].join("\n");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = ["AWS4-HMAC-SHA256", amz, &scope, &sha256(canon)].join("\n");
    let key = [date, region, service, "aws4_request"].iter().fold(format!("AWS4{sk}").into_bytes(), |k, m| hmac_sha256(&k, m.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={names}, Signature={}", hex(&hmac_sha256(&key, sts.as_bytes())))
}
fn aws_call(cfg: &Value, body: &Value) -> R {
    let region = or_s(cfg.g("region"));
    let region = region.trim();
    if !rx!(r"\A[a-z]{2}(-gov)?-[a-z]+-\d\z").is_match(region) {
        return Err(Ex::runtime("enter an AWS region such as us-east-1"));
    }
    if !cfg.t("access_key_id") || !cfg.t("secret_access_key") {
        return Err(Ex::runtime("enter the access key ID and the secret access key"));
    }
    // test stand-in only (operator-set)
    let url = db::env("AVT_AWS_ENDPOINT").filter(|u| !u.is_empty()).unwrap_or_else(|| format!("https://cloudtrail.{region}.amazonaws.com/"));
    let rest = url.split_once("://").map_or("", |u| u.1);
    let (host, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
    let (raw, amz) = (dumps(body).into_bytes(), strftime_utc("%Y%m%dT%H%M%SZ", now()));
    let mut h = vec![("host", host), ("x-amz-date", &amz), ("content-type", "application/x-amz-json-1.1"), ("x-amz-target", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents")];
    if cfg.t("session_token") {
        h.push(("x-amz-security-token", cfg.s("session_token")));
    }
    let sig = sigv4("POST", path, &[], &h, &raw, cfg.s("access_key_id").trim(), cfg.s("secret_access_key").trim(), region, "cloudtrail", &amz);
    h.push(("authorization", &sig));
    http(cfg, "POST", &url, &h[1..], Send::Raw(raw), 12.0)
}
fn aws_events(cfg: &Value, since: f64, limit: usize) -> R<Vec<Value>> {
    let (mut out, mut token) = (vec![], Value::Null);
    for _ in 0..10 {
        let mut body = json!({"StartTime": since as i64, "EndTime": now() as i64 + 60, "MaxResults": 50});
        if truthy(&token) {
            body.put("NextToken", token);
        }
        let j = aws_call(cfg, &body)?;
        for e in j.arr("Events") {
            let mut ct = loads_or(&e.or_str("CloudTrailEvent", "{}"), json!({}));
            for (k, from) in [("eventName", "EventName"), ("eventSource", "EventSource"), ("eventID", "EventId")] {
                if !ct.has(k) {
                    ct.put(k, e.g(from).clone());
                }
            }
            ct.put("_time", if e.t("EventTime") { float(e.g("EventTime"))? } else { now() });
            ct.put("_user", or_s(e.g("Username")));
            out.push(ct);
        }
        token = j.g("NextToken").clone();
        if !truthy(&token) || out.len() >= limit {
            break;
        }
    }
    Ok(out)
}
fn aws_rule(e: &Value) -> Option<Rule> {
    let (n, ui) = (e.s("eventName"), e.g("userIdentity"));
    if n == "ConsoleLogin" {
        return if ui.s("type") == "Root" {
            rule("aws_root_login", "Root account signed in to the console", "high", "T1078.004 Cloud Accounts", "Privilege Escalation")
        } else if e.g("responseElements").s("ConsoleLogin") == "Failure" {
            rule("aws_login_failed", "Console sign-in failed", "medium", "T1110 Brute Force", "Credential Access")
        } else if e.g("additionalEventData").s("MFAUsed") == "No" {
            rule("aws_login_no_mfa", "Console sign-in without MFA", "medium", "T1078.004 Cloud Accounts", "Initial Access")
        } else {
            None
        };
    }
    if e.t("errorCode") {
        return None;
    }
    if T.arr("AWS_LOGOFF").iter().any(|v| v == n) {
        return rule("aws_logging_off", format!("Cloud logging or detection changed: {n}"), "critical", "T1562.008 Disable or Modify Cloud Logs", "Defense Evasion");
    }
    if T.arr("AWS_IAM").iter().any(|v| v == n) {
        let high = matches!(n, "CreateAccessKey" | "AttachUserPolicy" | "AttachRolePolicy" | "PutUserPolicy" | "PutRolePolicy" | "CreatePolicyVersion");
        return rule("aws_iam_change", format!("IAM change: {n}"), if high { "high" } else { "medium" }, "T1098.001 Additional Cloud Credentials", "Persistence");
    }
    let rp = e.g("requestParameters");
    let s = low_json(rp);
    let any = |w: &[&str]| w.iter().any(|w| s.contains(w));
    match n {
        "PutBucketPolicy" | "PutBucketAcl" | "DeletePublicAccessBlock" | "PutPublicAccessBlock" | "PutBucketPublicAccessBlock" | "DeleteBucketPublicAccessBlock"
            if n.starts_with("Delete") || any(&["\"principal\": \"*\"", "allusers", "\"blockpublicacls\": false", "\"restrictpublicbuckets\": false"]) =>
        {
            rule("aws_public_storage", format!("S3 bucket may be public: {n} on {}", rp.str_or("bucketName", "?")), "high", "T1530 Data from Cloud Storage", "Collection")
        }
        "AuthorizeSecurityGroupIngress" | "ModifySecurityGroupRules" if any(&["0.0.0.0/0", "::/0"]) => rule("aws_open_firewall", "Security group opened to the whole internet", "high", "T1562.007 Disable or Modify Cloud Firewall", "Defense Evasion"),
        "DisableKey" | "ScheduleKeyDeletion" => rule("aws_kms_disable", format!("Encryption key {n}"), "high", "T1485 Data Destruction", "Impact"),
        _ => None,
    }
}
fn aws_to_ev(e: &Value, cfg: &Value) -> Value {
    let ui = e.g("userIdentity");
    let who = [ui.s("arn"), e.s("_user"), ui.s("type"), "unknown"].into_iter().find(|w| !w.is_empty()).unwrap();
    let ip = or_s(e.g("sourceIPAddress"));
    let from = or(&ip, "?");
    let ts = if e.t("_time") { e.f("_time") } else { when(e.g("eventTime")) };
    let mut ev = json!({"ts": ts, "src_ip": plain_ip(&ip), "host": format!("AWS {}", or_s(e.g("recipientAccountId"))).trim(), "domain": "", "proto": "", "sig_id": null});
    let (name, src) = (pystr(e.g("eventName")), or_s(e.g("eventSource")));
    ev.merge(&match aws_rule(e) {
        None => json!({"kind": "cloud", "sev": "low", "sig": format!("{name} ({})", src.split('.').next().unwrap()), "msg": format!("{who} from {from}"), "alert": false}),
        Some((rid, title, sev, mitre, tactic)) => {
            let region = if e.t("awsRegion") { e.g("awsRegion") } else { cfg.g("region") };
            let req = if e.t("requestParameters") { dumps(e.g("requestParameters")) } else { "{}".into() };
            json!({"kind": rid, "sev": sev, "sig": title, "msg": format!("{name} by {who} from {from} in {}", pystr(region)), "alert": alert(sev, cfg), "rule": "cloud", "mitre": mitre, "tactic": tactic, "sig_id": format!("{rid}:{who}"),
                "extra": [format!("CloudTrail event {}: {name} on {}", pystr(e.g("eventID")), pystr(e.g("eventSource"))), format!("Request: {}", cut(&req, 300))]})
        }
    });
    ev
}
pub fn test_aws(cfg: &Value) -> R {
    let evs = aws_events(cfg, now() - 3600.0, 50)?;
    Ok(json!({"events_last_hour": evs.len(), "region": cfg.g("region"), "can": ["sign-ins, IAM, logging, S3, security group and KMS rules", "incidents for risky changes"]}))
}
/// The events not seen before; the cursor keeps their ids (newest first) and the newest time.
fn only_new(evs: Vec<Value>, cur: &mut Value, id: &str, keep: usize, time: impl Fn(&Value) -> f64) -> Vec<Value> {
    let seen: HashSet<String> = cur.arr("ids").iter().map(pystr).collect();
    let t = evs.iter().map(&time).fold(cur.f("t"), f64::max);
    let new: Vec<Value> = evs.into_iter().filter(|e| !seen.contains(&pystr(e.g(id)))).collect();
    let ids: Vec<Value> = new.iter().map(|e| e.g(id).clone()).chain(cur.arr("ids").iter().cloned()).take(keep).collect();
    cur.put("ids", ids);
    cur.put("t", t);
    new
}
pub fn sync_aws(c: &Value, cfg: &Value, mut cur: Value) -> Synced {
    let since = (cur.f("t") - 300.0).max(now() - 86400.0); // CloudTrail can deliver up to ~15 minutes late; overlap and de-duplicate
    let new = only_new(aws_events(cfg, since, 500)?, &mut cur, "eventID", 3000, |e| e.f("_time"));
    Ok((emit(c, new.iter().map(|e| aws_to_ev(e, cfg)).collect())?, cur))
}

// ------------------------------------------------------------------ Azure Activity Log
static AZT: LazyLock<Mutex<HashMap<i64, (String, f64)>>> = LazyLock::new(Default::default);
fn az_mgmt() -> String {
    db::env("AVT_AZURE_MGMT").unwrap_or("https://management.azure.com".into())
}
fn az_token(c: &Value, cfg: &Value, again: bool) -> R<String> {
    let id = c.i("id");
    if let Some((t, _)) = AZT.lock().unwrap().get(&id).filter(|t| t.1 > now() + 60.0 && !again) {
        return Ok(t.clone());
    }
    for (k, lab) in [("tenant", "tenant ID"), ("client_id", "client (application) ID"), ("client_secret", "client secret"), ("subscription", "subscription ID")] {
        if !cfg.t(k) {
            return Err(Ex::runtime(format!("enter the {lab}")));
        }
    }
    let tenant = cfg.s("tenant").trim();
    if !rx!(r"\A(?:[0-9a-fA-F-]{36}|[a-z0-9.-]+\.onmicrosoft\.com)\z").is_match(tenant) {
        return Err(Ex::runtime("the tenant ID looks wrong (a GUID or name.onmicrosoft.com)"));
    }
    let body = urlencode(&[("grant_type", "client_credentials"), ("client_id", cfg.s("client_id").trim()), ("client_secret", cfg.s("client_secret")), ("scope", "https://management.azure.com/.default")]);
    let login = db::env("AVT_AZURE_LOGIN").unwrap_or("https://login.microsoftonline.com".into());
    let j = http(cfg, "POST", &format!("{login}/{}/oauth2/v2.0/token", quote(tenant, "/")), &[("Content-Type", "application/x-www-form-urlencoded")], Send::Raw(body.into_bytes()), 12.0)?;
    let t = or_s(j.g("access_token"));
    if t.is_empty() {
        return Err(Ex::runtime("Microsoft did not return an access token"));
    }
    let exp = now() + if j.t("expires_in") { int(j.g("expires_in"))? } else { 3000 } as f64;
    AZT.lock().unwrap().insert(id, (t.clone(), exp));
    Ok(t)
}
fn az_events(c: &Value, cfg: &Value, since: f64, limit: usize) -> R<Vec<Value>> {
    let (sub, mgmt) = (cfg.str_or("subscription", ""), az_mgmt());
    let sub = sub.trim();
    if !rx!(r"\A[0-9a-fA-F-]{36}\z").is_match(sub) {
        return Err(Ex::runtime("the subscription ID must be a GUID"));
    }
    let filter = format!("eventTimestamp ge '{}' and eventTimestamp le '{}'", iso_z(since), iso_z(now() + 60.0));
    let mut url = format!("{mgmt}/subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter={}", quote(&filter, "/"));
    let mut out = vec![];
    for _ in 0..10 {
        let go = |again| http(cfg, "GET", &url, &[("Authorization", &format!("Bearer {}", az_token(c, cfg, again)?))], Send::Nothing, 12.0);
        let j = go(false).or_else(|e| if e.msg.contains("(401)") { go(true) } else { Err(e) })?;
        out.extend(j.arr("value").iter().filter(|v| v.is_object()).cloned());
        url = or_s(j.g("nextLink"));
        if url.is_empty() || out.len() >= limit || !url.starts_with(&mgmt) {
            break;
        }
    }
    Ok(out)
}
fn az_rule(v: &Value) -> Option<Rule> {
    let (op, st) = (v.g("operationName").s("value").to_lowercase(), v.g("status").s("value").to_lowercase());
    if !matches!(st.as_str(), "" | "succeeded" | "accepted" | "started") {
        return None;
    }
    let body = low_json(v.g("properties"));
    match op.as_str() {
        "microsoft.authorization/roleassignments/write" => rule("az_role_assign", "Role assignment added", "high", "T1098.003 Additional Cloud Roles", "Persistence"),
        "microsoft.security/pricings/write" | "microsoft.insights/activitylogalerts/delete" => az_logging(),
        o if o.ends_with("/diagnosticsettings/delete") => az_logging(),
        "microsoft.network/networksecuritygroups/securityrules/write" if rx!(r#"sourceaddressprefix\\?"?\s*:\s*\\?"(\*|internet|0\.0\.0\.0/0)"#).is_match(&body) => rule("az_open_firewall", "Network security rule opened to the internet", "high", "T1562.007 Disable or Modify Cloud Firewall", "Defense Evasion"),
        "microsoft.storage/storageaccounts/write" if body.split_once("allowblobpublicaccess").is_some_and(|(_, r)| cut(r, 30).contains("true")) => rule("az_public_storage", "Storage account allows public access", "high", "T1530 Data from Cloud Storage", "Collection"),
        o if o.starts_with("microsoft.storage/storageaccounts/blobservices/containers/write") && rx!(r#"publicaccess\\?"?\s*:\s*\\?"(blob|container)"#).is_match(&body) => rule("az_public_storage", "Blob container made public", "high", "T1530 Data from Cloud Storage", "Collection"),
        "microsoft.keyvault/vaults/accesspolicies/write" => rule("az_keyvault_policy", "Key Vault access policy changed", "medium", "T1098 Account Manipulation", "Persistence"),
        "microsoft.compute/virtualmachines/runcommand/action" => rule("az_run_command", "Command run on a VM through Azure", "high", "T1651 Cloud Administration Command", "Execution"),
        "microsoft.keyvault/vaults/delete" | "microsoft.resources/subscriptions/resourcegroups/delete" => rule("az_mass_delete", format!("Deleted: {}", op.rsplit('/').nth(1).unwrap_or("")), "high", "T1485 Data Destruction", "Impact"),
        _ => None,
    }
}
fn az_logging() -> Option<Rule> {
    rule("az_logging_off", "Logging or Defender settings changed", "critical", "T1562.008 Disable or Modify Cloud Logs", "Defense Evasion")
}
fn az_to_ev(v: &Value, cfg: &Value) -> Value {
    let (who, ip, o, res) = (v.or_str("caller", "unknown"), or_s(v.g("httpRequest").g("clientIpAddress")), v.g("operationName"), or_s(v.g("resourceId")));
    let op = [o.s("localizedValue"), o.s("value"), "operation"].into_iter().find(|s| !s.is_empty()).unwrap();
    let short = cut(res.rsplit("/providers/").next().unwrap(), 140);
    let mut ev = json!({"ts": when(v.g("eventTimestamp")), "src_ip": plain_ip(&ip), "host": format!("Azure {}", cut(cfg.s("subscription"), 8)), "domain": "", "proto": ""});
    ev.merge(&match az_rule(v) {
        None => json!({"kind": "cloud", "sev": "low", "sig": cut(op, 120), "msg": format!("{who}: {short}"), "alert": false}),
        Some((rid, name, sev, mitre, tactic)) => json!({"kind": rid, "sev": sev, "sig": name, "msg": format!("{op} by {who} from {} on {short}", or(&ip, "?")), "alert": alert(sev, cfg), "rule": "cloud", "mitre": mitre, "tactic": tactic, "sig_id": format!("{rid}:{who}"),
            "extra": [format!("Azure activity {}: {op}", v.str_or("eventDataId", "")), format!("Resource: {}", cut(&res, 300))]}),
    });
    ev
}
pub fn test_az(c: &Value, cfg: &Value) -> R {
    let evs = az_events(c, cfg, now() - 3600.0, 100)?;
    Ok(json!({"events_last_hour": evs.len(), "can": ["role assignments, logging, network rules, storage, Key Vault and run-command rules", "incidents for risky changes"]}))
}
pub fn sync_az(c: &Value, cfg: &Value, mut cur: Value) -> Synced {
    let since = (cur.f("t") - 600.0).max(now() - 86400.0);
    let new = only_new(az_events(c, cfg, since, 1000)?, &mut cur, "eventDataId", 4000, |v| when(v.g("eventTimestamp")));
    Ok((emit(c, new.iter().map(|v| az_to_ev(v, cfg)).collect())?, cur))
}

#[cfg(test)]
mod tests {
    /// "get-vanilla" from the AWS Signature Version 4 test suite
    #[test]
    fn aws_signature() {
        let h = [("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")];
        let s = super::sigv4("GET", "/", &[], &h, b"", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", "20150830T123600Z");
        assert_eq!(s, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
    }
}
