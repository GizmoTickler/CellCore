//! Edit the modem's own data profiles (3GPP, over `QMI_WDS`): APN, IP type and the sign-in some
//! carriers ask for. The gateway starts its data session, and each VLAN slice, from one of them.

use std::time::Duration;

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    response::Response,
};
use serde::Deserialize;
use tokio::sync::mpsc;

use super::{hub, multipdn};
use crate::{
    admin::{audit, bad, conflict, fail, mutate_lock, ok},
    http::HttpCtx,
    qmi::{
        QmiError, QmiIndication, SVC_WDS, qrtr,
        wds::{self, WdsProfileParams, WdsProfileSummary},
    },
};

/// The network registers with this one; without it there is no service at all.
const ATTACH_PROFILE: u8 = 1;
const MAX_INDEX: u8 = 24;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProfileReq {
    /// The profile to change; a new one is made without it.
    #[serde(default)]
    index: Option<u8>,
    #[serde(default)]
    name: String,
    apn: String,
    /// `IPV4`, `IPV6` or `IPV4V6`.
    pdp_type: String,
    /// `NONE`, `PAP`, `CHAP` or `PAP_OR_CHAP`.
    auth: String,
    #[serde(default)]
    username: String,
    /// Left out: the stored password stays.
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, PartialEq)]
struct Checked {
    name: String,
    apn: String,
    pdp_type: u8,
    auth: u8,
    username: String,
    password: Option<String>,
}

impl Checked {
    fn params(&self) -> WdsProfileParams<'_> {
        WdsProfileParams {
            name: Some(&self.name),
            pdp_type: Some(self.pdp_type),
            apn: Some(&self.apn),
            username: Some(&self.username),
            password: self.password.as_deref(),
            auth: Some(self.auth),
        }
    }
}

fn printable(what: &str, s: &str, max: usize) -> Result<String, String> {
    if s.len() > max || s.chars().any(char::is_control) {
        return Err(format!("{what} can have up to {max} characters and no line breaks"));
    }
    Ok(s.to_string())
}

fn check(req: &ProfileReq) -> Result<Checked, String> {
    if req.index.is_some_and(|i| !(1..=MAX_INDEX).contains(&i)) {
        return Err(format!("profiles are numbered 1 to {MAX_INDEX}"));
    }
    let pdp_type = match req.pdp_type.as_str() {
        "IPV4" => 0,
        "IPV6" => 2,
        "IPV4V6" => 3,
        other => return Err(format!("unknown IP type {other:?} (IPV4, IPV6 or IPV4V6)")),
    };
    let auth = match req.auth.as_str() {
        "NONE" => 0,
        "PAP" => 1,
        "CHAP" => 2,
        "PAP_OR_CHAP" => 3,
        other => return Err(format!("unknown sign-in method {other:?} (NONE, PAP, CHAP or PAP_OR_CHAP)")),
    };
    let apn = crate::profiles::validate_apn(&req.apn)?;
    let username = printable("the user name", req.username.trim(), 127)?;
    let password = req.password.as_deref().map(|p| printable("the password", p, 127)).transpose()?;
    if auth != 0 && username.is_empty() {
        return Err("a sign-in needs a user name".into());
    }
    let name = printable("the name", req.name.trim(), 30)?;
    Ok(Checked {
        name: if name.is_empty() { apn.chars().take(30).collect() } else { name },
        apn,
        pdp_type,
        auth,
        // Without a sign-in nothing of it stays behind.
        username: if auth == 0 { String::new() } else { username },
        password: if auth == 0 { Some(String::new()) } else { password },
    })
}

async fn client() -> Result<std::sync::Arc<qrtr::QrtrServiceClient>, QmiError> {
    let (tx, _rx) = mpsc::channel::<QmiIndication>(4);
    qrtr::shared_bus()?.open_service(SVC_WDS, "WDS_PROFILES", tx, Duration::from_secs(3)).await
}

fn modem_said_no(e: &QmiError) -> Response {
    fail(axum::http::StatusCode::BAD_GATEWAY, format!("The modem did not take it: {e}"))
}

/// Show the list as it is now, not as it was at the last regular look.
async fn show(profiles: Vec<WdsProfileSummary>) {
    std::sync::Arc::make_mut(&mut *hub().snapshot.write().await).profiles = profiles;
    super::PROFILES_STALE.store(true, std::sync::atomic::Ordering::Release);
}

/// Sessions started from this profile only take the change when they start again.
async fn restart_users(index: u8) -> Option<&'static str> {
    multipdn::profile_changed(index).await;
    let h = hub();
    if h.config.read().await.profile_index == index && super::trigger_native_reconnect_if_active().await {
        return Some("The data session starts again with it.");
    }
    None
}

pub(super) async fn post_profile(State(ctx): State<HttpCtx>, Json(req): Json<ProfileReq>) -> Response {
    let wanted = match check(&req) {
        Ok(w) => w,
        Err(e) => return bad(e),
    };
    let _g = mutate_lock().await;
    let cli = match client().await {
        Ok(c) => c,
        Err(e) => return modem_said_no(&e),
    };
    let before = match wds::list_profiles(cli.as_ref()).await {
        Ok(l) => l,
        Err(e) => return modem_said_no(&e),
    };
    let index = match req.index {
        Some(i) if !before.iter().any(|p| p.index == i) => return bad(format!("the modem has no profile {i}")),
        Some(i) => wds::modify_profile_settings(cli.as_ref(), i, &wanted.params()).await.map(|()| i),
        None => wds::create_profile(cli.as_ref(), &wanted.params()).await,
    };
    let index = match index {
        Ok(i) => i,
        Err(e) => return modem_said_no(&e),
    };
    // The modem can answer "done" and keep something else.
    let after = wds::list_profiles(cli.as_ref()).await.unwrap_or_default();
    let stored = after.iter().find(|p| p.index == index).cloned();
    let took = stored.as_ref().is_some_and(|p| p.apn.eq_ignore_ascii_case(&wanted.apn));
    if !after.is_empty() {
        show(after).await;
    }
    audit(&ctx, format!("modem data profile {index} saved (APN {}, sign-in {})", wanted.apn, req.auth));
    if !took {
        return fail(axum::http::StatusCode::BAD_GATEWAY, "The modem accepted the profile but does not show it");
    }
    let note = restart_users(index).await;
    ok(serde_json::json!({ "status": "ok", "profile": stored, "note": note }))
}

fn why_not_delete(index: u8, main: u8, slice: Option<String>) -> Option<String> {
    if index == ATTACH_PROFILE {
        return Some("Profile 1 is the one the modem registers with; it can be changed, not deleted".into());
    }
    if index == main {
        return Some(format!("The data session uses profile {index}. Choose another one first"));
    }
    slice.map(|s| format!("The VLAN slice {s} uses profile {index}. Change the slice first"))
}

pub(super) async fn delete_profile(State(ctx): State<HttpCtx>, AxumPath(index): AxumPath<u8>) -> Response {
    let _g = mutate_lock().await;
    let main = hub().config.read().await.profile_index;
    if let Some(e) = why_not_delete(index, main, multipdn::slice_with_profile(index)) {
        return conflict(e);
    }
    let cli = match client().await {
        Ok(c) => c,
        Err(e) => return modem_said_no(&e),
    };
    if let Err(e) = wds::delete_profile(cli.as_ref(), index).await {
        return modem_said_no(&e);
    }
    if let Ok(list) = wds::list_profiles(cli.as_ref()).await {
        show(list).await;
    }
    audit(&ctx, format!("modem data profile {index} deleted"));
    ok(serde_json::json!({ "status": "ok", "deleted": index }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(json: serde_json::Value) -> ProfileReq {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn a_profile_is_checked_before_the_modem_sees_it() {
        let c = check(&req(serde_json::json!({
            "apn": "iot.carrier", "pdpType": "IPV4V6", "auth": "CHAP", "username": "u", "password": "p"
        })))
        .unwrap();
        assert_eq!((c.pdp_type, c.auth, c.name.as_str()), (3, 2, "iot.carrier"));
        assert_eq!(c.password.as_deref(), Some("p"));

        // A password that is not sent stays; without a sign-in, both are cleared.
        let keep = check(&req(serde_json::json!({ "index": 2, "apn": "a", "pdpType": "IPV6", "auth": "PAP", "username": "u" }))).unwrap();
        assert_eq!(keep.password, None);
        let none = check(&req(serde_json::json!({ "index": 2, "apn": "a", "pdpType": "IPV4", "auth": "NONE", "username": "u" }))).unwrap();
        assert_eq!((none.username.as_str(), none.password.as_deref()), ("", Some("")));

        for (bad, why) in [
            (serde_json::json!({ "apn": "a", "pdpType": "IPV4", "auth": "PAP" }), "user name"),
            (serde_json::json!({ "apn": "a b", "pdpType": "IPV4", "auth": "NONE" }), "APN"),
            (serde_json::json!({ "apn": "a", "pdpType": "PPP", "auth": "NONE" }), "IP type"),
            (serde_json::json!({ "index": 25, "apn": "a", "pdpType": "IPV4", "auth": "NONE" }), "numbered"),
            (serde_json::json!({ "apn": "a", "pdpType": "IPV4", "auth": "PAP", "username": "u\n" , "password": "x\ny"}), "line breaks"),
        ] {
            let e = check(&req(bad)).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn a_profile_in_use_is_not_deleted() {
        assert!(why_not_delete(1, 3, None).is_some());
        assert!(why_not_delete(3, 3, None).is_some());
        assert!(why_not_delete(4, 3, Some("Meters".into())).unwrap().contains("Meters"));
        assert!(why_not_delete(4, 3, None).is_none());
    }
}
