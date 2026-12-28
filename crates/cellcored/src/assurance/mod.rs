//! Bounded snapshots only. The probe completion path owns incident transitions.
// No journal is opened by the daemon until the opt-in runner is enabled.
#[cfg(test)]
mod budget;
// Explicitly offline until a device can enforce the total on-wire cost.
#[cfg(all(test, target_os = "linux"))]
mod runner;

use crate::{
    admin::{ok, server},
    dataplane,
    state::mono_ms,
};
use axum::{extract::Query, response::Response};
use cellcore_model::{
    Family, Generation, Vantage, Verdict,
    incidents::{Change, History},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::LazyLock;

// Opaque daemon-lifetime cursor scope, unrelated to hardware or SIM identity.
static EPOCH: LazyLock<Option<String>> = LazyLock::new(|| {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).ok()?;
    Some(format!("{:032x}", u128::from_le_bytes(bytes)))
});

fn family(f: Family) -> &'static str {
    match f {
        Family::V4 => "v4",
        Family::V6 => "v6",
    }
}

fn generation(g: Generation) -> Value {
    json!({"boot":g.boot_epoch, "sim":g.sim, "bearer":g.bearer, "mode":g.mode})
}

fn change(c: Change) -> &'static str {
    match c {
        Change::Opened => "opened",
        Change::Recovered => "recovered",
        Change::Retired => "retired",
    }
}

pub(crate) async fn paths() -> Response {
    let Some(epoch) = EPOCH.as_deref() else {
        return server("Assurance epoch unavailable");
    };
    let (native, views) = dataplane::assurance_paths();
    let paths = views.map(|(v, g)| {
        let vantage = match v.vantage {
            Vantage::Gateway => "gateway",
            Vantage::Downstream => "downstream",
        };
        let (verdict, reason) = match v.verdict {
            _ if !native => ("unsupported", "native_inactive"),
            Verdict::Disconnected => ("disconnected", "no_bearer"),
            Verdict::Unsupported => ("unsupported", "passthrough"),
            Verdict::Unverified if v.vantage == Vantage::Downstream => {
                ("unverified", "no_router_evidence")
            }
            Verdict::Unverified => ("unverified", "no_observation"),
            Verdict::Stale => ("stale", "expired"),
            Verdict::Verified => ("verified", "transport_pass"),
            Verdict::Failed => ("failed", "transport_fail"),
        };
        json!({"family":family(v.family), "vantage":vantage, "generation":generation(g),
            "ageMs":v.age_ms, "verdict":verdict, "reasonCodes":[reason]})
    });
    ok(
        json!({"schemaVersion":1, "epoch":epoch, "coverage":if native { "gateway_transport" } else { "none" }, "paths":paths}),
    )
}

#[derive(Deserialize, Default)]
pub(crate) struct Page {
    after: Option<u64>,
    epoch: Option<String>,
}

fn page(history: &History, q: Page, epoch: &str, now: u64) -> Value {
    let after = q.after.unwrap_or(0);
    let cursor = history.cursor();
    let reset = (after != 0 && q.epoch.as_deref() != Some(epoch))
        || after > cursor
        || cursor.saturating_sub(after) > 64;
    let transitions: Vec<_> = history.since(if reset { 0 } else { after }).map(|t| {
        json!({"cursor":t.cursor, "id":t.id, "change":change(t.change), "ageMs":now.saturating_sub(t.at_ms)})
    }).collect();
    let incidents: Vec<_> = history.summaries().map(|s| {
        let state = s.end.map_or("open", |(_, c)| change(c));
        let nearby: Vec<_> = s.nearby_event_ids.into_iter().filter(|id| *id != 0).collect();
        json!({"id":s.id, "generation":generation(s.key.generation), "family":family(s.key.family),
            "vantage":"gateway", "service":"transport", "ageMs":now.saturating_sub(s.opened_ms),
            "endAgeMs":s.end.map(|(at,_)| now.saturating_sub(at)), "state":state,
            "nearbyEventIds":nearby, "reasonCodes":["transport_failure_streak"]})
    }).collect();
    json!({"schemaVersion":1, "epoch":epoch, "cursor":cursor, "reset":reset,
        "lostSummaries":history.lost_summaries, "lostTransitions":history.lost_events,
        "incidents":incidents, "transitions":transitions})
}

pub(crate) async fn incidents(Query(q): Query<Page>) -> Response {
    let Some(epoch) = EPOCH.as_deref() else {
        return server("Assurance epoch unavailable");
    };
    let history = dataplane::assurance_history();
    ok(page(&history, q, epoch, mono_ms()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cellcore_model::incidents::{Key, Service};

    #[test]
    fn v7_03_cursor_restarts_and_overflow_are_explicit() {
        let mut h = History::default();
        let key = Key {
            generation: Generation {
                boot_epoch: 1,
                sim: 1,
                bearer: 1,
                mode: 1,
            },
            family: Family::V6,
            vantage: Vantage::Gateway,
            service: Service::Transport,
        };
        for i in 0..34 {
            h.record_with_context(key, i * 2, Change::Opened, [42, 41, 0, 0])
                .unwrap();
            h.record(key, i * 2 + 1, Change::Recovered).unwrap();
        }
        let read = |after, epoch: &str| {
            page(
                &h,
                Page {
                    after: Some(after),
                    epoch: Some(epoch.into()),
                },
                "current",
                70,
            )
        };
        let old = read(1, "current");
        assert_eq!(old["reset"], true);
        assert_eq!(old["transitions"].as_array().unwrap().len(), 64);
        assert_eq!(old["incidents"].as_array().unwrap().len(), 16);
        assert_eq!(old["incidents"][0]["nearbyEventIds"], json!([42, 41]));
        assert_eq!(old["lostTransitions"], 4);
        assert_eq!(read(67, "other")["reset"], true);
        assert_eq!(read(69, "current")["reset"], true);
        let fresh = read(67, "current");
        assert_eq!(fresh["reset"], false);
        assert_eq!(fresh["transitions"][0]["change"], "recovered");
        assert_eq!(fresh["transitions"].as_array().unwrap().len(), 1);
        assert_eq!(read(68, "current")["transitions"], json!([]));
    }
}
