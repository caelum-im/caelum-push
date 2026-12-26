// SPDX-License-Identifier: GPL-3.0-or-later
//! A Matrix push gateway for browsers, over HTTP.
//!
//! A homeserver posts here what notifies a user (the Matrix Push Gateway
//! API), and the app server sends it on to the browser as a Web Push
//! message, encrypted and signed like its wake-ups. UnifiedPush's gateway
//! cannot do this: browsers take pushes only from whoever holds the VAPID
//! key they subscribed with.
//!
//! Nothing is stored here either. The pusher Anemo sets on the homeserver
//! carries all a push needs, laid out as in Sygnal's `webpush` pushkin: the
//! browser's public key as the pushkey, and `endpoint` and `auth` in the
//! pusher's data.
//!
//! Anyone can post here, so pushes go only to the push services of
//! browsers, and carry only which event it is about.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Json, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Router, body::Bytes};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::json;
use url::{Host, Url};

use crate::relay::{Outcome, Relay};

/// The largest request taken. Homeservers may include the event, which is
/// at most 64 KiB.
const MAX_BODY: usize = 128 * 1024;
/// The longest ID passed on; Matrix allows 255 bytes.
const MAX_ID: usize = 255;

/// The hosts of browsers' push services, or with a dot first, the domains
/// they are in: Chrome and most of its relatives, Firefox, Safari, Edge.
const PUSH_SERVICES: [&str; 4] = [
    "fcm.googleapis.com",
    "updates.push.services.mozilla.com",
    ".push.apple.com",
    ".notify.windows.com",
];

#[derive(Deserialize)]
struct Request {
    notification: Notification,
}

#[derive(Deserialize)]
struct Notification {
    event_id: Option<String>,
    room_id: Option<String>,
    devices: Vec<Device>,
}

#[derive(Deserialize)]
struct Device {
    pushkey: String,
    #[serde(default)]
    data: serde_json::Value,
}

/// Where a device's pushes go.
struct Receiver<'a> {
    endpoint: &'a str,
    p256dh: [u8; 65],
    auth: [u8; 16],
}

impl Device {
    fn receiver(&self) -> Option<Receiver<'_>> {
        let key = |text: &str| URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok();
        Some(Receiver {
            endpoint: self.data.get("endpoint")?.as_str()?,
            p256dh: key(&self.pushkey)?.try_into().ok()?,
            auth: key(self.data.get("auth")?.as_str()?)?.try_into().ok()?,
        })
    }
}

pub fn router(relay: Arc<Relay>) -> Router {
    Router::new()
        .route("/vapid", get(vapid))
        .route("/_matrix/push/v1/notify", post(notify))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(relay)
}

/// The key a browser subscribes with. Any page may read it: Anemo's is
/// served from elsewhere.
async fn vapid(State(relay): State<Arc<Relay>>) -> Response {
    (
        [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
        Json(json!({ "vapid": relay.vapid_key() })),
    )
        .into_response()
}

async fn notify(State(relay): State<Arc<Relay>>, body: Bytes) -> Response {
    let Ok(Request { notification }) = serde_json::from_slice(&body) else {
        return error(StatusCode::BAD_REQUEST, "M_BAD_JSON", "not a notification");
    };
    let mut rejected = Vec::new();
    let mut failed = None;
    for device in &notification.devices {
        let Some(receiver) = device
            .receiver()
            .filter(|r| relay.allows_local() || is_push_service(r.endpoint))
        else {
            log::debug!("a pusher without a browser's push service");
            rejected.push(&device.pushkey);
            continue;
        };
        // A new unread count alone is nothing to show, and browsers want
        // something shown for every push.
        let Some(content) = content(&notification) else {
            continue;
        };
        match relay
            .send_push(
                receiver.endpoint,
                &receiver.p256dh,
                &receiver.auth,
                &content,
            )
            .await
        {
            Outcome::Delivered => log::info!("pushed for a homeserver"),
            Outcome::Gone => {
                log::info!("a browser's endpoint is gone");
                rejected.push(&device.pushkey);
            }
            Outcome::Failed(reason) => {
                log::warn!("push for a homeserver failed: {reason}");
                failed = Some(reason);
            }
        }
    }
    match failed {
        // The homeserver tries again, for all of them. Those that got the
        // push show it once: it names the same event.
        Some(reason) => error(StatusCode::BAD_GATEWAY, "M_UNKNOWN", &reason),
        None => Json(json!({ "rejected": rejected })).into_response(),
    }
}

/// What the browser is told: which event notifies, as the homeserver named
/// it, and nothing else the homeserver may have sent along.
fn content(notification: &Notification) -> Option<Vec<u8>> {
    let id = |id: &Option<String>| id.clone().filter(|id| id.len() <= MAX_ID);
    let (event_id, room_id) = (id(&notification.event_id)?, id(&notification.room_id)?);
    let content = json!({ "notification": { "event_id": event_id, "room_id": room_id } });
    Some(content.to_string().into_bytes())
}

fn error(status: StatusCode, code: &str, text: &str) -> Response {
    (status, Json(json!({ "errcode": code, "error": text }))).into_response()
}

fn is_push_service(endpoint: &str) -> bool {
    let Ok(url) = Url::parse(endpoint) else {
        return false;
    };
    let Some(Host::Domain(host)) = url.host() else {
        return false;
    };
    // Another port is another service on that host.
    url.port().is_none()
        && PUSH_SERVICES.iter().any(|service| {
            if service.starts_with('.') {
                host.ends_with(service)
            } else {
                host == *service
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vapid::Vapid;

    #[test]
    fn only_browsers_push_services_are_pushed_to() {
        for service in [
            "https://fcm.googleapis.com/fcm/send/abc:def",
            "https://updates.push.services.mozilla.com/wpush/v2/gAAA",
            "https://web.push.apple.com/QGuQ",
            "https://wns2-par02p.notify.windows.com/w/?token=x",
        ] {
            assert!(is_push_service(service), "{service}");
        }
        for other in [
            "https://example.org/fcm.googleapis.com",
            "https://fcm.googleapis.com.example.org/x",
            "https://evilfcm.googleapis.com/x",
            "https://fcm.googleapis.com:8443/x",
            "https://evilpush.apple.com/x",
            "https://10.0.0.1/x",
            "not a url",
        ] {
            assert!(!is_push_service(other), "{other}");
        }
    }

    #[test]
    fn only_ids_are_passed_on() {
        let read = |json: &str| serde_json::from_str::<Request>(json).unwrap().notification;
        let event = read(
            r#"{"notification": {"event_id": "$e:example.org", "room_id": "!r:example.org",
                "sender": "@bob:example.org", "content": {"body": "secret"},
                "counts": {"unread": 2}, "devices": []}}"#,
        );
        let passed: serde_json::Value = serde_json::from_slice(&content(&event).unwrap()).unwrap();
        assert_eq!(
            passed,
            json!({"notification": {"event_id": "$e:example.org", "room_id": "!r:example.org"}})
        );
        let count = read(r#"{"notification": {"counts": {"unread": 0}, "devices": []}}"#);
        assert_eq!(content(&count), None);
    }

    async fn post(devices: serde_json::Value) -> serde_json::Value {
        let relay = Relay::new(false, Vapid::derive(&[3; 32], None).unwrap()).unwrap();
        let body = json!({"notification": {
            "event_id": "$e:example.org", "room_id": "!r:example.org", "devices": devices,
        }});
        let response = notify(State(Arc::new(relay)), body.to_string().into()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), MAX_BODY).await;
        serde_json::from_slice(&body.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn pushers_that_cannot_work_are_rejected() {
        let key = URL_SAFE_NO_PAD.encode([4u8; 65]);
        let auth = URL_SAFE_NO_PAD.encode([5u8; 16]);
        let answer = post(json!([
            // No keys, not a browser's push service, and not a point on the curve.
            {"app_id": "im.caelum.anemo.web", "pushkey": "short", "data": {}},
            {"app_id": "im.caelum.anemo.web", "pushkey": key,
             "data": {"endpoint": "https://example.org/x", "auth": auth}},
            {"app_id": "im.caelum.anemo.web", "pushkey": key,
             "data": {"endpoint": "https://fcm.googleapis.com/x", "auth": auth}},
        ]))
        .await;
        assert_eq!(answer, json!({"rejected": ["short", key, key]}));
    }
}
