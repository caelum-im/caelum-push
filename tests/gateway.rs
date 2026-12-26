// SPDX-License-Identifier: GPL-3.0-or-later
//! The Matrix push gateway over HTTP: what a homeserver posts reaches a
//! browser's endpoint encrypted for it, and an endpoint that is gone is
//! rejected, so that the homeserver drops the pusher.

use std::sync::{Arc, Mutex};

use aws_lc_rs::agreement::{ECDH_P256, PrivateKey};
use aws_lc_rs::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use caelum_push::{gateway, relay::Relay, vapid::Vapid, webpush};
use serde_json::{Value, json};

async fn serve(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    address
}

#[tokio::test]
async fn homeservers_pushes_reach_the_browser() {
    let received: Arc<Mutex<Vec<(HeaderMap, Bytes)>>> = Arc::default();
    let keep = received.clone();
    let service = axum::Router::new()
        .route(
            "/here",
            post(move |headers: HeaderMap, body: Bytes| async move {
                keep.lock().unwrap().push((headers, body));
                StatusCode::CREATED
            }),
        )
        .route("/gone", post(|| async { StatusCode::GONE }))
        .route("/busy", post(|| async { StatusCode::SERVICE_UNAVAILABLE }));
    let service = serve(service).await;
    let relay = Relay::new(true, Vapid::derive(&[7; 32], None).unwrap()).unwrap();
    let gateway = serve(gateway::router(Arc::new(relay))).await;
    let http = reqwest::Client::new();

    // The key to subscribe with, for a page from anywhere.
    let answer = http.get(format!("{gateway}/vapid")).send().await.unwrap();
    assert_eq!(answer.headers()["access-control-allow-origin"], "*");
    let vapid: Value = serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap();
    let vapid = vapid["vapid"].as_str().unwrap().to_owned();

    let browser = PrivateKey::generate(&ECDH_P256).unwrap();
    let pushkey = URL_SAFE_NO_PAD.encode(browser.compute_public_key().unwrap().as_ref());
    let private: EcPrivateKeyBin = browser.as_be_bytes().unwrap();
    let auth = [9u8; 16];
    let notify = |path: &str, event: Option<&str>| {
        let mut notification = json!({
            "counts": {"unread": 1},
            "devices": [{
                "app_id": "im.caelum.anemo.web",
                "pushkey": pushkey,
                "data": {
                    "endpoint": format!("{service}/{path}"),
                    "auth": URL_SAFE_NO_PAD.encode(auth),
                    "format": "event_id_only",
                },
            }],
        });
        if let Some(event) = event {
            notification["event_id"] = event.into();
            notification["room_id"] = "!r:example.org".into();
        }
        let request = http
            .post(format!("{gateway}/_matrix/push/v1/notify"))
            .body(json!({ "notification": notification }).to_string());
        async move {
            let answer = request.send().await.unwrap();
            let status = answer.status();
            let body: Value = serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap();
            (status, body)
        }
    };

    // A count alone shows nothing, so it is not passed on.
    let taken = (StatusCode::OK, json!({"rejected": []}));
    assert_eq!(notify("here", None).await, taken);
    assert!(received.lock().unwrap().is_empty());

    assert_eq!(notify("here", Some("$e:example.org")).await, taken);
    let (headers, body) = received.lock().unwrap().pop().expect("a push");
    assert_eq!(headers["content-encoding"], "aes128gcm");
    let authorization = headers["authorization"].to_str().unwrap();
    assert!(authorization.ends_with(&format!(", k={vapid}")));
    let plain = webpush::decrypt(private.as_ref().try_into().unwrap(), &auth, &body).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&plain).unwrap(),
        json!({"notification": {"event_id": "$e:example.org", "room_id": "!r:example.org"}})
    );

    let (status, body) = notify("gone", Some("$e:example.org")).await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"rejected": [pushkey]}))
    );
    // The homeserver tries again later.
    let (status, _) = notify("busy", Some("$e:example.org")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}
