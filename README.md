# caelum-push

The push gateway of [Anemo](https://github.com/caelum-im/anemo), a chat app
for [Matrix](https://matrix.org), in the browser. It passes what notifies a
user on from their homeserver to their browser through
[Web Push](https://www.w3.org/TR/push-api/), so that Anemo tells of messages
while none of its tabs is open.

Browsers take pushes only from the server they subscribed with, so a gateway
for UnifiedPush cannot do this. On phones, Matrix pushes do not come here: the
homeserver pushes through a UnifiedPush gateway.

It keeps no state: no database and no logs of who it pushes to.

## How it works

1. Anemo gets the gateway's VAPID key from `/vapid` and subscribes with it.
2. It sets a pusher on the homeserver with this gateway's address. The
   pusher holds the endpoint and its keys, so there is nothing to register
   or keep here.
3. The homeserver posts each event that notifies the user to the gateway
   (the [Push Gateway API](https://spec.matrix.org/latest/push-gateway-api/)).
4. The gateway sends the event's ID and its room's to the endpoint as a Web
   Push message, encrypted for the browser
   ([RFC 8291](https://www.rfc-editor.org/rfc/rfc8291)) and signed with its
   VAPID key ([RFC 8292](https://www.rfc-editor.org/rfc/rfc8292)).
5. The push wakes Anemo's service worker, which fetches what is new and
   notifies about it.

## What it sees

**From a homeserver:** the pusher (the endpoint and its keys, the names of the
app and the device), and the IDs of the event and its room. Anemo asks for no
more (`event_id_only`), and anything else a homeserver sends is dropped unread.

**What it sends on:** those IDs, encrypted. The push service between it and the
browser sees an opaque blob.

Whoever runs the gateway can thus learn in which room a message came, but not
who wrote it or what.

## Running it

Build it with the Rust version that `rust-toolchain.toml` names:

```sh
cargo build --release
```

Configuration comes from the environment:

| Variable | Meaning |
|---|---|
| `CAELUM_PUSH_KEY_FILE` | Where the gateway's key is kept. It is made on first start. The VAPID key is derived from it, so losing it loses every subscription: browsers subscribe again when Anemo next starts. |
| `CAELUM_PUSH_HTTP` | Where to listen, as `host:port`; default `127.0.0.1:8091`. |
| `CAELUM_PUSH_CONTACT` | A `mailto:` or `https://` URI for push services to reach whoever runs the gateway, sent as the VAPID `sub`. Optional, but Apple's push service (Safari) refuses pushes without one. |
| `CAELUM_PUSH_ALLOW_LOCAL` | `1` to also push to plain HTTP and private addresses. For tests on one machine only. |
| `RUST_LOG` | Log level; default `info`. |

[`contrib/caelum-push.service`](contrib/caelum-push.service) is a systemd
unit for it.

The gateway speaks plain HTTP, so put a reverse proxy with a TLS certificate
in front of it. Browsers and homeservers must reach it from the internet. With
Caddy:

```
push.caelum.im {
    reverse_proxy 127.0.0.1:8091
}
```

Anemo's web app names the gateway in its `index.html`
(`<meta name="push-gateway">`), by default `https://push.caelum.im`.

The [`Dockerfile`](Dockerfile) builds a container image for amd64 and
arm64 without emulation, on a distroless base. GitHub Actions publishes it
as `ghcr.io/caelum-im/caelum-push:<commit>` for each push to `main` that
changes the code or the build. The image holds no key: mount the key file
read-only, or a writable directory for it on first start. In a container,
listen on `0.0.0.0:8091` and publish that port to the proxy only.

## Protocol

| Request | Answer |
|---|---|
| `GET /vapid` | `{"vapid": "BNS2…"}`, the public key that pushes are signed with: an uncompressed P-256 point, base64url. Any page may read it (CORS). |
| `POST /_matrix/push/v1/notify` | The Push Gateway API's `{"rejected": […]}`. |

The pusher looks like those for the `webpush` pushkin of
[Sygnal](https://github.com/matrix-org/sygnal):

```json
{
  "app_id": "im.caelum.anemo.web",
  "kind": "http",
  "pushkey": "<p256dh>",
  "data": {
    "url": "https://push.caelum.im/_matrix/push/v1/notify",
    "format": "event_id_only",
    "endpoint": "https://updates.push.services.mozilla.com/wpush/v2/…",
    "auth": "<auth>"
  }
}
```

- **What is pushed:** `{"notification": {"event_id": "…", "room_id": "…"}}`.
  A new unread count alone is not pushed, as browsers want each push to
  show something.
- **Where to:** anyone can post here, so it pushes only to the push
  services of Chrome, Firefox, Safari and Edge, and browsers that use
  theirs.
- **Rejected pushkeys:** those of endpoints that are gone (HTTP 404 or 410) or
  that it does not push to. The homeserver then drops the pusher.
- **Failures** that may pass get a 502, and the homeserver tries again.
- **Bursts:** an endpoint woken less than 5 seconds ago is not pushed again,
  as one wake-up is enough.

Each push is a `POST` with these headers:

- `Content-Encoding: aes128gcm`
- `TTL: 86400`
- `Urgency: high`
- `Topic: caelum-wake`, so that a newer wake-up replaces an older one still
  waiting.
- `Authorization: vapid t=…, k=…`, a signature for the endpoint's origin
  that holds for 12 hours.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`git config core.hooksPath scripts/hooks` makes Git run the first two before
each push. `rust-toolchain.toml` and the `Dockerfile` name the same Rust
version, and CI checks that they do.

`tests/gateway.rs` runs the gateway against a stand-in for a browser's push
service.

## License

Apache-2.0. See [LICENSE](LICENSE).
