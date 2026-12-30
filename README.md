# caelum-push

The push server of the [Caelum](https://github.com/caelum-im/caelum) apps:

- For [Vireo](https://caelum.im/vireo), the XMPP app, it is an XMPP push app
  server ([XEP-0357](https://xmpp.org/extensions/xep-0357.html)). It wakes
  Vireo on a phone through [UnifiedPush](https://unifiedpush.org) when a
  message waits on the account's XMPP server, so Vireo need not stay connected
  all the time. In the browser, it does the same through
  [Web Push](https://www.w3.org/TR/push-api/), so that Vireo tells of
  messages while none of its tabs is open.
- For [Anemo](https://caelum.im/anemo), the Matrix app, it can also be a push
  gateway in the browser, as browsers take pushes only from the server they
  subscribed with (see [Matrix in the browser](#matrix-in-the-browser)).

It runs as a component ([XEP-0114](https://xmpp.org/extensions/xep-0114.html))
of an XMPP server, Prosody or ejabberd, which handles federation and TLS for
it. It keeps no state: no database and no logs of who registered.

## How it works

1. Vireo reads the app server's VAPID key from its service discovery and
   gets a UnifiedPush endpoint for it from the distributor on the phone
   (ntfy, for example). It sends the endpoint and its Web Push keys to the app
   server, and gets a *node* back. The node is a token sealed with the app
   server's key. It holds the endpoint, the keys, and the domain of the
   account that registered.
2. Vireo enables push on its own XMPP server with the app server's address
   and that node (XEP-0357 §5).
3. When a message arrives for the account while Vireo is not connected,
   the account's server publishes a notification to the node.
4. The app server opens the token and checks that the publish came from the
   account's domain. It then sends the endpoint a Web Push message
   ([RFC 8291](https://www.rfc-editor.org/rfc/rfc8291)) saying only
   `{"wake":true}`, encrypted for the phone and signed with its VAPID key
   ([RFC 8292](https://www.rfc-editor.org/rfc/rfc8292)). A push service that
   was given the key at registration can refuse pushes to the endpoint from
   anyone else.
5. The phone wakes Vireo, which connects, receives the waiting messages and
   notifies about them.

In the browser, the endpoint is that of the browser's own push service, and
the push wakes Vireo's service worker. It cannot read the messages, so
without a tab it only says that there is one.

### Matrix in the browser

On phones, Matrix pushes do not come here: the homeserver pushes through a
UnifiedPush gateway. In the browser, with `CAELUM_PUSH_HTTP` set:

1. Anemo gets the VAPID key from `/vapid` and subscribes with it.
2. It sets a pusher on the homeserver with this gateway's address. The
   pusher holds the endpoint and its keys, so there is nothing to register
   or keep here.
3. The homeserver posts each event that notifies the user to the gateway
   (the [Push Gateway API](https://spec.matrix.org/latest/push-gateway-api/)).
4. The gateway sends the event's ID and its room's to the endpoint,
   encrypted for the browser and signed.

## What it sees

**From the chat server:** a publish from the server's domain (not the
account's address), with the node, and a summary that depends on the server's
settings. By default ejabberd sends a placeholder text ("New message") and no
sender, and Prosody sends neither. Either can be set to send the real sender
and text. The app server drops the summary unread.

**At registration:** the registering account's address, which the XMPP server
stamps on the request. The app server keeps only the domain, inside the
token.

**What it sends on:** only that something waits, encrypted. The push service
between it and the phone sees an opaque blob of a fixed size.

Whoever runs it can learn which chat servers its users are on, and when
messages arrive for them. It cannot learn who wrote, what, or to whom.

**From a homeserver**, for Matrix accounts in the browser: the pusher (the
endpoint and its keys, the names of the app and the device), and the IDs of
the event and its room. Anemo asks for no more (`event_id_only`), and
anything else a homeserver sends is dropped unread. Whoever runs the gateway
can thus learn in which room a message came, but not who wrote it or what.

## Running it

Build it with Rust 1.88 or newer:

```sh
cargo build --release
```

Configuration comes from the environment:

| Variable | Meaning |
|---|---|
| `CAELUM_PUSH_JID` | The component's domain, such as `push.caelum.im`. |
| `CAELUM_PUSH_SERVER` | The XMPP server's component port as `host:port`, resolved before each connection; default `127.0.0.1:5347`. |
| `CAELUM_PUSH_SECRET_FILE` | A file holding the component's shared secret (or `CAELUM_PUSH_SECRET`, the secret itself). |
| `CAELUM_PUSH_KEY_FILE` | Where the key that seals tokens is kept. It is made on first start. Losing it loses every registration: phones register again when Vireo next starts. The VAPID key is derived from it, and changes with it. |
| `CAELUM_PUSH_CONTACT` | A `mailto:` or `https://` URI for push services to reach whoever runs the app server, sent as the VAPID `sub`. Optional, but Apple's push service (Safari) refuses pushes without one. |
| `CAELUM_PUSH_HTTP` | Optional: where the Matrix push gateway for browsers listens, as `host:port`, such as `127.0.0.1:8091`. Without it there is none. |
| `CAELUM_PUSH_ALLOW_LOCAL` | `1` to also push to plain HTTP and private addresses. For tests on one machine only. |
| `RUST_LOG` | Log level; default `info`. |

[`contrib/caelum-push.service`](contrib/caelum-push.service) is a systemd
unit for it.

The [`Dockerfile`](Dockerfile) builds a container image for amd64 and
arm64 without emulation, on a distroless base. GitHub Actions publishes it
as `ghcr.io/caelum-im/caelum-push:<commit>` for each push to `main` that
changes the code or the build. The image holds no key: mount the
key file read-only, or a writable directory for it on first start.

### The XMPP server

Other servers reach the component through its XMPP server, so its domain
needs what any XMPP domain needs. That means a DNS record that leads to the
server: an `A`/`AAAA` record, or `_xmpp-server._tcp.push.caelum.im` SRV
pointing at port 5269. It also needs a TLS certificate for the domain on that
server.

Prosody:

```lua
Component "push.caelum.im"
    component_secret = "a long random secret"
```

ejabberd:

```yaml
listen:
  -
    port: 5347
    ip: "127.0.0.1"
    module: ejabberd_service
    hosts:
      push.caelum.im:
        password: "a long random secret"
```

The component port should listen on loopback only, as above: the connection
to it is not encrypted.

To run it next to an existing server for its users only, give it a
subdomain of that server, such as `push.example.org`. Vireo prefers an app
server it finds among its own server's services (disco#items) over the
default `push.caelum.im`.

### The Matrix gateway

`CAELUM_PUSH_HTTP` speaks plain HTTP, so put a reverse proxy with a TLS
certificate in front of it. Browsers and homeservers must reach it from the
internet. With Caddy:

```
push.caelum.im {
    reverse_proxy 127.0.0.1:8091
}
```

The domain can be the component's own or another. Anemo's web app names the
gateway in its `index.html` (`<meta name="push-gateway">`), by default
`https://push.caelum.im`.

In a container, listen on `0.0.0.0:8091` and publish that port to the proxy
only.

## Protocol

Registration, from the account's client to the app server:

```xml
<iq type='set' to='push.caelum.im' id='r1'>
  <register xmlns='https://caelum.im/protocol/push'
            endpoint='https://ntfy.example/upAbc?up=1'
            p256dh='BCVxsr7N_eNgVRqv…' auth='BTBZMqHH6r4Tts7J_aSIgg'/>
</iq>

<iq type='result' from='push.caelum.im' id='r1'>
  <registered xmlns='https://caelum.im/protocol/push' node='AQ…'/>
</iq>
```

- **Request attributes:** `p256dh` and `auth` are the Web Push keys that
  UnifiedPush gives, base64url-encoded. The endpoint must be HTTPS on a
  public address.
- **Former namespace:** `https://anemo.im/protocol/push` works the same way,
  in registrations and in discovery.
- **Refusals:** a bad request gets a `bad-request` error with a text saying
  why.
- **Discovery:** the app server answers disco#info with the identity
  `pubsub`/`push`, the feature `https://caelum.im/protocol/push`, and a
  data form (XEP-0128) of that `FORM_TYPE` whose `vapid` field is the public
  key it signs pushes with: an uncompressed P-256 point, base64url, as
  UnifiedPush takes it.

Answers to publishes:

| Answer | When |
|---|---|
| A result | The push was delivered. |
| `item-not-found` (cancel) | The node is not one of ours, the publish came from another domain, or the endpoint is gone (HTTP 404 or 410). The server then forgets the registration. |
| `recipient-unavailable` (wait) | The push service failed in a way that may pass. |

Each push is a `POST` with these headers:

- `Content-Encoding: aes128gcm`
- `TTL: 86400`
- `Urgency: high`
- `Topic: caelum-wake`, so that a newer wake-up replaces an older one still
  waiting.
- `Authorization: vapid t=…, k=…`, a signature for the endpoint's origin
  that holds for 12 hours.

An endpoint woken less than 5 seconds ago is not pushed again; the publish
still gets a result. A server that held stanzas back for a client that went
inactive (XEP-0352) publishes once for each when it lets them go, and one
wake-up is enough.

### Matrix push gateway

| Request | Answer |
|---|---|
| `GET /vapid` | `{"vapid": "BNS2…"}`, the public key as above, readable by any page (CORS). |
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
- **Rejected pushkeys:** those of endpoints that are gone or that it does
  not push to. The homeserver then drops the pusher.
- **Failures** that may pass get a 502, and the homeserver tries again.

## Limits

- **Group chats:** they wake Vireo only while the account's server keeps
  the session Vireo left there (XEP-0198 resumption, see
  [Vireo's README](https://github.com/caelum-im/caelum/blob/main/apps/vireo/README.md));
  otherwise only direct messages, which the server stores offline, do.
- **Desktop Matrix clients and phones** have no use for the gateway: it
  pushes to browsers only.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`git config core.hooksPath scripts/hooks` makes Git run the first two before
each push. `rust-toolchain.toml` and the `Dockerfile` name the same Rust
version, and CI checks that they do.

`tests/gateway.rs` runs the Matrix gateway against a stand-in for a
browser's push service.

`tests/live.rs` tests the app server against a real ejabberd:

1. A user registers and enables push, then signs out.
2. A message to them reaches a local endpoint as a wake-up, which the test
   decrypts, signed with the key the app server advertises.
3. A second message right after it does not wake the endpoint again.
4. A gone endpoint ends the registration.

It needs an ejabberd with users made through its HTTP API, `mod_push`, and a
component listener for `push.localhost` with the secret `vireo-test`.
The test server of the
[caelum repository](https://github.com/caelum-im/caelum) is one
(`crates/caelum-xmpp/tests/ejabberd.yml` there, and "XMPP" under "Live
tests" in its README):

```sh
SSL_CERT_FILE=/path/to/test-ca.pem CAELUM_PUSH_TEST_XMPP=127.0.0.1:5222 \
  cargo test --test live -- --ignored
```

## License

Apache-2.0. See [LICENSE](LICENSE).
