# conflux-push

An XMPP push app server ([XEP-0357](https://xmpp.org/extensions/xep-0357.html))
for [Conflux](https://conflux.rocks). It wakes Conflux on a phone through
[UnifiedPush](https://unifiedpush.org) when a message waits on the phone's
XMPP server, so Conflux need not stay connected all the time.

It runs as a component ([XEP-0114](https://xmpp.org/extensions/xep-0114.html))
of an XMPP server, Prosody or ejabberd, which handles federation and TLS for
it. It keeps no state: no database and no logs of who registered.

## How it works

1. Conflux reads the app server's VAPID key from its service discovery and
   gets a UnifiedPush endpoint for it from the distributor on the phone
   (ntfy, for example). It sends the endpoint and its Web Push keys to the app
   server, and gets a *node* back. The node is a token sealed with the app
   server's key. It holds the endpoint, the keys, and the domain of the
   account that registered.
2. Conflux enables push on its own XMPP server with the app server's address
   and that node (XEP-0357 §5).
3. When a message arrives for the account while Conflux is not connected,
   the account's server publishes a notification to the node.
4. The app server opens the token and checks that the publish came from the
   account's domain. It then sends the endpoint a Web Push message
   ([RFC 8291](https://www.rfc-editor.org/rfc/rfc8291)) saying only
   `{"wake":true}`, encrypted for the phone and signed with its VAPID key
   ([RFC 8292](https://www.rfc-editor.org/rfc/rfc8292)). A push service that
   was given the key at registration can refuse pushes to the endpoint from
   anyone else.
5. The phone wakes Conflux, which connects, receives the waiting messages and
   notifies about them.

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

## Running it

Build it with Rust 1.88 or newer:

```sh
cargo build --release
```

Configuration comes from the environment:

| Variable | Meaning |
|---|---|
| `CONFLUX_PUSH_JID` | The component's domain, such as `push.conflux.rocks`. |
| `CONFLUX_PUSH_SERVER` | The XMPP server's component port as `host:port`, resolved before each connection; default `127.0.0.1:5347`. |
| `CONFLUX_PUSH_SECRET_FILE` | A file holding the component's shared secret (or `CONFLUX_PUSH_SECRET`, the secret itself). |
| `CONFLUX_PUSH_KEY_FILE` | Where the key that seals tokens is kept. It is made on first start. Losing it loses every registration: phones register again when Conflux next starts. The VAPID key is derived from it, and changes with it. |
| `CONFLUX_PUSH_CONTACT` | Optional: a `mailto:` or `https://` URI for push services to reach whoever runs the app server, sent as the VAPID `sub`. |
| `CONFLUX_PUSH_ALLOW_LOCAL` | `1` to also push to plain HTTP and private addresses. For tests on one machine only. |
| `RUST_LOG` | Log level; default `info`. |

[`contrib/conflux-push.service`](contrib/conflux-push.service) is a systemd
unit for it.

The [`Dockerfile`](Dockerfile) builds a container image for amd64 and
arm64 without emulation, on a distroless base. GitHub Actions publishes it
as `ghcr.io/moe-studios/conflux-push:<commit>` from `main`. The image
holds no key: mount the key file read-only, or a writable directory for it
on first start.

### The XMPP server

Other servers reach the component through its XMPP server, so its domain
needs what any XMPP domain needs. That means a DNS record that leads to the
server: an `A`/`AAAA` record, or `_xmpp-server._tcp.push.conflux.rocks` SRV
pointing at port 5269. It also needs a TLS certificate for the domain on that
server.

Prosody:

```lua
Component "push.conflux.rocks"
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
      push.conflux.rocks:
        password: "a long random secret"
```

The component port should listen on loopback only, as above: the connection
to it is not encrypted.

To run it next to an existing server for its users only, give it a
subdomain of that server, such as `push.example.org`. Conflux prefers an app
server it finds among its own server's services (disco#items) over the
default `push.conflux.rocks`.

## Protocol

Registration, from the account's client to the app server:

```xml
<iq type='set' to='push.conflux.rocks' id='r1'>
  <register xmlns='https://conflux.rocks/protocol/push'
            endpoint='https://ntfy.example/upAbc?up=1'
            p256dh='BCVxsr7N_eNgVRqv…' auth='BTBZMqHH6r4Tts7J_aSIgg'/>
</iq>

<iq type='result' from='push.conflux.rocks' id='r1'>
  <registered xmlns='https://conflux.rocks/protocol/push' node='AQ…'/>
</iq>
```

- **Request attributes:** `p256dh` and `auth` are the Web Push keys that
  UnifiedPush gives, base64url-encoded. The endpoint must be HTTPS on a
  public address.
- **Refusals:** a bad request gets a `bad-request` error with a text saying
  why.
- **Discovery:** the app server answers disco#info with the identity
  `pubsub`/`push`, the feature `https://conflux.rocks/protocol/push`, and a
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
- `Topic: conflux-wake`, so that a newer wake-up replaces an older one still
  waiting.
- `Authorization: vapid t=…, k=…`, a signature for the endpoint's origin
  that holds for 12 hours.

An endpoint woken less than 5 seconds ago is not pushed again; the publish
still gets a result. A server that held stanzas back for a client that went
inactive (XEP-0352) publishes once for each when it lets them go, and one
wake-up is enough.

## Limits

- **Group chats:** they wake Conflux only while the account's server keeps
  the session Conflux left there (XEP-0198 resumption, see Conflux's
  README); otherwise only direct messages, which the server stores offline,
  do.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`tests/live.rs` tests the app server against a real ejabberd:

1. A user registers and enables push, then signs out.
2. A message to them reaches a local endpoint as a wake-up, which the test
   decrypts, signed with the key the app server advertises.
3. A second message right after it does not wake the endpoint again.
4. A gone endpoint ends the registration.

It needs an ejabberd with users made through its HTTP API, `mod_push`, and a
component listener for `push.localhost` with the secret `conflux-test`.
Conflux's own test server is one
(`crates/conflux-xmpp/tests/ejabberd.yml` in Conflux, and the "Live XMPP
tests" section of its README):

```sh
SSL_CERT_FILE=/path/to/test-ca.pem CONFLUX_PUSH_TEST_XMPP=127.0.0.1:5222 \
  cargo test --test live -- --ignored
```

## License

GPL-3.0-or-later, like Conflux. See [LICENSE](LICENSE).
