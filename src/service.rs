// SPDX-License-Identifier: GPL-3.0-or-later
//! What the app server answers, stanza by stanza.
//!
//! Two requests matter:
//!
//! - A client registers its UnifiedPush endpoint with an IQ set of
//!   `<register xmlns='https://caelum.im/protocol/push' endpoint='…'
//!   p256dh='…' auth='…'/>`, the keys base64url as UnifiedPush gives them,
//!   and gets back `<registered xmlns='…' node='…'/>`. It then enables
//!   XEP-0357 push on its own server with this app server's JID and that
//!   node.
//! - The client's server publishes to the node when a message waits (XEP-0357
//!   §5), and the app server wakes the endpoint. The publish's summary
//!   (sender, text, counts) is ignored: the wake-up says nothing about the
//!   message.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio_xmpp::Stanza;
use tokio_xmpp::jid::{BareJid, Jid};
use tokio_xmpp::minidom::Element;
use tokio_xmpp::minidom::rxml::xml_ncname;
use tokio_xmpp::parsers::iq::Iq;
use tokio_xmpp::parsers::ns;
use tokio_xmpp::parsers::stanza_error::{DefinedCondition, ErrorType, StanzaError};

use crate::relay::{Outcome, Relay};
use crate::token::{Registration, Sealer};

/// The namespace of registration.
pub const NS_PUSH: &str = "https://caelum.im/protocol/push";
/// The one it had before, which clients still use. It works the same way.
pub const FORMER_NS_PUSH: &str = "https://anemo.im/protocol/push";

/// What to do with a stanza.
pub enum Action {
    /// Send this.
    Reply(Box<Iq>),
    /// Push to the registration, then answer the publish.
    Push(Publish),
    Ignore,
}

/// A publish to answer once its push went out.
pub struct Publish {
    pub registration: Registration,
    from: Jid,
    id: String,
}

impl Action {
    fn reply(iq: Iq) -> Self {
        Self::Reply(Box::new(iq))
    }
}

pub struct Service {
    jid: BareJid,
    sealer: Sealer,
}

impl Service {
    pub fn new(jid: BareJid, key: &[u8; 32]) -> Self {
        Self {
            jid,
            sealer: Sealer::new(key),
        }
    }

    pub fn handle(&self, stanza: Stanza, relay: &Relay) -> Action {
        let Stanza::Iq(iq) = stanza else {
            return Action::Ignore;
        };
        match iq {
            Iq::Get {
                from: Some(from),
                id,
                payload,
                ..
            } => Action::reply(if payload.is("query", ns::DISCO_INFO) {
                self.result(from, id, Some(disco_info(relay.vapid_key())))
            } else if payload.is("query", ns::DISCO_ITEMS) {
                self.result(
                    from,
                    id,
                    Some(Element::builder("query", ns::DISCO_ITEMS).build()),
                )
            } else if payload.is("ping", ns::PING) {
                self.result(from, id, None)
            } else {
                self.error(
                    from,
                    id,
                    ErrorType::Cancel,
                    DefinedCondition::ServiceUnavailable,
                    "",
                )
            }),
            Iq::Set {
                from: Some(from),
                id,
                payload,
                ..
            } => {
                if payload.is("register", NS_PUSH) || payload.is("register", FORMER_NS_PUSH) {
                    Action::reply(self.register(from, id, &payload, relay))
                } else if payload.is("pubsub", ns::PUBSUB) {
                    self.publish(from, id, &payload)
                } else {
                    Action::reply(self.error(
                        from,
                        id,
                        ErrorType::Cancel,
                        DefinedCondition::ServiceUnavailable,
                        "",
                    ))
                }
            }
            // Answers to our keepalive pings, and anything without a sender.
            _ => Action::Ignore,
        }
    }

    fn register(&self, from: Jid, id: String, payload: &Element, relay: &Relay) -> Iq {
        let refuse = |this: &Self, from, reason: &str| {
            this.error(
                from,
                id.clone(),
                ErrorType::Modify,
                DefinedCondition::BadRequest,
                reason,
            )
        };
        let key = |name: &str| {
            URL_SAFE_NO_PAD
                .decode(payload.attr(name)?.trim_end_matches('='))
                .ok()
        };
        let (Some(endpoint), Some(p256dh), Some(auth)) = (
            payload.attr("endpoint"),
            key("p256dh").and_then(|k| <[u8; 65]>::try_from(k).ok()),
            key("auth").and_then(|k| <[u8; 16]>::try_from(k).ok()),
        ) else {
            return refuse(self, from, "an endpoint, p256dh and auth are needed");
        };
        if p256dh[0] != 4 {
            return refuse(self, from, "p256dh must be an uncompressed P-256 key");
        }
        if let Some(reason) = relay.refuse(endpoint) {
            return refuse(self, from, reason);
        }
        // Users only: a server or component has no phone.
        if from.node().is_none() {
            return refuse(self, from, "register from a user's account");
        }
        let token = self.sealer.seal(&Registration {
            domain: from.domain().to_string(),
            endpoint: endpoint.to_owned(),
            p256dh,
            auth,
        });
        log::info!("registered an endpoint");
        let registered = Element::builder("registered", payload.ns())
            .attr(xml_ncname!("node").into(), token)
            .build();
        self.result(from, id, Some(registered))
    }

    fn publish(&self, from: Jid, id: String, payload: &Element) -> Action {
        let node = payload
            .get_child("publish", ns::PUBSUB)
            .and_then(|p| p.attr("node"));
        let registration = node.and_then(|n| self.sealer.open(n));
        match registration {
            // Only the server of the account that registered may push.
            Some(registration) if registration.domain == from.domain().as_str() => {
                Action::Push(Publish {
                    registration,
                    from,
                    id,
                })
            }
            _ => {
                log::debug!("publish to an unknown node from {}", from.domain());
                Action::reply(self.error(
                    from,
                    id,
                    ErrorType::Cancel,
                    DefinedCondition::ItemNotFound,
                    "no such node",
                ))
            }
        }
    }

    /// The answer to a publish, given how its push went. An endpoint that
    /// is gone answers with an error that tells the server to stop pushing
    /// to it (XEP-0357 §6).
    pub fn published(&self, publish: Publish, outcome: Outcome) -> Iq {
        let Publish { from, id, .. } = publish;
        match outcome {
            Outcome::Delivered => {
                log::info!("pushed");
                self.result(from, id, None)
            }
            Outcome::Gone => {
                log::info!("an endpoint is gone");
                self.error(
                    from,
                    id,
                    ErrorType::Cancel,
                    DefinedCondition::ItemNotFound,
                    "the endpoint is gone",
                )
            }
            Outcome::Failed(reason) => {
                log::warn!("push failed: {reason}");
                self.error(
                    from,
                    id,
                    ErrorType::Wait,
                    DefinedCondition::RecipientUnavailable,
                    &reason,
                )
            }
        }
    }

    /// A ping to ourselves through the server, which keeps the connection
    /// busy enough not to time out and finds out when it is dead.
    pub fn keepalive(&self, id: String) -> Iq {
        Iq::Get {
            from: Some(self.jid.clone().into()),
            to: Some(self.jid.clone().into()),
            id,
            payload: Element::builder("ping", ns::PING).build(),
        }
    }

    fn result(&self, to: Jid, id: String, payload: Option<Element>) -> Iq {
        Iq::Result {
            from: Some(self.jid.clone().into()),
            to: Some(to),
            id,
            payload,
        }
    }

    fn error(
        &self,
        to: Jid,
        id: String,
        type_: ErrorType,
        condition: DefinedCondition,
        text: &str,
    ) -> Iq {
        let mut error = StanzaError::new(type_, condition, "en", text);
        if text.is_empty() {
            error.texts.clear();
        }
        Iq::Error {
            from: Some(self.jid.clone().into()),
            to: Some(to),
            id,
            error,
            payload: None,
        }
    }
}

/// An XEP-0357 app server is a pubsub service of type "push". The public
/// key it signs pushes with is in a form of its own (XEP-0128), for clients
/// to give their UnifiedPush distributor when they register.
fn disco_info(vapid_key: &str) -> Element {
    let feature = |var: &str| {
        Element::builder("feature", ns::DISCO_INFO)
            .attr(xml_ncname!("var").into(), var)
            .build()
    };
    let field = |var: &str, value: &str| {
        let field = Element::builder("field", ns::DATA_FORMS)
            .attr(xml_ncname!("var").into(), var)
            .append(
                Element::builder("value", ns::DATA_FORMS)
                    .append(value)
                    .build(),
            );
        if var == "FORM_TYPE" {
            field.attr(xml_ncname!("type").into(), "hidden").build()
        } else {
            field.build()
        }
    };
    let form = |namespace| {
        Element::builder("x", ns::DATA_FORMS)
            .attr(xml_ncname!("type").into(), "result")
            .append(field("FORM_TYPE", namespace))
            .append(field("vapid", vapid_key))
            .build()
    };
    Element::builder("query", ns::DISCO_INFO)
        .append(
            Element::builder("identity", ns::DISCO_INFO)
                .attr(xml_ncname!("category").into(), "pubsub")
                .attr(xml_ncname!("type").into(), "push")
                .attr(xml_ncname!("name").into(), "Caelum push")
                .build(),
        )
        .append(feature(ns::DISCO_INFO))
        .append(feature(ns::PING))
        .append(feature(NS_PUSH))
        .append(feature(FORMER_NS_PUSH))
        .append(form(NS_PUSH))
        .append(form(FORMER_NS_PUSH))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn service() -> (Service, Relay) {
        (
            Service::new(BareJid::new("push.example.net").unwrap(), &[3; 32]),
            Relay::new(false, crate::vapid::Vapid::derive(&[3; 32], None).unwrap()).unwrap(),
        )
    }

    fn iq(xml: &str) -> Stanza {
        Stanza::Iq(Iq::try_from(Element::from_str(xml).unwrap()).unwrap())
    }

    fn register(service: &Service, relay: &Relay, from: &str, endpoint: &str) -> Iq {
        let p256dh = URL_SAFE_NO_PAD.encode([4u8; 65]);
        let auth = URL_SAFE_NO_PAD.encode([5u8; 16]);
        let stanza = iq(&format!(
            "<iq xmlns='jabber:component:accept' type='set' id='r1' from='{from}' to='push.example.net'>\
               <register xmlns='{NS_PUSH}' endpoint='{endpoint}' p256dh='{p256dh}' auth='{auth}'/>\
             </iq>"
        ));
        match service.handle(stanza, relay) {
            Action::Reply(reply) => *reply,
            _ => panic!("no reply"),
        }
    }

    fn node(reply: &Iq) -> String {
        let Iq::Result {
            payload: Some(registered),
            ..
        } = reply
        else {
            panic!("not a result: {reply:?}");
        };
        registered.attr("node").unwrap().to_owned()
    }

    fn publish(service: &Service, relay: &Relay, from: &str, node: &str) -> Action {
        service.handle(
            iq(&format!(
                "<iq xmlns='jabber:component:accept' type='set' id='p1' from='{from}' to='push.example.net'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <publish node='{node}'><item><notification xmlns='urn:xmpp:push:0'>\
                       <x xmlns='jabber:x:data' type='submit'>\
                         <field var='FORM_TYPE'><value>urn:xmpp:push:summary</value></field>\
                         <field var='last-message-body'><value>New message</value></field>\
                       </x>\
                     </notification></item></publish>\
                   </pubsub>\
                 </iq>"
            )),
            relay,
        )
    }

    #[test]
    fn the_registering_server_can_push() {
        let (service, relay) = service();
        let reply = register(
            &service,
            &relay,
            "alice@example.org/phone",
            "https://up.example.net/abc",
        );
        let node = node(&reply);
        let Action::Push(publish) = publish(&service, &relay, "example.org", &node) else {
            panic!("no push");
        };
        assert_eq!(publish.registration.endpoint, "https://up.example.net/abc");
        assert_eq!(publish.registration.domain, "example.org");
        let answer = service.published(publish, Outcome::Delivered);
        assert!(
            matches!(answer, Iq::Result { ref to, .. } if to.as_ref().unwrap().as_str() == "example.org")
        );
    }

    #[test]
    fn other_servers_and_strange_nodes_cannot() {
        let (service, relay) = service();
        let node = node(&register(
            &service,
            &relay,
            "alice@example.org/phone",
            "https://up.example.net/abc",
        ));
        for (from, node) in [("evil.example", node.as_str()), ("example.org", "made-up")] {
            let Action::Reply(reply) = publish(&service, &relay, from, node) else {
                panic!("{from} could push");
            };
            let Iq::Error { error, .. } = *reply else {
                panic!("{from} could push");
            };
            assert_eq!(error.defined_condition, DefinedCondition::ItemNotFound);
        }
    }

    #[test]
    fn bad_registrations_are_refused() {
        let (service, relay) = service();
        for (from, endpoint) in [
            ("alice@example.org/phone", "http://up.example.net/abc"),
            ("alice@example.org/phone", "https://192.168.1.2/abc"),
            ("example.org", "https://up.example.net/abc"),
        ] {
            let reply = register(&service, &relay, from, endpoint);
            assert!(matches!(reply, Iq::Error { .. }), "{from} {endpoint}");
        }
    }

    #[test]
    fn gone_endpoints_end_the_registration() {
        let (service, relay) = service();
        let node = node(&register(
            &service,
            &relay,
            "alice@example.org/phone",
            "https://up.example.net/abc",
        ));
        let Action::Push(publish) = publish(&service, &relay, "example.org", &node) else {
            panic!("no push");
        };
        let Iq::Error { error, .. } = service.published(publish, Outcome::Gone) else {
            panic!("no error");
        };
        assert_eq!(error.type_, ErrorType::Cancel);
    }

    #[test]
    fn says_what_it_is() {
        let (service, relay) = service();
        let Action::Reply(reply) = service.handle(
            iq("<iq xmlns='jabber:component:accept' type='get' id='d1' from='example.org' to='push.example.net'>\
                  <query xmlns='http://jabber.org/protocol/disco#info'/></iq>"),
            &relay,
        )
        else {
            panic!("no disco#info");
        };
        let Iq::Result {
            payload: Some(info),
            ..
        } = *reply
        else {
            panic!("no disco#info");
        };
        let identity = info.get_child("identity", ns::DISCO_INFO).unwrap();
        assert_eq!(identity.attr("type"), Some("push"));
        let info = tokio_xmpp::parsers::disco::DiscoInfoResult::try_from(info).unwrap();
        for namespace in [NS_PUSH, FORMER_NS_PUSH] {
            assert!(info.features.iter().any(|f| f == namespace));
            // The key pushes are signed with, in a form of its own.
            let form = info
                .extensions
                .iter()
                .find(|form| form.form_type() == Some(namespace))
                .expect("a form");
            let vapid = form
                .fields
                .iter()
                .find(|field| field.var.as_deref() == Some("vapid"))
                .and_then(|field| field.values.first());
            assert_eq!(vapid.map(String::as_str), Some(relay.vapid_key()));
        }
    }

    #[test]
    fn registering_works_in_both_namespaces() {
        let (service, relay) = service();
        let p256dh = URL_SAFE_NO_PAD.encode([4u8; 65]);
        let auth = URL_SAFE_NO_PAD.encode([5u8; 16]);
        for namespace in [NS_PUSH, FORMER_NS_PUSH] {
            let stanza = iq(&format!(
                "<iq xmlns='jabber:component:accept' type='set' id='r1' from='ann@example.org/a' to='push.example.net'>\
                   <register xmlns='{namespace}' endpoint='https://ntfy.example/up1' p256dh='{p256dh}' auth='{auth}'/>\
                 </iq>"
            ));
            let Action::Reply(reply) = service.handle(stanza, &relay) else {
                panic!("no reply");
            };
            let Iq::Result {
                payload: Some(registered),
                ..
            } = &*reply
            else {
                panic!("not a result: {reply:?}");
            };
            assert!(registered.is("registered", namespace));
            let publish = publish(&service, &relay, "example.org", &node(&reply));
            assert!(matches!(publish, Action::Push(_)));
        }
    }
}
