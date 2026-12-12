// SPDX-License-Identifier: GPL-3.0-or-later
//! An XMPP push app server (XEP-0357) for Conflux. It runs as a component
//! (XEP-0114) of an XMPP server and turns the pushes of chat servers into
//! UnifiedPush wake-ups for the phones that registered. See the README.

pub mod relay;
pub mod service;
pub mod token;
pub mod vapid;
pub mod webpush;
