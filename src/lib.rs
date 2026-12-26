// SPDX-License-Identifier: GPL-3.0-or-later
//! An XMPP push app server (XEP-0357) for Vireo. It runs as a component
//! (XEP-0114) of an XMPP server and turns the pushes of chat servers into
//! UnifiedPush wake-ups for the phones that registered, and Web Push ones
//! for browsers. For Anemo in the browser it is also a Matrix push
//! gateway. See the README.

pub mod gateway;
pub mod relay;
pub mod service;
pub mod token;
pub mod vapid;
pub mod webpush;
