// SPDX-License-Identifier: Apache-2.0
//! The push gateway of Anemo in the browser: homeservers post to it what
//! notifies a user, and it sends that on to the browser as a Web Push
//! message. See the README.

pub mod gateway;
pub mod relay;
pub mod vapid;
pub mod webpush;
