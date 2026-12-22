// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The network and the nodes of aspis-quic's own tests, with a second kind
//! of node over the published quinn-proto.

#![allow(dead_code)]

#[path = "../../../crates/quic/tests/common/net.rs"]
pub mod net;
#[path = "../../../crates/quic/tests/common/ours.rs"]
pub mod ours;
#[path = "published.rs"]
pub mod published;
