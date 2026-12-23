// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a client needs to ask servers outside the realm for the time
//! (feature `outside`; ADR 0069, rule 2).
//!
//! Public time servers speak TLS 1.3 with certificates of public
//! certification authorities, and Network Time Security (RFC 8915). None
//! of them has the algorithms that ADR 0003 asks for inside a realm. So
//! this module holds the ones they do have:
//!
//! - [`siv`]: AES-SIV-CMAC-512 and -256 (RFC 5297), with which NTS
//!   authenticates each time packet;
//! - [`rsa`]: the verification of RSA signatures with SHA-256, PKCS #1
//!   v1.5 for certificates and PSS for TLS, under moduli of 2,048 to 4,096
//!   bits. There is no signing here;
//! - [`x25519`]: X25519 as a group of its own, for a server that can't do
//!   the hybrid of [`crate::hybrid`]. Its key is a type apart, so the
//!   hybrid still gives out no part of its secret.
//!
//! **A quantum computer breaks the RSA and the X25519 here**, and
//! AES-SIV-CMAC-256 takes a 128-bit AES key. They may vouch for a public
//! fact, the time, that several servers must agree on. They must never
//! protect anything of the realm. So the feature isn't a default one, and
//! `cargo xtask lint` keeps it to the manifests that it lists.

pub mod rsa;
pub mod siv;
pub mod x25519;
