// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A stand-in for the authorization service, for the boot tests of the policy
//! decision point until C30a's program is there (C32). **It is for test images
//! alone, and nothing that it says may be relied on.**
//!
//! - [`who`] says who and what is in its realm, and what each epoch changes.
//! - [`realm`] makes the records, the trees and the signed roots.
//! - [`papers`] has the certificates and the revocation list.
//! - [`site`] answers as `aspis.tree/1` does.
//! - [`worlds`] has other realms, which take most of a policy decision point:
//!   with their [`texts`], and with the [`largest`] question.
//!
//! **Its keys protect nothing.** They are the committed ones of
//! `crates/x509/tests/data`, which everybody can read. So the program's file
//! has [`MARKER`], and `cargo xtask check-production` refuses an image that
//! has it.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod largest;
pub mod papers;
pub mod realm;
pub mod site;
pub mod texts;
pub mod who;
pub mod worlds;

/// In every program that can sign with the keys that everybody knows.
pub static MARKER: [u8; 20] = *b"ASPIS-TEST-TREE-KEYS";
