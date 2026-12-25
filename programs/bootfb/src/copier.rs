// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that loads from the clients' buffers ([`RowCopier`]), and its
//! part of the entry's share.
//!
//! The main thread waits for each copy, so the two never run at once. They
//! share what the entry has of one core, and neither may use the other's
//! part: the kernel holds each to its own budget. The main thread's is for
//! the calls, the copier's for the pixels.

use aspis_driver::worker::{Said, core_of};
use aspis_driver::{Process, limit};
use aspis_interfaces::aspis::manager::v1::errors::Error;
use aspis_rt::row_copier::RowCopier;
use aspis_rt::thread::{Builder, Tls};
use aspis_session::manager::Configure;

/// The copier's priority, which is the main thread's
/// (`tools/boot-manifest/src/entries/bootfb.rs`).
const PRIORITY: u8 = 150;
/// Its core, modulo those online, which is the main thread's too.
const CORE: u16 = 1;
/// The variable with its budget and its period, in microseconds, such as
/// `2000/10000`. The entry gives it, beside the share itself.
const SHARE: &str = "COPIER";

/// Makes the thread, and returns when it waits for its first order.
pub fn start(p: &mut Process<'_, '_>) -> RowCopier {
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .priority(PRIORITY, PRIORITY)
        .tls(Tls::of(&block.main_thread));
    let pages = match RowCopier::pages(builder) {
        Ok(n) => n,
        Err(e) => panic!("the copier's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = space.with(|slots| RowCopier::make(builder, area, pool, slots));
    let mut copier = match made {
        Ok(c) => c,
        Err(e) => panic!("can't make the copier: {e:?}"),
    };
    let Some(context) = p.start.slot(copier.context().address()) else {
        panic!("a context is in no slot");
    };
    let share = p.text(SHARE).split_once('/');
    let share = share.and_then(|(b, t)| Some((b.parse().ok()?, t.parse().ok()?)));
    let Some((budget, period)) = share else {
        panic!("the entry doesn't say what the copier gets");
    };
    let given = core_of(CORE, |core| {
        let share = Configure {
            core,
            budget,
            period,
            extra_refills: 0,
            badge: 0,
        };
        match p.manager().configure(&context, share, limit()) {
            Ok(()) => Said::Given,
            Err(e) => match e.app() {
                Some(Error::InvalidArgument(_)) => Said::Invalid,
                Some(Error::OverShare(_)) => Said::TooMuch,
                _ => panic!("no share for the copier: {e:?}"),
            },
        }
    });
    assert!(given.is_some(), "no share for the copier");
    if let Err(e) = copier.start() {
        panic!("the copier doesn't start: {e:?}");
    }
    copier
}
