// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic region, as the root server has it (ADR 0082, rule 8; C73): what
//! the last boot left there, and the count of the boots in a row that didn't
//! settle. What is said and counted, and in which order, is
//! [`aspis_boot::last_boot`]'s, with its tests.
//!
//! B maps the region twice, and gives the second mapping to W, which sets the
//! count to 0 in a shutdown that somebody wants. They never write at once,
//! since W suspends B first. The kernel writes its report there in a panic,
//! after which no thread runs.
//!
//! A machine whose stub found no place for a region has none. Its boot goes on
//! without all of this, as the kernel has said.

use core::fmt;

use aspis_boot::badge::Writer;
use aspis_boot::last_boot::{Ring, Text, tell};
use aspis_boot::shutdown::Reason;
use aspis_panic_record::{Memory, REGION_BYTES, set_count};
#[cfg(aspis_test_build)]
use aspis_panic_record::{Owner, read};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::cnode::v1::{self as cnode, types::Rights};
use aspis_rt::kernel::{CNode, LogRing, Memory as Object};
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_rt::window::Rw;
use aspis_session::Space;
use idl_rt::kernel::Slot;

use crate::boot::{after_ms, now};
use crate::log::{self, Level};
use crate::slots;
use crate::threads::Maker;

const PAGES: u64 = REGION_BYTES as u64 / 4096;

/// How long the last boot's lines may hold this one, times the deadline
/// scale. The longest report has 12 KiB. The ring takes 8 KiB of it at once,
/// and then 1 KiB a second.
const LONGEST_MS: u64 = 20_000;
/// How long B waits after the ring has refused a line.
const AGAIN_NS: u64 = 100_000_000;

/// The region.
pub struct Region(Rw);

impl Memory for Region {
    fn load(&self, at: usize) -> u64 {
        self.0.read_word(at as u64).unwrap_or(0)
    }

    fn store(&mut self, at: usize, word: u64) {
        self.0.write_word(at as u64, word);
    }

    fn order(&mut self) {
        self.0.order();
    }
}

/// W's mapping.
static AT_THE_END: Handoff<Region> = Handoff::new();

/// The log, with a badge of its own: a long report uses up none of what the
/// root server may write.
struct Log {
    ring: LogRing,
    until: u64,
}

impl Ring for Log {
    fn write(&mut self, line: fmt::Arguments<'_>) -> bool {
        log::write_to(&self.ring, Level::ERROR, 0, line)
    }

    fn wait(&mut self) -> bool {
        now() < self.until && time::sleep(AGAIN_NS).is_ok()
    }
}

/// B, before anything can go wrong with the entries: says what the last boot
/// left, and counts this one. It returns the region, for [`settled`]. None if
/// there is none, or if it can't be used, which is logged.
pub fn look(start: &Start<'_>, maker: &mut Maker, own: &Space, scale: u32) -> Option<Region> {
    let slot = start.slot(start.cap("panic_region")?)?;
    let root = CNode::from(Slot(start.block.self_.root_cnode));
    // The boot leaves the slot empty if there is no region.
    cnode::Calls::identify(&root, slot.index, slot.depth).ok()?;
    let mut map = || {
        let object = Object::from(Slot(slot.address));
        match Rw::map_in(maker.addresses(PAGES), object, 0) {
            Ok(w) => Some(Region(w)),
            Err((_, e)) => {
                log!(ERROR, "the panic region can't be mapped: {e:?}");
                None
            }
        }
    };
    let (mut region, for_w) = (map()?, map()?);
    // First, so that a shutdown that comes meanwhile finds it.
    if AT_THE_END.put(for_w).is_err() {
        panic!("the last boot was looked at twice");
    }

    let to = own.alloc()?;
    let from = start.cap("log_ring")?;
    let badge = Writer::LastBoot.badge()?;
    if let Err(e) = slots::copy(from, &to, Rights::WRITE, badge) {
        log!(ERROR, "no log for the last boot's report: error {e}");
        own.free(to);
        return None;
    }
    let mut log = Log {
        ring: LogRing::from(Slot(to.address)),
        until: after_ms(LONGEST_MS.saturating_mul(scale.into())),
    };
    let told = tell(&mut region, &mut log);
    slots::delete(&to);
    own.free(to);

    if [told.report, told.why].contains(&Text::Kept) {
        log!(
            ERROR,
            "the log didn't take all that the last boot left, so the next boot has it too"
        );
    }
    #[cfg(aspis_test_build)]
    if told.report == Text::Said && read(&region, Owner::Kernel).is_err() {
        log!(INFO, "last boot: its report is cleared");
    }
    if told.failed > 0 {
        log!(
            WARNING,
            "{} boots in a row before this one didn't settle",
            told.failed
        );
    }
    Some(region)
}

/// B: this boot goes well.
pub fn settled(region: &mut Option<Region>) {
    if let Some(r) = region {
        set_count(r, 0);
    }
    log!(INFO, "the boot has settled");
}

/// W: the node shuts down for `reason`. That is no failed boot, unless a
/// failure is why.
pub fn ends(reason: Reason) {
    if reason != Reason::FAILURE
        && let Some(mut r) = AT_THE_END.take()
    {
        set_count(&mut r, 0);
    }
}
