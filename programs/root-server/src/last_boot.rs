// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic region, as the root server has it (ADR 0082, rule 8; C73): what
//! the last boot left there, the counts of the boots in a row that went wrong,
//! and why this one reboots. What is said, and in which order, is
//! [`aspis_boot::last_boot`]'s, and what is counted
//! [`aspis_boot::reboots`]'s, with their tests.
//!
//! B maps the region twice, and gives the second mapping to W, which sets the
//! counts to 0 in a shutdown that somebody wants. They never write at once,
//! since W suspends B first. The kernel writes its report there in a panic,
//! after which no thread runs.
//!
//! A machine whose stub found no place for a region has none. Its boot goes on
//! without all of this, as the kernel has said, and never restarts the node by
//! itself.

use core::fmt;

use aspis_boot::badge::Writer;
use aspis_boot::last_boot::{Ring, Text, tell};
use aspis_boot::reboots::{self, Reboots};
use aspis_boot::shutdown::Reason;
use aspis_panic_record::{Counts, Memory, REGION_BYTES};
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

use crate::boot::{after_ms, now, now_ms};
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

/// B, before anything can go wrong with the entries: counts this boot, and
/// says what the last one left. It returns the region too, for what B writes
/// there later: None if there is none, or if it can't be used, which is logged.
pub fn look(
    start: &Start<'_>,
    maker: &mut Maker,
    own: &Space,
    scale: u32,
) -> (Reboots, Option<Region>) {
    let mut region = map(start, maker);
    let reboots = Reboots::begin(region.as_mut(), now_ms());
    let found = reboots.found();
    if let Some(r) = &mut region {
        say(start, own, scale, r, found != Counts::default());
    }
    if found.failed > 0 {
        log!(
            WARNING,
            "{} boots in a row before this one didn't settle",
            found.failed
        );
    }
    (reboots, region)
}

/// Maps the region for B and for W.
fn map(start: &Start<'_>, maker: &mut Maker) -> Option<Region> {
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
    let (region, for_w) = (map()?, map()?);
    // Before anything else, so that a shutdown that comes meanwhile finds it.
    if AT_THE_END.put(for_w).is_err() {
        panic!("the last boot was looked at twice");
    }
    Some(region)
}

/// Says what the last boot left. `counted` is whether the counts say that
/// boots before this one went wrong.
fn say(start: &Start<'_>, own: &Space, scale: u32, region: &mut Region, counted: bool) {
    let (Some(to), Some(from), Some(badge)) =
        (own.alloc(), start.cap("log_ring"), Writer::LastBoot.badge())
    else {
        log!(ERROR, "no log for the last boot's report");
        return;
    };
    if let Err(e) = slots::copy(from, &to, Rights::WRITE, badge) {
        log!(ERROR, "no log for the last boot's report: error {e}");
        own.free(to);
        return;
    }
    let mut log = Log {
        ring: LogRing::from(Slot(to.address)),
        until: after_ms(LONGEST_MS.saturating_mul(scale.into())),
    };
    let told = tell(region, &mut log, counted);
    slots::delete(&to);
    own.free(to);

    if [told.report, told.why].contains(&Text::Kept) {
        log!(
            ERROR,
            "the log didn't take all that the last boot left, so the next boot has it too"
        );
    }
    #[cfg(aspis_test_build)]
    if told.report == Text::Said && read(region, Owner::Kernel).is_err() {
        log!(INFO, "last boot: its report is cleared");
    }
}

/// W: the node shuts down for `reason`.
pub fn ends(reason: Reason) {
    if let Some(mut r) = AT_THE_END.take() {
        reboots::ends(&mut r, reason);
    }
}
