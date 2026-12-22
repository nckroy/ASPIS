// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The hardware (ADR 0073, rules 4 and 5): the tables that the kernel's
//! interrupt controller and, from C20a, the SMMUv3 (Arm's memory management
//! unit for devices) keep in the root server's memory; and, from C20b, the
//! device manager's authority over device memory and interrupts.
//!
//! C20b owns this file, but for [`setup_smmu`], which is C20a's.

use aspis_boot::badge::Run;
use aspis_boot::check::DEVICES_SHARE;
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::interfaces::interrupt_control::v1::{self as interrupt_control, errors::Error};
use aspis_rt::kernel::InterruptControl;
use aspis_rt::slots::Slots;
use aspis_rt::time;
use aspis_rt::untyped::{Piece, Pool};
use idl_rt::kernel::Slot;

use crate::routes::{Answer, Boot};
use crate::threads::Maker;

/// How often, and how long apart, the interrupt controller's tables are
/// tried while the kernel is busy with it: for a second. It is, until every
/// core has started or been given up on.
const ITS_TRIES: u32 = 100;
const ITS_WAIT_NS: u64 = 10_000_000;

/// What came of the interrupt controller's tables.
enum Its {
    Done,
    /// The machine has no such tables.
    None,
    /// The piece is too small. They need this many bits.
    Needs(u8),
    Refused,
}

/// Gives the interrupt controller `piece` for its tables.
fn try_its(control: &InterruptControl, piece: &Piece) -> Its {
    for _ in 0..ITS_TRIES {
        let Err(e) = interrupt_control::Calls::its_setup(control, Slot(piece.slot)) else {
            return Its::Done;
        };
        match e.app() {
            Some(Error::Busy(_)) => {
                let _ = time::sleep(ITS_WAIT_NS);
            }
            Some(Error::Unavailable(_)) => return Its::None,
            Some(Error::InvalidArgument(d)) => match d.need_bits {
                Some(bits) if bits > piece.bits => return Its::Needs(bits),
                _ => {
                    log!(ERROR, "the interrupt controller's tables: {e:?}");
                    return Its::Refused;
                }
            },
            _ => {
                log!(ERROR, "the interrupt controller's tables: {e:?}");
                return Its::Refused;
            }
        }
    }
    log!(ERROR, "the interrupt controller is still busy");
    Its::Refused
}

/// Gives the kernel memory for the tables that message-signaled interrupts
/// need, once a boot. A machine without such tables, or one that refuses
/// them, goes on without: its drivers find no such interrupts.
pub fn setup_its(control: u64, piece: Piece, more: &mut Pool<1>, slots: &mut Slots) {
    let control = InterruptControl::from(Slot(control));
    let mut end = try_its(&control, &piece);
    // The first piece is lost then: nothing gives it back to the half.
    if let Its::Needs(bits) = end {
        let slot = slots.alloc();
        end = match slot.map(|s| more.carve(bits, &s)) {
            Some(Ok(larger)) => try_its(&control, &larger),
            _ => Its::Needs(bits),
        };
    }
    match end {
        Its::Done => log!(INFO, "the interrupt controller has its tables"),
        Its::None => log!(INFO, "the interrupt controller needs no tables"),
        Its::Needs(bits) => log!(
            ERROR,
            "the interrupt controller needs 2^{bits} octets for its tables"
        ),
        Its::Refused => {}
    }
}

/// C20a: gives the SMMUv3 `piece`, of 8 MiB, for its shared tables, through
/// the device-control capability's `setup`. For now it does nothing.
pub fn setup_smmu(piece: Piece) {
    let _ = piece;
}

/// C20b: starts the thread that serves `aspis.device_authority` with
/// [`crate::serve::run`]: on an endpoint of its own, in `slots`, with the
/// share [`DEVICES_SHARE`] of the boot core and the desk
/// [`crate::cells::DEVICES`]. It asks B to start a driver with
/// `aspis_boot::cells::Asker::Devices`. `own` are B's slots, for the
/// thread's capabilities, and `memory` what its objects are made from. S's
/// start in [`crate::boot`] is the pattern. For now it does nothing.
pub fn start_server(maker: &mut Maker, slots: Slots, own: &mut Slots, memory: &mut Pool<1>) {
    debug_assert_eq!(slots.remaining(), crate::slots::DEVICES_SLOTS);
    let _ = (maker, slots, own, memory, DEVICES_SHARE);
}

/// C20b: a run of an entry begins, before anything of it is made. What is
/// kept for a driver's devices starts here.
pub fn starting(run: Run) {
    let _ = run;
}

/// C20b: the run's process is gone, and all it had with it. What it had of
/// its devices is taken back here.
pub fn ended(run: Run) {
    let _ = run;
}

/// The device tree's route, to read. A machine that boots with ACPI tables
/// alone has it [`Answer::Absent`].
pub fn device_tree(boot: &Boot) -> Answer {
    Answer::of(boot.device_tree, Rights::READ)
}

/// The device-control capability's.
pub fn control() -> Answer {
    Answer::NotYet
}

/// The device manager's session of `aspis.device_authority`.
pub fn authority() -> Answer {
    Answer::NotYet
}
