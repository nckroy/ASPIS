// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the display driver of a virtio GPU (ADR 0108; C48).
//!
//! **No production table has it yet.** It comes there with Display SVG, whose
//! driver it is where the machine has the device.

use aspis_devices::entries::PCIE;
use aspis_devices::roles::role;
use aspis_interfaces::aspis::pci::v1 as pci;
use aspis_virtio_gpu::link::{LONGEST_MS, PAGES};
use aspis_virtio_gpu::{PRIORITY, SHARE};

use crate::entries::devices::{DRIVERS_AT, PCI};
use crate::table::{Entry, Resource, StopPhase, Thread, allows, ready};

/// The entry, and its executable's name.
pub const VIRTIO_GPU: &str = "virtio-gpu";
/// Its endpoint, which serves `aspis.display`.
pub const DISPLAY: &str = "main";

const _: () = assert!(PRIORITY == DRIVERS_AT);

/// How long it may take to get ready, as every driver of a function.
const WITHIN_MS: u32 = 20_000;
/// In how long it must answer that it still takes calls (ADR 0082, rule 7). A
/// method may wait [`LONGEST_MS`] for a device that hangs, and what the driver
/// does after it as long again: more than twice that turn.
const LIVENESS_MS: u32 = 100_000;
const _: () = assert!(LIVENESS_MS as u64 > 2 * 2 * LONGEST_MS);
/// How long it may take over the `stop` of a shutdown. It has nothing to save.
///
/// It stops with the devices' drivers, after its clients and before the PCIe
/// driver, whose client it is. That phase has just this second left. So the
/// longest shutdown stays as it was, 118 s in a table with Display SVG.
const STOPS_MS: u32 = 1_000;

/// The driver. **It starts in its turn, and not because its device was found,**
/// as the other functions' drivers do: whoever draws waits for it, on a machine
/// without the device too, where it serves no output. So it waits for the PCIe
/// driver, and on a machine without a bridge the boot goes on once that one's
/// time has passed.
///
/// All that its device shares with it is its keep memory. The clients' buffers
/// aren't: those are the clients' own memory. A new run gets the same pages, and
/// resets the device before it writes there.
///
/// It gets 10% of core 3, nearly all for a worker (`aspis_driver::worker`),
/// which is the thread that serves.
pub fn virtio_gpu() -> Entry {
    let whole = SHARE.whole;
    let main = Thread::on(SHARE.core)
        .priority(PRIORITY)
        .budget_us(whole.budget_us as u32, whole.period_us as u32);
    Entry::server(VIRTIO_GPU, VIRTIO_GPU)
        .waits_for(ready(PCIE))
        .keep_pages(PAGES as u32)
        .thread(main)
        .serves_on_another_thread(DISPLAY, PRIORITY)
        .grant(
            PCI,
            PCIE,
            PCI,
            Some(role::GPU),
            vec![allows(pci::ID, pci::META.major, None)],
        )
        .route("log", Resource::LogWrite)
        // What the kernel draws on, which the device copies, and who draws there.
        .route("framebuffer", Resource::Framebuffer)
        .route("boot_framebuffer", Resource::BootFramebuffer)
        .stops(StopPhase::Device)
        .ready_within_ms(WITHIN_MS)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
}
