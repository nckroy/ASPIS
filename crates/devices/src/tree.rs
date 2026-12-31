// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The devices in the flattened device tree (ADR 0075, rule 1; Devicetree
//! Specification 0.4).
//!
//! It knows eight devices, by their `compatible` strings, and ignores all
//! others:
//!
//! | `compatible` | Device | Entry |
//! |---|---|---|
//! | `pci-host-ecam-generic` | A PCIe host bridge | `pcie` |
//! | `gpio-keys`, with a key of code 116 on an `arm,pl061` | The power key | `power-key` |
//! | `arm,sbsa-gwdt` | The watchdog | `watchdog` |
//! | `brcm,bcm2835-pm-wdt` | The Raspberry Pi 4's watchdog, with its power management | `watchdog` |
//! | `arm,pl031` | The real-time clock | `pl031` |
//! | `brcm,bcm2711-rng200` | The Raspberry Pi 4's random number generator | `rng200` |
//! | `brcm,bcm2711-emmc2` | The Raspberry Pi 4's SD card | `emmc2` |
//! | `brcm,bcm2708-usb` | The controller of the Raspberry Pi 4's USB-C port | `usb-console` |
//!
//! The clock's interrupt, an alarm, is left out: its driver sets none, and an
//! interrupt that nobody waits for would only be one more thing to be wrong.
//!
//! **The generator's driver gets the page that its registers are in,** and so
//! do the card's and the Raspberry Pi 4's watchdog's. They are 40 octets, 256 and
//! 276, and the kernel gives out whole pages. That board's tree has nothing else
//! in any of them.
//!
//! **Only children of the root are looked at.** Their addresses are the
//! processor's, while a deeper node's go through its parents' `ranges`,
//! which QEMU's tree has no use for.
//!
//! **A node whose `status` isn't `okay` doesn't count,** with one exception:
//! the clock of QEMU's `virt` machine, by the root's `compatible`. The
//! firmware there, EDK2, keeps the clock for its runtime services, and marks
//! the node `disabled` so that no system takes a driver to it. ASPIS never
//! calls those services (ADR 0039), so nobody else uses the clock. On any
//! other machine a clock that is `disabled` may have no power, and a read of
//! its registers could stop the node.
//!
//! **What is left out is said.** A known device whose
//! node doesn't make sense is left out, and [`Tree::skipped`] says why, so
//! that one bad node can't hide the others.
//!
//! **`/chosen` is never read.** It holds the firmware's randomness.
//!
//! The `fdt` crate reads the tree, as it does in the kernel. That crate
//! panics on a tree that breaks the format, so [`read`] goes over the whole
//! structure first, by [`check`], and gives the crate only what it can take.
//! The kernel reads the same tree with the same crate before any program
//! runs, so a tree that `check` refuses is no loss.

use fdt::{Fdt, node::FdtNode};
use kirq::dt;

use crate::{Ask, Bus, Interrupt, List, Region, Requesters, Resources, entries};
use aspis_interfaces::aspis::device_authority::v1::consts::{MAX_REGION_BITS, MIN_REGION_BITS};

/// Most nodes in a tree.
pub const MAX_NODES: usize = 4096;
/// The deepest node: the root is at depth 1.
pub const MAX_DEPTH: usize = 8;
/// Most entries in a host bridge's `ranges`.
pub const MAX_RANGES: usize = 8;
/// Most devices besides the bridge, and most that are left out.
pub const MAX_DEVICES: usize = 32;
/// The longest name of a node or a property, in octets. The specification's
/// own limit is 31.
pub const MAX_NAME: usize = 64;

/// The configuration space of one bus: 32 devices of 8 functions of 4 KiB.
const BUS_BITS: u8 = 20;
/// The part of the bridge's memory window that BARs get: 16 MiB.
const WINDOW_BITS: u8 = 24;
/// QEMU's `virt` machine, as its tree's root says.
const QEMU: &str = "linux,dummy-virt";
/// The power key's code, Linux's `KEY_POWER`.
const KEY_POWER: u32 = 116;
/// The PL061's pin that the power key is on. Its driver knows no other: the
/// device authority hands on registers and interrupts, and no pin.
pub const POWER_PIN: u32 = 3;

/// A limit that a tree passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// [`MAX_NODES`].
    Nodes,
    /// [`MAX_DEPTH`].
    Depth,
    /// [`MAX_RANGES`].
    Ranges,
    /// [`MAX_DEVICES`].
    Devices,
}

/// Why a tree can't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeError {
    /// The header isn't a tree's, or a block lies outside the octets.
    Header,
    /// The structure breaks the format.
    Structure,
    /// The structure has a NOP token. The `fdt` crate stops at some of them
    /// without a word, and devices would go missing.
    Nop,
    /// The tree passes a limit of this module's.
    Limit(Limit),
}

impl core::fmt::Display for TreeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (what, most) = match self {
            TreeError::Header => return f.write_str("no device tree"),
            TreeError::Structure => return f.write_str("a broken device tree"),
            TreeError::Nop => return f.write_str("a device tree with NOP tokens"),
            TreeError::Limit(Limit::Nodes) => ("nodes", MAX_NODES),
            TreeError::Limit(Limit::Depth) => ("levels", MAX_DEPTH),
            TreeError::Limit(Limit::Ranges) => ("ranges of a PCIe bridge", MAX_RANGES),
            TreeError::Limit(Limit::Devices) => ("devices", MAX_DEVICES),
        };
        write!(f, "a device tree of more than {most} {what}")
    }
}

/// The devices this module knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bridge,
    PowerKey,
    Watchdog,
    Clock,
    Rng,
    Card,
    Usb,
}

impl Kind {
    /// The manifest entry that drives it.
    pub const fn entry(self) -> &'static str {
        match self {
            Kind::Bridge => entries::PCIE,
            Kind::PowerKey => entries::POWER_KEY,
            Kind::Watchdog => entries::WATCHDOG,
            Kind::Clock => entries::PL031,
            Kind::Rng => entries::RNG200,
            Kind::Card => entries::EMMC2,
            Kind::Usb => entries::USB_CONSOLE,
        }
    }
}

/// Why a device was left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Its registers are missing, aren't a power of two of octets on a
    /// multiple of their size, or are too large or too small. The random
    /// number generator's or the card's are missing, or aren't in one page.
    Registers,
    /// Its interrupt is missing, isn't shared, or its trigger is none that
    /// the interrupt controller has.
    Interrupt,
    /// The power key isn't on [`POWER_PIN`] of a PL061.
    Key,
    /// The bridge's `bus-range` or `linux,pci-domain` makes no sense.
    Buses,
    /// The bridge has no window for BARs of 32 bits, or none that is clear
    /// of its own configuration space.
    Window,
    /// The tree has another bridge before it.
    Second,
}

/// A device that has an entry.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub kind: Kind,
    pub resources: Resources,
}

/// The host bridge.
#[derive(Clone, Debug, PartialEq)]
pub struct Bridge {
    /// What the PCIe driver is told of it.
    pub bus: Bus,
    /// Its bus's configuration space, then the window; and the requesters of
    /// that bus.
    pub resources: Resources,
}

/// What a tree holds, of the devices this module knows.
#[derive(Clone, Debug, PartialEq)]
pub struct Tree {
    bridge: Option<Bridge>,
    devices: List<Device, MAX_DEVICES>,
    skipped: List<(Kind, Why), MAX_DEVICES>,
}

impl Tree {
    /// A tree with no device: what a device manager has whose tree can't be
    /// read.
    pub const EMPTY: Tree = Tree {
        bridge: None,
        devices: List::new(
            [const {
                Device {
                    kind: Kind::Watchdog,
                    resources: Resources::NONE,
                }
            }; MAX_DEVICES],
        ),
        skipped: List::new([(Kind::Bridge, Why::Second); MAX_DEVICES]),
    };

    /// The host bridge, if the tree has one.
    pub fn bridge(&self) -> Option<&Bridge> {
        self.bridge.as_ref()
    }

    /// The other devices, in the tree's order.
    pub fn devices(&self) -> &[Device] {
        self.devices.as_slice()
    }

    /// The devices left out, and why, for the log.
    pub fn skipped(&self) -> &[(Kind, Why)] {
        self.skipped.as_slice()
    }

    /// The asks for the entries of the tree's devices: the bridge's, and
    /// each other kind's first device's. None says `again`: a device manager
    /// that starts anew leaves the drivers that run alone.
    pub fn asks(&self) -> impl Iterator<Item = Ask> + '_ {
        let first = |kind| self.devices().iter().find(move |d| d.kind == kind);
        let bridge = self.bridge().map(|b| (Kind::Bridge, &b.resources));
        let others = [
            Kind::PowerKey,
            Kind::Watchdog,
            Kind::Clock,
            Kind::Rng,
            Kind::Card,
            Kind::Usb,
        ]
        .into_iter()
        .filter_map(move |kind| Some((kind, &first(kind)?.resources)));
        bridge.into_iter().chain(others).map(|(kind, r)| Ask {
            entry: kind.entry(),
            resources: r.clone(),
            again: false,
        })
    }
}

/// Reads a flattened device tree. Octets after its end are ignored: QEMU
/// pads its own to 1 MiB.
pub fn read(octets: &[u8]) -> Result<Tree, TreeError> {
    check(octets)?;
    let tree = Fdt::new(octets).map_err(|_| TreeError::Header)?;
    let root = tree.find_node("/").ok_or(TreeError::Structure)?;
    let mut out = Tree::EMPTY;
    for node in root.children() {
        let is = |name| compatible(node, name);
        let hidden = is("arm,pl031") && compatible(root, QEMU) && disabled(node);
        if node.name == "chosen" || !(enabled(node) || hidden) {
            continue;
        }
        let found = if is("pci-host-ecam-generic") {
            match bridge(root, node)? {
                _ if out.bridge.is_some() => Err((Kind::Bridge, Why::Second)),
                Ok(b) => {
                    out.bridge = Some(b);
                    continue;
                }
                Err(why) => Err((Kind::Bridge, why)),
            }
        } else if is("arm,sbsa-gwdt") {
            // Its two frames, control and then refresh.
            plain(root, node, 2)
                .map(|resources| Device {
                    kind: Kind::Watchdog,
                    resources,
                })
                .map_err(|why| (Kind::Watchdog, why))
        } else if is("brcm,bcm2835-pm-wdt") {
            page(node)
                .map(|resources| Device {
                    kind: Kind::Watchdog,
                    resources,
                })
                .map_err(|why| (Kind::Watchdog, why))
        } else if is("arm,pl031") {
            registers(node, 1)
                .map(|resources| Device {
                    kind: Kind::Clock,
                    resources,
                })
                .map_err(|why| (Kind::Clock, why))
        } else if is("brcm,bcm2711-rng200") {
            page(node)
                .map(|resources| Device {
                    kind: Kind::Rng,
                    resources,
                })
                .map_err(|why| (Kind::Rng, why))
        } else if is("brcm,bcm2711-emmc2") {
            page(node)
                .and_then(|r| with_interrupt(r, root, node))
                .map(|resources| Device {
                    kind: Kind::Card,
                    resources,
                })
                .map_err(|why| (Kind::Card, why))
        } else if is("brcm,bcm2708-usb") {
            plain(root, node, 1)
                .map(|resources| Device {
                    kind: Kind::Usb,
                    resources,
                })
                .map_err(|why| (Kind::Usb, why))
        } else if is("gpio-keys") {
            match power_key(root, node) {
                None => continue,
                Some(r) => r
                    .map(|resources| Device {
                        kind: Kind::PowerKey,
                        resources,
                    })
                    .map_err(|why| (Kind::PowerKey, why)),
            }
        } else {
            continue;
        };
        match found {
            Ok(device) => out.devices.push(device),
            Err(skipped) => out.skipped.push(skipped),
        }
        .map_err(|_| TreeError::Limit(Limit::Devices))?;
    }
    Ok(out)
}

/// A property's octets.
fn property<'a>(node: FdtNode<'_, 'a>, name: &str) -> Option<&'a [u8]> {
    node.property(name).map(|p| p.value)
}

/// A property of one cell.
fn cell(node: FdtNode<'_, '_>, name: &str) -> Option<u32> {
    dt::be_u32(property(node, name)?)
}

fn enabled(node: FdtNode<'_, '_>) -> bool {
    dt::is_enabled(property(node, "status"))
}

fn disabled(node: FdtNode<'_, '_>) -> bool {
    property(node, "status") == Some(b"disabled\0")
}

fn compatible(node: FdtNode<'_, '_>, name: &str) -> bool {
    property(node, "compatible")
        .is_some_and(|list| list.split(|&o| o == 0).any(|s| s == name.as_bytes()))
}

/// The child of the root that a phandle names.
fn by_phandle<'b, 'a>(root: FdtNode<'b, 'a>, phandle: u32) -> Option<FdtNode<'b, 'a>> {
    root.children()
        .find(|n| cell(*n, "phandle") == Some(phandle))
}

/// `2^bits` octets at `base`, if a region can be that.
fn region(base: u64, size: u64) -> Option<Region> {
    let bits = size.trailing_zeros();
    let fits = size.is_power_of_two()
        && (MIN_REGION_BITS..=MAX_REGION_BITS).contains(&bits)
        && base.is_multiple_of(size)
        && base.checked_add(size).is_some();
    fits.then_some(Region {
        base,
        bits: bits as u8,
    })
}

/// Entry `index` of a child of the root's `reg`: its address and its size.
fn register(node: FdtNode<'_, '_>, index: usize) -> Option<(u64, u64)> {
    let r = node.raw_reg()?.nth(index)?;
    Some((dt::be_u32_or_u64(r.address)?, dt::be_u32_or_u64(r.size)?))
}

/// The first interrupt of a child of the root, which must be shared, behind
/// a GIC (Generic Interrupt Controller).
fn interrupt(root: FdtNode<'_, '_>, node: FdtNode<'_, '_>) -> Option<Interrupt> {
    let parent = cell(node, "interrupt-parent").or_else(|| cell(root, "interrupt-parent"))?;
    let cells = cell(by_phandle(root, parent)?, "#interrupt-cells")?;
    let s = dt::gic_specifier(property(node, "interrupts")?, cells, 0).ok()?;
    let edge = match s.flags & 0xf {
        1 => true,
        4 => false,
        // A GIC has no falling edge and no active-low level.
        _ => return None,
    };
    s.intid.is_spi().then_some(Interrupt {
        intid: s.intid.0,
        edge,
    })
}

/// The resources of a device with `frames` sets of registers, whose driver
/// has no use for an interrupt.
fn registers(node: FdtNode<'_, '_>, frames: usize) -> Result<Resources, Why> {
    let mut out = Resources::NONE;
    for i in 0..frames {
        let (base, size) = register(node, i).ok_or(Why::Registers)?;
        let region = region(base, size).ok_or(Why::Registers)?;
        out.memory.push(region).map_err(|_| Why::Registers)?;
    }
    Ok(out)
}

/// The resources of a device with one set of registers, which are smaller than
/// a page: the page that they are in.
fn page(node: FdtNode<'_, '_>) -> Result<Resources, Why> {
    const PAGE: u64 = 1 << MIN_REGION_BITS;
    let (base, size) = register(node, 0).ok_or(Why::Registers)?;
    let inside = base % PAGE;
    if size == 0 || size > PAGE - inside {
        return Err(Why::Registers);
    }
    let mut out = Resources::NONE;
    let region = region(base - inside, PAGE).ok_or(Why::Registers)?;
    out.memory.push(region).map_err(|_| Why::Registers)?;
    Ok(out)
}

/// The same as [`registers`] with the device's one interrupt.
fn plain(root: FdtNode<'_, '_>, node: FdtNode<'_, '_>, frames: usize) -> Result<Resources, Why> {
    with_interrupt(registers(node, frames)?, root, node)
}

/// These resources and the device's one interrupt.
fn with_interrupt(
    mut out: Resources,
    root: FdtNode<'_, '_>,
    node: FdtNode<'_, '_>,
) -> Result<Resources, Why> {
    let interrupt = interrupt(root, node).ok_or(Why::Interrupt)?;
    out.interrupts.push(interrupt).map_err(|_| Why::Interrupt)?;
    Ok(out)
}

/// The power key of a `gpio-keys` node, if it has one: its controller's
/// registers and interrupt.
fn power_key(root: FdtNode<'_, '_>, node: FdtNode<'_, '_>) -> Option<Result<Resources, Why>> {
    let key = node
        .children()
        .find(|k| enabled(*k) && cell(*k, "linux,code") == Some(KEY_POWER))?;
    // `gpios` is the controller, the pin and the flags.
    let place = || {
        let (at, rest) = property(key, "gpios")?.split_at_checked(4)?;
        let (pin, flags) = rest.split_at_checked(4)?;
        let controller = by_phandle(root, dt::be_u32(at)?)?;
        let good = dt::be_u32(pin)? == POWER_PIN
            && flags.len() == 4
            && enabled(controller)
            && compatible(controller, "arm,pl061");
        good.then_some(controller)
    };
    Some(match place() {
        Some(controller) => plain(root, controller, 1),
        None => Err(Why::Key),
    })
}

/// A host bridge. The outer error is a limit that it passes.
fn bridge(root: FdtNode<'_, '_>, node: FdtNode<'_, '_>) -> Result<Result<Bridge, Why>, TreeError> {
    let ranges = property(node, "ranges").unwrap_or_default();
    // An entry is an address on the bus of three cells, an address of the
    // root's, and a size of two.
    let cells = node.cell_sizes();
    let entry = (5 + root.cell_sizes().address_cells).saturating_mul(4);
    let whole = (cells.address_cells, cells.size_cells) == (3, 2)
        && !ranges.is_empty()
        && ranges.len().is_multiple_of(entry);
    if ranges.len() / entry > MAX_RANGES {
        return Err(TreeError::Limit(Limit::Ranges));
    }
    if !whole {
        return Ok(Err(Why::Window));
    }
    Ok(host(node, ranges.chunks_exact(entry)))
}

/// Where BARs go: the first [`WINDOW_BITS`] of a range of 32-bit memory, or
/// what it has.
struct Window {
    cpu: Region,
    bus: u32,
}

/// The window of one entry of `ranges`, if it is of 32-bit memory. The
/// entry's address on the bus starts with a cell of flags, whose bits 24 and
/// 25 are the space: 2 is memory of 32 bits (IEEE 1275's PCI binding).
fn window(entry: &[u8]) -> Option<Window> {
    let (flags, rest) = entry.split_at_checked(4)?;
    if (dt::be_u32(flags)? >> 24) & 3 != 2 {
        return None;
    }
    let (bus, rest) = rest.split_at_checked(8)?;
    let (cpu, size) = rest.split_at_checked(rest.len().checked_sub(8)?)?;
    let bus = dt::be_u32_or_u64(bus)?;
    let (cpu, size) = (dt::be_u32_or_u64(cpu)?, dt::be_u32_or_u64(size)?);
    // A BAR of 0 is one that has no address, so the window can't start at
    // 0. Each BAR is on a multiple of its size at both ends.
    let bits = (size.checked_ilog2()?)
        .min(u32::from(WINDOW_BITS))
        .min(cpu.trailing_zeros())
        .min(bus.trailing_zeros());
    let last = bus.checked_add((1 << bits) - 1)?;
    (bus != 0 && last <= u64::from(u32::MAX))
        .then(|| {
            Some(Window {
                cpu: region(cpu, 1 << bits)?,
                bus: bus as u32,
            })
        })
        .flatten()
}

/// A bridge with these entries of `ranges`.
fn host<'a>(
    node: FdtNode<'_, '_>,
    mut ranges: impl Iterator<Item = &'a [u8]>,
) -> Result<Bridge, Why> {
    // The configuration space starts with the first bus of `bus-range`.
    let (base, size) = register(node, 0).ok_or(Why::Registers)?;
    let config = region(base, 1 << BUS_BITS)
        .filter(|_| size >= 1 << BUS_BITS)
        .ok_or(Why::Registers)?;
    // A BAR on the bridge's own registers would give a driver configuration
    // space (ADR 0075, rule 5), of whichever bus.
    let clear = |w: &Window| {
        let (start, end) = (w.cpu.base, w.cpu.base + (1 << w.cpu.bits));
        end <= base || start >= base.saturating_add(size)
    };
    let window = ranges
        .find_map(|entry| window(entry).filter(clear))
        .ok_or(Why::Window)?;
    let bus = match property(node, "bus-range") {
        None => 0,
        Some(p) => {
            let (first, last) = p.split_at_checked(4).ok_or(Why::Buses)?;
            let cells = dt::be_u32(first).zip(dt::be_u32(last));
            let (first, last) = cells.ok_or(Why::Buses)?;
            if first > last || last > 0xff {
                return Err(Why::Buses);
            }
            first
        }
    };
    let domain = match property(node, "linux,pci-domain") {
        None => 0,
        Some(p) => dt::be_u32(p).filter(|&d| d <= 0xffff).ok_or(Why::Buses)?,
    };
    // The segment in bits 16 to 31, the bus in bits 8 to 15.
    let first_requester = domain << 16 | bus << 8;
    let bus = Bus {
        first_requester,
        bus: bus as u8,
        window_cpu: window.cpu.base,
        window_bus: u64::from(window.bus),
        window_size: 1 << window.cpu.bits,
    };
    let mut resources = Resources {
        requesters: Some(Requesters {
            first: first_requester,
            last: first_requester | 0xff,
        }),
        ..Resources::NONE
    };
    for r in [config, window.cpu] {
        resources.memory.push(r).map_err(|_| Why::Registers)?;
    }
    Ok(Bridge { bus, resources })
}

// ---- The structure, before the crate reads it ---------------------------

const MAGIC: u32 = 0xd00d_feed;
/// The version whose header has every size, and the one it must be readable
/// as.
const VERSION: u32 = 17;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// A place in the structure block.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn cell(&mut self) -> Option<u32> {
        let (cell, rest) = self.rest.split_first_chunk::<4>()?;
        self.rest = rest;
        Some(u32::from_be_bytes(*cell))
    }

    /// `len` octets, and what fills the last cell.
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let octets = self.rest.get(..len)?;
        self.rest = self.rest.get(len.checked_next_multiple_of(4)?..)?;
        Some(octets)
    }
}

/// The octets before the first NUL, if that comes within [`MAX_NAME`] and
/// they are text.
fn name(octets: &[u8]) -> Option<&str> {
    let end = octets.iter().take(MAX_NAME + 1).position(|&o| o == 0)?;
    core::str::from_utf8(octets.get(..end)?).ok()
}

/// Goes over a whole tree, and refuses what the `fdt` crate would panic on,
/// or would read in part: names without an end or that aren't text,
/// properties past the block or after a child, unbalanced nodes, cell counts
/// that aren't one cell. It reads each octet at most a few times and keeps
/// nothing.
pub fn check(octets: &[u8]) -> Result<(), TreeError> {
    let header = |i: usize| {
        octets
            .get(4 * i..)
            .and_then(|o| o.first_chunk::<4>())
            .map(|c| u32::from_be_bytes(*c))
            .ok_or(TreeError::Header)
    };
    let total = header(1)? as usize;
    let (version, last_compatible) = (header(5)?, header(6)?);
    if header(0)? != MAGIC || version < VERSION || last_compatible > VERSION {
        return Err(TreeError::Header);
    }
    let whole = octets.get(..total).ok_or(TreeError::Header)?;
    let block = |at: u32, size: u32| {
        let (at, size) = (at as usize, size as usize);
        at.checked_add(size)
            .and_then(|end| whole.get(at..end))
            .ok_or(TreeError::Header)
    };
    let strings = block(header(3)?, header(8)?)?;
    let mut at = Cursor {
        rest: block(header(2)?, header(9)?)?,
    };

    let bad = TreeError::Structure;
    let mut nodes = 0;
    let mut depth = 0;
    // Whether a property may come: not after a child.
    let mut properties = false;
    loop {
        match at.cell().ok_or(bad)? {
            BEGIN_NODE => {
                let name = name(at.rest).ok_or(bad)?;
                at.take(name.len() + 1).ok_or(bad)?;
                // One root, which has no name.
                if depth == 0 && (nodes != 0 || !name.is_empty()) {
                    return Err(bad);
                }
                nodes += 1;
                depth += 1;
                properties = true;
                if nodes > MAX_NODES {
                    return Err(TreeError::Limit(Limit::Nodes));
                }
                if depth > MAX_DEPTH {
                    return Err(TreeError::Limit(Limit::Depth));
                }
            }
            END_NODE if depth > 0 => {
                depth -= 1;
                properties = false;
            }
            PROP if properties => {
                let len = at.cell().ok_or(bad)? as usize;
                let name_at = at.cell().ok_or(bad)? as usize;
                let name = strings.get(name_at..).and_then(name).ok_or(bad)?;
                let value = at.take(len).ok_or(bad)?;
                if matches!(name, "#address-cells" | "#size-cells") && value.len() != 4 {
                    return Err(bad);
                }
            }
            NOP => return Err(TreeError::Nop),
            END if depth == 0 && nodes != 0 => return Ok(()),
            _ => return Err(bad),
        }
    }
}
