// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which PCIe function gets which role, and which manifest entry drives it
//! (ADR 0075, rule 1).
//!
//! The match is a table in code, [`RULES`]. A rule names a vendor, a device
//! and a place: the first function of that kind by requester ID, or the
//! second. A role is a number that the function's driver holds in its grant
//! on the PCIe driver, so the manifest tool uses the same constants.

use aspis_interfaces::aspis::devices::v1::consts::MAX_FUNCTIONS;

use crate::{Ask, List, Resources};

/// The roles.
pub mod role {
    /// The first virtio random number generator.
    pub const RNG: u32 = 1;
    /// The first virtio disk.
    pub const BLK: u32 = 2;
    /// The second virtio disk: only the test manifest has an entry for it.
    pub const BLK_1: u32 = 3;
    /// The first virtio network device.
    pub const NET: u32 = 4;
    /// The second virtio random number generator: only the test manifest has
    /// an entry for it.
    pub const RNG_1: u32 = 5;
    /// The first virtio input device: a keyboard, a mouse or a tablet. Which
    /// it is only the device says, so the two entries have one program.
    pub const INPUT: u32 = 6;
    /// The second virtio input device.
    pub const INPUT_1: u32 = 7;
}

/// The vendor of virtio's devices, and the devices (VIRTIO 1.4, section
/// 4.1.2: 0x1040 and the device's type).
pub const VIRTIO: u16 = 0x1af4;
pub const VIRTIO_NET: u16 = 0x1041;
pub const VIRTIO_BLK: u16 = 0x1042;
pub const VIRTIO_RNG: u16 = 0x1044;
pub const VIRTIO_INPUT: u16 = 0x1052;

/// A row of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub vendor: u16,
    pub device: u16,
    /// How many functions of this vendor and device come before it, by
    /// requester ID.
    pub nth: usize,
    pub role: u32,
    /// The manifest entry that drives it.
    pub entry: &'static str,
}

const fn rule(device: u16, nth: usize, role: u32, entry: &'static str) -> Rule {
    Rule {
        vendor: VIRTIO,
        device,
        nth,
        role,
        entry,
    }
}

/// The table.
pub const RULES: [Rule; 7] = [
    rule(VIRTIO_RNG, 0, role::RNG, "virtio-rng"),
    rule(VIRTIO_BLK, 0, role::BLK, "virtio-blk"),
    rule(VIRTIO_BLK, 1, role::BLK_1, "virtio-blk-1"),
    rule(VIRTIO_NET, 0, role::NET, "virtio-net"),
    rule(VIRTIO_RNG, 1, role::RNG_1, "virtio-rng-1"),
    rule(VIRTIO_INPUT, 0, role::INPUT, "virtio-input-0"),
    rule(VIRTIO_INPUT, 1, role::INPUT_1, "virtio-input-1"),
];

/// Most functions in one report, as a length.
pub const FUNCTIONS: usize = MAX_FUNCTIONS as usize;

/// The report has [`FUNCTIONS`] functions already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMany;

/// One function reported.
#[derive(Clone, Copy, Debug)]
struct Reported {
    requester: u32,
    vendor: u16,
    device: u16,
    role: Option<u32>,
}

/// The device manager's side of a report: the functions of the report that
/// runs, or of the last one, and who got each role.
#[derive(Clone, Debug)]
pub struct Functions {
    list: List<Reported, FUNCTIONS>,
    /// The function that each rule's role went to: its requester ID, vendor
    /// and device. It has the role for as long as the device manager runs.
    given: [Option<(u32, u16, u16)>; RULES.len()],
}

impl Default for Functions {
    fn default() -> Self {
        Functions::new()
    }
}

impl Functions {
    pub const fn new() -> Functions {
        Functions {
            list: List::new(
                [Reported {
                    requester: 0,
                    vendor: 0,
                    device: 0,
                    role: None,
                }; FUNCTIONS],
            ),
            given: [None; RULES.len()],
        }
    }

    /// A report starts, for `bridge`: what was reported before is forgotten,
    /// but for who got each role.
    pub fn bridge(&mut self) {
        self.list.clear();
    }

    /// A function is reported, and gets a role or none.
    ///
    /// The PCIe driver reports by rising requester ID, so a function's place
    /// among its kind is known at once. A function reported out of order gets
    /// no role that another one has.
    ///
    /// **A role never moves to another function**, also in a later report
    /// that lacks the first one. A disk that is missing after the PCIe
    /// driver's next scan, since it is slow to come back from a reset, must
    /// not have its role, and so its client, go to the next disk.
    pub fn function(
        &mut self,
        requester: u32,
        vendor: u16,
        device: u16,
    ) -> Result<Option<u32>, TooMany> {
        let list = self.list.as_slice();
        if let Some(old) = list.iter().find(|r| r.requester == requester) {
            // The same one again. Another device can't have its place.
            let same = (old.vendor, old.device) == (vendor, device);
            return Ok(old.role.filter(|_| same));
        }
        let nth = list
            .iter()
            .filter(|r| (r.vendor, r.device) == (vendor, device) && r.requester < requester)
            .count();
        let this = (requester, vendor, device);
        let had = self.given.iter().position(|g| *g == Some(this));
        let rule = had.or_else(|| {
            let by_place = |r: &Rule| (r.vendor, r.device, r.nth) == (vendor, device, nth);
            let rule = RULES.iter().position(by_place)?;
            self.given.get(rule)?.is_none().then_some(rule)
        });
        let role = rule.and_then(|r| RULES.get(r)).map(|r| r.role);
        let new = Reported {
            requester,
            vendor,
            device,
            role,
        };
        self.list.push(new).map_err(|_| TooMany)?;
        if let Some(given) = rule.and_then(|r| self.given.get_mut(r)) {
            *given = Some(this);
        }
        Ok(role)
    }

    /// Every function was reported: the asks for the entry of each role that
    /// was given out, in the table's order. `first` is the PCIe driver's
    /// word that its run is new, and so whether each driver gets a new run.
    pub fn scanned(&self, first: bool) -> impl Iterator<Item = Ask> + '_ {
        RULES
            .iter()
            .filter(|rule| {
                self.list
                    .as_slice()
                    .iter()
                    .any(|r| r.role == Some(rule.role))
            })
            .map(move |rule| Ask {
                entry: rule.entry,
                resources: Resources::NONE,
                again: first,
            })
    }
}
