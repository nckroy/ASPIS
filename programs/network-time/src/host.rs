// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process, as the library sees it ([`Machine`]).

use aspis_driver::{Log, Process};
use aspis_network_time::{Line, MOST_MAPPED, Machine, Memory};
use aspis_rt::kernel;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Rw};
use idl_rt::kernel::Slot;

const PAGE: usize = 4096;
/// What the slots of one flow take at most.
const PAGES: u64 = MOST_MAPPED.div_ceil(PAGE) as u64;
/// The two flows.
const FLOWS: usize = 2;

pub struct Host<'a, 'c, 's> {
    p: &'a mut Process<'c, 's>,
    log: Log,
    /// The addresses of the flows that aren't mapped.
    areas: [Option<Area>; FLOWS],
}

impl<'a, 'c, 's> Host<'a, 'c, 's> {
    pub fn new(p: &'a mut Process<'c, 's>) -> Self {
        Host {
            log: p.log(),
            areas: [const { None }; FLOWS],
            p,
        }
    }

    fn gives_back(&mut self, area: Area, rest: Option<Area>) {
        let whole = match rest {
            // Two that don't fit together were never one.
            Some(rest) => area.join(rest).ok(),
            None => Some(area),
        };
        if let Some(free) = self.areas.iter_mut().find(|a| a.is_none()) {
            *free = whole;
        }
    }
}

/// The slots of a flow.
pub struct Mapping {
    window: Rw,
    /// What is left of the area.
    rest: Option<Area>,
}

impl Memory for Mapping {
    fn read(&self, at: usize, to: &mut [u8]) -> bool {
        self.window.read(at as u64, to)
    }

    fn write(&self, at: usize, from: &[u8]) -> bool {
        self.window.write(at as u64, from)
    }
}

impl Machine for Host<'_, '_, '_> {
    type Memory = Mapping;

    fn map(&mut self, object: CSlot, octets: usize) -> Option<Mapping> {
        // None at first, and after a mapping that couldn't be ended.
        let area = match self.areas.iter_mut().find_map(Option::take) {
            Some(area) => area,
            None => self.p.addresses(PAGES),
        };
        let (area, rest) = match area.split(octets.div_ceil(PAGE) as u64) {
            Ok(parts) => parts,
            Err(whole) => {
                self.gives_back(whole, None);
                return None;
            }
        };
        match Rw::map_in(area, kernel::Memory::from(Slot(object.address)), 0) {
            Ok(window) => Some(Mapping { window, rest }),
            Err((area, _)) => {
                self.gives_back(area, rest);
                None
            }
        }
    }

    fn unmap(&mut self, memory: Mapping) {
        if let Ok(area) = memory.window.unmap() {
            self.gives_back(area, memory.rest);
        }
    }

    /// The line may wait for a place in the log: nobody waits for this
    /// program.
    fn log(&mut self, line: &Line<'_>) {
        self.log.say(format_args!("{line}"));
    }
}
