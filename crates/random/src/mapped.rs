// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The two pages of a client, as a process has them mapped.

use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Rw, Shared};
use idl_rt::kernel::Slot;

use crate::child::{RECORD, State};
use crate::service::Page;

/// Where the generation's page is mapped: an area of one page.
pub struct Mapped {
    area: Option<Area>,
    page: Option<Shared>,
}

impl Mapped {
    /// `area` is one page that nothing else uses.
    pub fn new(area: Area) -> Mapped {
        Mapped {
            area: Some(area),
            page: None,
        }
    }
}

impl Page for Mapped {
    fn map(&mut self, object: CSlot) -> bool {
        self.unmap();
        let Some(area) = self.area.take() else {
            return false;
        };
        match Shared::map_in(area, Memory::from(Slot(object.address)), 0) {
            Ok(page) => {
                self.page = Some(page);
                true
            }
            Err((area, _)) => {
                self.area = Some(area);
                false
            }
        }
    }

    fn word(&self) -> Option<u64> {
        let mut word = [0; 8];
        self.page.as_ref()?.read(0, &mut word).then_some(())?;
        Some(u64::from_ne_bytes(word))
    }

    fn unmap(&mut self) {
        if let Some(page) = self.page.take() {
            // An area that isn't given back is lost, and the next map says
            // so.
            self.area = page.unmap().ok();
        }
    }
}

/// The state's page: a memory object of the process's own, and of nobody
/// else's.
impl State for Rw {
    fn load(&self, to: &mut [u8; RECORD]) -> bool {
        self.read(0, to)
    }

    fn store(&self, from: &[u8; RECORD]) -> bool {
        self.write(0, from)
    }
}
