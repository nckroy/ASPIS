// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A font disk in memory, which fails or changes at a read that a test names.

#![allow(dead_code, reason = "not every test needs all of it")]

use aspis_fonts::disk::{ALIGNMENT, Disk, MARK, SECTOR, Unread};
use initfs::{Builder, Kind};

/// An image with these files.
pub fn image(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut builder = Builder::new(ALIGNMENT);
    builder.manifest(MARK.to_vec());
    for (name, octets) in files {
        builder.add(name, Kind::Data, octets.clone()).unwrap();
    }
    builder.build().unwrap()
}

/// What happens at a call.
#[derive(Clone, Debug)]
pub enum Then {
    Fails,
    /// Somebody has written this by then.
    Is(Vec<u8>),
}

#[derive(Clone, Debug, Default)]
pub struct Drive {
    pub octets: Vec<u8>,
    pub there: bool,
    pub calls: usize,
    pub then: Option<(usize, Then)>,
}

pub const LEN: usize = 1 << 20;

impl Drive {
    pub fn new(mut image: Vec<u8>) -> Self {
        assert!(image.len() <= LEN);
        image.resize(LEN, 0);
        Self {
            octets: image,
            there: true,
            ..Self::default()
        }
    }

    fn call(&mut self) -> Result<(), Unread> {
        let now = self.calls;
        self.calls += 1;
        match &self.then {
            Some((at, Then::Fails)) if *at == now => return Err(Unread::Unreadable),
            Some((at, Then::Is(image))) if *at == now => {
                self.octets.fill(0);
                self.octets[..image.len()].copy_from_slice(image);
            }
            _ => {}
        }
        if self.there {
            Ok(())
        } else {
            Err(Unread::NoDisk)
        }
    }
}

impl Disk for Drive {
    fn begin(&mut self) -> Result<u64, Unread> {
        self.call()?;
        Ok(self.octets.len() as u64)
    }

    fn read(&mut self, sector: u64, into: &mut [u8]) -> Result<(), Unread> {
        self.call()?;
        assert_eq!(into.len() % SECTOR, 0);
        let at = sector as usize * SECTOR;
        let part = self.octets.get(at..at + into.len());
        into.copy_from_slice(part.ok_or(Unread::Unreadable)?);
        Ok(())
    }
}
