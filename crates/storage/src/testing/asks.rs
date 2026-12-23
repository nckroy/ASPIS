// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of the memory server, with the real [`Ear`] between it and the
//! server. It asks when a test says so, and at each moment at which the
//! server looks ([`Asks::at_looks`]).

use std::{
    boxed::Box,
    cell::{Cell, RefCell},
    rc::Rc,
    vec::Vec,
};

use aspis_pager::{
    clock::{Phase, Wanted},
    registry::{Done, Key},
};

use super::Outside;
use crate::{
    ear::{Asked, Ear, Seen},
    serve::Lender,
};

type Each = Box<dyn FnMut(&Asks)>;

/// The memory server (module docs). Clones are the same.
#[derive(Clone)]
pub struct Asks(Rc<Shared>);

struct Shared {
    ear: Ear,
    seen: Cell<Seen>,
    outside: Outside,
    /// The key of the registration.
    key: Cell<Option<Key>>,
    /// The number of the last request.
    last: Cell<u64>,
    /// The number of the last one that was answered.
    answered: Cell<u64>,
    told: RefCell<Vec<(Done, u64)>>,
    looks: Cell<u64>,
    each: RefCell<Option<Each>>,
}

impl Asks {
    /// One that asks for nothing by itself.
    pub fn new(outside: Outside) -> Self {
        Self(Rc::new(Shared {
            ear: Ear::new(),
            seen: Cell::default(),
            outside,
            key: Cell::new(None),
            last: Cell::new(0),
            answered: Cell::new(0),
            told: RefCell::default(),
            looks: Cell::new(0),
            each: RefCell::new(None),
        }))
    }

    /// The registration that it asks about from now on.
    pub fn about(&self, key: Key) {
        self.0.key.set(Some(key));
    }

    /// Asks for pages, and says the number of the request.
    pub fn ask(&self, pages: u32, phase: Phase, within_ms: u64) -> u64 {
        let ask = self.0.last.get() + 1;
        self.0.last.set(ask);
        let now = self.0.outside.now();
        self.0.ear.put(&Asked {
            key: self.0.key.get().expect("a registration"),
            ask,
            wanted: Wanted {
                pages,
                phase,
                until: now + within_ms,
            },
            came: now,
        });
        ask
    }

    /// The answers since the last question, and when each came.
    pub fn told(&self) -> Vec<(Done, u64)> {
        self.0.told.take()
    }

    /// Whether the last request has no answer yet.
    pub fn waits(&self) -> bool {
        self.0.last.get() != self.0.answered.get()
    }

    /// Does this whenever the server has looked. So what is asked there
    /// waits for the next look, as long as it ever has to. Nothing of the
    /// storage is borrowed then.
    pub fn at_looks(&self, each: impl FnMut(&Asks) + 'static) {
        *self.0.each.borrow_mut() = Some(Box::new(each));
    }

    /// Does nothing by itself from now on.
    pub fn no_looks(&self) {
        *self.0.each.borrow_mut() = None;
    }

    /// How often the server has looked.
    pub fn looks(&self) -> u64 {
        self.0.looks.get()
    }
}

impl Lender for Asks {
    fn asked(&mut self) -> Option<Asked> {
        self.0.looks.set(self.0.looks.get() + 1);
        let mut seen = self.0.seen.get();
        let asked = self.0.ear.take(&mut seen);
        self.0.seen.set(seen);
        let each = self.0.each.take();
        if let Some(mut each) = each {
            each(self);
            self.0.each.borrow_mut().get_or_insert(each);
        }
        asked
    }

    fn done(&mut self, done: Done) {
        let now = self.0.outside.now();
        self.0.answered.set(done.ask);
        self.0.told.borrow_mut().push((done, now));
    }
}
