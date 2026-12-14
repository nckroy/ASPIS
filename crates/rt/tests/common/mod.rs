// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Shared by aspis-rt's host tests: an installed IPC buffer page, and a
//! backend that records each call and answers from a script.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_rt::buffer::{Page, install_buffer};
use aspis_rt::host::{Call, set_backend};

/// One page, page-aligned, as a thread's IPC buffer.
#[repr(C, align(4096))]
pub struct PageMem(pub [u8; 4096]);

/// A page installed as the calling thread's IPC buffer until dropped.
pub struct TestPage(*mut PageMem);

impl TestPage {
    pub fn install() -> TestPage {
        let p = Box::into_raw(Box::new(PageMem([0; 4096])));
        // SAFETY: a page-aligned page, valid until `drop` frees it, after
        // uninstalling it; only this thread's calls use it, and no `Page`
        // taken from it is used after the drop: each test drops its
        // `TestPage` after its last call, and the backends that keep a
        // `Page` copy are the thread's own, which no call reaches after.
        unsafe { install_buffer(p.cast()) };
        TestPage(p)
    }

    pub fn page(&self) -> Page {
        Page::current().expect("installed")
    }
}

impl Drop for TestPage {
    fn drop(&mut self) {
        // SAFETY: none: uninstalls.
        unsafe { install_buffer(std::ptr::null_mut()) };
        // SAFETY: made by `Box::into_raw` in `install`, and no longer
        // installed.
        drop(unsafe { Box::from_raw(self.0) });
    }
}

/// A call, as the backend saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub interface: u16,
    pub major: u16,
    pub method: u16,
    pub target: u64,
    pub input: Vec<u64>,
    pub buffer: bool,
}

/// What the backend answers: the return word, and the result words.
#[derive(Clone, Default)]
pub struct Answer {
    pub word: u64,
    pub output: Vec<u64>,
}

/// Installs a backend that records every call and answers with what
/// `answer` returns for it.
pub fn recorder(mut answer: impl FnMut(&Seen) -> Answer + 'static) -> Rc<RefCell<Vec<Seen>>> {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let s = seen.clone();
    set_backend(move |c: &mut Call<'_>| {
        let call = Seen {
            interface: c.interface,
            major: c.major,
            method: c.method,
            target: c.target,
            input: c.input.to_vec(),
            buffer: !c.buffer.is_null(),
        };
        let a = answer(&call);
        for (o, v) in c.output.iter_mut().zip(a.output) {
            *o = v;
        }
        s.borrow_mut().push(call);
        a.word
    });
    seen
}

std::thread_local! {
    /// The word [`scripted`]'s backend answers with.
    pub static WORD: Cell<u64> = const { Cell::new(0) };
}

/// A recorder that answers `WORD` and no result words.
pub fn scripted() -> Rc<RefCell<Vec<Seen>>> {
    recorder(|_| Answer {
        word: WORD.with(|w| w.get()),
        output: Vec::new(),
    })
}
