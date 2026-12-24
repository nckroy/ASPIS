// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's heap in a test: what its own code allocates, without what
//! the servers of its node and the fake kernel take. All of those run inside
//! its calls to the kernel, so [`Quiet`] stops the count around each.
//!
//! As in `heap.rs`, what counts is what a block takes in a process's own
//! allocator. The tests of one binary take turns
//! ([`nts_peer::tls::turn`]), so no other test's blocks are counted.

use std::cell::Cell;

use aspis_call::client::Stopped;
use aspis_rt::ipc::Delivered;
use aspis_rt::slots::CSlot;
use aspis_rt::window::CopyError;
use aspis_session::Kernel;
use aspis_session::kernel::{Caps, RecvError, ReplyError, WaitError};
use aspis_session::space::Three;
use aspis_session::testing::Thread;
use idl_rt::cap::Rights;
use idl_rt::error::LocalError;
use idl_rt::meta::Identity;

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::as_in(aspis_rt::heap::takes);

thread_local! {
    /// What the program has, and the most that it had.
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static MOST: Cell<isize> = const { Cell::new(0) };
    /// What was held when the count began, while it runs.
    static BEGAN: Cell<Option<usize>> = const { Cell::new(None) };
}

fn begin() {
    fuzz_alloc::reset_peak();
    BEGAN.set(Some(fuzz_alloc::held()));
}

fn end() -> bool {
    let Some(began) = BEGAN.take() else {
        return false;
    };
    let more = |n: usize| LIVE.get() + n as isize - began as isize;
    MOST.set(MOST.get().max(more(fuzz_alloc::peak_held())));
    LIVE.set(more(fuzz_alloc::held()));
    true
}

/// Counts what `f` allocates as the program's.
pub fn count<T>(f: impl FnOnce() -> T) -> T {
    begin();
    let result = f();
    end();
    result
}

/// A new program has nothing yet.
pub fn forget() {
    LIVE.set(0);
    MOST.set(0);
}

/// The most that it had at once.
pub fn most() -> usize {
    MOST.get().try_into().unwrap()
}

fn out<T>(f: impl FnOnce() -> T) -> T {
    let counts = end();
    let result = f();
    if counts {
        begin();
    }
    result
}

/// The program's thread.
#[derive(Clone)]
pub struct Quiet(pub Thread);

impl Kernel for Quiet {
    type Serving = <Thread as Kernel>::Serving;
    type Copier = <Thread as Kernel>::Copier;
    type Window = <Thread as Kernel>::Window;

    fn now(&self) -> u64 {
        self.0.now()
    }

    fn sleep_until(&self, count: u64) -> bool {
        out(|| self.0.sleep_until(count))
    }

    fn call(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped> {
        out(|| self.0.call(on, message, caps, receive, deadline))
    }

    fn send(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped> {
        out(|| self.0.send(on, message, caps, deadline))
    }

    fn nb_send(&self, on: CSlot, message: &[u8]) {
        out(|| self.0.nb_send(on, message));
    }

    fn recv(&self, _: CSlot, _: CSlot, _: &Three, _: Option<u64>) -> Result<Delivered, RecvError> {
        panic!("it serves nobody")
    }

    fn reply(&self, _: CSlot, _: &[u8], _: &Caps) -> Result<(), ReplyError> {
        panic!("it serves nobody")
    }

    fn reply_recv(
        &self,
        _: CSlot,
        _: CSlot,
        _: &[u8],
        _: &Caps,
        _: &Three,
    ) -> Result<Delivered, RecvError> {
        panic!("it serves nobody")
    }

    fn calls_only(&self, on: CSlot) -> Option<bool> {
        out(|| self.0.calls_only(on))
    }

    fn mint(&self, from: CSlot, to: CSlot, badge: u64) -> Result<(), LocalError> {
        out(|| self.0.mint(from, to, badge))
    }

    fn copy(&self, from: CSlot, to: CSlot, rights: Rights) -> Result<(), LocalError> {
        out(|| self.0.copy(from, to, rights))
    }

    fn move_to(&self, from: CSlot, to: CSlot) -> Result<(), LocalError> {
        out(|| self.0.move_to(from, to))
    }

    fn revoke(&self, slot: CSlot) -> bool {
        out(|| self.0.revoke(slot))
    }

    fn delete(&self, slot: CSlot) -> bool {
        out(|| self.0.delete(slot))
    }

    fn cancel_badged_sends(&self, on: CSlot) -> bool {
        out(|| self.0.cancel_badged_sends(on))
    }

    fn identify(&self, slot: CSlot) -> Option<Identity<'static>> {
        out(|| self.0.identify(slot))
    }

    fn advance(&self, eventcount: CSlot) -> bool {
        out(|| self.0.advance(eventcount))
    }

    fn count(&self, eventcount: CSlot) -> Option<u64> {
        out(|| self.0.count(eventcount))
    }

    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError> {
        out(|| self.0.wait_count(eventcount, target, deadline))
    }

    fn served_deadline(&self) -> Option<u64> {
        self.0.served_deadline()
    }

    fn serve(&self, _: Option<u64>) -> Self::Serving {
        panic!("it serves nobody")
    }

    fn copy_out(
        &self,
        copier: &mut Self::Copier,
        from: CSlot,
        offset: u64,
        into: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        out(|| self.0.copy_out(copier, from, offset, into, go_on))
    }

    fn longest(&self, copier: &Self::Copier) -> u64 {
        self.0.longest(copier)
    }

    fn write(&self, window: &Self::Window, offset: u64, data: &[u8]) -> bool {
        out(|| self.0.write(window, offset, data))
    }

    fn read(&self, window: &Self::Window, offset: u64, into: &mut [u8]) -> bool {
        out(|| self.0.read(window, offset, into))
    }

    fn window_len(&self, window: &Self::Window) -> u64 {
        self.0.window_len(window)
    }
}
