// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second thread: it ends jobs. The kernel clears their memory on its time, so
//! nobody waits for that. In which order is `aspis_process_manager::ender`'s.

use aspis_driver::{Process, process::sleep_ms};
use aspis_process_manager::ender::{Ender, Step, WORKS, Work};
use aspis_process_manager::shares::SECOND;
use aspis_rt::handoff::{Handoff, Receiver, Ring, Sender};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_session::{Kernel, Rt};

use crate::jobs::Places;
use crate::threads;

/// How long it waits if every end was refused.
const AGAIN_MS: u64 = 50;

/// What is to be done, and what is done. Each room and each login is in one of
/// them once at most, so neither ever is full.
static WORK: Ring<Work, WORKS> = Ring::new();
static BACK: Ring<Work, WORKS> = Ring::new();

struct Given {
    places: Places,
    work: Receiver<'static, Work, WORKS>,
    back: Sender<'static, Work, WORKS>,
    bell: CSlot,
    first: CSlot,
}

static GIVEN: Handoff<Given> = Handoff::new();

/// The first thread's end.
pub struct Second {
    work: Sender<'static, Work, WORKS>,
    back: Receiver<'static, Work, WORKS>,
    bell: CSlot,
}

impl Second {
    pub fn hand_over(&mut self, kernel: &Rt, work: Work) {
        assert!(self.work.send(work).is_ok(), "more to end than there is");
        threads::ring(kernel, self.bell);
    }

    pub fn is_back(&mut self) -> Option<Work> {
        self.back.receive()
    }
}

/// Starts the thread, which rings `first` for everything that is done.
pub fn start(p: &mut Process<'_, '_>, places: Places, first: CSlot) -> Second {
    let (Some((send, work)), Some((back, receive))) = (WORK.split(), BACK.split()) else {
        panic!("another thread has the rings");
    };
    let bell = p.make(Object::Eventcount);
    let given = Given {
        places,
        work,
        back,
        bell,
        first,
    };
    assert!(GIVEN.put(given).is_ok(), "another thread ends jobs");
    threads::start(p, SECOND, thread);
    Second {
        work: send,
        back: receive,
        bell,
    }
}

extern "C" fn thread(_: u64) -> ! {
    let (Some(mut given), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("the thread that ends jobs was given nothing");
    };
    let mut ender = Ender::new();
    let mut ends = given.places.ends(kernel);
    loop {
        // It is read first. So what comes after the look at the ring is heard.
        let Some(count) = kernel.count(given.bell) else {
            panic!("the bell is gone");
        };
        while let Some(work) = given.work.receive() {
            assert!(ender.take(work), "more to end than there is");
        }
        #[cfg(aspis_test_build)]
        crate::held::wait();
        match ender.step(&mut ends) {
            Step::Back(work) => {
                assert!(given.back.send(work).is_ok(), "the first hears nothing");
                threads::ring(&kernel, given.first);
            }
            Step::More => {}
            Step::Wait => sleep_ms(AGAIN_MS),
            Step::Idle => _ = kernel.wait_count(given.bell, count + 1, None),
        }
    }
}
