// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second thread's order.

use aspis_process_manager::{
    ender::{Ender, Ends, Step, Tried, WORKS, Work},
    limits::{LOGINS, ROOMS},
};

/// Answers from a list, and then that all is gone.
#[derive(Default)]
struct Kernel {
    says: Vec<Tried>,
    asked: Vec<Work>,
}

impl Ends for Kernel {
    fn end(&mut self, work: Work) -> Tried {
        self.asked.push(work);
        match self.says.is_empty() {
            true => Tried::Gone,
            false => self.says.remove(0),
        }
    }
}

const fn program(room: usize, login: usize) -> Work {
    Work::Program { room, login }
}

fn ender(works: &[Work]) -> Ender {
    let mut ender = Ender::new();
    assert!(works.iter().all(|w| ender.take(*w)));
    ender
}

#[test]
fn programs_go_before_their_login() {
    // The login came first, and another one has none.
    let works = [Work::Login(0), program(3, 0), Work::Login(1), program(1, 0)];
    let (mut ender, mut kernel) = (ender(&works), Kernel::default());
    for work in [program(3, 0), Work::Login(1), program(1, 0), Work::Login(0)] {
        assert_eq!(ender.step(&mut kernel), Step::Back(work));
    }
    assert!(ender.is_empty());
    assert_eq!(ender.step(&mut kernel), Step::Idle);
}

/// It goes on with the same one until that is gone.
#[test]
fn half_an_end_is_done_again() {
    let (mut ender, mut kernel) = (ender(&[program(0, 0), program(1, 0)]), Kernel::default());
    kernel.says = vec![Tried::Further; 3];
    for _ in 0..3 {
        assert_eq!(ender.step(&mut kernel), Step::More);
    }
    assert_eq!(ender.step(&mut kernel), Step::Back(program(0, 0)));
    assert_eq!(kernel.asked, [program(0, 0); 4]);
}

/// One that is refused holds up no other, and is never forgotten.
#[test]
fn a_refused_one_goes_to_the_end() {
    let (mut ender, mut kernel) = (ender(&[program(0, 0), program(1, 0)]), Kernel::default());
    kernel.says = vec![Tried::Refused];
    assert_eq!(ender.step(&mut kernel), Step::More);
    assert_eq!(ender.step(&mut kernel), Step::Back(program(1, 0)));
    kernel.says = vec![Tried::Refused; 1_000];
    // Alone, and refused: worth a wait each time.
    for _ in 0..1_000 {
        assert_eq!(ender.step(&mut kernel), Step::Wait);
    }
    assert_eq!(ender.step(&mut kernel), Step::Back(program(0, 0)));
}

/// All are refused: each had its turn before it waits.
#[test]
fn a_wait_comes_after_every_one_was_tried() {
    let works = [program(0, 0), program(1, 0), program(2, 0)];
    let (mut ender, mut kernel) = (ender(&works), Kernel::default());
    kernel.says = vec![Tried::Refused; 6];
    for _ in 0..2 {
        let steps = [(); 3].map(|()| ender.step(&mut kernel));
        assert_eq!(steps, [Step::More, Step::More, Step::Wait]);
    }
    assert_eq!(kernel.asked, [works, works].concat());
}

#[test]
fn there_is_room_for_all_at_once() {
    let rooms = (0..ROOMS).map(|n| program(n, n % LOGINS));
    let works: Vec<_> = (0..LOGINS).map(Work::Login).chain(rooms).collect();
    assert_eq!(works.len(), WORKS);
    let mut ender = ender(&works);
    assert!(!ender.take(Work::Login(0)));
    assert_eq!(ender.len(), WORKS);
}
