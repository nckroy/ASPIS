// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `pst` shows of the programs.

use aspis_interfaces::aspis::status::v1::types::{ServerKind, ServerState};
use aspis_process_manager::{
    machine::{Row, State},
    status::Page,
};

fn rows(rooms: &[usize]) -> Vec<Row> {
    let row = |&room: &usize| Row {
        place: 0,
        run: 10 + room as u64,
        room,
        since: 7 * room as u64,
        state: State::Runs,
    };
    rooms.iter().map(row).collect()
}

fn page(rows: &[Row], from: u16) -> (Vec<u16>, Option<u16>) {
    let page = Page::new(rows.iter().copied(), from, |ms| 1_000 * ms);
    let runs = page.entries().iter().map(|e| e.run);
    (runs.collect(), page.next)
}

#[test]
fn a_page_has_three_and_says_where_to_go_on() {
    assert_eq!(page(&[], 0), (vec![], None));
    assert_eq!(page(&rows(&[1, 4]), 0), (vec![11, 14], None));
    assert_eq!(page(&rows(&[0, 1, 3]), 0), (vec![10, 11, 13], None));
    let four = rows(&[0, 1, 3, 4]);
    assert_eq!(page(&four, 0), (vec![10, 11, 13], Some(4)));
    assert_eq!(page(&four, 4), (vec![14], None));
    assert_eq!(page(&four, 5), (vec![], None));
    // The one that it was to go on from has ended meanwhile.
    assert_eq!(page(&rows(&[0, 1, 3]), 4), (vec![], None));
}

#[test]
fn a_program_is_shown_as_it_is() {
    let mut rows = rows(&[2, 3, 4]);
    rows[0].state = State::Starts;
    rows[1].state = State::Silent;
    rows[2].run = 70_000;
    let page = Page::new(rows.into_iter(), 0, |ms| 1_000 * ms);
    let [starts, silent, runs] = page.entries() else {
        panic!("not three");
    };
    for e in page.entries() {
        assert_eq!((&*e.name, e.kind), ("shell", ServerKind::PROGRAM));
        assert_eq!((e.restarts, &e.ended), (0, &None));
    }
    assert_eq!(
        (starts.state, starts.since),
        (ServerState::STARTING, Some(14_000))
    );
    assert_eq!(
        (silent.state, silent.note.as_deref()),
        (ServerState::RUNNING, Some("gives no answer"))
    );
    assert_eq!(
        (runs.state, runs.note.as_deref(), runs.run),
        (ServerState::RUNNING, None, u16::MAX)
    );
}
