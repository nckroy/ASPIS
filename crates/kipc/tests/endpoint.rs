// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Endpoints (ADR 0054; kernel specification, "Endpoint operations and
//! messages" and "IPC deadlines and cancellation"): delivery in each
//! order, donation to passive servers, priority order, rights and checks,
//! cancels, deadlines and the delivered bit, destruction (K30), canceling
//! a badge's sends, and faults over endpoints. Every test checks every
//! invariant at its end.

mod common;

use common::store::{Host, Shape, badged, c, cap, ec, ep, r, t};
use kcap::preempt::{Always, Budget, Never};
use kipc::msg::{Info, Status};
use kipc::store::Transfer;
use kipc::{Outcome, Rights, endpoint, eventcount};
use ksched::donation::{self, FaultKind, RState, Res, TState};

fn host(threads: usize, replies: usize) -> Host {
    Host::new(Shape {
        threads,
        replies,
        eps: 2,
        ecs: 1,
        sets: 0,
        entries: 0,
    })
}

/// An info word with `len` octets and label `label`.
fn info(label: u64, len: u16) -> u64 {
    Info {
        label,
        len,
        caps: 0,
        unwrapped: 0,
        advance: false,
    }
    .encode()
}

/// Thread `i` gives up its context while it receives: a passive server.
fn passive(h: &mut Host, i: usize, reply: usize) {
    endpoint::recv(h, t(i), cap(1), r(reply)).unwrap();
    donation::unbind_sc(h, c(i)).unwrap();
}

const RW: Rights = Rights::READ.union(Rights::WRITE);

#[test]
fn send_then_recv() {
    let mut h = host(2, 1);
    let sent = badged(1, 7, Rights::ALL);
    assert_eq!(
        endpoint::send(&mut h, t(1), sent, info(1, 8), true),
        Ok(Outcome::Blocked)
    );
    assert_eq!(h.threads[1].state, TState::Send);
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Done)
    );
    assert_eq!(h.threads[1].state, TState::Ready);
    assert_eq!(h.threads[1].result, Res::Replied);
    assert_eq!(h.threads[2].state, TState::Ready);
    assert_eq!(h.replies[1].state, RState::Idle);
    assert_eq!(
        h.received(2),
        vec![(
            1,
            Transfer::Message {
                ep: ep(1),
                info: info(1, 8),
                badge: 7,
                grant: true
            }
        )]
    );
    h.check();
}

#[test]
fn recv_then_send() {
    let mut h = host(2, 1);
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Blocked)
    );
    assert_eq!(h.queue(1), vec![2]);
    let sent = badged(1, 3, RW);
    assert_eq!(
        endpoint::send(&mut h, t(1), sent, info(2, 0), true),
        Ok(Outcome::Done)
    );
    assert_eq!(h.threads[2].state, TState::Ready);
    assert_eq!(h.threads[2].result, Res::Replied);
    assert_eq!(
        h.received(2),
        vec![(
            1,
            Transfer::Message {
                ep: ep(1),
                info: info(2, 0),
                badge: 3,
                grant: false
            }
        )]
    );
    assert!(h.queue(1).is_empty());
    h.check();
}

#[test]
fn nbsend_drops_without_receiver() {
    let mut h = host(2, 1);
    assert_eq!(
        endpoint::send(&mut h, t(1), cap(1), info(1, 8), false),
        Ok(Outcome::Done)
    );
    assert_eq!(h.threads[1].state, TState::Ready);
    assert!(h.queue(1).is_empty());
    assert!(h.transfers.is_empty());
    h.check();
}

#[test]
fn call_plain_to_active_server() {
    let mut h = host(2, 1);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    assert_eq!(
        endpoint::call(&mut h, t(1), cap(1), info(1, 16)),
        Ok(Outcome::Blocked)
    );
    assert_eq!(h.threads[1].state, TState::Call(r(1)));
    assert_eq!(
        h.threads[1].sc,
        Some(c(1)),
        "an active server takes no context"
    );
    assert_eq!(h.threads[2].sc, Some(c(2)));
    endpoint::reply(&mut h, t(2), r(1), info(9, 4), true).unwrap();
    assert_eq!(h.threads[1].state, TState::Ready);
    assert_eq!(h.threads[1].result, Res::Replied);
    assert_eq!(
        h.received(1),
        vec![(
            2,
            Transfer::Reply {
                info: info(9, 4),
                grant: true
            }
        )]
    );
    h.check();
}

#[test]
fn call_donates_to_passive_server_and_reply_returns_it() {
    let mut h = host(2, 1);
    passive(&mut h, 2, 1);
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert_eq!(
        h.threads[2].sc,
        Some(c(1)),
        "the caller's context is donated"
    );
    assert_eq!(h.threads[1].sc, None);
    h.check();
    endpoint::reply(&mut h, t(2), r(1), 0, false).unwrap();
    assert_eq!(h.threads[1].sc, Some(c(1)), "the reply returns it");
    assert_eq!(h.threads[2].sc, None);
    h.check();
}

#[test]
fn reply_recv_takes_next_queued_caller_and_donates() {
    let mut h = host(3, 1);
    passive(&mut h, 2, 1);
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    endpoint::call(&mut h, t(3), cap(1), info(3, 8)).unwrap();
    assert_eq!(
        h.queue(1),
        vec![3],
        "the server is busy: the second call queues"
    );
    let out = endpoint::reply_recv(&mut h, t(2), cap(1), r(1), 0, false);
    assert_eq!(out, Ok(Outcome::Done));
    assert_eq!(h.threads[1].result, Res::Replied);
    assert_eq!(h.threads[1].sc, Some(c(1)));
    assert_eq!(h.threads[3].state, TState::Call(r(1)));
    assert_eq!(
        h.threads[2].sc,
        Some(c(3)),
        "the queued call donates as a call does"
    );
    h.check();
}

#[test]
fn reply_recv_checks_everything_before_the_reply() {
    let mut h = host(3, 2);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    let before = (h.threads.clone(), h.replies.clone());
    let no_read = badged(1, 0, Rights::WRITE);
    let refused = [
        endpoint::reply_recv(&mut h, t(2), no_read, r(1), 0, false),
        endpoint::reply_recv(&mut h, t(2), cap(1), r(1), info(0, 961), false),
        endpoint::reply_recv(&mut h, t(2), cap(1), r(1), 1 << 15, false),
    ];
    assert_eq!(
        refused.map(|x| x.unwrap_err()),
        [
            Status::MissingRight,
            Status::InvalidArgument,
            Status::InvalidArgument
        ]
    );
    // A reply object another thread receives with is busy.
    endpoint::recv(&mut h, t(3), cap(2), r(2)).unwrap();
    let before2 = (h.threads.clone(), h.replies.clone());
    assert_eq!(
        endpoint::reply_recv(&mut h, t(2), cap(1), r(2), 0, false),
        Err(Status::Busy)
    );
    assert_eq!((h.threads.clone(), h.replies.clone()), before2);
    assert_eq!(
        h.threads[1].state,
        TState::Call(r(1)),
        "the caller still waits"
    );
    assert_eq!(before.0[1], h.threads[1]);
    h.check();
}

#[test]
fn reply_by_another_than_the_holder_is_refused() {
    let mut h = host(3, 1);
    passive(&mut h, 2, 1);
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert_eq!(
        endpoint::reply(&mut h, t(3), r(1), 0, false),
        Err(Status::NotHolder)
    );
    assert_eq!(
        endpoint::reply_recv(&mut h, t(3), cap(1), r(1), 0, false),
        Err(Status::NotHolder)
    );
    assert_eq!(h.threads[1].state, TState::Call(r(1)));
    h.check();
}

#[test]
fn senders_served_by_priority_then_arrival() {
    let mut h = host(5, 1);
    for (i, p) in [(1, 1), (2, 3), (3, 2), (4, 3)] {
        h.prio[i] = p;
        endpoint::send(&mut h, t(i), cap(1), info(i as u64, 8), true).unwrap();
    }
    assert_eq!(h.queue(1), vec![2, 4, 3, 1]);
    let mut got = vec![];
    for _ in 0..4 {
        endpoint::recv(&mut h, t(5), cap(1), r(1)).unwrap();
        got.push(h.transfers.last().unwrap().0.0);
    }
    assert_eq!(got, vec![2, 4, 3, 1]);
    h.check();
}

#[test]
fn receivers_served_by_priority_then_arrival() {
    let mut h = host(5, 4);
    for (i, p) in [(1, 2), (2, 2), (3, 5), (4, 1)] {
        h.prio[i] = p;
        endpoint::recv(&mut h, t(i), cap(1), r(i)).unwrap();
    }
    assert_eq!(h.queue(1), vec![3, 1, 2, 4]);
    for want in [3, 1, 2, 4] {
        endpoint::send(&mut h, t(5), cap(1), 0, true).unwrap();
        assert_eq!(h.transfers.last().unwrap().1.0, want);
    }
    h.check();
}

#[test]
fn priority_change_requeues_both_trees_as_new_arrival() {
    let mut h = host(4, 1);
    for i in 1..=3 {
        endpoint::send(&mut h, t(i), badged(1, 5, Rights::ALL), 0, true).unwrap();
    }
    endpoint::requeue(&mut h, t(1));
    assert_eq!(
        h.queue(1),
        vec![2, 3, 1],
        "a new arrival, at the back of its priority"
    );
    h.prio[3] = 2;
    endpoint::requeue(&mut h, t(3));
    assert_eq!(h.queue(1), vec![3, 2, 1]);
    h.check();
    // The badge tree was requeued too: canceling the badge takes them in
    // its arrival order.
    let mut b = Budget::with_threshold(Always, 1);
    let _ = endpoint::cancel_badged(&mut h, ep(1), 5, &mut b);
    assert_eq!(h.restarts, vec![t(2)]);
    h.check();
}

#[test]
fn rights() {
    let mut h = host(2, 1);
    let read = badged(1, 0, Rights::READ);
    let write = badged(1, 0, Rights::WRITE);
    assert_eq!(
        endpoint::send(&mut h, t(1), read, 0, true),
        Err(Status::MissingRight)
    );
    assert_eq!(
        endpoint::recv(&mut h, t(1), write, r(1)),
        Err(Status::MissingRight)
    );
    // A call needs grant or grant-reply as well as write.
    assert_eq!(
        endpoint::call(&mut h, t(1), write, 0),
        Err(Status::MissingRight)
    );
    let gr = badged(1, 0, Rights::WRITE.union(Rights::GRANT_REPLY));
    assert_eq!(endpoint::call(&mut h, t(1), gr, 0), Ok(Outcome::Blocked));
    let mut h = host(2, 1);
    let g = badged(1, 0, Rights::WRITE.union(Rights::GRANT));
    assert_eq!(endpoint::call(&mut h, t(1), g, 0), Ok(Outcome::Blocked));
    h.check();
}

#[test]
fn info_out_of_range_is_refused_and_nothing_sent() {
    let mut h = host(2, 1);
    for bad in [info(0, 961), 1 << 12, 1 << 15] {
        assert_eq!(
            endpoint::send(&mut h, t(1), cap(1), bad, true),
            Err(Status::InvalidArgument)
        );
        assert_eq!(
            endpoint::call(&mut h, t(1), cap(1), bad),
            Err(Status::InvalidArgument)
        );
    }
    assert!(h.queue(1).is_empty());
    assert_eq!(
        endpoint::send(&mut h, t(1), cap(1), info(0, 960), true),
        Ok(Outcome::Blocked)
    );
    h.check();
}

#[test]
fn cancel_queued_call_not_delivered_server_never_sees() {
    let mut h = host(2, 1);
    endpoint::call(&mut h, t(1), cap(1), 0).unwrap();
    donation::cancel(&mut h, t(1)).unwrap();
    assert_eq!(h.threads[1].result, Res::Canceled);
    assert!(!h.dbit[1], "not delivered");
    assert!(h.queue(1).is_empty());
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Blocked)
    );
    assert!(h.transfers.is_empty());
    h.check();
}

#[test]
fn cancel_delivered_call_delivered_reply_fails_no_caller() {
    let mut h = host(2, 1);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    endpoint::call(&mut h, t(1), cap(1), 0).unwrap();
    donation::cancel(&mut h, t(1)).unwrap();
    assert_eq!(h.threads[1].result, Res::Canceled);
    assert!(h.dbit[1], "delivered");
    assert_eq!(
        endpoint::reply(&mut h, t(2), r(1), 0, false),
        Err(Status::NoCaller)
    );
    assert!(h.received(1).is_empty());
    h.check();
}

#[test]
fn deadline_queued_and_delivered() {
    let mut h = host(3, 1);
    endpoint::call(&mut h, t(1), cap(1), 0).unwrap();
    donation::deadline(&mut h, t(1)).unwrap();
    assert_eq!((h.threads[1].result, h.dbit[1]), (Res::TimedOut, false));
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    endpoint::call(&mut h, t(3), cap(1), 0).unwrap();
    donation::deadline(&mut h, t(3)).unwrap();
    assert_eq!((h.threads[3].result, h.dbit[3]), (Res::TimedOut, true));
    // A receive times out too.
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    donation::deadline(&mut h, t(2)).unwrap();
    assert_eq!(h.threads[2].result, Res::TimedOut);
    assert!(h.queue(1).is_empty());
    h.check();
}

#[test]
fn drain_releases_each_waiter_destroyed_one_per_step() {
    let mut h = host(4, 1);
    endpoint::send(&mut h, t(1), cap(1), 0, true).unwrap();
    endpoint::call(&mut h, t(2), cap(1), 0).unwrap();
    endpoint::fault(&mut h, t(3), ep(1), 9);
    assert!(!endpoint::drain(&mut h, ep(1)));
    assert_eq!(h.threads[1].result, Res::Destroyed);
    assert_eq!(h.threads[2].state, TState::Send, "still queued");
    assert!(!endpoint::drain(&mut h, ep(1)));
    assert_eq!((h.threads[2].result, h.dbit[2]), (Res::Destroyed, false));
    assert!(endpoint::drain(&mut h, ep(1)));
    // The drain's defensive fault branch, which the kernel never reaches:
    // the thread's own copy of the endpoint, in slot 3 or 4, keeps it from
    // being destroyed, and that copy's unbind withdraws the fault first
    // (K50). Found here, the fault is withdrawn with no result.
    assert_eq!(
        (h.threads[3].state, h.threads[3].result),
        (TState::Ready, Res::None)
    );
    endpoint::finish(&mut h, ep(1));
    assert!(h.transfers.is_empty());
    h.check();
    // Receivers too.
    endpoint::recv(&mut h, t(4), cap(2), r(1)).unwrap();
    assert_eq!(h.destroy_ep(2), 1);
    assert_eq!(h.threads[4].result, Res::Destroyed);
    assert_eq!(h.replies[1].state, RState::Idle);
    h.check();
}

#[test]
fn destroyed_reply_object_ends_call_destroyed_delivered() {
    let mut h = host(2, 1);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    endpoint::call(&mut h, t(1), cap(1), 0).unwrap();
    donation::destroy_reply(&mut h, r(1));
    assert_eq!((h.threads[1].result, h.dbit[1]), (Res::Destroyed, true));
    h.check();
}

#[test]
fn destroyed_reply_object_dequeues_its_receiver() {
    let mut h = host(2, 1);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    donation::destroy_reply(&mut h, r(1));
    assert_eq!(h.threads[2].result, Res::Destroyed);
    assert!(h.queue(1).is_empty());
    h.check();
}

#[test]
fn cancel_badged_needs_a_badged_cap_with_all_rights() {
    assert_eq!(
        endpoint::cancel_badged_check(badged(1, 0, Rights::ALL)),
        Err(Status::InvalidArgument)
    );
    let partial = Rights::READ.union(Rights::WRITE).union(Rights::GRANT);
    assert_eq!(
        endpoint::cancel_badged_check(badged(1, 4, partial)),
        Err(Status::MissingRight)
    );
    assert_eq!(
        endpoint::cancel_badged_check(badged(1, 4, Rights::ALL)),
        Ok(())
    );
}

/// Queues senders under badges 1 and 2 on endpoint 1, alternately, with a
/// fault under badge 1 among them.
fn badged_queue(h: &mut Host, n: usize) {
    for i in 1..=n {
        let b = 1 + (i as u64 % 2);
        if i == 3 {
            endpoint::fault(h, t(i), ep(1), b);
        } else if i % 3 == 0 {
            endpoint::call(h, t(i), badged(1, b, Rights::ALL), 0).unwrap();
        } else {
            endpoint::send(h, t(i), badged(1, b, Rights::ALL), 0, true).unwrap();
        }
    }
}

#[test]
fn cancel_badged_sends_exact_and_restart_equivalent() {
    let n = 40;
    let mut once = host(n, 0);
    badged_queue(&mut once, n);
    let mut b = Budget::new(Never);
    assert_eq!(endpoint::cancel_badged(&mut once, ep(1), 2, &mut b), Ok(()));
    let mut again = host(n, 0);
    badged_queue(&mut again, n);
    let mut stops = 0;
    loop {
        let mut b = Budget::with_threshold(Always, 1);
        match endpoint::cancel_badged(&mut again, ep(1), 2, &mut b) {
            Ok(()) => break,
            Err(_) => stops += 1,
        }
        again.check();
    }
    assert_eq!(stops, n / 2, "one sender per unit");
    assert_eq!(once.threads, again.threads);
    assert_eq!(once.restarts, again.restarts);
    assert_eq!(once.queue(1), again.queue(1));
    // Badge 1's senders are untouched, in order; badge 2's restarted, first
    // come first.
    assert_eq!(
        once.queue(1),
        (1..=n).filter(|i| i % 2 == 0).collect::<Vec<_>>()
    );
    let want: Vec<_> = (1..=n).filter(|i| i % 2 == 1 && *i != 3).map(t).collect();
    assert_eq!(once.restarts, want);
    once.check();
}

#[test]
fn cancel_badged_fault_sender_not_rewound() {
    let mut h = host(4, 0);
    badged_queue(&mut h, 4);
    let mut b = Budget::new(Never);
    endpoint::cancel_badged(&mut h, ep(1), 2, &mut b).unwrap();
    assert_eq!(h.threads[3].state, TState::Ready, "the fault was withdrawn");
    assert_eq!(h.threads[3].result, Res::None);
    assert!(
        !h.restarts.contains(&t(3)),
        "its PC stays at the faulting instruction"
    );
    h.check();
}

#[test]
fn fault_queued_then_delivered_donating() {
    let mut h = host(2, 1);
    endpoint::fault(&mut h, t(1), ep(1), 6);
    assert_eq!(h.threads[1].state, TState::Fault(FaultKind::Endpoint));
    // A passive handler receives: the fault donates as a call does.
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    assert_eq!(h.threads[1].state, TState::Call(r(1)));
    assert_eq!(h.threads[1].fault, Some(FaultKind::Endpoint));
    assert_eq!(h.received(2), vec![(1, Transfer::Fault { badge: 6 })]);
    let mut h2 = host(2, 1);
    passive(&mut h2, 2, 1);
    endpoint::fault(&mut h2, t(1), ep(1), 6);
    assert_eq!(h2.threads[2].sc, Some(c(1)), "delivered at once, donating");
    // The reply resumes it with no result, and carries nothing.
    endpoint::reply(&mut h2, t(2), r(1), info(1, 8), false).unwrap();
    assert_eq!(
        (h2.threads[1].state, h2.threads[1].result),
        (TState::Ready, Res::None)
    );
    assert_eq!(h2.threads[1].sc, Some(c(1)));
    assert!(h2.received(1).is_empty());
    h.check();
    h2.check();
}

#[test]
fn delivered_fault_canceled_reexecutes_and_late_reply_fails() {
    let mut h = host(2, 1);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    endpoint::fault(&mut h, t(1), ep(1), 0);
    donation::cancel(&mut h, t(1)).unwrap();
    assert_eq!((h.threads[1].result, h.dbit[1]), (Res::None, false));
    assert_eq!(
        endpoint::reply(&mut h, t(2), r(1), 0, false),
        Err(Status::NoCaller)
    );
    // Faults have no deadline.
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    endpoint::fault(&mut h, t(1), ep(1), 0);
    assert!(donation::deadline(&mut h, t(1)).is_err());
    h.check();
}

#[test]
fn timeout_fault_delivered_plain() {
    let mut h = host(2, 1);
    h.threads[1].tep = true;
    h.tep[1] = Some(ep(1));
    passive(&mut h, 2, 1);
    assert!(donation::budget_out(&mut h, t(1)));
    assert_eq!(h.threads[1].state, TState::Call(r(1)));
    assert_eq!(h.threads[1].fault, Some(FaultKind::Timeout));
    assert_eq!(
        h.threads[1].sc,
        Some(c(1)),
        "a timeout fault donates nothing"
    );
    assert_eq!(h.threads[2].sc, None);
    assert_eq!(h.received(2), vec![(1, Transfer::Fault { badge: 0x101 })]);
    h.check();
}

#[test]
fn queued_timeout_fault_withdrawn_k50() {
    let mut h = host(2, 1);
    h.threads[1].tep = true;
    h.tep[1] = Some(ep(1));
    donation::budget_out(&mut h, t(1));
    assert_eq!(h.queue(1), vec![1]);
    donation::set_tep(&mut h, t(1), false);
    assert!(h.queue(1).is_empty());
    assert_eq!(
        (h.threads[1].state, h.threads[1].result),
        (TState::Ready, Res::None)
    );
    h.check();
}

#[test]
fn stranded_server_queued_send_canceled_k17() {
    let mut h = host(3, 1);
    passive(&mut h, 2, 1);
    endpoint::call(&mut h, t(1), cap(1), 0).unwrap();
    // The server, on the caller's context, sends to a third endpoint queue.
    endpoint::send(&mut h, t(2), cap(2), 0, true).unwrap();
    assert_eq!(h.queue(2), vec![2]);
    donation::cancel(&mut h, t(1)).unwrap();
    assert_eq!(h.threads[1].sc, Some(c(1)), "the context is back");
    assert!(
        h.queue(2).is_empty(),
        "the stranded server's send left its queue"
    );
    assert_eq!(h.threads[2].result, Res::Canceled);
    h.check();
    h.walks.clone().into_iter().for_each(|q| {
        donation::walk_step(&mut h, q);
    });
    h.check();
}

#[test]
fn send_to_bound_receiver_unlinks_its_eventcount_node() {
    let mut h = host(2, 1);
    eventcount::bind(&mut h, t(2), ec(1), Rights::ALL).unwrap();
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    assert!(eventcount::is_linked(&h, 2));
    endpoint::send(&mut h, t(1), cap(1), 0, true).unwrap();
    assert!(!eventcount::is_linked(&h, 2));
    assert_eq!(h.threads[2].state, TState::Ready);
    h.check();
}

#[test]
fn plain_send_to_passive_receiver_leaves_it_without_context() {
    let mut h = host(2, 1);
    passive(&mut h, 2, 1);
    endpoint::send(&mut h, t(1), cap(1), 0, true).unwrap();
    assert_eq!(h.threads[2].state, TState::Ready);
    assert_eq!(
        h.threads[2].sc, None,
        "as in seL4: it runs when it next gets one"
    );
    h.check();
}

#[test]
fn suspended_receiver_gets_message_k20() {
    let mut h = host(2, 1);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    donation::set_suspended(&mut h, t(2), true);
    endpoint::send(&mut h, t(1), cap(1), info(4, 8), true).unwrap();
    assert_eq!(h.threads[2].state, TState::Ready);
    assert!(h.threads[2].suspended);
    assert_eq!(h.received(2).len(), 1);
    h.check();
}

// ---------------------------------------------------------------------------
// C15: page requests, which waiting threads carry and which donate nothing.

#[test]
fn page_request_delivered_at_once_donates_nothing() {
    let mut h = host(2, 1);
    // Thread 2, the pager, waits to receive on its own context.
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Blocked)
    );
    donation::wait_other(&mut h, t(1));
    endpoint::page_request(&mut h, t(1), ep(1), 0x51);
    assert_eq!(
        h.received(2),
        vec![(1, Transfer::PageRequest { badge: 0x51 })]
    );
    // The pager's receive ended as a send's does; the carrier still waits
    // on its page, and nothing was donated.
    assert_eq!(h.threads[2].state, TState::Ready);
    assert_eq!(h.threads[1].state, TState::Other);
    assert_eq!(h.threads[2].sc, Some(c(2)));
    assert_eq!(h.replies[1].state, RState::Idle);
    h.check();
}

#[test]
fn queued_page_request_is_received_later() {
    let mut h = host(2, 1);
    donation::wait_other(&mut h, t(1));
    endpoint::page_request(&mut h, t(1), ep(1), 3);
    h.check();
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Done)
    );
    assert_eq!(h.received(2), vec![(1, Transfer::PageRequest { badge: 3 })]);
    assert_eq!(h.threads[1].state, TState::Other);
    assert_eq!(h.ipcs[1].ep, None);
    h.check();
}

#[test]
fn badge_cancel_drops_page_requests() {
    let mut h = host(3, 1);
    donation::wait_other(&mut h, t(1));
    endpoint::page_request(&mut h, t(1), ep(1), 9);
    let sent = badged(1, 9, Rights::ALL);
    assert_eq!(
        endpoint::send(&mut h, t(2), sent, info(1, 0), true),
        Ok(Outcome::Blocked)
    );
    let mut b = Budget::new(Never);
    assert_eq!(endpoint::cancel_badged(&mut h, ep(1), 9, &mut b), Ok(()));
    // The send restarts; the page request is dropped, and its carrier's
    // wait is the pager protocol's, still `Other`.
    assert_eq!(h.dropped, vec![t(1)]);
    assert_eq!(h.restarts, vec![t(2)]);
    assert_eq!(h.threads[1].state, TState::Other);
    assert_eq!(h.ipcs[1].ep, None);
    h.check();
}

#[test]
fn endpoint_drain_drops_a_queued_page_request() {
    let mut h = host(2, 1);
    donation::wait_other(&mut h, t(1));
    endpoint::page_request(&mut h, t(1), ep(1), 0);
    assert!(endpoint::drain(&mut h, ep(1)));
    assert_eq!(h.dropped, vec![t(1)]);
    assert_eq!(h.threads[1].state, TState::Other);
    h.check();
}

#[test]
fn page_requests_queue_by_priority_then_arrival() {
    // K44: a request keeps its place at its carrier's priority, behind the
    // requests of the same priority that came first.
    let mut h = host(4, 1);
    for (i, p) in [(1, 1), (2, 3), (3, 1)] {
        h.prio[i] = p;
        donation::wait_other(&mut h, t(i));
        endpoint::page_request(&mut h, t(i), ep(1), i as u64);
    }
    let queued = |h: &mut Host| {
        let mut out = [t(0); 4];
        let n = endpoint::queued(h, ep(1), &mut out);
        out[..n].to_vec()
    };
    assert_eq!(queued(&mut h), [t(2), t(1), t(3)]);
    // A carrier whose priority changes moves its request, as a new arrival
    // at its new priority.
    h.prio[3] = 3;
    endpoint::requeue(&mut h, t(3));
    assert_eq!(queued(&mut h), [t(2), t(3), t(1)]);
    h.prio[2] = 1;
    endpoint::requeue(&mut h, t(2));
    assert_eq!(queued(&mut h), [t(3), t(1), t(2)]);
    // The pager receives them in that order.
    let mut got = vec![];
    for _ in 0..3 {
        endpoint::recv(&mut h, t(4), cap(1), r(1)).unwrap();
        got.push(h.received(4).last().expect("received").0);
    }
    assert_eq!(got, [3, 1, 2]);
    h.check();
}

// ---------------------------------------------------------------------------
// C18: calls-only endpoints (ADR 0051, rule 3; ADR 0054, rule 2).

/// Endpoint 1 marked calls-only, with nothing queued on it.
fn marked(threads: usize, replies: usize) -> Host {
    let mut h = host(threads, replies);
    assert_eq!(endpoint::set_calls_only(&mut h, cap(1), true), Ok(()));
    h
}

/// Everything an operation on endpoint 1 could change.
fn state(h: &Host) -> impl PartialEq + std::fmt::Debug + use<> {
    (
        (h.threads.clone(), h.replies.clone(), h.scs.clone()),
        (h.eps.clone(), h.ipcs.clone(), h.nodes.clone()),
        (h.transfers.clone(), h.given_up.clone()),
    )
}

#[test]
fn the_mark_needs_the_only_capability_an_empty_queue_and_every_right() {
    let mut h = host(2, 1);
    assert_eq!(endpoint::calls_only(&h, cap(1)), Ok(false));
    let before = state(&h);
    // Another capability to it is left.
    assert_eq!(
        endpoint::set_calls_only(&mut h, cap(1), false),
        Err(Status::InvalidArgument)
    );
    // Each right is needed, whatever else would refuse it.
    for lacks in [
        Rights::READ,
        Rights::WRITE,
        Rights::GRANT,
        Rights::GRANT_REPLY,
    ] {
        let rights = [
            Rights::READ,
            Rights::WRITE,
            Rights::GRANT,
            Rights::GRANT_REPLY,
        ]
        .into_iter()
        .filter(|&r| r != lacks)
        .fold(Rights::NONE, Rights::union);
        let few = badged(1, 0, rights);
        assert_eq!(
            endpoint::set_calls_only(&mut h, few, true),
            Err(Status::MissingRight)
        );
        let read = endpoint::calls_only(&h, few);
        assert_eq!(read.is_ok(), lacks != Rights::READ);
    }
    assert_eq!(state(&h), before);
    // A queued sender, then a queued receiver.
    endpoint::send(&mut h, t(1), cap(1), info(1, 8), true).unwrap();
    let queued = state(&h);
    let refused = endpoint::set_calls_only(&mut h, cap(1), true);
    assert_eq!(refused, Err(Status::InvalidArgument));
    assert_eq!(state(&h), queued);
    donation::cancel(&mut h, t(1)).unwrap();
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    let queued = state(&h);
    let refused = endpoint::set_calls_only(&mut h, cap(1), true);
    assert_eq!(refused, Err(Status::InvalidArgument));
    assert_eq!(state(&h), queued);
    donation::cancel(&mut h, t(2)).unwrap();
    // Nothing queued, and the only one: for good, and again.
    for _ in 0..2 {
        assert_eq!(endpoint::set_calls_only(&mut h, cap(1), true), Ok(()));
        assert_eq!(endpoint::calls_only(&h, cap(1)), Ok(true));
    }
    assert_eq!(endpoint::calls_only(&h, cap(2)), Ok(false));
    h.check();
}

#[test]
fn a_calls_only_endpoint_refuses_sends_and_timed_receives() {
    // With nothing queued, with a receiver waiting, and with callers
    // queued: the refusal comes first, and changes nothing.
    for queue in ["empty", "receiver", "callers"] {
        let mut h = marked(4, 2);
        match queue {
            "receiver" => drop(endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap()),
            "callers" => {
                endpoint::call(&mut h, t(2), cap(1), info(1, 8)).unwrap();
                endpoint::call(&mut h, t(3), cap(1), info(1, 8)).unwrap();
            }
            _ => {}
        }
        let before = state(&h);
        for block in [true, false] {
            assert_eq!(
                endpoint::send(&mut h, t(1), badged(1, 7, RW), info(1, 8), block),
                Err(Status::InvalidArgument),
                "{queue}"
            );
        }
        // The right is checked first, as on every endpoint.
        assert_eq!(
            endpoint::send(&mut h, t(1), badged(1, 7, Rights::READ), info(1, 8), true),
            Err(Status::MissingRight)
        );
        assert_eq!(
            endpoint::recv_check(&h, cap(1), true),
            Err(Status::InvalidArgument)
        );
        assert_eq!(endpoint::recv_check(&h, cap(1), false), Ok(()));
        assert_eq!(
            endpoint::recv_check(&h, badged(1, 0, Rights::WRITE), true),
            Err(Status::MissingRight)
        );
        assert_eq!(state(&h), before, "{queue}");
        h.check();
    }
    // An unmarked endpoint takes a deadline.
    assert_eq!(endpoint::recv_check(&host(1, 1), cap(1), true), Ok(()));
}

#[test]
fn a_receive_on_a_calls_only_endpoint_gives_up_the_receivers_context() {
    // Nothing queued: it waits, passive, and the next call donates.
    let mut h = marked(3, 2);
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Blocked)
    );
    assert_eq!((h.threads[2].sc, h.threads[2].home), (None, None));
    assert_eq!((h.scs[2].home, h.scs[2].holder), (None, None));
    assert_eq!(h.given_up, [t(2)]);
    h.check();
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert_eq!(h.threads[2].sc, Some(c(1)), "the next call donates");
    h.check();

    // A caller already queued: its context arrives in the same receive.
    let mut h = marked(3, 2);
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Done)
    );
    assert_eq!((h.threads[2].sc, h.threads[2].home), (Some(c(1)), None));
    assert_eq!(h.scs[2].home, None);
    h.check();
    // Answered with a second caller queued: again, and nothing is given up,
    // since it had only its caller's.
    endpoint::call(&mut h, t(3), cap(1), info(3, 8)).unwrap();
    assert_eq!(
        endpoint::reply_recv(&mut h, t(2), cap(1), r(1), 0, false),
        Ok(Outcome::Done)
    );
    assert_eq!((h.threads[1].sc, h.threads[2].sc), (Some(c(1)), Some(c(3))));
    assert_eq!(h.given_up, [t(2)]);
    h.check();

    // The spare was bound to finish a request whose caller left: the answer
    // finds no caller, which it is told, and the next receive gives up the
    // spare.
    donation::cancel(&mut h, t(3)).unwrap();
    while let Some(&q) = h.walks.first() {
        donation::walk_step(&mut h, q);
    }
    assert_eq!(h.threads[2].sc, None);
    donation::bind_sc(&mut h, c(2), t(2)).unwrap();
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert_eq!(
        endpoint::reply_recv(&mut h, t(2), cap(1), r(1), 0, false),
        Err(Status::NoCaller)
    );
    assert_eq!((h.threads[2].sc, h.given_up.len()), (Some(c(2)), 1));
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Done)
    );
    assert_eq!((h.threads[2].sc, h.threads[2].home), (Some(c(1)), None));
    assert_eq!(h.given_up, [t(2), t(2)]);
    h.check();

    // An unmarked endpoint takes nothing.
    let mut h = host(2, 1);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    assert_eq!(h.threads[2].home, Some(c(2)));
    assert!(h.given_up.is_empty());
}

#[test]
fn a_context_lent_by_an_unanswered_call_is_kept_at_a_receive() {
    // The server receives again, with another reply object, before it
    // answers: it keeps its caller's context (C18, default 39).
    let mut h = marked(3, 2);
    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(2)),
        Ok(Outcome::Blocked)
    );
    assert_eq!(h.threads[2].sc, Some(c(1)));
    assert_eq!(h.given_up, [t(2)], "only the first receive gave one up");
    h.check();
}

#[test]
fn a_calls_only_receive_leaves_a_bound_eventcounts_advance_for_later() {
    // The advance is past the last seen count when the server, on its
    // spare, receives. Reported, it would leave the server running on no
    // context; linked, a later advance would.
    let mut h = marked(3, 2);
    eventcount::bind(&mut h, t(2), ec(1), Rights::ALL).unwrap();
    eventcount::advance(&mut h, ec(1), Rights::ALL, &mut Budget::new(Never)).unwrap();
    assert_eq!(
        endpoint::recv(&mut h, t(2), cap(1), r(1)),
        Ok(Outcome::Blocked)
    );
    assert_eq!(h.got[2], None);
    assert_eq!(h.threads[2].home, None);
    h.check();
    eventcount::advance(&mut h, ec(1), Rights::ALL, &mut Budget::new(Never)).unwrap();
    h.run_work();
    assert_eq!(h.threads[2].state, TState::Recv(r(1)), "it still waits");
    h.check();
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert_eq!(h.threads[2].sc, Some(c(1)));
    h.check();
}

#[test]
fn a_queued_call_whose_thread_loses_its_context_ends_undelivered() {
    for mark in [false, true] {
        let mut h = if mark { marked(4, 2) } else { host(4, 2) };
        for i in [1, 3] {
            endpoint::call(&mut h, t(i), badged(1, 7, Rights::ALL), info(1, 8)).unwrap();
        }
        assert_eq!(donation::unbind_cost(&mut h, c(1)), 1);
        donation::unbind_sc(&mut h, c(1)).unwrap();
        assert_eq!(h.threads[1].state, TState::Ready);
        assert_eq!(h.threads[1].result, Res::Canceled);
        assert!(!h.dbit[1], "it was never delivered");
        assert_eq!(h.queue(1), [3]);
        h.check();
        // The server gets the other call, on its caller's context.
        if !mark {
            passive(&mut h, 2, 1);
        } else {
            endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
            assert_eq!(h.threads[2].sc, Some(c(3)));
        }
        assert!(h.received(2).iter().all(|&(from, _)| from == 3));
        assert_eq!(h.transfers.len(), 1);
        h.check();
    }
    // A queued plain send isn't ended: it brings no context anyway.
    let mut h = host(2, 1);
    endpoint::send(&mut h, t(1), cap(1), info(1, 8), true).unwrap();
    donation::unbind_sc(&mut h, c(1)).unwrap();
    assert_eq!((h.threads[1].state, h.queue(1)), (TState::Send, vec![1]));
    h.check();
}

#[test]
fn the_mark_survives_every_queue_change_and_ends_with_the_endpoint() {
    let mut h = marked(6, 2);
    let on = |h: &Host| endpoint::calls_only(h, cap(1)) == Ok(true);
    // Senders join, rejoin at a new priority, and leave: by a cancel, a
    // deadline, a lost context, a released badge and a delivery.
    for i in 1..=5 {
        let as_i = badged(1, i as u64, Rights::ALL);
        endpoint::call(&mut h, t(i), as_i, info(1, 8)).unwrap();
        assert!(on(&h), "a call queued");
    }
    h.prio[5] = 3;
    endpoint::requeue(&mut h, t(5));
    assert!(on(&h), "requeued");
    donation::cancel(&mut h, t(1)).unwrap();
    assert!(on(&h), "canceled");
    donation::deadline(&mut h, t(2)).unwrap();
    assert!(on(&h), "timed out");
    donation::unbind_sc(&mut h, c(3)).unwrap();
    assert!(on(&h), "unbound");
    endpoint::cancel_badged(&mut h, ep(1), 4, &mut Budget::new(Never)).unwrap();
    assert!(on(&h), "badge released");
    endpoint::recv(&mut h, t(6), cap(1), r(1)).unwrap();
    assert!(on(&h), "delivered");
    // A receiver joins and is taken off.
    endpoint::reply_recv(&mut h, t(6), cap(1), r(1), 0, false).unwrap();
    assert!(on(&h), "a receiver queued");
    endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
    assert!(on(&h), "a receiver taken");
    endpoint::call(&mut h, t(2), cap(1), info(1, 8)).unwrap();
    endpoint::call(&mut h, t(4), cap(1), info(1, 8)).unwrap();
    // Its zombie drains the queue, one at a time, still marked.
    assert!(!endpoint::drain(&mut h, ep(1)));
    assert!(on(&h), "draining");
    assert!(endpoint::drain(&mut h, ep(1)));
    endpoint::finish(&mut h, ep(1));
    assert_eq!(h.eps[1], kipc::store::EpRec::default(), "nothing is left");
    h.check();
}

/// A server's answer on a calls-only endpoint, however its caller left: "no
/// caller", nothing received, and the server goes on. With a caller, it
/// receives, whatever became of the next one.
#[test]
fn an_answer_on_a_calls_only_endpoint_says_whether_it_had_a_caller() {
    let answer = |h: &mut Host, e| endpoint::reply_recv(h, t(2), cap(e), r(1), 0, false);
    for how in ["canceled", "timed out", "reply object destroyed"] {
        for mark in [true, false] {
            let mut h = if mark { marked(4, 2) } else { host(4, 2) };
            if mark {
                endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
            } else {
                passive(&mut h, 2, 1);
            }
            endpoint::call(&mut h, t(1), cap(1), info(1, 8)).unwrap();
            endpoint::call(&mut h, t(3), cap(1), info(3, 8)).unwrap();
            match how {
                "canceled" => donation::cancel(&mut h, t(1)).unwrap(),
                "timed out" => donation::deadline(&mut h, t(1)).unwrap(),
                // And made again in the same slot.
                _ => donation::destroy_reply(&mut h, r(1)),
            }
            while let Some(&q) = h.walks.first() {
                donation::walk_step(&mut h, q);
            }
            donation::bind_sc(&mut h, c(2), t(2)).unwrap();
            let got = h.received(2).len();
            if mark {
                let queue = h.queue(1);
                assert_eq!(answer(&mut h, 1), Err(Status::NoCaller), "{how}");
                assert_eq!((h.received(2).len(), h.queue(1)), (got, queue));
                assert_eq!(h.threads[2].state, TState::Ready);
                assert_eq!(h.threads[2].sc, Some(c(2)), "it keeps its time");
                assert_eq!(h.replies[1].state, RState::Idle);
                h.check();
                // Again, with nothing to answer, and then a receive.
                assert_eq!(answer(&mut h, 1), Err(Status::NoCaller), "{how}");
                endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
            } else {
                assert_eq!(answer(&mut h, 1), Ok(Outcome::Done), "{how}");
            }
            assert_eq!(h.received(2).len(), got + 1);
            h.check();
            // This one is there, and gets its answer.
            assert_eq!(answer(&mut h, 1), Ok(Outcome::Blocked));
            assert_eq!(h.threads[3].result, Res::Replied);
            h.check();
        }
    }
}

/// A call that lends a spent context: the server's timeout fault comes with
/// the call, at once, so its guardian needn't wait for the caller's refill.
#[test]
fn a_call_that_lends_a_spent_context_brings_a_timeout_at_once() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum How {
        Waiting,
        Queued,
        QueuedForAReply,
        Fault,
    }
    use How::*;
    // Thread 2 is the server, with endpoint 2 as its timeout endpoint, and
    // thread 4 its guardian.
    for how in [Waiting, Queued, QueuedForAReply, Fault] {
        for (spent, tep, suspended) in [
            (true, true, false),
            (true, false, false),
            (true, true, true),
            (false, true, false),
        ] {
            let mut h = host(4, 3);
            if tep {
                h.threads[2].tep = true;
                h.tep[2] = Some(ep(2));
            }
            if spent {
                h.spent.push(c(1));
            }
            let lends = |h: &mut Host| match how {
                Fault => endpoint::fault(h, t(1), ep(1), 7),
                _ => drop(endpoint::call(h, t(1), cap(1), info(1, 8)).unwrap()),
            };
            match how {
                Waiting | Fault => {
                    passive(&mut h, 2, 1);
                    h.threads[2].suspended = suspended;
                    lends(&mut h);
                }
                _ if suspended => continue,
                Queued => {
                    lends(&mut h);
                    donation::unbind_sc(&mut h, c(2)).unwrap();
                    // Whoever runs gets here with no context of its own.
                    endpoint::recv(&mut h, t(2), cap(1), r(1)).unwrap();
                }
                QueuedForAReply => {
                    passive(&mut h, 2, 1);
                    endpoint::call(&mut h, t(3), cap(1), info(3, 8)).unwrap();
                    lends(&mut h);
                    let got = endpoint::reply_recv(&mut h, t(2), cap(1), r(1), 0, false);
                    assert_eq!(got, Ok(Outcome::Done));
                    assert_eq!(h.threads[3].result, Res::Replied);
                }
            }
            let what = format!("{how:?}, spent {spent}, tep {tep}, suspended {suspended}");
            // It has the message and the context in any case.
            assert_eq!(h.received(2).last().unwrap().0, 1, "{what}");
            assert_eq!(h.threads[2].sc, Some(c(1)), "{what}");
            assert_eq!(h.threads[1].state, TState::Call(r(1)), "{what}");
            let faults = spent && tep && !suspended;
            let state = if faults {
                TState::Fault(FaultKind::Timeout)
            } else {
                TState::Ready
            };
            assert_eq!(h.threads[2].state, state, "{what}");
            let sent = [(t(2), FaultKind::Timeout, 0x101)];
            assert_eq!(h.faults, sent[..usize::from(faults)], "{what}");
            h.check();
            if !faults {
                continue;
            }
            // The guardian hears it, and ends the call: the caller has its
            // context back.
            endpoint::recv(&mut h, t(4), cap(2), r(2)).unwrap();
            assert_eq!(h.threads[2].fault, Some(FaultKind::Timeout), "{what}");
            donation::destroy_reply(&mut h, r(1));
            assert_eq!(h.threads[1].sc, Some(c(1)), "{what}");
            h.check();
        }
    }
}
