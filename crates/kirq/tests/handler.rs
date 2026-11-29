// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The interrupt table and each handler's state machine (C13b; ADR 0055,
//! rules 1 to 3; kernel specification, "Interrupt handlers" and K07).

use kirq::handler::{
    Ack, AckError, ENTRY_SIZE, ENTRY_SLOTS, Entry, EntryKind, Finish, Fire, FireLog, MakeError,
    Reserved, State, Table, Zombify,
};
use kirq::intid::Intid;
use kirq::regs;

/// QEMU virt's distributor: 256 SPIs.
const LINES: u32 = 288;

fn live(kind: EntryKind, edge: bool) -> Entry {
    let mut e = Entry::FREE;
    e.make(kind, edge, 2).unwrap();
    e
}

#[test]
fn index_maps_spis_and_lpis() {
    let t = Table::new(LINES, 8192);
    assert_eq!((t.spis, t.lpis, t.entries()), (256, 8192, 8448));
    assert_eq!(t.bytes(), 8448 * 128);
    assert_eq!(ENTRY_SIZE, 128);
    assert_eq!(ENTRY_SLOTS, 2);
    for (intid, index) in [(32, 0), (287, 255), (8192, 256), (16383, 8447)] {
        assert_eq!(t.index(Intid(intid)), Some(index), "{intid}");
        assert_eq!(t.intid(index), Some(Intid(intid)));
    }
    for intid in [0, 16, 31, 288, 1019, 1020, 4096, 8191, 16384] {
        assert_eq!(t.index(Intid(intid)), None, "{intid}");
    }
    assert_eq!(t.intid(8448), None);
    // A GICv2, or a GICv3 without LPIs: SPIs only.
    let t = Table::new(LINES, 0);
    assert_eq!(t.bytes(), 32 * 1024);
    assert_eq!(t.index(Intid(8192)), None);
    assert_eq!(t.intid(256), None);
    // The smallest distributor has no SPIs.
    assert_eq!(Table::new(32, 0).entries(), 0);
}

#[test]
fn reserved_refused() {
    let v2m = [(80u32, 64u32)];
    let r = Reserved {
        lines: LINES,
        v2m: &v2m,
        uart: Some(Intid(33)),
    };
    // SGIs, PPIs (the virtual timer's 27 among them), a GICv2m frame's
    // SPIs, the UART's SPI, past the lines, special and extended INTIDs.
    for n in [
        0, 2, 15, 16, 27, 31, 33, 80, 100, 143, 288, 1019, 1020, 1023, 4096, 8192,
    ] {
        assert!(r.is_reserved(Intid(n)), "{n}");
    }
    for n in [32, 34, 79, 144, 240, 247, 287] {
        assert!(!r.is_reserved(Intid(n)), "{n}");
    }
    // Without a frame or a UART, only those stay reserved.
    let r = Reserved {
        lines: 1020,
        v2m: &[],
        uart: None,
    };
    assert!(!r.is_reserved(Intid(33)) && !r.is_reserved(Intid(1019)));
    assert!(r.is_reserved(Intid(31)));
}

#[test]
fn state_word_round_trips() {
    assert_eq!(Entry::FREE.word(), 0);
    assert_eq!(Entry::from_word(0), Some(Entry::FREE));
    for state in [State::Free, State::Live, State::Dying, State::Dead] {
        for kind in [EntryKind::Spi, EntryKind::V2mSpi, EntryKind::Lpi] {
            for flags in 0..256u32 {
                // Bits 14 and 15 only while live, and 15 only with 14.
                let replacing = flags & 64 != 0;
                let replace_fired = flags & 128 != 0;
                if (replacing && state != State::Live) || (replace_fired && !replacing) {
                    continue;
                }
                for core in [0u8, 3, 7] {
                    let e = Entry {
                        state,
                        kind,
                        edge: flags & 1 != 0,
                        masked: flags & 2 != 0,
                        unbound_logged: flags & 4 != 0,
                        max_logged: flags & 8 != 0,
                        core,
                        device_gone: flags & 16 != 0,
                        rwp_logged: flags & 32 != 0,
                        not_live_logged: flags & 32 == 0,
                        replacing,
                        replace_fired,
                    };
                    assert_eq!(Entry::from_word(e.word()), Some(e), "{e:?}");
                }
            }
        }
    }
    // A kind of 3, and every bit past the fields, are refused.
    assert_eq!(Entry::from_word(3 << 2), None);
    for bit in 16..64 {
        assert_eq!(Entry::from_word(1 << bit), None, "bit {bit}");
    }
    // Replacing is bit 14, its recorded fire bit 15: refused on an entry
    // that isn't live, and the fire without the mark.
    for state in [0, 2, 3] {
        assert_eq!(Entry::from_word(state | 1 << 14), None, "state {state}");
        assert_eq!(Entry::from_word(state | 3 << 14), None, "state {state}");
    }
    assert_eq!(Entry::from_word(1 | 1 << 15), None);
    let mut e = live(EntryKind::Spi, true);
    e.start_replace();
    assert_eq!(e.word() & 3 << 14, 1 << 14);
    e.fire(false);
    assert_eq!(e.word() & 3 << 14, 3 << 14);
    assert_eq!(Entry::from_word(e.word()), Some(e));
    // The device-gone bit is bit 11, apart from the state.
    let mut e = live(EntryKind::Lpi, true);
    e.device_gone();
    assert_eq!(e.word() & 1 << 11, 1 << 11);
    assert_eq!(e.word() & 3, 3);
}

#[test]
fn trigger_and_target_readback() {
    // The kernel writes ICFGR and reads it back: a bit that took gives the
    // entry its trigger; one that didn't means the trigger is fixed, and
    // the kernel restores the old word and refuses.
    let (_, shift) = regs::icfgr(Intid(40));
    let old = 0x5555_5555;
    let want = regs::icfgr_with(old, shift, true);
    assert!(regs::icfgr_is_edge(want, shift));
    assert!(
        !regs::icfgr_is_edge(old, shift),
        "the old word restored is level"
    );
    // A target byte without the core's interface bit didn't take.
    let (_, shift) = regs::byte(regs::gicd::ITARGETSR, Intid(40));
    let w = regs::itargetsr_with(0, shift, 1 << 3);
    assert!(regs::itargetsr_took(w, shift, 1 << 3));
    assert!(!regs::itargetsr_took(0x0101_0101, shift, 1 << 3));
    // The entry records the trigger the hardware took.
    let mut e = Entry::FREE;
    e.make(EntryKind::Spi, false, 1).unwrap();
    assert!(!e.edge && e.state == State::Live && e.core == 1);
    // An LPI is always edge-triggered.
    let mut e = Entry::FREE;
    e.make(EntryKind::Lpi, false, 0).unwrap();
    assert!(e.edge);
    // Busy, and a core past three bits.
    assert_eq!(e.make(EntryKind::Spi, true, 0), Err(MakeError::Busy));
    let mut f = Entry::FREE;
    assert_eq!(f.make(EntryKind::Spi, true, 8), Err(MakeError::Core));
    // One handler per interrupt (ADR 0055, rule 1): an entry whose handler
    // is still being deleted, dying or dead, is busy, and unchanged.
    let mut dying = live(EntryKind::Spi, false);
    dying.zombify(true);
    assert_eq!(dying.state, State::Dying);
    let mut dead = live(EntryKind::Lpi, true);
    dead.device_gone();
    assert_eq!(dead.state, State::Dead);
    for mut e in [dying, dead] {
        let before = e;
        assert_eq!(e.make(EntryKind::Spi, true, 0), Err(MakeError::Busy));
        assert_eq!(e, before);
    }
}

#[test]
fn level_fire_masks_and_advances() {
    let mut e = live(EntryKind::Spi, false);
    assert_eq!(
        e.fire(true),
        Fire {
            mask: true,
            advance: true,
            log: None
        }
    );
    assert!(e.masked);
    // Acknowledged, it fires again.
    assert_eq!(e.ack(false), Ok(Ack::Unmask));
    assert!(!e.masked);
    assert!(e.fire(true).advance);
}

#[test]
fn edge_fire_never_masks() {
    for kind in [EntryKind::Spi, EntryKind::V2mSpi, EntryKind::Lpi] {
        let mut e = live(kind, true);
        for _ in 0..5 {
            assert_eq!(
                e.fire(true),
                Fire {
                    mask: false,
                    advance: true,
                    log: None
                },
                "{kind:?}"
            );
        }
        assert!(!e.masked);
        assert_eq!(e.ack(false), Ok(Ack::Nothing));
    }
}

#[test]
fn unbound_fire_masks_and_logs_once() {
    for edge in [false, true] {
        let mut e = live(EntryKind::Spi, edge);
        assert_eq!(
            e.fire(false),
            Fire {
                mask: true,
                advance: false,
                log: Some(FireLog::Unbound)
            }
        );
        assert!(e.masked);
        assert_eq!(e.ack(false), Ok(Ack::Unmask));
        // Once per handler.
        assert_eq!(e.fire(false).log, None);
        // Bound and acknowledged, it advances.
        e.ack(false).unwrap();
        assert!(e.fire(true).advance);
    }
}

#[test]
fn count_at_max_logs_once() {
    let mut e = live(EntryKind::Spi, false);
    assert!(e.fire(true).advance);
    assert!(e.count_at_max());
    assert!(!e.count_at_max());
    // A level interrupt stays masked.
    assert!(e.masked);
    assert!(e.rwp_timed_out());
    assert!(!e.rwp_timed_out());
}

#[test]
fn masked_level_refire_no_advance() {
    // The disable was posted and hadn't taken (a GICv2 has no RWP): the
    // same fire seen twice is masked again, with no advance and no log.
    let mut e = live(EntryKind::Spi, false);
    e.fire(true);
    for bound in [true, false] {
        assert_eq!(
            e.fire(bound),
            Fire {
                mask: true,
                advance: false,
                log: None
            }
        );
    }
    assert!(!e.unbound_logged);
}

#[test]
fn ack_unmasks_only_when_masked() {
    let mut e = live(EntryKind::Spi, false);
    assert_eq!(e.ack(false), Ok(Ack::Nothing));
    e.fire(true);
    assert_eq!(e.ack(false), Ok(Ack::Unmask));
    assert_eq!(e.ack(false), Ok(Ack::Nothing));
}

#[test]
fn ack_lpi_after_its_failure_unavailable() {
    let mut e = live(EntryKind::Lpi, true);
    e.fire(false);
    assert_eq!(e.ack(true), Err(AckError::Unavailable));
    // The entry stays live and masked; nothing was changed.
    assert!(e.state == State::Live && e.masked);
    // An SPI doesn't need the ITS.
    let mut s = live(EntryKind::V2mSpi, true);
    s.fire(false);
    assert_eq!(s.ack(true), Ok(Ack::Unmask));
}

#[test]
fn dying_and_dead_fire_masks() {
    let mut e = live(EntryKind::Spi, true);
    e.zombify(true);
    assert_eq!(
        e.fire(true),
        Fire {
            mask: true,
            advance: false,
            log: Some(FireLog::NotLive)
        }
    );
    assert_eq!(e.fire(true).log, None);
    let mut d = live(EntryKind::Lpi, true);
    d.device_gone();
    assert_eq!(d.state, State::Dead);
    let f = d.fire(true);
    assert!(f.mask && !f.advance);
    assert_eq!(f.log, Some(FireLog::Dead));
    assert_eq!(d.fire(true).log, None);
    // A handler that logged "no eventcount" still logs its first fire while
    // dying: each log has its own bit.
    let mut u = live(EntryKind::Spi, true);
    assert_eq!(u.fire(false).log, Some(FireLog::Unbound));
    u.zombify(true);
    assert_eq!(u.fire(true).log, Some(FireLog::NotLive));
    assert_eq!(u.fire(true).log, None);
    // A wait for RWP logged on a free entry stays logged once it is made.
    let mut r = Entry::FREE;
    assert!(r.rwp_timed_out());
    r.make(EntryKind::Spi, false, 0).unwrap();
    assert!(!r.rwp_timed_out());
}

#[test]
fn dead_ack_fails() {
    let mut d = live(EntryKind::Lpi, true);
    d.device_gone();
    assert_eq!(d.ack(false), Err(AckError::Destroyed));
    let mut f = Entry::FREE;
    assert_eq!(f.ack(false), Err(AckError::Destroyed));
    let mut z = live(EntryKind::Spi, false);
    z.zombify(true);
    assert_eq!(z.ack(false), Err(AckError::Destroyed));
}

#[test]
fn device_gone_while_handler_dying() {
    // A dying LPI handler whose device is freed keeps dying, and its finish
    // neither commands the ITS nor touches the device.
    let mut e = live(EntryKind::Lpi, true);
    assert_eq!(
        e.zombify(true),
        Zombify {
            mask: true,
            its_commands: true
        }
    );
    e.device_gone();
    assert_eq!(e.state, State::Dying);
    assert!(e.device_gone);
    assert_eq!(
        e.finish(true),
        Finish {
            reset_spi: false,
            discard: false,
            clear_event: false,
            free_lpi: true
        }
    );
    assert_eq!(e, Entry::FREE);
    // A live one becomes dead; its zombify then sends no command.
    let mut e = live(EntryKind::Lpi, true);
    e.device_gone();
    assert_eq!(e.state, State::Dead);
    assert!(!e.zombify(true).its_commands);
    // A free one is unchanged.
    let mut f = Entry::FREE;
    f.device_gone();
    assert_eq!(f, Entry::FREE);
    // With the ITS failed, a present device's LPI is freed without
    // commands, but its event's bit still clears.
    let mut e = live(EntryKind::Lpi, true);
    assert!(!e.zombify(false).its_commands);
    assert_eq!(
        e.finish(false),
        Finish {
            reset_spi: false,
            discard: false,
            clear_event: true,
            free_lpi: true
        }
    );
    // With it working, the LPI is discarded.
    let mut e = live(EntryKind::Lpi, true);
    e.zombify(true);
    assert!(e.finish(true).discard);
}

#[test]
fn finish_resets_to_boot_defaults() {
    for kind in [EntryKind::Spi, EntryKind::V2mSpi] {
        for edge in [false, true] {
            let mut e = live(kind, edge);
            e.fire(false);
            e.count_at_max();
            assert_eq!(
                e.zombify(true),
                Zombify {
                    mask: true,
                    its_commands: false
                }
            );
            assert_eq!(e.state, State::Dying);
            // An SPI goes back to level-triggered, targeting the boot core,
            // not pending: as the distributor's setup left it.
            assert_eq!(
                e.finish(true),
                Finish {
                    reset_spi: true,
                    discard: false,
                    clear_event: false,
                    free_lpi: false
                }
            );
            assert_eq!(e.word(), 0);
            // And a new handler may be made.
            assert!(e.make(EntryKind::Spi, false, 0).is_ok());
        }
    }
}

// ---------------------------------------------------------------------------
// A rebind: the replacing bit and its recorded fire.

#[test]
fn replacing_edge_fire_recorded_never_masked() {
    // A fire while a rebind deletes the old copy is recorded, whatever slot
    // 1 holds (the queue zombie, bound, or nothing once something else
    // finished it, unbound): an edge-triggered SPI or an MSI isn't masked,
    // and the rebind's end delivers one advance, however many fires came.
    for kind in [EntryKind::Spi, EntryKind::V2mSpi, EntryKind::Lpi] {
        for bound in [true, false] {
            let mut e = live(kind, true);
            e.start_replace();
            assert!(e.replacing && !e.replace_fired);
            for _ in 0..3 {
                assert_eq!(
                    e.fire(bound),
                    Fire {
                        mask: false,
                        advance: false,
                        log: None
                    },
                    "{kind:?}, bound {bound}"
                );
                assert!(e.replace_fired && !e.masked);
            }
            assert!(!e.unbound_logged);
            assert!(e.end_replace(), "{kind:?}: the fire wasn't kept");
            assert!(!e.replacing && !e.replace_fired && !e.masked);
            // Delivered once: the next end has nothing.
            assert!(!e.end_replace());
            // Bound to the new eventcount, the next edge advances.
            assert!(e.fire(true).advance);
            assert!(!e.masked);
        }
    }
}

#[test]
fn replacing_without_fire_delivers_nothing() {
    let mut e = live(EntryKind::Spi, true);
    // A first bind, with nothing to delete, never marks the entry.
    assert!(!e.end_replace());
    assert_eq!(e, live(EntryKind::Spi, true));
    e.start_replace();
    assert!(!e.end_replace());
    assert!(!e.replacing);
}

#[test]
fn replacing_restart_keeps_the_fire() {
    // A rebind made again from its SVC marks the entry again, and keeps a
    // fire recorded at an earlier stop.
    let mut e = live(EntryKind::Lpi, true);
    e.start_replace();
    e.fire(true);
    e.start_replace();
    assert!(e.replacing && e.replace_fired);
    assert!(e.end_replace());
}

#[test]
fn replacing_level_fire_masked_and_recorded() {
    // A level-triggered interrupt that fires while replacing is masked
    // until an acknowledge, as it would fire again at once, and recorded:
    // the rebind's end advances the new eventcount, and it stays masked
    // until the driver acknowledges, as after any bound fire.
    for bound in [true, false] {
        let mut e = live(EntryKind::Spi, false);
        e.start_replace();
        assert_eq!(
            e.fire(bound),
            Fire {
                mask: true,
                advance: false,
                log: None
            }
        );
        assert!(e.masked && e.replace_fired);
        // Seen again before the disable took: masked again, nothing more.
        assert_eq!(
            e.fire(bound),
            Fire {
                mask: true,
                advance: false,
                log: None
            }
        );
        assert!(e.end_replace());
        assert!(e.masked);
        assert_eq!(e.ack(false), Ok(Ack::Unmask));
        assert!(e.fire(true).advance);
    }
}

#[test]
fn replacing_masked_before_the_rebind_records_nothing() {
    // An interrupt masked before the rebind started, by an unbound fire not
    // yet acknowledged, stays masked, and its refire is the same fire seen
    // twice: nothing is recorded.
    let mut e = live(EntryKind::Spi, true);
    assert_eq!(e.fire(false).log, Some(FireLog::Unbound));
    e.start_replace();
    assert_eq!(
        e.fire(false),
        Fire {
            mask: true,
            advance: false,
            log: None
        }
    );
    assert!(!e.replace_fired);
    assert!(!e.end_replace());
    assert!(e.masked);
}

#[test]
fn abandoned_rebind_drops_the_fire_logged_once() {
    // A clear abandons the rebind (a refused rebind call doesn't): a
    // recorded fire is dropped, logged once with the unbound fire's bit,
    // and an edge-triggered interrupt stays unmasked until its next fire
    // takes the unbound path.
    let mut e = live(EntryKind::Spi, true);
    e.start_replace();
    e.fire(false);
    assert!(e.abandon_replace());
    assert!(!e.replacing && !e.replace_fired && !e.masked);
    assert!(e.unbound_logged);
    assert_eq!(
        e.fire(false),
        Fire {
            mask: true,
            advance: false,
            log: None
        }
    );
    // Once per handler: a second abandoned fire isn't logged again.
    e.ack(false).unwrap();
    e.start_replace();
    e.fire(false);
    assert!(!e.abandon_replace());
    // An abandoned rebind that recorded nothing logs nothing, and one with
    // no rebind under way changes nothing.
    let mut f = live(EntryKind::Spi, true);
    f.start_replace();
    assert!(!f.abandon_replace());
    assert!(!f.unbound_logged);
    let before = f;
    assert!(!f.abandon_replace());
    assert_eq!(f, before);
    // A level-triggered one stays masked until an acknowledge.
    let mut l = live(EntryKind::V2mSpi, false);
    l.start_replace();
    l.fire(true);
    assert!(l.abandon_replace());
    assert!(l.masked);
    assert_eq!(l.ack(false), Ok(Ack::Unmask));
}

#[test]
fn deleted_or_dead_handler_abandons_the_rebind() {
    // Zombify and device_gone abandon a rebind under way and drop its
    // recorded fire with no log, so the bit never outlives a live handler;
    // finish leaves the entry all zero.
    let mut e = live(EntryKind::Spi, true);
    e.start_replace();
    e.fire(false);
    e.zombify(true);
    assert!(!e.replacing && !e.replace_fired && !e.unbound_logged);
    assert_eq!(Entry::from_word(e.word()), Some(e));
    // A dying entry isn't marked again, and its fire takes the dying path.
    e.start_replace();
    assert!(!e.replacing);
    assert_eq!(e.fire(true).log, Some(FireLog::NotLive));
    assert!(!e.replace_fired);
    e.finish(true);
    assert_eq!(e.word(), 0);
    let mut d = live(EntryKind::Lpi, true);
    d.start_replace();
    d.fire(false);
    d.device_gone();
    assert_eq!(d.state, State::Dead);
    assert!(!d.replacing && !d.replace_fired);
    assert_eq!(Entry::from_word(d.word()), Some(d));
    d.start_replace();
    assert!(!d.replacing);
    // A free entry is never marked.
    let mut f = Entry::FREE;
    f.start_replace();
    assert_eq!(f, Entry::FREE);
}
