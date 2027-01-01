// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What clients and dm get, case by case, and what it costs at most.
//! `tests/random.rs` has everything at once.

use aspis_input::input::{Device, Input, MOST_HELD, NotOpen, Output, SourceId};
use aspis_input::keys::{HELD, HOST_REPEAT, SILENCE, SOURCES, To};
use aspis_input::layout::{Join, Key, Layout, Lock, Locks, Sign};
use aspis_input::pointer::{Moves, Range};
use aspis_input::repeat::{DELAY, INTERVAL};
use aspis_input::usage::{DOWN, Event, UP, Usage, axes, keys};

const KEYBOARD: Device = Device {
    keyboard: true,
    pointer: None,
};
const MOUSE: Device = Device {
    keyboard: false,
    pointer: Some(Moves::Relative),
};

/// An output in words, for keys that have a name here.
fn words(output: &Output) -> String {
    let to = match output.to() {
        To::Focus => "",
        To::Dm => " to dm",
    };
    let name = |usage: Usage| match usage {
        keys::A => "a".into(),
        keys::E => "e".into(),
        keys::ESCAPE => "escape".into(),
        keys::TAB => "tab".into(),
        keys::F2 => "f2".into(),
        keys::LEFT_SHIFT => "shift".into(),
        keys::LEFT_CONTROL => "control".into(),
        keys::LEFT_ALT => "alt".into(),
        keys::CAPS_LOCK => "caps".into(),
        keys::APOSTROPHE => "accent".into(),
        other => format!("{:x}", other.id()),
    };
    let typed = |press: &aspis_input::repeat::Press| {
        let text: String = press.text.chars().iter().collect();
        if text.is_empty() {
            name(press.usage)
        } else {
            format!("{} '{text}'", name(press.usage))
        }
    };
    match output {
        Output::Down(press) => format!("{} down{to}", typed(press)),
        Output::Repeat(press) => format!("{} again{to}", typed(press)),
        Output::Up { usage, .. } => format!("{} up{to}", name(*usage)),
        Output::Button { number, down, .. } => {
            format!("button {number} {}", if *down { "down" } else { "up" })
        }
        Output::Moved { x, y } => format!("at {x},{y}"),
        Output::Wheel { steps } => format!("wheel {steps}"),
        Output::Lost => format!("lost{to}"),
        Output::Attention => format!("attention{to}"),
    }
}

/// An `Input` whose outputs are words.
struct Seat {
    input: Input,
}

impl Seat {
    fn new() -> Seat {
        Seat {
            input: Input::new(1024, 768),
        }
    }

    fn open(&mut self, device: Device) -> SourceId {
        self.input.open(device).unwrap()
    }

    fn does(&mut self, call: impl FnOnce(&mut Input, &mut dyn FnMut(Output))) -> Vec<String> {
        let mut out = Vec::new();
        call(&mut self.input, &mut |output| out.push(words(&output)));
        out
    }

    fn say(&mut self, source: SourceId, now: u64, events: &[(Usage, i32)]) -> Vec<String> {
        let events: Vec<Event> = events.iter().map(|&(u, v)| Event::new(u, v)).collect();
        self.does(|input, mut out| input.events(source, now, &events, &mut out).unwrap())
    }

    fn lost(&mut self, source: SourceId, now: u64) -> Vec<String> {
        self.does(|input, mut out| input.lost(source, now, &mut out).unwrap())
    }

    fn close(&mut self, source: SourceId, now: u64) -> Vec<String> {
        self.does(|input, mut out| input.close(source, now, &mut out).unwrap())
    }

    fn reopen(&mut self, was: SourceId, device: Device, now: u64) -> (SourceId, Vec<String>) {
        let mut source = None;
        let said = self.does(|input, mut out| source = input.reopen(was, device, now, &mut out));
        (source.unwrap(), said)
    }

    fn release_all(&mut self, now: u64) -> Vec<String> {
        self.does(|input, mut out| input.release_all(now, &mut out))
    }

    fn due(&mut self, now: u64) -> Vec<String> {
        self.does(|input, mut out| input.due(now, &mut out))
    }
}

const NONE: [&str; 0] = [];

#[test]
fn typing() {
    let mut seat = Seat::new();
    let keyboard = seat.open(KEYBOARD);
    let hi = [
        (keys::LEFT_SHIFT, DOWN),
        (keys::A, DOWN),
        (keys::A, UP),
        (keys::LEFT_SHIFT, UP),
        (keys::A, DOWN),
        (keys::A, UP),
    ];
    assert_eq!(
        seat.say(keyboard, 0, &hi),
        [
            "shift down",
            "a 'A' down",
            "a up",
            "shift up",
            "a 'a' down",
            "a up"
        ]
    );
    // macOS sends Caps Lock's down and up at once.
    let caps = [(keys::CAPS_LOCK, DOWN), (keys::CAPS_LOCK, UP)];
    assert_eq!(seat.say(keyboard, 0, &caps), ["caps down", "caps up"]);
    assert!(seat.input.locks().caps);
    assert_eq!(seat.say(keyboard, 0, &[(keys::A, DOWN)]), ["a 'A' down"]);
}

#[test]
fn a_source_that_loses_events_starts_again_or_ends_holds_nothing() {
    let press = [
        (keys::LEFT_SHIFT, DOWN),
        (keys::A, DOWN),
        (Usage::button(1), DOWN),
    ];
    let both = Device {
        keyboard: true,
        pointer: Some(Moves::Relative),
    };
    let ups = ["shift up", "a up", "button 1 up"];
    let mut seat = Seat::new();
    let source = seat.open(both);
    for at in [0, 10] {
        assert_eq!(seat.say(source, at, &press).len(), 3);
        let said = seat.lost(source, at + 1);
        assert_eq!(said[..3], ups);
        assert_eq!(said[3..], ["lost"]);
        assert_eq!(seat.input.next(), Some(at + 1 + SILENCE), "nothing repeats");
        // The ups that come later say nothing.
        let late = press.map(|(usage, _)| (usage, UP));
        assert_eq!(seat.say(source, at + 2, &late), NONE);
    }
    assert_eq!(seat.say(source, 13, &press).len(), 3);
    assert_eq!(seat.close(source, 14), ups);
    let (source, said) = seat.reopen(source, KEYBOARD, 14);
    assert_eq!(said, ["lost"]);
    // It said that it has no pointer now. A was let go of in between.
    let press = [press[0], (keys::A, UP), press[1], press[2]];
    assert_eq!(seat.say(source, 15, &press), ["shift down", "a 'A' down"]);
    assert_eq!(seat.close(source, 16), ["shift up", "a up"]);
    let gone = seat.input.events(source, 17, &[], &mut |_| {});
    assert_eq!(gone, Err(NotOpen));
    assert_eq!(seat.input.lost(source, 17, &mut |_| {}), Err(NotOpen));
    // What it held is forgotten without another call of its driver.
    assert_eq!(seat.input.next(), Some(15 + SILENCE));
    assert_eq!(seat.due(15 + SILENCE), NONE);
    assert_eq!(seat.input.next(), None);
}

const CONTROL_C: [(Usage, i32); 2] = [(keys::LEFT_CONTROL, DOWN), (keys::C, DOWN)];

/// The hand holds Control-C, and events get lost. The host goes on repeating
/// the C, and never the Control. A plain c would be typed.
#[test]
fn a_hosts_repeat_after_a_loss_is_no_press() {
    let mut seat = Seat::new();
    let mut source = seat.open(KEYBOARD);
    let c = [(keys::C, DOWN)];
    assert_eq!(
        seat.say(source, 0, &CONTROL_C),
        ["control down", "6 down"],
        "it types nothing"
    );
    let mut now = HOST_REPEAT;
    assert_eq!(seat.say(source, now, &c), NONE);
    assert_eq!(seat.lost(source, now), ["control up", "6 up", "lost"]);
    for ends in [false, false, true, true] {
        for _ in 0..5 {
            now += HOST_REPEAT;
            assert_eq!(seat.say(source, now, &c), NONE);
        }
        if ends {
            // Its driver starts again.
            assert_eq!(seat.close(source, now), NONE);
            let (back, said) = seat.reopen(source, KEYBOARD, now + 1);
            assert_eq!(said, ["lost"]);
            source = back;
        } else {
            assert_eq!(seat.lost(source, now), ["lost"]);
        }
    }
    // Pressed again, both count.
    assert_eq!(seat.say(source, now, &[(keys::C, UP)]), NONE);
    assert_eq!(
        seat.say(source, now, &CONTROL_C),
        ["control down", "6 down"]
    );
}

/// Shift-F2 is another command of dm's than F2.
#[test]
fn a_command_to_dm_does_not_come_back_without_its_modifier() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let f2 = [(keys::F2, DOWN)];
    seat.say(source, 0, &[(keys::LEFT_SHIFT, DOWN), f2[0]]);
    assert_eq!(seat.close(source, 1), ["shift up", "f2 up to dm"]);
    let (source, said) = seat.reopen(source, KEYBOARD, 2);
    assert_eq!(said, ["lost"]);
    assert_eq!(seat.say(source, 3, &f2), NONE);
    // Later than the host would, it is a press.
    let later = 3 + HOST_REPEAT + 1;
    assert_eq!(seat.say(source, later, &f2), ["f2 down to dm"]);
}

/// A key that was held when the focus moved never types into the new window.
#[test]
fn a_loss_does_not_bring_back_what_the_change_of_focus_took() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let a = [(keys::A, DOWN)];
    seat.say(source, 0, &a);
    assert_eq!(seat.release_all(1), ["a up"]);
    assert_eq!(seat.say(source, 2, &a), NONE);
    assert_eq!(seat.lost(source, 3), ["lost"]);
    assert_eq!(seat.say(source, 4, &a), NONE);
}

/// The attention key is worth a second look at the real login: nobody has to
/// wait for it after a loss.
#[test]
fn the_attention_key_counts_at_once_after_a_loss() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let f12 = [(keys::F12, DOWN)];
    assert_eq!(seat.say(source, 0, &f12), ["attention to dm"]);
    assert_eq!(seat.lost(source, 1), ["lost"]);
    assert_eq!(seat.say(source, 2, &f12), ["attention to dm"]);
}

/// Another device that gets the place of one that is gone starts afresh, and
/// the first one too, when it is back.
#[test]
fn a_place_that_somebody_else_got_remembers_nothing() {
    let mut seat = Seat::new();
    let a = [(keys::A, DOWN)];
    let mut sources: Vec<SourceId> = (0..SOURCES).map(|_| seat.open(KEYBOARD)).collect();
    let was = sources.remove(0);
    let empty = sources.remove(0);
    seat.say(was, 0, &a);
    seat.close(was, 0);
    seat.close(empty, 0);
    // The one that held nothing gives its place first.
    let first = seat.open(KEYBOARD);
    let second = seat.open(KEYBOARD);
    assert_eq!(seat.input.events(was, 0, &[], &mut |_| {}), Err(NotOpen));
    assert_eq!(seat.say(second, 0, &a), ["a 'a' down"]);
    assert_eq!(seat.close(second, 0), ["a up"]);
    let (back, _) = seat.reopen(was, KEYBOARD, 0);
    assert_eq!(seat.say(back, 0, &a), ["a 'a' down"]);
    assert_eq!(seat.input.open(KEYBOARD), None);
    // One that is open, or that finds no place, gets no second one.
    let none = seat.input.reopen(first, KEYBOARD, 0, &mut |_| {});
    assert_eq!(none, None);
}

/// The dead key's letter would otherwise join with what comes long after.
#[test]
fn a_loss_and_a_change_of_focus_drop_a_dead_key() {
    const ACUTE: Layout = Layout {
        name: "a test's",
        keys: &[
            Key {
                usage: keys::APOSTROPHE,
                plain: Sign::Dead('\u{b4}'),
                shifted: Sign::None,
                lock: Lock::None,
            },
            Key {
                usage: keys::E,
                plain: Sign::Char('e'),
                shifted: Sign::Char('E'),
                lock: Lock::Caps,
            },
        ],
        joins: &[Join {
            dead: '\u{b4}',
            with: 'e',
            gives: '\u{e9}',
        }],
    };
    let accent = [(keys::APOSTROPHE, DOWN), (keys::APOSTROPHE, UP)];
    let e = [(keys::E, DOWN), (keys::E, UP)];
    let mut seat = Seat::new();
    let other = seat.open(KEYBOARD);
    let mouse = seat.open(MOUSE);
    let source = seat.open(KEYBOARD);
    seat.input.set_layout(&ACUTE);
    seat.say(source, 0, &accent);
    assert_eq!(seat.say(source, 0, &e), ["e '\u{e9}' down", "e up"]);
    // A mouse has nothing to do with it.
    seat.say(source, 0, &accent);
    seat.lost(mouse, 0);
    assert_eq!(seat.say(source, 0, &e), ["e '\u{e9}' down", "e up"]);
    for ends in 0..4 {
        seat.say(source, 0, &accent);
        match ends {
            0 => drop(seat.lost(source, 0)),
            1 => drop(seat.release_all(0)),
            2 => seat.input.set_layout(&ACUTE),
            // Another keyboard's end counts too: the two type one text.
            _ => drop(seat.close(other, 0)),
        }
        assert_eq!(seat.say(source, 0, &e), ["e 'e' down", "e up"], "{ends}");
    }
}

#[test]
fn a_mouse_that_loses_events_empties_no_login_pad() {
    let mut seat = Seat::new();
    let keyboard = seat.open(KEYBOARD);
    let mouse = seat.open(MOUSE);
    seat.say(keyboard, 0, &[(keys::A, DOWN)]);
    seat.say(mouse, 0, &[(Usage::button(2), DOWN)]);
    assert_eq!(seat.lost(mouse, 1), ["button 2 up"]);
    // And the key goes on repeating.
    assert_eq!(seat.input.next(), Some(DELAY));
    assert_eq!(seat.lost(keyboard, 1), ["a up", "lost"]);
}

#[test]
fn a_silent_source_lets_go_after_thirty_seconds() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    seat.say(source, 0, &[(keys::LEFT_SHIFT, DOWN)]);
    assert_eq!(seat.input.next(), Some(SILENCE));
    assert_eq!(seat.due(SILENCE - 1), NONE);
    assert_eq!(seat.due(SILENCE), ["shift up"]);
    // Also if the caller comes late, before anything else counts.
    seat.say(source, SILENCE, &[(keys::LEFT_SHIFT, DOWN)]);
    assert_eq!(
        seat.say(source, 3 * SILENCE, &[(keys::A, DOWN)]),
        ["shift up", "a 'a' down"]
    );
    // Any event of the source is a sign, also one that says nothing.
    seat.say(source, 3 * SILENCE, &[(keys::LEFT_SHIFT, DOWN)]);
    seat.say(source, 4 * SILENCE - 1, &[(Usage::new(0x0c, 1), DOWN)]);
    let at = 4 * SILENCE - 1 + SILENCE;
    assert_eq!(seat.input.next(), Some(at));
    assert_eq!(seat.due(at), ["a up", "shift up"]);
}

#[test]
fn a_press_after_a_lost_up_is_a_new_one() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let a = [(keys::A, DOWN)];
    assert_eq!(seat.say(source, 0, &a), ["a 'a' down"]);
    assert_eq!(seat.say(source, HOST_REPEAT, &a), NONE);
    assert_eq!(
        seat.say(source, 2 * HOST_REPEAT + 1, &a),
        ["a up", "a 'a' down"]
    );
    // And it repeats from its own down.
    assert_eq!(seat.input.next(), Some(2 * HOST_REPEAT + 1 + DELAY));
}

#[test]
fn the_attention_key_reaches_no_client() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let press = [(keys::A, DOWN), (keys::LEFT_SHIFT, DOWN), (keys::F12, DOWN)];
    assert_eq!(
        seat.say(source, 0, &press),
        [
            "a 'a' down",
            "shift down",
            // All is up before dm hears of it.
            "a up",
            "shift up",
            "attention to dm",
        ]
    );
    // It doesn't repeat, by us or by the host, and its up says nothing.
    assert_eq!(seat.input.next(), Some(SILENCE));
    assert_eq!(seat.say(source, DELAY, &[(keys::F12, DOWN)]), NONE);
    assert_eq!(seat.due(10 * DELAY), NONE);
    assert_eq!(seat.say(source, 10 * DELAY, &[(keys::F12, UP)]), NONE);
    // Once for each press. What is typed right behind it, in the same batch,
    // comes after it.
    let again = [(keys::F12, DOWN), (keys::F12, UP), (keys::E, DOWN)];
    assert_eq!(
        seat.say(source, 10 * DELAY, &again),
        ["attention to dm", "e 'e' down"]
    );
}

#[test]
fn nothing_that_is_stuck_hides_the_attention_key() {
    let mut seat = Seat::new();
    let stuck = seat.open(KEYBOARD);
    let source = seat.open(KEYBOARD);
    for id in 0xe0..=0xe7 {
        seat.say(stuck, 0, &[(Usage::key(id), DOWN)]);
    }
    for id in 0x04..0x04 + 20 {
        seat.say(stuck, 0, &[(Usage::key(id), DOWN)]);
    }
    let said = seat.say(source, 0, &[(keys::F12, DOWN)]);
    assert_eq!(said.last().unwrap(), "attention to dm");
    // A stuck F12 is no way to hide it either: another keyboard's counts.
    let said = seat.say(stuck, 0, &[(keys::F12, DOWN)]);
    assert_eq!(said, ["attention to dm"]);
}

#[test]
fn dm_sees_a_shift_that_is_still_held_after_a_change_of_focus() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let events = [Event::new(keys::F2, DOWN), Event::new(keys::F2, UP)];
    let command = |seat: &mut Seat| {
        let mut modifiers = Vec::new();
        seat.input
            .events(source, 0, &events, &mut |output| match output {
                Output::Down(press) => modifiers.push((press.modifiers.bits(), press.to)),
                Output::Up {
                    modifiers: m, to, ..
                } => modifiers.push((m.bits(), to)),
                _ => {}
            })
            .unwrap();
        modifiers
    };
    seat.say(source, 0, &[(keys::LEFT_SHIFT, DOWN)]);
    assert_eq!(command(&mut seat), [(0x02, To::Dm); 2]);
    // The window before this one gets the focus, and then the one before it.
    assert_eq!(seat.release_all(0), ["shift up"]);
    assert_eq!(command(&mut seat), [(0x02, To::Dm); 2]);
    // It counts for no client.
    let letter = [(keys::A, DOWN), (keys::A, UP), (keys::LEFT_SHIFT, UP)];
    assert_eq!(seat.say(source, 0, &letter), ["a 'a' down", "a up"]);
}

#[test]
fn control_and_alt_are_the_programs() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let events = [
        (keys::LEFT_CONTROL, DOWN),
        (keys::LEFT_ALT, DOWN),
        (keys::ESCAPE, DOWN),
        (keys::A, DOWN),
        (keys::TAB, DOWN),
    ];
    // They type nothing with it.
    let gave = ["control down", "alt down", "escape down", "a down"];
    assert_eq!(seat.say(source, 0, &events[..4]), gave);
    assert_eq!(seat.say(source, 0, &events[4..]), ["tab down"]);
}

#[test]
fn a_key_that_is_held_over_a_change_of_focus_counts_for_nobody() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    seat.say(source, 0, &[(keys::LEFT_SHIFT, DOWN), (keys::E, DOWN)]);
    assert_eq!(seat.release_all(0), ["shift up", "e up"]);
    assert_eq!(seat.input.next(), Some(SILENCE), "nothing repeats");
    let next = [
        (keys::E, DOWN),
        (keys::E, UP),
        (keys::A, DOWN),
        (keys::LEFT_SHIFT, UP),
    ];
    assert_eq!(seat.say(source, 1, &next), ["a 'a' down"]);
}

/// Who clicks into a window goes on marking text there.
#[test]
fn a_button_stays_down_over_a_change_of_focus() {
    let mut seat = Seat::new();
    let (keyboard, mouse) = (seat.open(KEYBOARD), seat.open(MOUSE));
    let button = Usage::button(1);
    seat.say(keyboard, 0, &[(keys::E, DOWN)]);
    assert_eq!(seat.say(mouse, 0, &[(button, DOWN)]), ["button 1 down"]);
    assert_eq!(seat.release_all(0), ["e up"]);
    let moves = [(axes::X, 5), (button, UP)];
    assert_eq!(seat.say(mouse, 0, &moves), ["at 517,384", "button 1 up"]);
    // The attention key takes that as well. It comes first, so that the up doesn't
    // look like the person's: a window that the mouse had would stay there.
    seat.say(mouse, 0, &[(button, DOWN)]);
    let said = seat.say(keyboard, 0, &[(keys::F12, DOWN)]);
    assert_eq!(said, ["attention to dm", "button 1 up"]);
    assert_eq!(seat.say(mouse, 0, &[(button, UP)]), NONE);
}

#[test]
fn an_up_goes_to_dm_after_a_down_that_did() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    let events = [
        (keys::F2, DOWN),
        (keys::E, DOWN),
        (keys::F2, UP),
        (keys::E, UP),
    ];
    assert_eq!(
        seat.say(source, 0, &events),
        ["f2 down to dm", "e 'e' down", "f2 up to dm", "e up"]
    );
}

#[test]
fn a_held_key_repeats_once_however_late_the_caller_asks() {
    let mut seat = Seat::new();
    let source = seat.open(KEYBOARD);
    seat.say(source, 0, &[(keys::A, DOWN)]);
    let mut now = DELAY;
    for _ in 0..5 {
        assert_eq!(seat.input.next(), Some(now));
        assert_eq!(seat.due(now), ["a 'a' again"]);
        assert_eq!(seat.due(now + INTERVAL), NONE, "nobody took it");
        seat.input.taken();
        now += INTERVAL;
    }
    now += 100 * INTERVAL;
    assert_eq!(seat.due(now), ["a 'a' again"]);
    seat.input.taken();
    assert_eq!(seat.due(now), NONE);
    // After 30 s without a sign it ends, with its up.
    assert_eq!(seat.due(SILENCE), ["a up"]);
    assert_eq!(seat.due(2 * SILENCE), NONE);
}

#[test]
fn movements_are_joined_and_a_button_comes_at_its_place() {
    let mut seat = Seat::new();
    let mouse = seat.open(MOUSE);
    let left = Usage::button(1);
    let drag = [
        (axes::X, 5),
        (axes::Y, -4),
        (axes::X, 5),
        (left, DOWN),
        (axes::X, 1),
        (axes::Y, 1),
        (left, UP),
        (axes::WHEEL, -2),
        (axes::WHEEL, 0),
        (axes::X, 3),
        (axes::X, -3),
    ];
    assert_eq!(
        seat.say(mouse, 0, &drag),
        [
            "at 522,380",
            "button 1 down",
            "at 523,381",
            "button 1 up",
            "wheel -2",
        ]
    );
    // One pointer for all, and the screen's edge holds it.
    let range = Range::new(0, 0x7fff).unwrap();
    let tablet = seat.open(Device {
        keyboard: false,
        pointer: Some(Moves::Absolute { x: range, y: range }),
    });
    assert_eq!(
        seat.say(tablet, 0, &[(axes::X, 0x7fff), (axes::Y, 0x7fff)]),
        ["at 1023,767"]
    );
    assert_eq!(seat.say(mouse, 0, &[(axes::X, i32::MAX)]), NONE);
    let smaller = seat.does(|input, mut out| input.resize(800, 600, &mut out));
    assert_eq!(smaller, ["at 799,599"]);
    assert_eq!(seat.input.pointer(), (799, 599));
}

#[test]
fn a_source_has_only_the_parts_that_it_said() {
    let mut seat = Seat::new();
    let (keyboard, mouse) = (seat.open(KEYBOARD), seat.open(MOUSE));
    let all = [
        (keys::A, DOWN),
        (axes::X, 5),
        (axes::WHEEL, 1),
        (Usage::button(1), DOWN),
        // Nobody has these: a keyboard's error, a button too many, a light.
        (Usage::key(1), DOWN),
        (Usage::button(9), DOWN),
        (Usage::new(0x08, 2), 1),
    ];
    assert_eq!(seat.say(keyboard, 0, &all), ["a 'a' down"]);
    assert_eq!(
        seat.say(mouse, 0, &all),
        ["at 517,384", "wheel 1", "button 1 down"]
    );
}

#[test]
fn there_are_eight_sources() {
    let mut seat = Seat::new();
    let sources: Vec<SourceId> = (0..SOURCES).map(|_| seat.open(KEYBOARD)).collect();
    assert_eq!(seat.input.open(KEYBOARD), None);
    seat.close(sources[3], 0);
    let next = seat.open(MOUSE);
    assert!(!sources.contains(&next), "it is another one");
    assert_eq!(seat.input.open(MOUSE), None);
}

/// The bound that `Input`'s description states.
#[test]
fn what_goes_up_at_once_is_one_output_for_each_key_that_was_down() {
    let both = Device {
        keyboard: true,
        pointer: Some(Moves::Relative),
    };
    let mut seat = Seat::new();
    let mut other = 0x04;
    for _ in 0..SOURCES {
        let source = seat.open(both);
        // Each modifier is held by all eight, so it goes up once.
        for id in 0xe0..=0xe7 {
            seat.say(source, 0, &[(Usage::key(id), DOWN)]);
        }
        for _ in 0..HELD {
            assert_eq!(seat.say(source, 0, &[(Usage::key(other), DOWN)]).len(), 1);
            other += 1;
            // The attention key would lift all.
            if Usage::key(other) == keys::F12 {
                other += 1;
            }
        }
    }
    assert!(Usage::key(other).is_key());
    let up = seat.release_all(0).len();
    assert_eq!(up, SOURCES * HELD + 8);
    assert!(up <= MOST_HELD);
    assert_eq!(MOST_HELD, 192);
}

/// It has no other memory than these octets.
#[test]
fn the_state_has_a_fixed_size() {
    assert_eq!(size_of::<Input>(), 3544);
}

#[test]
fn it_starts_with_num_lock_on() {
    assert_eq!(Input::new(1, 1).locks(), Locks::START);
}
