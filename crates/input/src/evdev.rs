// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! For the drivers of virtio's input device: what it says, as usages.
//!
//! VIRTIO 1.4 (Committee Specification 01, 8 April 2026), section 5.8, gives
//! an event 8 octets: a type, a code and a value, little-endian. It leaves
//! their meaning to Linux's `input-event-codes.h`, which calls this interface
//! evdev.
//!
//! - [`meaning`] is the table: every code has a usage, or is in [`IGNORED`]
//!   with the reason, or is unknown. A driver should ignore what it doesn't
//!   know (section 5.8.6.1), so a [`Reader`] skips both.
//! - A [`Reader`] puts together the events of one update, a **group**, which
//!   ends with `SYN_REPORT`. A group isn't pushed before it is whole.

use core::fmt;

use zeroize::Zeroize;

use crate::usage::{DOWN, Event, HELD, UP, Usage, axes, keys};

/// The end of a group, and other marks between events.
const EV_SYN: u16 = 0x00;
/// Keys and buttons.
const EV_KEY: u16 = 0x01;
/// Movements.
const EV_REL: u16 = 0x02;
/// Positions.
const EV_ABS: u16 = 0x03;
/// Whatever else belongs to an event.
const EV_MSC: u16 = 0x04;
/// Switches.
const EV_SW: u16 = 0x05;
/// Lights.
const EV_LED: u16 = 0x11;
/// Sounds.
const EV_SND: u16 = 0x12;
/// The device's own repeat.
const EV_REP: u16 = 0x14;
/// Forces.
const EV_FF: u16 = 0x15;
/// Power.
const EV_PWR: u16 = 0x16;
/// A force's state.
const EV_FF_STATUS: u16 = 0x17;

/// The end of a group.
const SYN_REPORT: u16 = 0;
/// Events are missing, and what follows up to the end of the group doesn't
/// count.
const SYN_DROPPED: u16 = 3;

/// How many octets an event has.
pub const EVENT_SIZE: usize = 8;

/// The most events in a group, with its end. The devices that are known stay
/// far below. [`Room`](crate::room::Room) rests on it: past it, a loss can't
/// be noticed, so a [`Reader`] says that there was one.
pub const GROUP: usize = 16;

/// Keys and buttons by their code, in order.
const KEYS: &[(u16, Usage)] = &[
    (1, keys::ESCAPE),
    (2, keys::DIGIT_1),
    (3, keys::DIGIT_2),
    (4, keys::DIGIT_3),
    (5, keys::DIGIT_4),
    (6, keys::DIGIT_5),
    (7, keys::DIGIT_6),
    (8, keys::DIGIT_7),
    (9, keys::DIGIT_8),
    (10, keys::DIGIT_9),
    (11, keys::DIGIT_0),
    (12, keys::MINUS),
    (13, keys::EQUAL),
    (14, keys::BACKSPACE),
    (15, keys::TAB),
    (16, keys::Q),
    (17, keys::W),
    (18, keys::E),
    (19, keys::R),
    (20, keys::T),
    (21, keys::Y),
    (22, keys::U),
    (23, keys::I),
    (24, keys::O),
    (25, keys::P),
    (26, keys::LEFT_BRACKET),
    (27, keys::RIGHT_BRACKET),
    (28, keys::ENTER),
    (29, keys::LEFT_CONTROL),
    (30, keys::A),
    (31, keys::S),
    (32, keys::D),
    (33, keys::F),
    (34, keys::G),
    (35, keys::H),
    (36, keys::J),
    (37, keys::K),
    (38, keys::L),
    (39, keys::SEMICOLON),
    (40, keys::APOSTROPHE),
    (41, keys::GRAVE),
    (42, keys::LEFT_SHIFT),
    // Linux has one code for this key and for NON_US_HASH.
    (43, keys::BACKSLASH),
    (44, keys::Z),
    (45, keys::X),
    (46, keys::C),
    (47, keys::V),
    (48, keys::B),
    (49, keys::N),
    (50, keys::M),
    (51, keys::COMMA),
    (52, keys::PERIOD),
    (53, keys::SLASH),
    (54, keys::RIGHT_SHIFT),
    (55, keys::KEYPAD_ASTERISK),
    (56, keys::LEFT_ALT),
    (57, keys::SPACE),
    (58, keys::CAPS_LOCK),
    (59, keys::F1),
    (60, keys::F2),
    (61, keys::F3),
    (62, keys::F4),
    (63, keys::F5),
    (64, keys::F6),
    (65, keys::F7),
    (66, keys::F8),
    (67, keys::F9),
    (68, keys::F10),
    (69, keys::NUM_LOCK),
    (70, keys::SCROLL_LOCK),
    (71, keys::KEYPAD_7),
    (72, keys::KEYPAD_8),
    (73, keys::KEYPAD_9),
    (74, keys::KEYPAD_MINUS),
    (75, keys::KEYPAD_4),
    (76, keys::KEYPAD_5),
    (77, keys::KEYPAD_6),
    (78, keys::KEYPAD_PLUS),
    (79, keys::KEYPAD_1),
    (80, keys::KEYPAD_2),
    (81, keys::KEYPAD_3),
    (82, keys::KEYPAD_0),
    (83, keys::KEYPAD_PERIOD),
    // Zenkaku and Hankaku.
    (85, keys::LANG_5),
    (86, keys::NON_US_BACKSLASH),
    (87, keys::F11),
    (88, keys::F12),
    // Ro, or the Brazilian slash.
    (89, keys::INTERNATIONAL_1),
    // Katakana, and Hiragana.
    (90, keys::LANG_3),
    (91, keys::LANG_4),
    // Henkan, Katakana with Hiragana, Muhenkan, and the PC98's comma.
    (92, keys::INTERNATIONAL_4),
    (93, keys::INTERNATIONAL_2),
    (94, keys::INTERNATIONAL_5),
    (95, keys::INTERNATIONAL_6),
    (96, keys::KEYPAD_ENTER),
    (97, keys::RIGHT_CONTROL),
    (98, keys::KEYPAD_SLASH),
    // SysRq, the same key.
    (99, keys::PRINT_SCREEN),
    (100, keys::RIGHT_ALT),
    (102, keys::HOME),
    (103, keys::UP),
    (104, keys::PAGE_UP),
    (105, keys::LEFT),
    (106, keys::RIGHT),
    (107, keys::END),
    (108, keys::DOWN),
    (109, keys::PAGE_DOWN),
    (110, keys::INSERT),
    (111, keys::DELETE),
    (113, keys::MUTE),
    (114, keys::VOLUME_DOWN),
    (115, keys::VOLUME_UP),
    (116, keys::POWER),
    (117, keys::KEYPAD_EQUAL),
    (118, keys::KEYPAD_PLUS_MINUS),
    (119, keys::PAUSE),
    (121, keys::KEYPAD_COMMA),
    // Hangul, and Hanja.
    (122, keys::LANG_1),
    (123, keys::LANG_2),
    // Yen.
    (124, keys::INTERNATIONAL_3),
    (125, keys::LEFT_GUI),
    (126, keys::RIGHT_GUI),
    (127, keys::APPLICATION),
    // The left side of a Sun keyboard. Two of its keys have another name in
    // the standard: Front is Select, and Open is Execute.
    (128, keys::STOP),
    (129, keys::AGAIN),
    (130, keys::CRSEL_PROPS),
    (131, keys::UNDO),
    (132, keys::SELECT),
    (133, keys::COPY),
    (134, keys::EXECUTE),
    (135, keys::PASTE),
    (136, keys::FIND),
    (137, keys::CUT),
    (138, keys::HELP),
    (139, keys::MENU),
    (179, keys::KEYPAD_LEFT_PARENTHESIS),
    (180, keys::KEYPAD_RIGHT_PARENTHESIS),
    (183, keys::F13),
    (184, keys::F14),
    (185, keys::F15),
    (186, keys::F16),
    (187, keys::F17),
    (188, keys::F18),
    (189, keys::F19),
    (190, keys::F20),
    (191, keys::F21),
    (192, keys::F22),
    (193, keys::F23),
    (194, keys::F24),
    (222, keys::ALTERNATE_ERASE),
    (223, keys::CANCEL),
    // Left, right, middle, side, extra, forward, back and task.
    (0x110, Usage::button(1)),
    (0x111, Usage::button(2)),
    (0x112, Usage::button(3)),
    (0x113, Usage::button(4)),
    (0x114, Usage::button(5)),
    (0x115, Usage::button(6)),
    (0x116, Usage::button(7)),
    (0x117, Usage::button(8)),
];

/// Codes of one type that are ignored on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ignored {
    /// Their type.
    pub kind: u16,
    /// The first.
    pub first: u16,
    /// The last.
    pub last: u16,
    /// Why.
    pub why: &'static str,
}

const fn ignored(kind: u16, first: u16, last: u16, why: &'static str) -> Ignored {
    Ignored {
        kind,
        first,
        last,
        why,
    }
}

const UNASSIGNED: &str = "Linux assigns it to nothing";
const NO_USAGE: &str = "the keyboard page has no usage for it";
const CONSUMER: &str = "a key for media, programs, radios or power, which the standard has on \
                        other pages (Consumer, 0x0C, and Generic Desktop); no layout or client \
                        uses those yet";
const OTHER_AXIS: &str = "an axis of joysticks, pens and touch screens, which have no driver yet";

/// The codes that are ignored on purpose.
pub const IGNORED: &[Ignored] = &[
    ignored(EV_SYN, 1, 1, "Linux has no use for it"),
    ignored(EV_SYN, 2, 2, "it separates the fingers on a touch screen"),
    ignored(EV_KEY, 0, 0, "it is no key"),
    ignored(EV_KEY, 84, 84, UNASSIGNED),
    ignored(EV_KEY, 101, 101, NO_USAGE),
    ignored(EV_KEY, 112, 112, NO_USAGE),
    ignored(EV_KEY, 120, 120, CONSUMER),
    ignored(EV_KEY, 140, 178, CONSUMER),
    ignored(EV_KEY, 181, 182, CONSUMER),
    ignored(EV_KEY, 195, 199, UNASSIGNED),
    ignored(EV_KEY, 200, 221, CONSUMER),
    ignored(EV_KEY, 224, 248, CONSUMER),
    ignored(EV_KEY, 249, 255, UNASSIGNED),
    ignored(EV_KEY, 0x100, 0x109, "a button of no known kind of device"),
    ignored(EV_KEY, 0x10a, 0x10f, UNASSIGNED),
    ignored(EV_KEY, 0x118, 0x11f, UNASSIGNED),
    ignored(EV_KEY, 0x120, 0x13f, "a joystick's or gamepad's button"),
    ignored(
        EV_KEY,
        0x140,
        0x14f,
        "a pen's or touch screen's contact, which has no driver yet",
    ),
    ignored(
        EV_KEY,
        0x150,
        0x151,
        "a wheel's step as a button: it comes as REL_WHEEL too, or it is that button's end",
    ),
    ignored(EV_KEY, 0x152, 0x15f, UNASSIGNED),
    ignored(
        EV_KEY,
        0x160,
        0x2ff,
        "a key of remote controls, telephones, laptops and ships",
    ),
    ignored(EV_REL, 0x02, 0x05, OTHER_AXIS),
    ignored(
        EV_REL,
        0x06,
        0x06,
        "the wheel's sideways steps, on the Consumer page; nothing scrolls sideways yet",
    ),
    ignored(EV_REL, 0x07, 0x07, "a dial"),
    ignored(EV_REL, 0x09, 0x0a, UNASSIGNED),
    ignored(
        EV_REL,
        0x0b,
        0x0c,
        "the wheel's steps again, in finer parts: with both, each would count twice",
    ),
    ignored(EV_REL, 0x0d, 0x0f, UNASSIGNED),
    ignored(EV_ABS, 0x02, 0x3f, OTHER_AXIS),
    ignored(
        EV_MSC,
        0,
        u16::MAX,
        "a scan code or time stamp that comes beside a key's own event",
    ),
    ignored(EV_SW, 0, u16::MAX, "a switch, such as a laptop's lid"),
    ignored(EV_LED, 0, u16::MAX, "a light, which is ours to set"),
    ignored(EV_SND, 0, u16::MAX, "a sound, which is ours to make"),
    ignored(
        EV_REP,
        0,
        u16::MAX,
        "how fast a device repeats: we repeat ourselves",
    ),
    ignored(EV_FF, 0, u16::MAX, "a force, which is ours to set"),
    ignored(
        EV_PWR,
        0,
        u16::MAX,
        "a power switch: ASPIS has a driver for the machine's own",
    ),
    ignored(EV_FF_STATUS, 0, u16::MAX, "a force's state"),
];

/// What a type and code mean here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Meaning {
    /// This usage.
    Usage(Usage),
    /// Nothing, on purpose, for this reason.
    Ignored(&'static str),
    /// Nothing that Linux had a name for.
    Unknown,
}

/// Which key it was may be a secret.
impl fmt::Debug for Meaning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Meaning(..)")
    }
}

/// What this type and code mean. The marks that a [`Reader`] acts on itself,
/// `SYN_REPORT` and `SYN_DROPPED`, are unknown here.
pub fn meaning(kind: u16, code: u16) -> Meaning {
    let usage = match (kind, code) {
        (EV_KEY, _) => KEYS
            .binary_search_by_key(&code, |(of, _)| *of)
            .ok()
            .and_then(|at| KEYS.get(at))
            .map(|(_, usage)| *usage),
        (EV_REL | EV_ABS, 0x00) => Some(axes::X),
        (EV_REL | EV_ABS, 0x01) => Some(axes::Y),
        (EV_REL, 0x08) => Some(axes::WHEEL),
        _ => None,
    };
    if let Some(usage) = usage {
        return Meaning::Usage(usage);
    }
    IGNORED
        .iter()
        .find(|row| row.kind == kind && row.first <= code && code <= row.last)
        .map_or(Meaning::Unknown, |row| Meaning::Ignored(row.why))
}

/// What a [`Reader`] says after an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// The group goes on.
    More,
    /// The group is whole: [`Reader::group`] has it. It may be empty.
    Group,
    /// The group is over, and events are missing: the device said so, or the
    /// group was longer than [`GROUP`]. The driver says `lost`.
    Lost,
}

/// Puts a device's events together into groups.
pub struct Reader {
    /// Whether the device's X and Y are positions. If they are, movements
    /// are ignored, and the other way round, since a usage doesn't say which
    /// it is.
    absolute: bool,
    group: [Event; GROUP],
    /// How many of `group` count.
    len: usize,
    /// How many events came in this group, also ignored ones.
    came: usize,
    /// Whether the group's end came.
    whole: bool,
    /// Whether what comes up to the group's end doesn't count.
    broken: bool,
}

impl Reader {
    /// For a device whose X and Y are positions, or else movements.
    pub const fn new(absolute: bool) -> Reader {
        Reader {
            absolute,
            group: [Event::NONE; GROUP],
            len: 0,
            came: 0,
            whole: false,
            broken: false,
        }
    }

    /// Takes the device's next event, 8 octets as it wrote them. The caller
    /// overwrites them.
    pub fn read(&mut self, octets: &[u8; EVENT_SIZE]) -> Read {
        if self.whole {
            self.wipe();
        }
        let [k0, k1, c0, c1, value @ ..] = *octets;
        let kind = u16::from_le_bytes([k0, k1]);
        let code = u16::from_le_bytes([c0, c1]);
        let value = i32::from_le_bytes(value);
        self.came = self.came.saturating_add(1);
        if self.came > GROUP || (kind, code) == (EV_SYN, SYN_DROPPED) {
            self.broken = true;
            // None of it counts, and its end may be long in coming.
            self.group.zeroize();
            self.len = 0;
        }
        if (kind, code) == (EV_SYN, SYN_REPORT) {
            self.whole = true;
            if self.broken {
                self.wipe();
                return Read::Lost;
            }
            return Read::Group;
        }
        let other_pointer = match kind {
            EV_REL => self.absolute && code <= 0x01,
            EV_ABS => !self.absolute,
            _ => false,
        };
        let no_state = kind == EV_KEY && !matches!(value, UP | DOWN | HELD);
        if !self.broken
            && !other_pointer
            && !no_state
            && let Meaning::Usage(usage) = meaning(kind, code)
            && let Some(place) = self.group.get_mut(self.len)
        {
            *place = Event::new(usage, value);
            self.len += 1;
        }
        Read::More
    }

    /// The group, after [`Read::Group`] and until the next event.
    pub fn group(&self) -> &[Event] {
        if self.whole {
            self.group.get(..self.len).unwrap_or(&[])
        } else {
            &[]
        }
    }

    /// Whether a group has begun whose end didn't come yet.
    pub fn is_open(&self) -> bool {
        self.came > 0 && !self.whole
    }

    /// Forgets and overwrites a group whose end doesn't come, or comes too late
    /// for whoever was to have it. What still comes of it is [`Read::Lost`] at
    /// its end, and never a group of its own.
    pub fn give_up(&mut self) {
        let open = self.is_open();
        self.wipe();
        if open {
            self.came = 1;
            self.broken = true;
        }
    }

    /// Whether no event is left here, not even one of a group that has only
    /// begun.
    pub fn is_empty(&self) -> bool {
        self.len == 0 && self.group.iter().all(|e| *e == Event::NONE)
    }

    /// Forgets and overwrites the group: after it was pushed, and when the
    /// device was reset.
    pub fn wipe(&mut self) {
        self.group.zeroize();
        self.len = 0;
        self.came = 0;
        self.whole = false;
        self.broken = false;
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reader(..)")
    }
}
