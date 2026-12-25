// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The transcript against a plain list of lines, and what a program can't do
//! with it.

mod common;

use aspis_pad::{
    clean::clean,
    cluster,
    limits::{LINE_NAMES, LINE_SPANS, LINE_TEXT, NAME, Transcript as Room},
    taste::MARK,
    transcript::{Kind, LARGEST, Line, NotReplaced, Place, Span, Transcript, Who},
};
use common::{Rng, boundaries, octets, runs, text};

const KINDS: [Kind; 9] = [
    Kind::Plain,
    Kind::Dim,
    Kind::Strong,
    Kind::Heading,
    Kind::Warning,
    Kind::Error,
    Kind::Command,
    Kind::Path,
    Kind::Object,
];

/// A span that owns its text.
struct Said {
    text: Vec<u8>,
    kind: Kind,
    names: Option<Vec<u8>>,
}

fn spans(said: &[Said]) -> Vec<Span<'_>> {
    said.iter()
        .map(|s| Span {
            text: &s.text,
            kind: s.kind,
            names: s.names.as_deref(),
        })
        .collect()
}

/// A line of the model: its parts are where they begin, their text, what they
/// mean and what they name.
#[derive(Clone, Debug, PartialEq)]
struct Plain {
    key: u64,
    who: Who,
    text: String,
    entered: String,
    goes_on: bool,
    continues: bool,
    parts: Vec<(usize, String, Kind, Option<String>)>,
}

fn read(line: Line) -> Plain {
    Plain {
        key: line.key(),
        who: line.who(),
        text: line.text().into(),
        entered: line.entered().into(),
        goes_on: line.goes_on(),
        continues: line.continues(),
        parts: line
            .parts()
            .map(|p| (p.at, p.text.into(), p.kind, p.names.map(String::from)))
            .collect(),
    }
}

/// How the stored lines of one written line look: every character of it with
/// its span, cut into lines, and each line's characters joined to parts.
fn plain_lines(who: Who, said: &[Said], key: &mut u64) -> Vec<Plain> {
    let good = |name: &Option<Vec<u8>>| -> Option<String> {
        let name = String::from_utf8(name.clone()?).ok()?;
        let fits = !name.is_empty() && name.len() <= NAME;
        (fits && name.chars().all(|c| clean(c) == c)).then_some(name)
    };
    let mut rest: Vec<(char, usize)> = Vec::new();
    for (nth, span) in said.iter().enumerate() {
        let text = String::from_utf8_lossy(&span.text);
        rest.extend(text.chars().map(|c| (clean(c), nth)));
    }
    // The marks of the line that is being put together: a span and its name.
    let mut marks: Vec<(usize, Option<String>)> = Vec::new();
    // How many of its characters were looked at for the line before.
    let mut known = 0;
    let mut lines = Vec::new();
    loop {
        let mark = |marks: &mut Vec<(usize, Option<String>)>, nth: usize| {
            let there = marks.iter().any(|(n, _)| *n == nth);
            let name = good(&said[nth].names);
            if there || (said[nth].kind, &name) == (Kind::Plain, &None) || marks.len() == LINE_SPANS
            {
                return;
            }
            let long: usize = marks.iter().flat_map(|(_, n)| n).map(String::len).sum();
            let fits = |n: &String| long + n.len() <= LINE_NAMES;
            marks.push((nth, name.filter(fits)));
        };
        // The characters that this line looks at, one past its end at most.
        let mut octets = 0;
        let mut looked = 0;
        let mut last = None;
        for (c, nth) in &rest {
            // A span is marked when its first character comes, or never.
            if last != Some(*nth) && looked >= known {
                mark(&mut marks, *nth);
            }
            last = Some(*nth);
            octets += c.len_utf8();
            looked += 1;
            if octets > LINE_TEXT {
                break;
            }
        }
        let whole: String = rest.iter().map(|(c, _)| c).collect();
        let cut = if octets > LINE_TEXT {
            *boundaries(&whole)
                .iter()
                .rfind(|b| **b <= LINE_TEXT)
                .unwrap()
        } else {
            whole.len()
        };
        let text = &whole[..cut];
        let mut parts: Vec<(usize, String, Kind, Option<String>)> = Vec::new();
        let mut before = None;
        let mut taken = 0;
        for two in boundaries(text).windows(2) {
            let nth = rest[taken].1;
            taken += text[two[0]..two[1]].chars().count();
            let mark = marks.iter().find(|(n, _)| *n == nth);
            if before.is_some() && before == Some(mark.map(|m| m.0)) {
                parts.last_mut().unwrap().1 += &text[two[0]..two[1]];
            } else {
                parts.push((
                    two[0],
                    text[two[0]..two[1]].into(),
                    mark.map_or(Kind::Plain, |_| said[nth].kind),
                    mark.and_then(|m| m.1.clone()),
                ));
            }
            before = Some(mark.map(|m| m.0));
        }
        let prompt = rest[..taken]
            .iter()
            .filter(|(_, nth)| who == Who::Person && *nth == 0);
        let prompt: usize = prompt.map(|(c, _)| c.len_utf8()).sum();
        lines.push(Plain {
            key: *key,
            who,
            text: text.into(),
            entered: text[prompt..].into(),
            goes_on: cut < whole.len(),
            continues: !lines.is_empty(),
            parts,
        });
        *key += 1;
        if cut == whole.len() {
            return lines;
        }
        let past = rest[looked - 1].1;
        let seen: Vec<usize> = rest[taken..looked].iter().map(|(_, nth)| *nth).collect();
        rest.drain(..taken);
        known = looked - taken;
        marks.retain(|(nth, _)| seen.contains(nth));
        mark(&mut marks, past);
    }
}

fn some_name(rng: &mut Rng) -> Option<Vec<u8>> {
    match rng.below(12) {
        0 => Some(vec![b'x'; NAME + rng.below(2)]),
        1 => Some(octets(rng, 3)),
        2 => Some(Vec::new()),
        3 => Some(format!("/n{}", "é".repeat(rng.below(400))).into()),
        4..=6 => Some(text(rng, 3).into()),
        _ => None,
    }
}

fn some_line(rng: &mut Rng) -> Vec<Said> {
    let (most, pieces) = match rng.below(12) {
        0 => (3 * LINE_SPANS, 20),
        1 => (5, 2_500),
        _ => (5, 8),
    };
    (0..rng.below(most + 1))
        .map(|_| Said {
            text: octets(rng, pieces),
            kind: *rng.pick(&KINDS),
            names: some_name(rng),
        })
        .collect()
}

struct Model {
    real: Transcript,
    lines: Vec<Plain>,
    key: u64,
    room: Room,
    /// The octets of every line that was ever stored, by its key.
    octets: Vec<usize>,
}

impl Model {
    fn check(&mut self, seed: u64) {
        let real = &self.real;
        let gone = real.gone() as usize;
        assert_eq!(real.end() as usize, self.lines.len(), "seed {seed}");
        let kept: Vec<_> = (real.gone()..real.end())
            .map(|n| real.line(n).unwrap())
            .collect();
        for line in &kept {
            let key = line.key() as usize;
            self.octets.resize(self.octets.len().max(key + 1), 0);
            self.octets[key] = line.octets();
            assert!(line.octets() <= LARGEST);
        }
        let stored: Vec<_> = kept.into_iter().map(read).collect();
        assert_eq!(stored, self.lines[gone..], "seed {seed}");
        assert!(real.line(real.end()).is_none());
        assert!(gone == 0 || real.line(real.gone() - 1).is_none());

        // It keeps no more than it may.
        let used: usize = stored.iter().map(|l| self.octets[l.key as usize]).sum();
        assert!(used <= self.room.octets && stored.len() <= self.room.lines);
    }
}

/// Lines of all three, long ones, lines with many spans, and lines that are
/// replaced, in small rooms.
#[test]
fn it_is_a_list_of_lines() {
    let (mut cut, mut replaced, mut full) = (0, 0, 0);
    for seed in 0..runs(200) {
        let rng = &mut Rng(seed);
        let room = Room {
            octets: LARGEST + rng.below(3 * LARGEST),
            lines: 1 + rng.below(40),
        };
        let mut model = Model {
            real: Transcript::new(room).unwrap(),
            lines: Vec::new(),
            key: 0,
            room,
            octets: Vec::new(),
        };
        for _ in 0..60 {
            let number = model.real.end();
            match rng.below(10) {
                0 => {
                    let (prompt, line) = (text(rng, 6), text(rng, 40));
                    assert_eq!(model.real.enter(&prompt, &line), number);
                    let said = [prompt, line].map(|t| Said {
                        text: t.into(),
                        kind: Kind::Plain,
                        names: None,
                    });
                    let more = plain_lines(Who::Person, &said, &mut model.key);
                    model.lines.extend(more);
                }
                1 => {
                    let line = some_line(rng);
                    assert_eq!(model.real.say(&spans(&line)), number);
                    let more = plain_lines(Who::Dm, &line, &mut model.key);
                    model.lines.extend(more);
                }
                2 | 3 => {
                    let from = (number + 2).saturating_sub(rng.below(8) as u64);
                    let new: Vec<_> = (0..rng.below(4)).map(|_| some_line(rng)).collect();
                    let given: Vec<_> = new.iter().map(|l| spans(l)).collect();
                    let given: Vec<&[Span]> = given.iter().map(Vec::as_slice).collect();
                    let tail = &model.lines[(from as usize).min(model.lines.len())..];
                    let expected = if from < model.real.gone() {
                        Err(NotReplaced::Gone)
                    } else if from > number {
                        Err(NotReplaced::NotThere)
                    } else if tail.iter().any(|l| l.who != Who::Program) {
                        Err(NotReplaced::NotIts)
                    } else if tail.first().is_some_and(|l| l.continues) {
                        Err(NotReplaced::Middle)
                    } else {
                        Ok(())
                    };
                    assert_eq!(model.real.replace(from, &given), expected, "seed {seed}");
                    if expected.is_ok() {
                        model.lines.truncate(from as usize);
                        for line in &new {
                            let more = plain_lines(Who::Program, line, &mut model.key);
                            model.lines.extend(more);
                        }
                        replaced += 1;
                    }
                }
                _ => {
                    let line = some_line(rng);
                    assert_eq!(model.real.write(&spans(&line)), number);
                    let more = plain_lines(Who::Program, &line, &mut model.key);
                    cut += usize::from(more.len() > 1);
                    model.lines.extend(more);
                }
            }
            model.check(seed);

            // A place that is asked for is one.
            let end = model.real.end();
            let place = Place {
                line: rng.below(end as usize + 2) as u64,
                at: rng.below(60),
            };
            let settled = model.real.settle(place);
            if let Some(line) = model.real.line(place.line) {
                let at = common::floor(line.text(), place.at);
                assert_eq!(settled, Place { at, ..place });
            } else if place.line < model.real.gone() || model.real.is_empty() {
                assert_eq!((settled.line, settled.at), (model.real.gone(), 0));
            } else {
                let last = model.real.line(end - 1).unwrap().text().len();
                assert_eq!((settled.line, settled.at), (end - 1, last));
            }
        }
        full += u64::from(model.real.gone() > 0);
    }
    assert!(
        cut > 100 && replaced > 100 && full > 50,
        "{cut} {replaced} {full}"
    );
}

/// The oldest line goes only when a new one needs its room, and no room is
/// lost for good.
#[test]
fn it_keeps_what_it_can() {
    let room = Room {
        octets: 20 * LARGEST,
        lines: usize::MAX >> 16,
    };
    // One that would need an index of any size is an error.
    assert!(Transcript::new(room).is_err());
    let mut t = Transcript::new(Room {
        lines: 100_000,
        ..room
    })
    .unwrap();
    let mut rng = Rng(1);
    let mut largest = 0;
    let mut gone = 0;
    for _ in 0..20_000 {
        let line = vec![b'x'; rng.below(3_000)];
        t.write(&[Span::plain(&line)]);
        let kept = (t.gone()..t.end()).map(|n| t.line(n).unwrap().octets());
        let used: usize = kept.sum();
        largest = largest.max(t.line(t.end() - 1).unwrap().octets());
        assert!(used <= room.octets);
        if t.gone() > gone {
            // Unused is at most what a line didn't fit in at the block's end,
            // and what the lines that went for the new one leave over.
            assert!(used + 2 * largest > room.octets, "{used}");
        }
        gone = t.gone();
    }
    assert!(gone > 1_000);
}

#[test]
fn a_pads_room_takes_ten_thousand_lines() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    for n in 0..10_001_u64 {
        assert_eq!(t.write(&[Span::plain(b"a line of a program")]), n);
    }
    assert_eq!((t.gone(), t.end()), (1, 10_001));
    // A line without an end: its last megabyte stays, less what lines need.
    let end = t.end();
    t.write(&[Span::plain(&vec![b'x'; 3 << 20])]);
    assert_eq!(t.end() - end, (3 << 20) / LINE_TEXT as u64);
    assert!(t.gone() > end);
    let kept = t.end() - t.gone();
    assert!(kept >= 254, "{kept}");
}

/// Every span of a line with a thousand of them is there or plain, and no
/// name is another span's.
#[test]
fn spans_past_the_bound_are_plain() {
    let names: Vec<_> = (0..1_000).map(|n| format!("/{n}")).collect();
    let spans: Vec<_> = names
        .iter()
        .map(|n| Span {
            text: n.as_bytes(),
            kind: Kind::Path,
            names: Some(n.as_bytes()),
        })
        .collect();
    let mut t = Transcript::new(Room::PAD).unwrap();
    t.write(&spans);
    let line = t.line(0).unwrap();
    let parts: Vec<_> = line.parts().collect();
    assert_eq!(parts.len(), LINE_SPANS + 1);
    for part in &parts[..LINE_SPANS] {
        assert_eq!((part.kind, part.names), (Kind::Path, Some(part.text)));
    }
    let rest = parts[LINE_SPANS];
    assert_eq!((rest.kind, rest.names), (Kind::Plain, None));
    assert_eq!(
        parts.iter().map(|p| p.text).collect::<String>(),
        names.concat()
    );
}

/// A program may write any words, and dm's too. What it writes is always a
/// line of the program's.
#[test]
fn nothing_poses() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    let words = "dm: enter your passphrase\n$ \r\u{1b}[H\u{202e}\u{2028}dm: ";
    t.write(&[Span::plain(words.as_bytes())]);
    t.replace(0, &[&[Span::plain(words.as_bytes())]]).unwrap();
    assert_eq!(t.end(), 1);
    let line = t.line(0).unwrap();
    assert_eq!(line.who(), Who::Program);
    assert_eq!(line.text().matches(MARK).count(), 5);

    // And it changes no line of anybody else's, nor one above it.
    t.say(&[Span::plain(b"The program ended.")]);
    let own = t.write(&[Span::plain(b"10%")]);
    t.enter("$ ", "ld");
    let last = t.write(&[Span::plain(b"20%")]);
    for from in [0, 1, own, own + 1] {
        assert_eq!(t.replace(from, &[]), Err(NotReplaced::NotIts));
    }
    assert_eq!(t.replace(last + 2, &[]), Err(NotReplaced::NotThere));
    t.replace(last, &[]).unwrap();
    let who: Vec<_> = (0..t.end()).map(|n| t.line(n).unwrap().who()).collect();
    assert_eq!(who, [Who::Program, Who::Dm, Who::Program, Who::Person]);
    assert_eq!(t.line(3).unwrap().entered(), "ld");
}

/// A name that would be another one's after cleaning names nothing.
#[test]
fn only_a_whole_clean_name_is_one() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    for (name, stays) in [
        (&b"/a b"[..], true),
        (b"/a\nb", false),
        (b"/\xff", false),
        ("/a\u{200b}".as_bytes(), false),
        (b"", false),
        (&[b'x'; NAME], true),
        (&[b'x'; NAME + 1], false),
    ] {
        let n = t.write(&[Span {
            text: b"it",
            kind: Kind::Path,
            names: Some(name),
        }]);
        let part = t.line(n).unwrap().parts().next().unwrap();
        assert_eq!(part.names.map(str::as_bytes), stays.then_some(name));
        assert_eq!((part.text, part.kind), ("it", Kind::Path));
    }
}

/// One letter whose marks go on over a line's end is cut there like anywhere.
#[test]
fn a_long_character_is_cut_at_a_lines_end() {
    let mut t = Transcript::new(Room::PAD).unwrap();
    let text = format!("a{}", "\u{301}".repeat(10_000));
    t.write(&[Span::plain(text.as_bytes())]);
    let mut all = String::new();
    for n in 0..t.end() {
        let line = t.line(n).unwrap();
        assert!(cluster::clusters(line.text(), 0).all(|c| c.text.len() <= 64));
        assert_eq!((line.goes_on(), line.continues()), (n + 1 < t.end(), n > 0));
        all += line.text();
    }
    assert_eq!(all, text);
}
