// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Tables on the screen: what is aligned and what isn't, what a person can
//! choose, and that no text can pass for a line, a column or an escape.

mod common;

use aspis_words::{
    check::{Asked, Value, check},
    letters::{is_seen, joined},
    limits::SIZED_ROWS,
    parse::parse,
    pipe::{End, Field, Record},
    screen::{Around, Kind, Line, Screen, shown, width},
    shell::SHELL,
    taste::{GAP, WIDEST},
};
use common::{
    Rng,
    node::{moment, now, run, text},
    octets, runs,
};

fn asked(typed: &str) -> Asked {
    let line = check(&parse(typed).unwrap(), &SHELL).unwrap();
    line.into_iter().next().unwrap()
}

/// What the screen says of rows with two fields each.
fn table(typed: &str, rows: &[(&[u8], &[u8])], end: End) -> Vec<Line> {
    let asked = asked(typed);
    let mut screen = Screen::table(&asked, Around::default()).unwrap();
    let mut lines = Vec::new();
    for (name, note) in rows {
        let row = Record::row(&asked.columns, |column| match column.name {
            "name" => Field::Octets(name),
            _ => Field::Octets(note),
        });
        lines.extend(screen.row(&row.unwrap()).unwrap());
    }
    lines.extend(screen.end(end).unwrap());
    lines
}

fn texts(lines: &[Line]) -> Vec<String> {
    lines.iter().map(text).collect()
}

/// The five letters `@:1b` and an escape don't look the same, and neither do any
/// two other texts.
#[test]
fn other_text_is_shown_as_it_is() {
    for (text, on_screen) in [
        (&b"ada@example.org"[..], "ada@example.org"),
        (b"a@", "a@"),
        (b"\x1b[31m", "@:1b[31m"),
        (b"@:1b[31m", "@@:1b[31m"),
        (b"a@@b", "a@@@b"),
        (b"@@@", "@@@@@"),
        (b"@\n", "@@@:0a"),
        (b"\"^$\\", "\"^$\\"),
        (b"\xff\t", "@:ff@:09"),
        ("\u{301}e\u{301}".as_bytes(), "@:cc@:81e\u{301}"),
        ("\u{202e}".as_bytes(), "@:e2@:80@:ae"),
        ("👩\u{200d}👧".as_bytes(), "👩@:e2@:80@:8d👧"),
    ] {
        assert_eq!(shown(text).unwrap(), on_screen);
    }
}

/// What a text said that is shown so.
fn back(shown: &str) -> Vec<u8> {
    let mut text = Vec::new();
    let mut rest = shown;
    while let Some(c) = rest.chars().next() {
        if let Some(digits) = rest.strip_prefix("@:") {
            text.push(u8::from_str_radix(&digits[..2], 16).unwrap());
            rest = &digits[2..];
        } else {
            text.extend(c.encode_utf8(&mut [0; 4]).bytes());
            let twice = rest.starts_with("@@");
            rest = &rest[c.len_utf8() + usize::from(twice)..];
        }
    }
    text
}

#[test]
fn what_is_shown_says_what_it_was() {
    for seed in 0..runs(20_000) {
        let mut octets = octets(&mut Rng(seed), 10);
        octets.insert(octets.len() / 2, 0);
        let shown = shown(&octets).unwrap();
        assert!(shown.chars().all(is_seen));
        assert_eq!(back(&shown), octets, "seed {seed}: {shown:?}");
        let (first, last) = (shown.chars().next(), shown.chars().last());
        assert!(!joined(' ', first.unwrap()) && !joined(last.unwrap(), ' '));
    }
}

/// Where the second column of a line begins, and what stands in it.
fn second(line: &Line) -> (usize, &str) {
    let [first, blanks, second] = &line[..] else {
        panic!("{line:?}")
    };
    assert!(blanks.text.len() >= GAP && blanks.text.chars().all(|c| c == ' '));
    assert_eq!((blanks.kind, &blanks.names), (Kind::Plain, &None));
    (width(&first.text) + blanks.text.len(), &second.text)
}

/// Whatever two servers say, there are two lines with two columns, which begin
/// at one place, and a header and a total that nobody else can write.
#[test]
fn no_text_forges_a_line_or_a_column() {
    for seed in 0..runs(20_000) {
        let rng = &mut Rng(seed);
        let mut some = |blanks: bool| {
            let mut text = octets(rng, 6);
            if blanks {
                for _ in 0..rng.below(3) {
                    let at = rng.below(text.len() + 1);
                    text.splice(at..at, *b"     ");
                }
            }
            text
        };
        let rows = [(some(true), some(true)), (some(true), some(false))];
        for (typed, name_first) in [("pst -col note,name", false), ("pst -col name,note", true)] {
            let given: Vec<(&[u8], &[u8])> = rows.iter().map(|(a, b)| (&a[..], &b[..])).collect();
            let lines = table(typed, &given, End::Complete);
            assert_eq!(lines.len(), 4, "seed {seed}");
            let place = second(&lines[0]).0;
            for (line, (name, _)) in lines[1..3].iter().zip(&rows) {
                let first = &line[0];
                assert!(text(line).chars().all(is_seen));
                if width(&first.text) <= WIDEST {
                    assert_eq!(second(line).0, place, "seed {seed}: {line:?}");
                }
                // Nothing in the first column has a gap that isn't in quotes.
                let gap = first.text.contains("  ") || first.text.is_empty();
                let quotes = first.text.starts_with('"') && first.text.ends_with('"');
                assert!(!gap || quotes, "seed {seed}: {line:?}");
                // A name can be typed back as it is shown.
                let (shown, chosen) = if name_first {
                    (&first.text, first.names.as_ref().unwrap())
                } else {
                    (&line[2].text, line[2].names.as_ref().unwrap())
                };
                for typed in [shown, chosen] {
                    let read = typed_name(typed);
                    assert_eq!(read, *name, "seed {seed}: {typed}");
                }
            }
            assert_eq!(text(&lines[3]), "2 processes");
        }
    }
}

/// What a line makes of a name in it. Any word can stand behind `chn`, but an
/// empty one.
fn typed_name(word: &str) -> Vec<u8> {
    let line = parse(&format!("dll {word}")).unwrap_or_else(|fault| panic!("{word}: {fault}"));
    assert_eq!(line.commands[0].words.len(), 2, "{word}");
    line.commands[0].words[1].text.clone()
}

/// Whoever chooses an entry gets a path that leads there from where the person
/// is, and any name of any octets goes back into `dll`.
#[test]
fn a_chosen_entry_can_be_deleted() {
    let asked = asked("ld -col name");
    for seed in 0..runs(20_000) {
        let rng = &mut Rng(seed);
        let mut name = octets(rng, 8);
        name.retain(|c| *c != b'/');
        if name.is_empty() {
            continue;
        }
        for (directory, before) in [
            (&b""[..], &b""[..]),
            (b"lab", b"lab/"),
            (b"/", b"/"),
            (b"/my lab/", b"/my lab/"),
        ] {
            let around = Around {
                now: None,
                directory,
            };
            let mut screen = Screen::table(&asked, around).unwrap();
            let row = Record::row(&asked.columns, |_| Field::Octets(&name)).unwrap();
            let none = screen.row(&row).unwrap();
            assert!(none.is_empty());
            let lines = screen.end(End::Complete).unwrap();
            let [entry] = &lines[1][..] else { panic!() };
            assert_eq!(entry.kind, Kind::Path);
            let typed = format!("dll {}", entry.names.as_ref().unwrap());
            let line = check(&parse(&typed).unwrap(), &SHELL).unwrap();
            let path = [before, &name].concat();
            assert_eq!(line[0].arguments, [Value::Octets(path)], "seed {seed}");
        }
    }
}

#[test]
fn what_a_person_can_choose() {
    let out = run("ld -a -lt", b"lab", End::Complete);
    // -a and -lt go together.
    let lines = out.unwrap().lines;
    let of = |row: usize, column: usize| {
        let span = &lines[row + 1][2 * column];
        (span.text.as_str(), span.kind, span.names.as_deref())
    };
    assert_eq!(of(0, 0), ("\"-\"", Kind::Path, Some("lab/-")));
    assert_eq!(
        of(1, 0),
        ("ada@example.org", Kind::Path, Some("lab/ada@example.org"))
    );
    assert_eq!(
        of(4, 0),
        ("\"my notes\"", Kind::Path, Some("'lab/my notes'"))
    );
    assert_eq!(of(3, 4), ("runs/7", Kind::Path, Some("lab/runs/7")));
    assert_eq!(of(8, 4), ("\"/$(NODE)\"", Kind::Path, Some("'/$(NODE)'")));
    assert_eq!(of(0, 4), ("-", Kind::Dim, None));
    let (id, kind, names) = of(0, 2);
    assert_eq!((kind, names), (Kind::Object, Some(id)));
    assert_eq!(of(0, 1), ("object", Kind::Plain, None));
    let header = |span: &aspis_words::screen::Span| span.kind == Kind::Heading;
    assert!(lines[0].iter().step_by(2).all(header));
}

#[test]
fn dates_are_as_short_as_they_can_be() {
    let asked = asked("pst -col since");
    let then = moment("2026-12-24T14:02:11Z");
    for (now, text) in [
        (Some(now()), "14:02:11"),
        (Some(moment("2026-12-25T00:00:00Z")), "2026-12-24 14:02:11"),
        (None, "2026-12-24 14:02:11"),
    ] {
        let around = Around {
            now,
            directory: b"",
        };
        let mut screen = Screen::table(&asked, around).unwrap();
        let row = Record::row(&asked.columns, |_| Field::Time(then)).unwrap();
        screen.row(&row).unwrap();
        let lines = screen.end(End::Cut).unwrap();
        assert_eq!(texts(&lines), ["since", text]);
    }
}

/// The widths are known from the first rows. A row that comes later is shown at
/// once, and a wider value in it isn't cut.
#[test]
fn the_first_rows_make_the_widths() {
    let asked = asked("pst -col name,note");
    let mut screen = Screen::table(&asked, Around::default()).unwrap();
    let mut row = |name: &str| {
        let row = Record::row(&asked.columns, |_| Field::Octets(name.as_bytes()));
        texts(&screen.row(&row.unwrap()).unwrap())
    };
    for _ in 1..SIZED_ROWS {
        assert!(row("abc").is_empty());
    }
    let first = row("abcd");
    assert_eq!(first.len(), SIZED_ROWS + 1);
    assert_eq!(first[0], "name   note");
    assert_eq!(first[1], "abc    abc");
    assert_eq!(row("a"), ["a      a"]);
    assert_eq!(row("abcdefghijk"), ["abcdefghijk   abcdefghijk"]);
    assert_eq!(texts(&screen.end(End::Cut).unwrap()), [""; 0]);

    // One very wide value doesn't push the others away.
    let long = [b'x'; 200];
    let lines = texts(&table(
        "pst -col name,note",
        &[(&long, b"b"), (b"a", b"b")],
        End::Cut,
    ));
    assert_eq!(lines[1], format!("{}   b", "x".repeat(200)));
    assert_eq!(lines[2], format!("a{}b", " ".repeat(WIDEST + GAP - 1)));
}

#[test]
fn headers_and_totals() {
    let two: [(&[u8], &[u8]); 2] = [(b"a", b"b"), (b"c", b"d")];
    let typed = "pst -col name,note";
    assert_eq!(
        texts(&table(typed, &two, End::Complete)),
        ["name   note", "a      b", "c      d", "2 processes"]
    );
    // Nobody counts what was cut.
    assert_eq!(texts(&table(typed, &two, End::Cut)).len(), 3);
    assert_eq!(
        texts(&table(typed, &two[..1], End::Complete))
            .last()
            .unwrap(),
        "1 process"
    );
    assert_eq!(texts(&table(typed, &[], End::Complete)), ["0 processes"]);
    let lines = run("ld -nhd", b"", End::Complete).unwrap().lines;
    assert_eq!(lines.len(), 10);
    assert_eq!(text(&lines[9]), "9 entries");
}

/// Columns are counted as a pad counts them (`aspis_pad::cluster`, which isn't
/// in this tree yet).
#[test]
fn widths() {
    for (text, columns) in [
        ("", 0),
        ("abc", 3),
        ("字a", 3),
        ("e\u{301}", 1),
        ("\u{1112}\u{1161}\u{11ab}", 2),
        ("\u{1f1f3}\u{1f1f1}", 2),
        ("👍🏽", 2),
        // A mark that has no letter still takes a place.
        ("\u{301}", 1),
    ] {
        assert_eq!(width(text), columns, "{text:?}");
    }
    // 1 + 40 code points in one character are three parts of 16 or fewer.
    assert_eq!(width(&format!("a{}", "\u{301}".repeat(40))), 3);
}
