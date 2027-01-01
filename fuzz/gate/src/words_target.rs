// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of what a person types, `words-line` (C46; ADR 0068, rules 1, 4
//! and 5): any line with a cursor in it, and whatever others say in the rows
//! that a command shows, over `aspis-words`.
//!
//! **An input** begins with three octets. The first one's bits say:
//!
//! | Bit | What |
//! |---|---|
//! | 0 | The line is one of the table without pipes, and not the shell's |
//! | 1 | The rows are cut short |
//! | 2 to 4 | Which of [`CHAINS`] the rows go through, if the line has no filters |
//! | 5 to 7 | In which turns the filters are given lines and room |
//!
//! The other two, the higher first, are the cursor's place. Then comes the line,
//! up to a zero, and up to [`FIELDS`] fields, each up to a zero. Two of them are
//! a row: a name and a note. An octet of the line that isn't UTF-8 is U+FFFD, as
//! a pad would have it.
//!
//! **What is checked:**
//!
//! - **The parser says what a slow one says** that was written from the rules'
//!   text (`crates/words/tests/common/slow.rs`), at the same place.
//! - **A line gives a tree or a fault,** never both and never a panic. What a
//!   message tells a person to write does help. The message has nothing in it
//!   that can't be seen.
//! - **Completion** changes only the word at the cursor, and a name that is put
//!   there reads back as that name.
//! - **Any octets go through every written form and back:** a pipe's field, and a
//!   typed word in either quotes.
//! - **No field forges anything:** a row is one line with two fields in a pipe,
//!   and one line with two columns on the screen, whose places are the
//!   header's. Only a tab in a pipe is a character that nobody sees.
//! - **The filters do what plain ones do** (`common/filters.rs`), whole rows at a
//!   time, and end in the same way.
//! - **Work is linear** in what comes in, but for the sorting. It is counted, by
//!   the crate's feature `steps`. The heap has a bound, the target's own.
//!
//! The slow models take the crate's own list of what can be seen, so that list
//! isn't judged here: `crates/words/tests/letters.rs` does that.

use aspis_names::name::is_entry_name;
use aspis_words::{
    check::{Asked, Value, check},
    complete::{Wanted, put, under},
    ending::{Severity, Why, Work, fault},
    fault::{Fault, What},
    filter::{Chain, columns},
    letters::is_seen,
    limits::{LINE, ROW, WORDS},
    parse::parse,
    pipe::{End, Record, Unfit},
    screen::{Around, Kind, Line, Screen, Span, as_in_a_pipe, width},
    shell::SHELL,
    steps::of,
    table::{Place, Table},
    taste::{GAP, WIDEST},
    when::Moment,
    written::{decoded, in_double, quoted, word, written},
};

#[path = "../../../crates/words/tests/common/mod.rs"]
mod common;

use common::{
    Rng,
    dm::DM,
    filters::{Plain, Row, record, run, typed},
    hold::{check_choice, check_help, check_place, hold},
    slow::{fast, slow},
};

/// The longest input: a line past its bound, and some fields.
pub const WORDS_MAX: usize = 6 << 10;

/// The most heap at once, in MiB.
pub const HEAP_MIB: u32 = 2;

/// The slow reader copies its rest at each step, so it gets no longer lines.
const SLOW: usize = 1 << 10;

/// More fields than these aren't looked at.
pub const FIELDS: usize = 64;

/// The filters for a line that has none. `@` stands for the first field.
pub const CHAINS: [&str; 8] = [
    "fpat -i -l @",
    "srf",
    "flen",
    "fpat -x @ | srf -r -f",
    "srf -num | fpat -rm 2 @",
    "fpat -c @",
    "fpat -a @ a | flen -w",
    "srf -f | srf -num -r | flen -l -c",
];

/// What an input reaches.
pub const WORDS_KINDS: &[&str] = &[
    "nothing",
    "too-long",
    "not-read",
    "not-taken",
    "mended",
    "one-command",
    "pipe",
    "help",
    "a-change",
    "other-table",
    "known-choice",
    "name-put-in",
    "several-names",
    "no-place",
    "not-utf8",
    "needs-quotes",
    "as-it-is",
    "row-too-long",
    "wide",
    "gap-in-quotes",
    "text-in-quotes",
    "own-filters",
    "found",
    "found-none",
    "enough-found",
    "cut",
    "counted",
];

/// `words-line`'s entry.
pub fn words_line(data: &[u8]) {
    words_kinds(data);
}

/// What an input reaches.
pub fn words_kinds(data: &[u8]) -> Vec<&'static str> {
    let mut reached = Vec::new();
    let (first, rest) = data.split_at(data.len().min(3));
    let octet = |n: usize| first.get(n).copied().unwrap_or(0);
    let mut parts = rest.split(|c| *c == 0);
    let line = String::from_utf8_lossy(parts.next().unwrap_or(&[]));
    let mut fields: Row = parts.take(FIELDS).map(<[u8]>::to_vec).collect();

    let table: &'static Table = if octet(0) & 1 == 1 {
        reached.push("other-table");
        &DM
    } else {
        &SHELL
    };
    read_twice(&line, &mut reached);
    let asked = checked(&line, table, &mut reached);
    let place = usize::from(u16::from_be_bytes([octet(1), octet(2)]));
    complete(&line, place, table, &fields, &mut reached);

    for field in &fields {
        forms(field, &mut reached);
    }
    if fields.len() % 2 == 1 {
        fields.push(Vec::new());
    }
    let rows: Vec<Row> = fields.chunks(2).map(<[Vec<u8>]>::to_vec).collect();
    let end = if octet(0) & 2 == 2 {
        End::Cut
    } else {
        End::Complete
    };
    let rows = shown(rows, end, &mut reached);

    // The line's own filters, or some.
    let own = asked.filter(|asked| {
        let mut filters = asked.iter().skip(1);
        asked.len() > 1 && filters.all(|one| one.command.place == Place::Behind)
    });
    let asked = own.inspect(|_| reached.push("own-filters")).or_else(|| {
        let text = rows.first().map_or(&b""[..], |row| &row[0]);
        let text: Vec<u8> = text.iter().copied().take(100).collect();
        let text = if text.is_empty() { b"a".into() } else { text };
        let chain = CHAINS[usize::from(octet(0) >> 2 & 7)].replace('@', &typed(&text));
        let line = parse(&format!("pst -col name,note | {chain}")).expect("a line");
        Some(check(&line, &SHELL).expect("a line that is right"))
    });
    let asked = asked.expect("some filters");
    filtered(&asked, rows, end, u64::from(octet(0) >> 5), &mut reached);

    reached.sort_unstable();
    reached.dedup();
    reached
}

/// The parser and the slow one.
fn read_twice(line: &str, reached: &mut Vec<&'static str>) {
    // Each character once, and a few times more at each word.
    let steps = of(|| parse(line));
    let most = 2 * line.chars().count() + 200;
    assert!(steps <= most, "{steps} steps for {most}");

    let read = fast(line);
    let long = line.chars().count() > LINE;
    let says_long = matches!(read, Err((What::LongLine, _)));
    assert_eq!(long, says_long);
    if long {
        reached.push("too-long");
    }
    if line.len() > SLOW {
        return;
    }
    let slow = slow(line);
    match &read {
        // A bound that the slow one doesn't have.
        Err((What::ManyWords | What::ManyCommands, at)) => match slow {
            Err((_, later)) => assert!(later.start >= at.start, "{line:?}"),
            Ok(commands) => {
                let words: usize = commands.iter().map(Vec::len).sum();
                assert!(words > WORDS || commands.len() > 8, "{line:?}");
            }
        },
        read => assert_eq!(*read, slow, "{line:?}"),
    }
}

/// What the check makes of the line, and what a person is told.
fn checked(
    line: &str,
    table: &'static Table,
    reached: &mut Vec<&'static str>,
) -> Option<Vec<Asked>> {
    let steps = of(|| parse(line).map(|line| check(&line, table)));
    // The words are gone through a fixed number of times, each option looks at
    // the command's others, and a list of columns at the table's.
    let most = 40 * line.chars().count() + 20_000;
    assert!(steps <= most, "{steps} steps for {most}");
    match hold(line, table) {
        Ok(asked) => {
            reached.push(match &asked[..] {
                [] => "nothing",
                [one] if one.wants != aspis_words::check::Wants::Run => "help",
                [one] if one.command.changes => "a-change",
                [_] => "one-command",
                _ => "pipe",
            });
            Some(asked)
        }
        Err(no) => {
            let read = parse(line).is_ok();
            reached.push(if read { "not-taken" } else { "not-read" });
            // Longer ones could go past the bound when they are mended.
            if line.len() < LINE / 5 && check_help(line, &no, table) {
                reached.push("mended");
            }
            told(&no);
            None
        }
    }
}

/// A fault is what is wrong, and that nothing happened. What is wrong may need several
/// lines. Then each but the first stands further in, so that none of them passes for
/// another message, and nothing of it is lost.
fn told(no: &Fault) {
    let lines = fault("shell", no).expect("memory");
    assert!(lines.iter().all(seen));
    let text = |line: &Line| line.iter().map(|span| &span.text[..]).collect::<String>();
    let mut lines: Vec<String> = lines.iter().map(text).collect();
    assert_eq!(lines.pop().as_deref(), Some("  nothing happened"));
    assert!(lines[0].starts_with("? (shell) - "), "{lines:?}");
    assert!(
        lines[1..].iter().all(|line| line.starts_with("  ")),
        "{lines:?}"
    );
    let letters = |text: &str| text.replace(' ', "");
    assert_eq!(
        letters(&lines.concat()),
        letters(&format!("? (shell) - {no}"))
    );
}

fn seen(line: &Line) -> bool {
    let mut texts = line.iter().map(|span| &span.text);
    texts.all(|text| text.chars().all(is_seen))
}

/// Tab, with the table's own names or with the fields as a directory's.
fn complete(
    line: &str,
    place: usize,
    table: &'static Table,
    fields: &[Vec<u8>],
    reached: &mut Vec<&'static str>,
) {
    let ends = line.char_indices().map(|(at, _)| at).chain([line.len()]);
    let ends: Vec<usize> = ends.collect();
    let cursor = ends[place % ends.len()];
    let steps = of(|| under(line, cursor, table));
    let most = 40 * line.chars().count() + 20_000;
    assert!(steps <= most, "{steps} steps for {most}");

    let Some(under) = under(line, cursor, table).expect("memory") else {
        reached.push("no-place");
        return;
    };
    check_place(line, cursor, &under);
    // Whatever a server says that is no name isn't one to choose.
    let is_name = |name: &&Vec<u8>| is_entry_name(name);
    let names: Vec<&[u8]> = match (under.known(), under.wanted) {
        (Some(known), _) => known.iter().map(|name| name.as_bytes()).collect(),
        (_, Wanted::Server) => vec![b"kernel", b"network-time", b"storage"],
        _ => fields.iter().filter(is_name).map(Vec::as_slice).collect(),
    };
    let mut done = 0;
    for name in &names {
        if line.len() + 4 * name.len() + 10 < LINE {
            done += usize::from(check_choice(line, &under, name));
        }
    }
    if done > 0 {
        let known = under.known().is_some();
        reached.push(if known { "known-choice" } else { "name-put-in" });
    }
    let choices: Vec<_> = names
        .iter()
        .map(|name| aspis_words::complete::Choice {
            name,
            is_directory: name.len() % 2 == 0,
        })
        .collect();
    let all = put(line, &under, &choices).expect("memory");
    assert!(all.shown.iter().flat_map(|name| name.chars()).all(is_seen));
    if all.shown.len() > 1 {
        reached.push("several-names");
    }
    if let Some(change) = &all.change {
        assert_eq!(change.at, under.at);
        assert!(change.text.is_char_boundary(change.cursor));
        assert!(change.text.chars().all(is_seen));
    }
}

/// A field in each form that it can be written in.
fn forms(field: &[u8], reached: &mut Vec<&'static str>) {
    let steps = of(|| {
        let inside = written(field).expect("memory");
        assert!(inside.chars().all(is_seen));
        assert_eq!(decoded(&inside).expect("a field"), field);
    });
    assert!(steps <= 6 * field.len() + 10, "{steps}");
    if std::str::from_utf8(field).is_err() {
        reached.push("not-utf8");
    }
    if field.is_empty() {
        return;
    }
    let short = word(field).expect("memory");
    reached.push(if short.starts_with(['\'', '"']) {
        "needs-quotes"
    } else {
        "as-it-is"
    });
    for word in [
        short,
        quoted(field).expect("memory"),
        in_double(field).expect("memory"),
    ] {
        reads_back(&word, field);
    }
}

/// Whoever types this word says these octets, and nothing else.
fn reads_back(typed: &str, octets: &[u8]) {
    let line = format!("dll {typed}");
    if line.chars().count() > LINE {
        return;
    }
    let read = parse(&line).unwrap_or_else(|no| panic!("{line:?}: {no}"));
    assert_eq!(read.commands.len(), 1, "{line:?}");
    assert_eq!(read.commands[0].words.len(), 2, "{line:?}");
    assert_eq!(read.commands[0].words[1].text, octets, "{line:?}");
    if let Ok(asked) = check(&read, &SHELL) {
        assert_eq!(asked[0].arguments, [Value::Octets(octets.to_vec())]);
    }
}

/// The rows in a pipe and as a table. Gives back those that a pipe takes.
fn shown(rows: Vec<Row>, end: End, reached: &mut Vec<&'static str>) -> Vec<Row> {
    let line = parse("pst -col name,note").expect("a line");
    let asked = check(&line, &SHELL).expect("a line that is right");
    let around = Around {
        now: Moment::read(b"2026-12-24T14:05:00Z"),
        directory: b"",
    };
    let mut screen = Screen::table(&asked[0], around).expect("memory");
    let mut lines = Vec::new();
    let mut kept = Vec::new();
    for row in rows {
        let length: usize = row.iter().map(|f| written(f).expect("memory").len()).sum();
        let columns = &asked[0].columns;
        let of = |column: &aspis_words::table::Column| {
            aspis_words::pipe::Field::Octets(&row[usize::from(column.name == "note")])
        };
        let made = match Record::row(columns, of) {
            Ok(made) => made,
            Err(no) => {
                assert!(no == Unfit::Long && length + 1 > ROW, "{no:?} {length}");
                reached.push("row-too-long");
                continue;
            }
        };
        assert!(length < ROW);
        let text = made.as_str();
        assert!(text.chars().all(|c| c == '\t' || is_seen(c)));
        assert_eq!(text.matches('\t').count(), 1);
        for (is, was) in made.fields().zip(&row) {
            assert_eq!(decoded(is).expect("a field"), *was);
        }
        let as_it_is = as_in_a_pipe(&made).expect("memory");
        assert_eq!((as_it_is.len(), as_it_is[0].text.as_str()), (1, text));
        lines.extend(screen.row(&made).expect("memory"));
        kept.push(row);
    }
    lines.extend(screen.end(end).expect("memory"));

    let total = usize::from(end == End::Complete);
    let header = usize::from(!kept.is_empty());
    assert_eq!(lines.len(), header + kept.len() + total);
    assert!(lines.iter().all(seen));
    if total == 1 {
        let count = lines.pop().expect("the total");
        let noun = if kept.len() == 1 {
            "process"
        } else {
            "processes"
        };
        assert_eq!(count[0].text, format!("{} {noun}", kept.len()));
    }
    let begins = |line: &Line| {
        let [first, blanks, _] = &line[..] else {
            panic!("{line:?}");
        };
        assert!(blanks.text.len() >= GAP && blanks.text.trim().is_empty());
        width(&first.text) + blanks.text.len()
    };
    let place = lines.first().map(begins);
    for (line, row) in lines.iter().skip(header).zip(&kept) {
        let (name, note) = (&line[0], &line[2]);
        let at = begins(line);
        if width(&name.text) > WIDEST {
            reached.push("wide");
        } else {
            assert_eq!(Some(at), place, "{line:?}");
        }
        let in_quotes = name.text.starts_with('"') && name.text.ends_with('"');
        if name.text.contains("  ") {
            assert!(in_quotes, "{line:?}");
            reached.push("gap-in-quotes");
        }
        // What is shown of a name can be typed, and so can what is chosen.
        if row[0].is_empty() {
            assert_eq!(name.text, "\"\"");
        } else {
            reads_back(&name.text, &row[0]);
            reads_back(name.names.as_ref().expect("a name"), &row[0]);
        }
        let lacks = note.kind == Kind::Dim;
        assert_eq!(lacks, row[1] == b"-", "{line:?}");
        if !lacks {
            passes_for_nothing(note, &row[1], false);
        }
    }

    // Each note as the only thing in its line, where the pad's messages begin.
    let line = parse("pst -col note").expect("a line");
    let asked = check(&line, &SHELL).expect("a line that is right");
    for row in &kept {
        let mut alone = Screen::table(&asked[0], around).expect("memory");
        let note = |_: &aspis_words::table::Column| aspis_words::pipe::Field::Octets(&row[1]);
        let made = Record::row(&asked[0].columns, note).expect("a shorter row");
        let mut lines = alone.row(&made).expect("memory");
        lines.extend(alone.end(End::Cut).expect("memory"));
        // The header, and the row.
        assert_eq!((lines.len(), lines[1].len()), (2, 1));
        if row[1] != b"-" && passes_for_nothing(&lines[1][0], &row[1], true) {
            reached.push("text-in-quotes");
        }
    }

    // The same names in a message.
    let names: Vec<&[u8]> = kept.iter().map(|row| &row[0][..]).collect();
    let work = Work::new(asked[0].command, &names);
    let said = work.ends(Why::Said(Severity::Error, "It is so."));
    assert!(said.lines.expect("memory").iter().all(seen));
    kept
}

/// Somebody's text can't be taken for columns or, at the beginning of a line,
/// for a message, a total or a line that was typed. Says whether it stands in
/// quotes.
fn passes_for_nothing(cell: &Span, text: &[u8], begins_line: bool) -> bool {
    let shown = cell.text.as_str();
    if shown.starts_with('"') {
        reads_back(shown, text);
        return true;
    }
    assert!(!shown.is_empty() && !shown.contains("  "), "{shown:?}");
    assert!(
        !shown.starts_with(' ') && !shown.ends_with(' '),
        "{shown:?}"
    );
    let ours = |c: char| matches!(c, '?' | '$') || c.is_ascii_digit();
    assert!(!begins_line || !shown.starts_with(ours), "{shown:?}");
    false
}

/// The rows through the filters, which plain ones judge.
fn filtered(
    asked: &[Asked],
    rows: Vec<Row>,
    end: End,
    turns: u64,
    reached: &mut Vec<&'static str>,
) {
    let filters = &asked[1..];
    let input: Vec<Record> = rows.iter().map(record).collect();
    let octets: usize = input.iter().map(|record| record.as_str().len() + 2).sum();
    let count = rows.len();
    let mut plain = Plain {
        rows,
        end,
        stops: Vec::new(),
    };
    let mut texts = 0;
    let mut sorts = 0;
    for filter in filters {
        let text = |value: &Value| match value {
            Value::Octets(text) => text.clone(),
            value => panic!("{value:?}"),
        };
        let sought: Vec<Vec<u8>> = filter.arguments.iter().map(text).collect();
        texts += sought.iter().map(|text| 1 + text.len()).sum::<usize>();
        sorts += usize::from(filter.command.name == "srf");
        plain.filter(filter, &sought);
        if filter.command.name == "fpat" && !filter.has("c") {
            let found = plain.rows.len();
            reached.push(if found == 0 { "found-none" } else { "found" });
            if filter.number("rm") == Some(found as i64) {
                reached.push("enough-found");
            }
        }
        if plain.end == End::Cut {
            reached.push("cut");
        } else if filter.command.name == "flen" || filter.has("c") {
            reached.push("counted");
        }
    }

    let mut chain = Chain::new(asked).expect("memory").expect("filters");
    let mut out = None;
    let steps = of(|| out = Some(run(&mut chain, &input, end, &mut Rng(turns))));
    let (lines, end) = out.expect("lines");
    let fields = |line: &Record| -> Row {
        let fields = line.fields();
        fields.map(|f| decoded(f).expect("a field")).collect()
    };
    let made: Vec<Row> = lines.iter().map(fields).collect();
    assert_eq!((&made, end), (&plain.rows, plain.end));
    // Whoever has enough ends those before it, and they don't say how.
    if !filters.iter().any(|filter| filter.has("rm")) {
        let stops = chain.stops().map(|(_, stop)| stop.expect("an end"));
        assert_eq!(stops.collect::<Vec<_>>(), plain.stops);
    }

    // Each octet a few times for each text that is looked for and each filter,
    // and for the sorting twice more for each comparison. The numbers that
    // `fpat -l` puts before a line are a few octets more.
    let whole = octets + 24 * count * filters.len() + 100;
    let looks = filters.iter().map(|filter| filter.arguments.len() + 1);
    let looks: usize = looks.sum();
    let sorted = 8 * sorts * whole * (count.max(2).ilog2() as usize + 1);
    let most = 8 * whole * looks + 8 * texts + sorted;
    assert!(steps <= most, "{steps} steps for {most}");

    let columns = columns(asked).expect("memory");
    let mut screen = Screen::lines(columns, Around::default());
    let mut shown = Vec::new();
    for line in &lines {
        shown.extend(screen.row(line).expect("memory"));
    }
    shown.extend(screen.end(end).expect("memory"));
    assert_eq!(shown.len(), lines.len());
    assert!(shown.iter().all(seen));
}

/// The example lines, which are a part of what describes the language.
const EXAMPLES: &str = include_str!("../../../crates/words/tests/lines.txt");

/// An input.
fn input(first: u8, cursor: usize, line: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut to = vec![first];
    to.extend((cursor as u16).to_be_bytes());
    to.extend(line.bytes());
    for field in fields {
        to.push(0);
        to.extend(*field);
    }
    to
}

/// What others write who mean no good, beside what they mostly write.
const TEXTS: [&[u8]; 16] = [
    b"storage",
    b"-",
    b"my notes",
    b"ok   13:00:00   running",
    b"old\nname\tobject",
    b"\x1b[31mrunning\r\n",
    b"@:1b, @a and a@@b",
    "\u{202e}gpj.exe".as_bytes(),
    "\u{301}e\u{301}".as_bytes(),
    "👩\u{200d}👧 字".as_bytes(),
    b"\xff\xc0\x80\xed\xa0\x80",
    b"'\"^$|#;",
    b"ada@example.org",
    b"-007",
    b"? (dll) - It is gone.",
    b"  nothing happened",
];

/// The seeds: every example line, and lines for each kind.
pub fn words_seeds() -> Vec<(String, Vec<u8>)> {
    let mut all = vec![("nothing-at-all".to_string(), Vec::new())];
    for entry in EXAMPLES.lines() {
        let (table, line) = match entry.split_once("$ ") {
            Some(("shell", line)) => (0, line),
            Some(("dm", line)) => (1, line),
            _ => continue,
        };
        // Those with `\u{..}` aren't lines as they stand.
        if !line.contains("\\u{") {
            let name = format!("line-{:03}", all.len());
            let end = line.chars().count();
            all.push((name, input(table, end, line, &TEXTS[..4])));
        }
    }

    let mut add = |name: &str, first: u8, line: &str, fields: &[&[u8]]| {
        let end = line.chars().count();
        all.push((name.to_string(), input(first, end, line, fields)));
    };
    for (n, chain) in CHAINS.iter().enumerate() {
        let first = (n as u8) << 2 | 0x20;
        let name = chain.replace([' ', '|', '@'], "-");
        add(&format!("chain{n}-{name}"), first, "ld ", &TEXTS);
        add(&format!("cut-chain{n}-{name}"), first | 2, "", &TEXTS);
    }
    add("too-long", 0, &"a".repeat(LINE + 1), &[]);
    add("long", 0, &format!("ld {}", "a".repeat(LINE - 3)), &[]);
    add("many-words", 0, &"ld ".repeat(WORDS + 1), &[]);
    add("many-commands", 0, &"ld | ".repeat(9), &[]);
    for (name, unseen) in [
        ("tab-in-quotes", "ld 'a\tb'"),
        ("joiner-in-quotes", "ld 'a \"b\"\u{200d}@c' d"),
        ("joiner-behind-an-at", "ld a@\u{200d}b"),
        ("escape", "ld \u{1b}[2J"),
        ("turned-round", "ld \u{202e}x"),
        ("line-end", "ld a\nshut"),
        ("mark-first", "ld \u{301}a"),
    ] {
        add(name, 0, unseen, &TEXTS[4..8]);
    }
    add("enough", 0, "pst | fpat -rm 1 a", &TEXTS);
    add("enough-of-a-part", 2, "pst | fpat -rm 1 a", &TEXTS);
    add(
        "own-filters",
        0x40,
        "pst | fpat -x running | srf -f",
        &TEXTS,
    );
    add("same-line", 0, "pst | srf | srf -r -num", &[&b"1"[..]; 40]);
    add(
        "nearly-there",
        0,
        "pst | fpat aaaaaaab",
        &[&[b'a'; 500][..]; 4],
    );
    add("several", 0, "dll a", &[b"ab c", b"ab d", b"b", b"ab"]);
    add("put-in", 0, "dll 'my", &[b"my notes", b"x\ny"]);
    add("put-in-octets", 0, "dll \"", &[b"\xff\n'\"@^", b""]);
    let columns = b"storage   running   13:00:00";
    add("gap", 0, "", &[columns, b"", b"b", columns]);
    add("message", 0, "", &[b"storage", b"? (dll) - It is gone."]);
    let wide = "wide ".repeat(12);
    add("wide", 0, "", &[wide.as_bytes(), b"b", b"a", b"-"]);
    add("row-too-long", 0, "", &[&[b'\n'; ROW / 4 + 1][..], b"b"]);
    let marks = "a".to_string() + &"\u{301}".repeat(100);
    add("many-marks", 0, "", &[marks.as_bytes(), b"", b"", b"b"]);
    all
}
