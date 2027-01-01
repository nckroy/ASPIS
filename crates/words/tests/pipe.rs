// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What goes through a pipe: the forms of all values, that nothing forges a line
//! or a column, that every table's longest row fits, and the buffer between two
//! commands.

mod common;

use std::collections::VecDeque;

use aspis_names::name::{MAX_NAME, MAX_PATH, MAX_TARGET};
use aspis_object_id::ObjectId;
use aspis_words::{
    check::{Value, check},
    letters::is_seen,
    limits::{LINE, ROW, SERVER, WAITING},
    parse::parse,
    pipe::{End, Field, Pipe, Put, Record, Taken, Unfit},
    shell::SHELL,
    table::{Column, Holds, Rows},
    when::{Moment, read},
    written::{decoded, word},
};
use common::{Rng, octets, runs};

/// A command's table, in the form without an option.
fn rows(command: &str) -> &'static Rows {
    let mut commands = SHELL.commands.iter();
    let command = commands.find(|c| c.name == command).unwrap();
    command.prints.last().unwrap()
}

fn columns(command: &str, names: &[&str]) -> Vec<&'static Column> {
    let all = rows(command).columns;
    let column = |name: &&str| all.iter().find(|c| c.name == *name).unwrap();
    names.iter().map(column).collect()
}

fn moment(text: &str) -> Moment {
    Moment::read(text.as_bytes()).unwrap()
}

#[test]
fn every_value_has_one_form() {
    let id = ObjectId::from_octets([7; 32]);
    let all: Vec<&'static Column> = rows("ld").columns.iter().collect();
    let row = Record::row(&all, |column| match column.name {
        "name" => Field::Octets(b"a \"b\"\t@\n"),
        "kind" => Field::Word("symbolic_link"),
        "object" => Field::Id(id),
        "position" => Field::Number(18_446_744_073_709_551_615),
        _ => Field::Lacks,
    });
    let row = row.unwrap();
    let field = "a @\"b@\"@:09@@@:0a";
    let line = format!("{field}\tsymbolic_link\t{id}\t18446744073709551615\t-");
    assert_eq!(row.as_str(), line);
    assert_eq!(row.fields().count(), 5);

    let since = columns("pst", &["since", "state", "note"]);
    let row = Record::row(&since, |column| match column.name {
        "since" => Field::Time(moment("2026-12-24T14:02:11Z")),
        // A state that is newer than this program.
        "state" => Field::Number(9),
        _ => Field::Lacks,
    });
    assert_eq!(row.unwrap().as_str(), "2026-12-24T14:02:11Z\t9\t-");
    assert_eq!(Record::text(b"a\tb").unwrap().as_str(), "a@:09b");
}

/// A value of the wrong sort, or none where there always is one, is a command's
/// mistake, and no line.
#[test]
fn a_column_has_what_the_table_says() {
    let name = columns("ld", &["name", "kind"]);
    let row = |name_has, kind| {
        Record::row(&name, move |column| match column.name {
            "name" => name_has,
            _ => kind,
        })
    };
    let kind = Field::Word("object");
    assert!(row(Field::Octets(b"-"), kind).is_ok());
    assert_eq!(row(Field::Lacks, kind), Err(Unfit::Column("name")));
    assert_eq!(row(Field::Number(1), kind), Err(Unfit::Column("name")));
    let text = Field::Octets(b"object");
    assert_eq!(row(Field::Octets(b"a"), text), Err(Unfit::Column("kind")));
}

#[test]
fn moments() {
    for (seconds, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_399, "2000-02-28T23:59:59Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (951_868_800, "2000-03-01T00:00:00Z"),
        (1_798_120_931, "2026-12-24T14:02:11Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
        (253_402_300_799, "9999-12-31T23:59:59Z"),
    ] {
        let then = Moment::from_seconds(seconds).unwrap();
        assert_eq!(then.to_string(), text);
        assert_eq!(then.seconds(), seconds);
        assert_eq!(Moment::read(text.as_bytes()), Some(then));
    }
    for none in [-1, i64::MIN, 253_402_300_800, i64::MAX] {
        assert_eq!(Moment::from_seconds(none), None);
    }
    // Every day of 400 years, then some up to the year 9999. The reader of what is
    // typed agrees that it is one.
    let mut before = None;
    for day in (0..146_500).chain((146_500..=2_932_896).step_by(13)) {
        let then = Moment::from_seconds(day * 86_400 + 86_399).unwrap();
        assert_eq!(then.seconds(), day * 86_400 + 86_399);
        assert!(before < Some(then));
        before = Some(then);
        let when = read(then.to_string().as_bytes()).unwrap();
        assert_eq!((when.date, when.time), (Some(then.date), Some(then.time)));
    }
}

/// Whatever a server says, a row is one line with its own number of columns, and
/// each field says what it was given.
#[test]
fn nothing_forges_a_line_or_a_column() {
    let all = columns("pst", &["name", "note", "state", "ended"]);
    for seed in 0..runs(20_000) {
        let rng = &mut Rng(seed);
        let mut texts: Vec<Vec<u8>> = (0..3).map(|_| octets(rng, 10)).collect();
        let middle = texts[1].len() / 2;
        texts[1].insert(middle, 0);
        let row = Record::row(&all, |column| match column.name {
            "name" => Field::Octets(&texts[0]),
            "note" => Field::Octets(&texts[1]),
            "ended" => Field::Octets(&texts[2]),
            _ => Field::Word("running"),
        });
        let row = row.unwrap();
        assert!(row.as_str().chars().all(|c| c == '\t' || is_seen(c)));
        let fields: Vec<Vec<u8>> = row.fields().map(|f| decoded(f).unwrap()).collect();
        let running = b"running".to_vec();
        let [name, note, ended] = &texts[..] else {
            panic!()
        };
        let given = [name, note, &running, ended];
        assert!(fields.iter().eq(given), "seed {seed}");
    }
}

/// `ld -tab` and then `dll`: a name of any octets that is read from the pipe and
/// put in quotes means the same entry.
#[test]
fn any_name_goes_from_ld_into_dll() {
    let name = columns("ld", &["name"]);
    let check_name = |text: &[u8]| {
        let row = Record::row(&name, |_| Field::Octets(text)).unwrap();
        // By hand, from what `-tab` shows, and by the crate.
        for typed in [format!("\"{}\"", row.as_str()), word(text).unwrap()] {
            let line = parse(&format!("dll {typed}")).unwrap();
            let asked = check(&line, &SHELL).unwrap();
            assert_eq!(asked[0].arguments, [Value::Octets(text.to_vec())]);
        }
    };
    for seed in 0..runs(20_000) {
        let mut text = octets(&mut Rng(seed), 10);
        text.retain(|c| *c != b'/');
        text.truncate(MAX_NAME);
        if !text.is_empty() {
            check_name(&text);
        }
    }
    for octet in 1..=255 {
        if octet != b'/' {
            check_name(&[octet; MAX_NAME]);
        }
    }
}

/// The longest value of a column, in octets as they are written. Each octet of
/// somebody else's text can take four.
fn longest(command: &str, column: &Column) -> usize {
    /// What a log keeps of a line (`aspis-log`).
    const LOG: usize = 1_024;
    /// Most interfaces of an object (`aspis.base/1.max_interfaces`), each with
    /// an ID as its name, a `/`, a version and a comma.
    const INTERFACES: usize = 12 * (ObjectId::TEXT_LEN + 12);
    match (command, column.name) {
        ("ld", "name") => 4 * MAX_NAME,
        ("ld", "target") => 4 * MAX_TARGET,
        // As it was typed: up to a line's length, most of it `/` or `.` if its
        // names are written out.
        ("obty", "path") => 4 * MAX_PATH + LINE,
        ("obty", "interfaces") => INTERFACES,
        ("logs", "text") => 4 * LOG,
        // An address with its prefix.
        ("netstat", "value") => 64,
        // The names of servers, nodes and people, and short notes of a server's:
        // these are bounds that their interfaces have to keep.
        ("pst" | "logs", "name" | "writer") => 4 * SERVER,
        ("lusr", "name" | "node") => 4 * MAX_NAME,
        ("pst", "note" | "ended") => 4 * 256,
        // `aspis.node/1.max_family`, and `max_file`.
        ("lfont", "family" | "file") => 4 * 64,
        _ => match column.holds {
            Holds::Word | Holds::Id => ObjectId::TEXT_LEN,
            Holds::Time | Holds::Number => 20,
            holds => panic!("{command} {}: {holds:?}", column.name),
        },
    }
}

/// Rows are never cut, so the longest of each table has to fit, also with a
/// number of `fpat -l` before it, seven times.
#[test]
fn the_longest_row_of_each_table_fits() {
    for command in SHELL.commands {
        for rows in command.prints {
            let widths = rows.columns.iter().map(|c| longest(command.name, c) + 1);
            let whole: usize = widths.sum::<usize>() + 7 * 21;
            println!("{command:?} {:?}: {whole}", rows.with);
            assert!(whole <= ROW, "{command:?}: {whole}");
        }
    }
    // And one that is longer is refused, and not cut.
    let text = columns("logs", &["text"]);
    let row = |n| {
        let long = vec![b'\n'; n];
        Record::row(&text, |_| Field::Octets(&long)).map(|_| ())
    };
    assert_eq!(row(ROW / 4), Ok(()));
    assert_eq!(row(ROW / 4 + 1), Err(Unfit::Long));
    assert_eq!(row(100 * ROW), Err(Unfit::Long));
}

fn line(text: &str) -> Record {
    Record::text(text.as_bytes()).unwrap()
}

#[test]
fn a_pipe_hands_lines_on_in_order() {
    for seed in 0..runs(300) {
        let rng = &mut Rng(seed);
        let (mut pipe, mut model) = (Pipe::new(), VecDeque::new());
        let mut waiting = 0;
        for n in 0..2_000 {
            if rng.below(5) < 2 + (n / 500) % 2 {
                let long = [0, 3, 200, ROW][rng.below(4)];
                let record = line(&"x".repeat(rng.below(long + 1)));
                let fits = waiting + record.as_str().len() < WAITING;
                let put = pipe.put(&record).unwrap();
                assert_eq!(put, if fits { Put::Taken } else { Put::Full });
                assert!(fits || !pipe.has_room());
                if fits {
                    waiting += record.as_str().len() + 1;
                    model.push_back(record);
                }
            } else {
                let next = model.pop_front().map_or(Taken::Waits, |record: Record| {
                    waiting -= record.as_str().len() + 1;
                    Taken::Record(record)
                });
                assert_eq!(pipe.take().unwrap(), next, "seed {seed}");
            }
        }
        // The end comes behind all lines, and the first word on it counts.
        let end = [End::Complete, End::Cut][rng.below(2)];
        pipe.finish(end);
        pipe.finish(End::Complete);
        assert_eq!(pipe.put(&line("late")).unwrap(), Put::Unread);
        for record in model {
            assert_eq!(pipe.take().unwrap(), Taken::Record(record));
        }
        assert_eq!(pipe.take().unwrap(), Taken::End(end));
        assert_eq!(pipe.take().unwrap(), Taken::End(end));
    }
}

#[test]
fn a_writer_hears_that_nobody_reads() {
    let mut pipe = Pipe::new();
    assert_eq!(pipe.put(&line("a")).unwrap(), Put::Taken);
    pipe.close();
    assert!(pipe.is_unread());
    assert_eq!(pipe.put(&line("b")).unwrap(), Put::Unread);
}
