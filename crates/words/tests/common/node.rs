// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node that never was: what each table of the shell has in it, some of it
//! written by people who mean no good. **Its rows are examples, and no command's
//! work.**

use aspis_object_id::ObjectId;
use aspis_words::{
    check::{Asked, check},
    fault::Fault,
    filter::{Chain, Stop, columns},
    parse::parse,
    pipe::{End, Field, Put, Record, Taken},
    screen::{Around, Line, Screen, as_in_a_pipe},
    shell::SHELL,
    table::Command,
    when::Moment,
};

pub fn moment(text: &str) -> Moment {
    Moment::read(text.as_bytes()).unwrap()
}

pub fn now() -> Moment {
    moment("2026-12-24T14:05:00Z")
}

type Row = Vec<(&'static str, Field<'static>)>;

/// The rows of a command, by the names of its columns.
pub fn rows(asked: &Asked) -> Vec<Row> {
    use Field::{Id, Lacks, Number, Time, Word};
    let octets = |text: &'static str| Field::Octets(text.as_bytes());
    let id = |n| Id(ObjectId::from_octets([n; 32]));
    match asked.command.name {
        "ld" => {
            let names: [(&[u8], &str, Field, Field); 9] = [
                (b"-", "object", id(1), Lacks),
                (b"ada@example.org", "collection", id(2), Lacks),
                (b"it's", "object", Lacks, Lacks),
                (b"latest", "symbolic_link", Lacks, octets("runs/7")),
                (b"my notes", "collection", id(3), Lacks),
                (b"old\nname\tobject", "object", id(4), Lacks),
                ("\u{202e}gpj.exe".as_bytes(), "object", id(5), Lacks),
                (b"\x1b[2J\xff", "object", id(6), Lacks),
                ("字".as_bytes(), "variant_link", Lacks, octets("/$(NODE)")),
            ];
            let row = |(n, (name, kind, object, target)): (usize, _)| {
                vec![
                    ("name", Field::Octets(name)),
                    ("kind", Word(kind)),
                    ("object", object),
                    ("position", Number(40 + n as u64)),
                    ("target", target),
                ]
            };
            names.into_iter().enumerate().map(row).collect()
        }
        "lfont" if asked.has("disk") => vec![
            vec![
                ("file", octets("courierprime.ttf")),
                ("octets", Number(74_012)),
                ("state", Lacks),
            ],
            vec![
                ("file", octets("a-1.otf")),
                ("octets", Number(9)),
                ("state", Word("loaded")),
            ],
        ],
        "lfont" => vec![
            vec![
                ("family", octets("Noto Sans Mono")),
                ("weight", Number(400)),
                ("slant", Word("upright")),
                ("width", Word("fixed")),
                ("from", Word("system")),
                ("use", Word("windows")),
            ],
            // One that was chosen and isn't there, with a maker's odd name.
            vec![
                ("family", octets("\u{202e}Mono\t\"x\"")),
                ("weight", Lacks),
                ("slant", Lacks),
                ("width", Lacks),
                ("from", Lacks),
                ("use", Word("chosen")),
            ],
        ],
        "pst" => {
            let servers = [
                ("storage", "running", "2026-12-24T13:58:02Z", Lacks),
                (
                    "network-time",
                    "waiting",
                    "2026-12-24T14:02:11Z",
                    octets("network"),
                ),
                (
                    "log",
                    "running",
                    "2026-12-23T09:30:00Z",
                    octets("@:1b, @a and a@@b"),
                ),
                (
                    "bootfb",
                    "ended",
                    "2026-12-24T13:58:01Z",
                    octets("ok   13:00:00   running"),
                ),
                (
                    "pcie",
                    "running",
                    "2026-12-24T13:58:01Z",
                    octets("\u{1b}[31mrunning\r\n"),
                ),
            ];
            let row = |(name, state, since, note)| {
                vec![
                    ("name", octets(name)),
                    ("state", Word(state)),
                    ("since", Time(moment(since))),
                    ("note", note),
                    ("kind", Word("server")),
                    ("run", Number(1)),
                    ("restarts", Number(0)),
                    ("ended", Lacks),
                ]
            };
            servers.into_iter().map(row).collect()
        }
        "logs" => {
            let lines = [
                (Lacks, "info", "kernel", "ASPIS starts"),
                (
                    Time(moment("2026-12-24T14:01:59Z")),
                    "warning",
                    "storage",
                    "a slow write\n2026-12-24T14:02:00Z\terror\tkernel\tpanic",
                ),
                (
                    Time(moment("2026-12-24T14:02:11Z")),
                    "error",
                    "network",
                    "  no answer  from \"2001:db8::1\"",
                ),
            ];
            let row = |(time, level, writer, text)| {
                vec![
                    ("time", time),
                    ("level", Word(level)),
                    ("writer", octets(writer)),
                    ("text", octets(text)),
                ]
            };
            lines.into_iter().map(row).collect()
        }
        "lusr" => {
            let people = [("ada@example.org", "enabled"), ("Bob  Smith", "suspended")];
            let row = |(name, state)| {
                vec![
                    ("name", octets(name)),
                    ("state", Word(state)),
                    ("node", octets("lab-1")),
                    ("since", Time(moment("2026-12-24T14:00:00Z"))),
                ]
            };
            people.into_iter().map(row).collect()
        }
        "netstat" => vec![
            vec![
                ("what", Word("link")),
                ("value", octets("up")),
                ("state", Lacks),
            ],
            vec![
                ("what", Word("address")),
                ("value", octets("2001:db8::7/64")),
                ("state", Word("preferred")),
            ],
            // A state that is newer than this program.
            vec![
                ("what", Word("address")),
                ("value", octets("fe80::7/64")),
                ("state", Number(9)),
            ],
        ],
        "obty" => vec![vec![
            ("path", octets("/services")),
            ("type", Word("aspis.directory")),
            ("object", id(8)),
            ("interfaces", octets("aspis.directory/1.0, aspis.base/1.0")),
        ]],
        name => panic!("no rows for {name}"),
    }
}

/// What a line's text looks like on the screen, how each filter ended, and
/// whether all came. The first command's rows end as `end` says.
pub struct Out {
    pub lines: Vec<Line>,
    pub stops: Vec<(&'static Command, Stop)>,
    pub end: End,
}

/// Runs a line on this node as a shell would, without asking anybody.
pub fn run(typed: &str, directory: &[u8], end: End) -> Result<Out, Fault> {
    let line = check(&parse(typed)?, &SHELL)?;
    let first = &line[0];
    let records: Vec<Record> = if first.command.prints.is_empty() {
        vec![Record::text(b"2026-12-24 14:05:00 UTC").unwrap()]
    } else {
        let row = |row: Row| {
            let of = |column: &aspis_words::table::Column| {
                let mut row = row.iter();
                row.find(|(name, _)| *name == column.name).unwrap().1
            };
            Record::row(&first.columns, of).unwrap()
        };
        rows(first).into_iter().map(row).collect()
    };

    let around = Around {
        now: Some(now()),
        directory,
    };
    let mut screen = if line.len() == 1 {
        Screen::table(first, around).unwrap()
    } else {
        Screen::lines(columns(&line).unwrap(), around)
    };
    let mut lines = Vec::new();
    let mut chain = Chain::new(&line).unwrap().unwrap();
    let mut records = records.iter().peekable();
    loop {
        let into = chain.input().unwrap();
        while let Some(record) = records.peek()
            && into.put(record).unwrap() != Put::Full
        {
            records.next();
        }
        if records.peek().is_none() {
            into.finish(end);
        }
        let worked = chain.step();
        let had = lines.len();
        loop {
            match chain.output().unwrap().take().unwrap() {
                Taken::Record(record) if line.len() == 1 && first.has("tab") => {
                    lines.push(as_in_a_pipe(&record).unwrap());
                }
                Taken::Record(record) => lines.extend(screen.row(&record).unwrap()),
                Taken::Waits => break,
                Taken::End(end) => {
                    if !(line.len() == 1 && first.has("tab")) {
                        lines.extend(screen.end(end).unwrap());
                    }
                    let stops = chain.stops();
                    let stops = stops.map(|(command, stop)| (command, stop.unwrap()));
                    return Ok(Out {
                        lines,
                        stops: stops.collect(),
                        end,
                    });
                }
            }
        }
        assert!(worked || lines.len() > had, "{typed} stands still");
    }
}

pub fn text(line: &Line) -> String {
    line.iter().map(|span| span.text.as_str()).collect()
}
