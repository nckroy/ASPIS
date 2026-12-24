// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time servers beside a guest, for the boot tests (C34c). `cargo xtask`
//! starts it as a child, whose link peer hands it the packets that a guest
//! sends to them, and the name of another scene when the run wants one.
//!
//! **It has no socket.** Packets come on its standard input and go to its
//! standard output, each after its length in two octets, and its log goes to its
//! standard error. So nothing here can reach a network, and nobody on this
//! machine can reach it.
//!
//! **It ends by itself** when its input ends, and so when whoever started it is
//! gone. It also ends when nothing came for [`IDLE`], or more than [`MOST`]
//! packets did.
//!
//! Its time begins at `--truth` and goes on from there: it never asks what
//! the date is.

use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::process::ExitCode;
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use nts_peer::outside::{Outside, Scene};
use nts_peer::places::PACKET_MAX;

/// How long it goes on when nothing comes. A guest under load takes minutes to
/// boot.
const IDLE: Duration = Duration::from_secs(600);
/// The most packets that it takes. A boot needs some hundreds.
const MOST: u32 = 50_000;
/// How many packets may wait for it.
const WAITING: usize = 64;
/// How often it says what its time is, once a server gave one, and for how
/// long.
const TELLS_EVERY: Duration = Duration::from_secs(1);
const TELLS: u32 = 900;

enum Came {
    Packet(Vec<u8>),
    End,
    Odd(String),
}

fn main() -> ExitCode {
    let Some((scene, truth)) = arguments() else {
        eprintln!("nts-peer: --scene NAME --truth SECONDS");
        return ExitCode::from(2);
    };
    match serve(Outside::new(scene, truth)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nts-peer: failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn arguments() -> Option<(Scene, i64)> {
    let all: Vec<String> = std::env::args().skip(1).collect();
    match &all[..] {
        [s, scene, t, truth] if s == "--scene" && t == "--truth" => {
            Some((Scene::named(scene)?, truth.parse().ok()?))
        }
        _ => None,
    }
}

fn serve(mut outside: Outside) -> Result<(), String> {
    let start = Instant::now();
    let (to, packets) = sync_channel(WAITING);
    // It ends with the input, or with this program.
    thread::spawn(move || read(&to));
    let (mut taken, mut heard) = (0, start);
    let (mut told, mut tells) = (0, start);
    let mut out = io::stdout().lock();
    loop {
        let now = nanos(start.elapsed());
        for packet in outside.poll(now) {
            match write(&mut out, &packet) {
                Ok(()) => {}
                // Whoever started it is gone.
                Err(e) if e.kind() == ErrorKind::BrokenPipe => return Ok(()),
                Err(e) => return Err(format!("the output: {e}")),
            }
        }
        for line in outside.lines.drain(..) {
            eprintln!("nts-peer: {line}");
        }
        if outside.told() && told < TELLS && Instant::now() >= tells {
            eprintln!("nts-peer: its time is {}", outside.truth(now));
            (told, tells) = (told + 1, Instant::now() + TELLS_EVERY);
        }
        let due = outside.due(now).map_or(TELLS_EVERY, |due| {
            Duration::from_nanos(due.saturating_sub(now)).min(TELLS_EVERY)
        });
        match packets.recv_timeout(due) {
            Ok(Came::Packet(packet)) => {
                (taken, heard) = (taken + 1, Instant::now());
                if taken > MOST {
                    return Err(format!("more than {MOST} packets"));
                }
                outside.comes(&packet, nanos(start.elapsed()))?;
            }
            Ok(Came::Odd(e)) => return Err(e),
            Ok(Came::End) | Err(RecvTimeoutError::Disconnected) => {
                eprintln!("nts-peer: {taken} packets came: {}", outside.did());
                return Ok(());
            }
            Err(RecvTimeoutError::Timeout) if heard.elapsed() > IDLE => {
                return Err(format!("nothing came for {} s", IDLE.as_secs()));
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

fn nanos(d: Duration) -> u64 {
    d.as_nanos() as u64
}

/// Hands on every packet of the input, until its end.
fn read(to: &SyncSender<Came>) {
    let mut input = BufReader::new(io::stdin().lock());
    loop {
        let mut length = [0; 2];
        let came = match input.read_exact(&mut length) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => Came::End,
            Err(e) => Came::Odd(format!("the input: {e}")),
            Ok(()) => match usize::from(u16::from_be_bytes(length)) {
                n if n > PACKET_MAX => Came::Odd(format!("a packet of {n} octets")),
                n => {
                    let mut packet = vec![0; n];
                    match input.read_exact(&mut packet) {
                        Ok(()) => Came::Packet(packet),
                        // The other end went away in the middle of it.
                        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Came::End,
                        Err(e) => Came::Odd(format!("the input: {e}")),
                    }
                }
            },
        };
        let over = !matches!(came, Came::Packet(_));
        if to.send(came).is_err() || over {
            return;
        }
    }
}

fn write(out: &mut impl Write, packet: &[u8]) -> io::Result<()> {
    let length = u16::try_from(packet.len()).map_err(|_| ErrorKind::InvalidData)?;
    out.write_all(&length.to_be_bytes())?;
    out.write_all(packet)?;
    out.flush()
}
