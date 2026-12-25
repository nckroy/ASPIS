// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The questions, asked of `openssl s_server` on this machine alone, with a
//! test chain of `crates/public-cert/tests/data`. No name here is a real
//! server's, and every address is 127.0.0.1 or ::1.
//!
//! **Without an `openssl` that will do, these tests check nothing, and say
//! so.** A person runs the tool, on a machine that has one.

use std::fs;
use std::io::{self, Write};
use std::net::{Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::RecvTimeoutError;
use std::thread;
use std::time::{Duration, Instant};

use aspis_public_cert::servers::Server;
use aspis_public_cert::{Root, UnixTime};
use time_servers::ask::{self, NEEDS, Place, Seen};
use time_servers::expected::Facts;
use time_servers::ke::{self, AEAD, COOKIE, CRITICAL, END, ERROR, record};
use time_servers::run::{Ended, pieces};

const NAME: &str = "time.example.test";
const DATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/public-cert/tests/data"
);
/// How long a test server is waited for, and answers. Each test takes some
/// seconds here.
const LIFE: Duration = Duration::from_secs(100);

/// The program, or `None` with a word about it.
fn openssl() -> Option<String> {
    let program = std::env::var("OPENSSL").unwrap_or("openssl".into());
    match ask::version(&program) {
        Ok(_) => Some(program),
        Err(e) => {
            eprintln!("NOT RUN, since there is no {NEEDS}: {e}");
            None
        }
    }
}

/// How a test server answers a request for one cipher.
type Answer = fn(aead: u16) -> Vec<u8>;

fn grant(aead: u16) -> Vec<u8> {
    [
        record(CRITICAL | ke::NEXT_PROTOCOL, &[0, 0]),
        record(CRITICAL | AEAD, &aead.to_be_bytes()),
        record(COOKIE, &[0x5a; 100]).repeat(8),
        record(CRITICAL | END, &[]),
    ]
    .concat()
}

/// As most servers do: AES-SIV-CMAC-256 alone, and an error for the rest.
fn siv_256(aead: u16) -> Vec<u8> {
    if aead == 15 {
        grant(15)
    } else {
        [
            record(CRITICAL | ERROR, &[0, 1]),
            record(CRITICAL | END, &[]),
        ]
        .concat()
    }
}

/// Both of a node's ciphers, and 15 for whatever else is asked.
fn siv_512(aead: u16) -> Vec<u8> {
    grant(if aead == 17 { 17 } else { 15 })
}

/// Starts `openssl s_server` with the chain `chain`, and a thread that
/// answers for it. The server ends when the second value is dropped.
fn serve(openssl: &str, chain: &str, extra: &[&str], answer: Answer) -> (String, Local) {
    let folder = Folder::new();
    let (server, above) = pem(openssl, chain);
    fs::write(folder.0.join("server.pem"), server).unwrap();
    fs::write(folder.0.join("above.pem"), above).unwrap();
    let mut child = Command::new(openssl)
        .args(["s_server", "-accept", "127.0.0.1:0", "-tls1_3"])
        .args(["-cert", "server.pem", "-cert_chain", "above.pem", "-key"])
        .arg(Path::new(DATA).canonicalize().unwrap().join("server.key"))
        .args(extra)
        .current_dir(&folder.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let out = pieces(child.stdout.take().unwrap());
    let child = Ended(child);

    // "ACCEPT 127.0.0.1:54321"
    let until = Instant::now() + LIFE;
    let mut text = Vec::new();
    let port = loop {
        text.extend(out.recv_timeout(LIFE).expect("the server's port"));
        let line = String::from_utf8_lossy(&text);
        let port = line
            .split_once("ACCEPT 127.0.0.1:")
            .and_then(|(_, rest)| Some(rest.split_once('\n')?.0.trim().to_owned()));
        if let Some(port) = port {
            break port;
        }
    };
    thread::spawn(move || {
        let mut seen = Vec::new();
        // The output ends with the server.
        while Instant::now() < until {
            match out.recv_timeout(Duration::from_millis(100)) {
                Ok(piece) => seen.extend(piece),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
            for (aead, _) in ke::AEADS {
                let request = ke::request(aead);
                if seen.windows(request.len()).any(|w| w == request) {
                    seen.clear();
                    // A client that has gone is its own test's to notice.
                    let _ = stdin.write_all(&answer(aead)).and_then(|()| stdin.flush());
                }
            }
        }
    });
    let local = Local {
        _server: child,
        _folder: folder,
    };
    (format!("127.0.0.1:{port}"), local)
}

/// An address that goes dark, as public servers' IPv6 addresses do for
/// minutes: ::1, with the port of the server at `at`, takes `takes`
/// connections and hands them to that server. After those nobody answers a
/// client's first segment. None: this machine has no ::1.
fn goes_dark(at: &str, takes: usize) -> Option<Dark> {
    let port = at.rsplit_once(':').unwrap().1.parse().unwrap();
    let address = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let listener = TcpListener::bind(address)
        .inspect_err(|e| eprintln!("NOT RUN, since {address} can't be used: {e}"))
        .ok()?;
    let at = at.to_owned();
    let dark = thread::spawn(move || {
        for _ in 0..takes {
            let (client, _) = listener.accept().unwrap();
            let server = TcpStream::connect(&at).unwrap();
            let pass = |mut from: TcpStream, mut to: TcpStream| {
                thread::spawn(move || {
                    // Either side may break it off.
                    let _ = io::copy(&mut from, &mut to);
                    let _ = to.shutdown(Shutdown::Write);
                })
            };
            pass(client.try_clone().unwrap(), server.try_clone().unwrap());
            pass(server, client);
        }
        // Nobody accepts any more. Once the queue is full, the system drops
        // each further client's first segment.
        let mut queue = Vec::new();
        while let Ok(c) = TcpStream::connect_timeout(&address, Duration::from_millis(300)) {
            queue.push(c);
            assert!(queue.len() < 10_000, "the queue has no end");
        }
        (listener, queue)
    });
    Some(Dark {
        connect: format!("localhost:{port}"),
        dark,
    })
}

struct Dark {
    /// A name with both addresses: ::1, and 127.0.0.1 with the server.
    connect: String,
    /// It ends when the address is dark, and holds what keeps it so.
    dark: thread::JoinHandle<(TcpListener, Vec<TcpStream>)>,
}

/// A server on this machine, and the folder that it runs in. Dropping it
/// ends the server first.
struct Local {
    _server: Ended,
    _folder: Folder,
}

/// A folder that goes when this is dropped.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("time-servers-{}-{n}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The certificates of the test chain `name`, in DER.
fn chain(name: &str) -> Vec<Vec<u8>> {
    let bytes = fs::read(format!("{DATA}/chains/{name}.certs")).unwrap();
    let mut rest = &bytes[..];
    let mut out = Vec::new();
    while let [0x30, 0x82, high, low, ..] = rest {
        let len = 4 + usize::from(u16::from_be_bytes([*high, *low]));
        out.push(rest[..len].to_vec());
        rest = &rest[len..];
    }
    assert!(rest.is_empty() && !out.is_empty());
    out
}

/// The first certificate of a chain and those above it, in PEM.
fn pem(openssl: &str, name: &str) -> (Vec<u8>, Vec<u8>) {
    let mut out = chain(name).into_iter().map(|der| {
        let mut child = Command::new(openssl)
            .args(["x509", "-inform", "DER"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&der).unwrap();
        child.wait_with_output().unwrap().stdout
    });
    (out.next().unwrap(), out.flatten().collect())
}

/// Asks the server at `connect`, which has an IPv4 address alone.
fn ask_at(openssl: &str, connect: &str, families: &[&str]) -> Result<Seen, String> {
    ask::ask(openssl, NAME, Place { connect, families }, Duration::ZERO)
}

fn root(letter: char) -> Vec<u8> {
    fs::read(format!("{DATA}/roots/root-{letter}.cer")).unwrap()
}

const FACTS: Facts = Facts {
    key_bits: 2048,
    siv_512: false,
    hybrid: false,
};

/// What has changed about `seen`, as of 2026-12-22.
fn judge(seen: &Seen, root: &[u8], facts: Facts, now: i64) -> (bool, Vec<String>) {
    let server = Server {
        name: NAME,
        operator: "Nobody",
        root: Root::new("Root A", root),
    };
    let (span, wrong) = ask::judge(&server, seen, facts, UnixTime::new(now).unwrap());
    println!("{}\n{}", ask::HEAD, ask::row(&server, seen, span));
    (span.is_some(), wrong)
}
const NOW: i64 = 1_797_940_800;

/// A server like most of the list: X25519 alone, and AES-SIV-CMAC-256 alone.
#[test]
fn a_plain_server() {
    let Some(openssl) = openssl() else { return };
    let extra = ["-alpn", "ntske/1", "-groups", "X25519"];
    let (at, _server) = serve(&openssl, "shape-mbix", &extra, siv_256);
    let seen = ask_at(&openssl, &at, &["-6", "-4"]).unwrap();
    assert_eq!(
        seen,
        Seen {
            family: "4".into(),
            missed: vec!["-6: the certificates: it has no address of this family".into()],
            chain: chain("shape-mbix"),
            key: ("RSA".into(), 2048),
            hybrid: false,
            aeads: vec![15],
        }
    );
    let a = root('a');
    assert_eq!(judge(&seen, &a, FACTS, NOW), (true, vec![]));
    let e = ask_at(&openssl, &at, &["-6"]).unwrap_err();
    assert_eq!(e, "-6: the certificates: it has no address of this family");

    // Each difference is found and named.
    let facts = Facts {
        key_bits: 4096,
        siv_512: true,
        hybrid: true,
    };
    let (good, wrong) = judge(&seen, &a, facts, NOW);
    assert!(good);
    assert_eq!(
        wrong,
        [
            "the key was RSA-4096 and is RSA-2048",
            "AES-SIV-CMAC-512 was yes and is no",
            "the hybrid key exchange was yes and is no",
        ]
    );
    // Under another root, and before the certificates begin.
    let (good, wrong) = judge(&seen, &root('b'), FACTS, NOW);
    assert!(!good);
    assert_eq!(
        wrong,
        ["under Root A: the chain doesn't reach the server's root"]
    );
    let (_, wrong) = judge(&seen, &a, FACTS, 1_700_000_000);
    assert_eq!(
        wrong,
        ["its certificates are valid from 2026-01-01 to 2045-01-01, and not today"]
    );
}

/// A server with the hybrid key exchange and both ciphers, which answers a
/// request for another cipher with 15.
#[test]
fn a_server_with_everything() {
    let Some(openssl) = openssl() else { return };
    let (at, _server) = serve(&openssl, "root-sent", &["-alpn", "ntske/1"], siv_512);
    let seen = ask_at(&openssl, &at, &["-4"]).unwrap();
    assert_eq!((seen.hybrid, &seen.aeads[..]), (true, &[15, 17][..]));
    let facts = Facts {
        siv_512: true,
        hybrid: true,
        ..FACTS
    };
    assert_eq!(judge(&seen, &root('a'), facts, NOW), (true, vec![]));
}

/// A certificate that isn't good is a finding, not a failure to ask.
#[test]
fn a_server_with_another_name() {
    let Some(openssl) = openssl() else { return };
    let extra = ["-alpn", "ntske/1", "-groups", "X25519"];
    let (at, _server) = serve(&openssl, "wildcard", &extra, siv_256);
    let seen = ask_at(&openssl, &at, &["-4"]).unwrap();
    let (good, wrong) = judge(&seen, &root('a'), FACTS, NOW);
    assert!(!good);
    assert_eq!(wrong, ["under Root A: the certificate isn't for this name"]);
}

/// What isn't a time server, or isn't there, gives a reason in time.
#[test]
fn no_time_server() {
    let Some(openssl) = openssl() else { return };
    let start = Instant::now();
    let (at, _server) = serve(&openssl, "shape-mbix", &[], siv_256);
    let e = ask_at(&openssl, &at, &["-4"]).unwrap_err();
    let what = "-4: the certificates";
    assert_eq!(e, format!("{what}: it doesn't speak NTS key establishment"));

    // A port that nobody listens on, and one that never says a word.
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = socket.local_addr().unwrap().to_string();
    let e = ask_at(&openssl, &at, &["-4"]).unwrap_err();
    assert_eq!(e, format!("{what}: no end of the TLS handshake in 12 s"));
    drop(socket);
    let e = ask_at(&openssl, &at, &["-4"]).unwrap_err();
    assert_eq!(e, format!("{what}: no connection"));
    assert!(start.elapsed() < Duration::from_secs(90));
}

/// An answer without an end isn't taken for a server that lacks a cipher.
#[test]
fn half_an_answer() {
    let Some(openssl) = openssl() else { return };
    let half: Answer = |aead| {
        let mut all = grant(aead);
        all.truncate(50);
        all
    };
    let extra = ["-alpn", "ntske/1", "-naccept", "2"];
    let (at, _server) = serve(&openssl, "shape-mbix", &extra, half);
    let e = ask_at(&openssl, &at, &["-4"]).unwrap_err();
    assert_eq!(e, "-4: SIV-CMAC-256: no answer to the request in 12 s");
}

/// The IPv6 address goes dark after the first question, or before it. That
/// doesn't throw away a server that IPv4 still reaches, and it isn't hidden.
#[test]
fn an_address_that_goes_dark() {
    let Some(openssl) = openssl() else { return };
    let extra = ["-alpn", "ntske/1", "-groups", "X25519"];
    for (takes, family) in [(1, "6, 4"), (0, "4")] {
        let (at, _server) = serve(&openssl, "shape-mbix", &extra, siv_256);
        let Some(dark) = goes_dark(&at, takes) else {
            return;
        };
        // The pause is time enough for the queue to fill.
        let place = Place {
            connect: &dark.connect,
            families: &["-6", "-4"],
        };
        if takes == 0 {
            while !dark.dark.is_finished() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        let seen = ask::ask(&openssl, NAME, place, Duration::from_secs(2)).unwrap();
        assert_eq!((&seen.family[..], &seen.aeads[..]), (family, &[15][..]));
        assert_eq!(seen.chain, chain("shape-mbix"));
        let what = ["the certificates", "SIV-CMAC-256"][takes];
        let missed = format!("-6: {what}: no TCP connection in 12 s");
        assert_eq!(seen.missed, [missed]);
        drop(dark.dark.join().unwrap());
    }
}
