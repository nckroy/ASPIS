// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The TLS connection with `openssl s_server`, which shares no code with it
//! (C34c). The server runs on this machine, and every address is 127.0.0.1.
//! The certificates are a test chain of `crates/public-cert/tests/data`.
//!
//! **Without an `openssl` that will do, this checks nothing, and says so.**
//! `fuzz/nts-peer` has the tests that need no other program.
//!
//! One test, since a process has one handshake at a time.

use std::fs;
use std::io::{BufRead, BufReader, Lines, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use aspis_network_time::tls::Connection;
use aspis_nts::round::{Broken, Tls};
use aspis_public_cert::servers::Server;
use aspis_public_cert::{Error, Root};
use zeroize::Zeroizing;

const NAME: &str = "time.example.test";
const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../public-cert/tests/data");
/// The first version with the hybrid group.
const NEEDS: &str = "OpenSSL 3.5 or newer";
/// How long one read or write may wait.
const WAIT: Duration = Duration::from_secs(20);

/// The program, or `None` with a word about it.
fn openssl() -> Option<String> {
    let program = std::env::var("OPENSSL").unwrap_or("openssl".into());
    let output = Command::new(&program).arg("version").output();
    let text = match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        Err(e) => {
            eprintln!("NOT RUN, since there is no {NEEDS}: {program}: {e}");
            return None;
        }
    };
    let mut numbers = text
        .strip_prefix("OpenSSL ")
        .unwrap_or_default()
        .split(['.', ' ', '-'])
        .map(|n| n.parse().unwrap_or(0));
    if (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0)) >= (3, 5) {
        println!("with {text}");
        return Some(program);
    }
    eprintln!("NOT RUN, since there is no {NEEDS}: {program} is {text:?}");
    None
}

/// The server, which ends when this is dropped, and then its folder.
struct Local {
    child: Child,
    folder: PathBuf,
    port: u16,
    /// What it says, held open: a server that can't say it ends.
    _out: Lines<BufReader<ChildStdout>>,
}

impl Drop for Local {
    fn drop(&mut self) {
        // Both fail only if it has already ended.
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// Starts a server that has the chain `chain`, and gives back each line that
/// it is sent, reversed.
fn serve(openssl: &str, chain: &str, extra: &[&str]) -> Local {
    let name = format!("aspis-network-time-{}", std::process::id());
    let folder = std::env::temp_dir().join(name);
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir(&folder).unwrap();
    // The command reads one certificate of a file. So each has its own.
    let octets = fs::read(format!("{DATA}/chains/{chain}.certs")).unwrap();
    let mut rest = &octets[..];
    let mut above = Vec::new();
    let mut first = true;
    while let [0x30, 0x82, high, low, ..] = rest {
        let length = 4 + usize::from(u16::from_be_bytes([*high, *low]));
        fs::write(folder.join("one.cer"), &rest[..length]).unwrap();
        rest = &rest[length..];
        let output = Command::new(openssl)
            .args(["x509", "-inform", "DER", "-in", "one.cer"])
            .current_dir(&folder)
            .output()
            .unwrap();
        assert!(output.status.success());
        if first {
            fs::write(folder.join("server.pem"), output.stdout).unwrap();
        } else {
            above.extend(output.stdout);
        }
        first = false;
    }
    // A file with none in it is an error.
    let above_args: &[&str] = if above.is_empty() {
        &[]
    } else {
        &["-cert_chain", "above.pem"]
    };
    fs::write(folder.join("above.pem"), above).unwrap();
    let mut child = Command::new(openssl)
        .args(["s_server", "-accept", "127.0.0.1:0", "-rev"])
        .args(["-cert", "server.pem", "-key"])
        .arg(Path::new(DATA).canonicalize().unwrap().join("server.key"))
        .args(above_args)
        .args(extra)
        .current_dir(&folder)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // "ACCEPT 127.0.0.1:54321". The output ends if the server does.
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let port = out
        .by_ref()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("ACCEPT 127.0.0.1:")?.trim().parse().ok());
    let local = Local {
        child,
        folder,
        port: port.unwrap_or(0),
        _out: out,
    };
    assert_ne!(local.port, 0, "no port with {chain} {extra:?}");
    local
}

/// Asks the server something. The answer, or what the client found wrong.
fn ask(port: u16) -> Result<Vec<u8>, Broken> {
    let root = fs::read(format!("{DATA}/roots/root-a.cer")).unwrap();
    let server = Server {
        name: NAME,
        operator: "a test",
        root: Root::new("a test root", &root),
    };
    let mut client = Connection::new(&server, Zeroizing::new([0x3C; 32])).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    let mut asked = false;
    let mut heard = Vec::new();
    for _ in 0..1_000 {
        if client.span().is_some() && !asked {
            client.write(b"the question\n").unwrap();
            asked = true;
        }
        let mut piece = [0; 1_000];
        loop {
            let length = client.send(&mut piece);
            if length == 0 {
                break;
            }
            stream.write_all(&piece[..length]).unwrap();
        }
        let length = client.read(&mut piece)?;
        heard.extend(&piece[..length]);
        if heard.ends_with(b"\n") {
            let mut key = [0; 64];
            client.export(&[0, 0, 0, 17, 0], &mut key).unwrap();
            assert_ne!(key, [0; 64]);
            client.close();
            let length = client.send(&mut piece);
            stream.write_all(&piece[..length]).unwrap();
            return Ok(heard);
        }
        let length = stream.read(&mut piece).unwrap();
        assert_ne!(length, 0, "the server went");
        client.receive(&piece[..length])?;
    }
    panic!("it never ends");
}

#[test]
fn a_connection_with_openssl() {
    let Some(openssl) = openssl() else { return };
    const ALPN: [&str; 2] = ["-alpn", "ntske/1"];
    let protocol = Err(Broken::Protocol);
    let certificate = |why| Err(Broken::Certificate(why));
    let answer = || Ok(b"noitseuq eht\n".to_vec());
    for (chain, extra, end) in [
        ("shape-mbix", &[][..], answer()),
        ("shape-mbix", &["-groups", "X25519"], answer()),
        ("shape-mbix", &["-groups", "X25519MLKEM768"], answer()),
        ("five-certificates", &[], answer()),
        ("other-name", &[], certificate(Error::Name)),
        ("no-intermediate", &[], certificate(Error::NoRoot)),
        ("shape-mbix", &["-groups", "P-256"], protocol.clone()),
        (
            "shape-mbix",
            &["-ciphersuites", "TLS_AES_128_GCM_SHA256"],
            protocol.clone(),
        ),
        ("shape-mbix", &["-tls1_2"], protocol.clone()),
        ("shape-mbix", &["-alpn", "h2"], protocol),
    ] {
        // The last of an option given twice is the one that counts.
        let extra: Vec<&str> = ALPN.iter().chain(extra).copied().collect();
        let server = serve(&openssl, chain, &extra);
        assert_eq!(ask(server.port), end, "{chain} {extra:?}");
    }
}
