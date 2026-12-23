<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Test data of `aspis-public-cert`

Everything here is public. The fuzz target `public-cert` takes its seeds from these files too.

A `.certs` file holds the certificates of one chain in DER, one after the other, with the server's first, as a server sends them.

## Real chains: `real/`

The certificates that five public time servers sent on 2026-12-22, unchanged. A server sends them to anybody who connects.

| File | Under | The verifier says |
|---|---|---|
| `any.time.nl.certs` | HARICA TLS RSA Root CA 2021 | Good |
| `nts.netnod.se.certs` | ISRG Root X1 | Good |
| `ohio.time.system76.com.certs` | ISRG Root X1 | Good |
| `nts.meta.com.certs` | DigiCert Global Root G2 | Refused for that name: the certificate has `*.meta.com` and `meta.com`. Good for `meta.com` |
| `time.web-clock.ca.certs` | None of the three | Refused: it is signed with an elliptic curve's key |

Two of the five, `any.time.nl` and `nts.netnod.se`, are on ASPIS's list (`src/servers.rs`). The chains of the other three on the list weren't saved, so the shapes `shape-ptb`, `shape-mbix` and `shape-cambridge` below stand in for them.

They expire, and the tests don't mind: the verifier takes no date. `tests/real.rs` holds each one's span to the dates that OpenSSL reads.

## Test chains: `chains/`, `roots/`, `openssl.txt`, `server.key`

`make-chains.py` made these with OpenSSL 4.1.0. It writes the certificates' DER itself, since OpenSSL wouldn't make most of the bad ones.

- `chains/<name>.certs`: 59 chains, good ones and one for each rule. `tests/chains.rs` has the answer for each.
- `roots/root-a.cer` and `roots/root-b.cer`: the two test roots.
- `openssl.txt`: a line for each chain, with its name, its root (A or B) and what `openssl verify` says of it, separated by tabs. `tests/chains.rs` names each chain on which the two differ, with the reason. OpenSSL is laxer on purpose: it knows other algorithms, sizes and purposes.
- `server.key`: **a test key, which is public and protects nothing.** It is the key of the server's certificate in `shape-mbix` and most other chains. `tools/time-servers`' tests need it, for a server on the same machine. The script throws every other key away.

Every name in them is under `.test`, which nobody can own (RFC 6761).

Run the script again only for a new chain:

```sh
python3 -I crates/public-cert/tests/data/make-chains.py
```

It makes new keys, so every file changes. Then run the tests of `aspis-public-cert`, `time-servers` and `fuzz-gate`, and add the chain to `tests/chains.rs`.
