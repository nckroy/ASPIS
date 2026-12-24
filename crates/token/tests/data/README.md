<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Test data of aspis-token

Everything here is public. The tokens are signed by [aspis-x509's test keys](../../../x509/tests/data/README.md), which protect nothing, and name the realm `realm.test`, which doesn't exist.

| File | What it holds |
|---|---|
| `others.json` | 86 tokens that the library didn't write, 7 good ones and 79 bad ones, each with its name, its kind, and whether it is good. They are judged as of 2026-12-22T12:00:00Z |
| `ours.json` | Four tokens that the library wrote: an access token, a WIT, a proof for both, and a proof of the program alone |
| `make-tokens.py` | Makes the first, and checks both |

The script uses nothing of ASPIS's code. It writes and reads the text with Python's own `json` and `base64`, and OpenSSL 4.1.0 makes and checks both halves of each signature. It puts the halves together as RFC 10073 says, and first tries that on the RFC's own signature.

`tests/vectors.rs` says why each bad token is refused, and holds the library to `ours.json` octet for octet.

After a deliberate change of what the library writes, write its tokens again, and let the script check them:

```sh
cargo test -p aspis-token --test vectors -- --ignored rewrite_our_tokens
python3 -I crates/token/tests/data/make-tokens.py verify
```

For a new token of another program's, add it to the script and to the table in `tests/vectors.rs`, and run:

```sh
python3 -I crates/token/tests/data/make-tokens.py make
```

That signs all of them anew, so every signature in `others.json` changes.
