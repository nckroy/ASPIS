<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Test data of aspis-x509

**The private keys here are public. They protect nothing, and must never be used for anything but these tests.** The realms `realm.test` and `partner.test` don't exist, and their policy numbers stand under 32473, the enterprise number for documentation (RFC 5612).

| File | What it holds |
|---|---|
| `keys.json` | 14 composite keys: each one's name, the seed it was made from, and its private and public octets, in hex |
| `*.cer` | One certificate of each kind, in DER, and two more nodes': `peer.cer`, a peer that means well, and `bad-node.cer`, one that doesn't, for C29's tests of connections |
| `*.csr` | The requests of the two CAs, and one of a node's key |
| `root.crl`, `root-empty.crl` | The root's revocation list, with three revocations and with none |
| `rpc.p7c` | The RPC CA's bundle: the certificate from its own root, and the partner's cross-certificate, so that it holds two |

The library wrote every file but the first, with fixed serial numbers, dates and signing randomness, so each run writes the same octets. `tests/golden.rs` compares them. To write them again after a deliberate change of the profile:

```sh
cargo test -p aspis-x509 --test golden -- --ignored rewrite_the_golden_files
```

The keys are committed because making them is a search for primes. To make them again from their seeds, which are derived from the names in `tests/common/pki.rs`:

```sh
cargo test -p aspis-x509 --test golden -- --ignored rewrite_the_test_keys
```

New keys change every other file, so write those again too. **A key that is added at the end of the list changes none:** `git diff` must then show only `keys.json` and the files for the new key.
