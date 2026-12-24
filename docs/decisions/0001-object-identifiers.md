<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0001. Object identifiers: 256 bits, self-certifying, no clock

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2026-12-24

## Context

ASPIS names every object a program can touch with an identifier: files, directories, processes, threads, endpoints, types, principals and nodes. The founding requirement is an identifier with an indexable, deterministic part and a part that is guaranteed to be globally unique.

AEGIS used 64-bit UIDs built from the top 32 bits of the system clock, a 4-bit counter and a 20-bit node ID ([research §2.1](../research/aegis-domain-os.md#21-objects-and-uids)). The clock's high word was declared as 31 bits, so it overflowed at 14:59:13 UTC on 2 November 1997. The workaround of setting clocks back risked duplicate UIDs and file-system corruption ([§3.1](../research/aegis-domain-os.md#31-the-2-november-1997-clock-rollover)). Node IDs came from hardware serial numbers, and nothing proved them.

Without coordination, uniqueness can only be probabilistic. A hard guarantee needs either a coordinating allocator, or an identifier bound to a key plus a registry that rejects duplicates.

## Decision

An ASPIS object ID is 32 bytes, big-endian, and every field is unsigned:

| Bytes | Field | Bits | Contents |
|---|---|---|---|
| 0–15 | authority | 128 | UUID of the authority that minted the ID (rules 3 and 7) |
| 16–23 | sequence | 64 | That authority's monotonic counter |
| 24 | version | 8 | ID format version; this record defines version 1 |
| 25–26 | class | 16 | Object class: file, directory, process, thread, endpoint, type, principal, node, realm, … |
| 27–31 | random | 40 | CSPRNG output chosen when the ID is minted, or 0 in a well-known or reserved ID ([0070](0070-the-object-id-format.md), rule 6) |

The authority is the globally unique part. The sequence is the indexable, deterministic part.

1. **No field holds time.** Creation time is an ordinary attribute of the object.
2. **Comparison is bytewise.** IDs compare as 32-byte strings, which matches numeric order. No field is ever interpreted as signed.
3. **Authority.** A node's UUID is an RFC 9562 UUIDv8 whose 122 free bits are a truncated SHA3-256 hash over a domain-separated encoding of the node's genesis public key: the composite signature public key of [0003](0003-hybrid-post-quantum-cryptography.md), rule 2, with its algorithm identifier ([0070](0070-the-object-id-format.md), rule 8). The genesis key only certifies operational keys, so operational keys rotate without changing the node's UUID. SHA-3 adds no new primitive, because ML-KEM and ML-DSA are already built on Keccak.
   - An authority needn't be a node. Each external issuer has a minting authority of its own ([0017](0017-openid-federation-membership.md), rule 5), and so does each deploy ([0026](0026-realm-as-cloud-provider.md), rule 11; [0027](0027-applications-extend-the-system.md), rule 5).
   - Such an authority is a UUIDv8 derived from the ID of the object that owns it: the deploy object, or the issuer's trust registration. Its counter is the control plane's for a deploy, and the registry's for an issuer ([0070](0070-the-object-id-format.md), rule 9).
4. **Sequence.** Numbers are reserved in blocks. The node durably records the end of a block before issuing any number from it, and after a crash it resumes at the next block: gaps are allowed, reuse never is. Sequence numbers below 2^16 are reserved for well-known objects such as the node object and the node's root directory. A node that exhausts 2^64 mints a new genesis key and so a new authority; the counter never wraps.
   - A well-known number names a lasting role, never a per-boot instance. A process that runs on every boot, such as the root server, never takes one.
   - No ID under a node's authority exists before its genesis key does. The node's well-known IDs exist from that moment, with the random field 0.
   - [0070](0070-the-object-id-format.md)'s table gives the numbers (rule 5), and its rule 7 the rules for blocks.
5. **Random.** The 40 random bits keep IDs distinct if a node restored from a snapshot or a cloned disk reissues sequence numbers. A node that detects a restore or clone takes a new authority.
   - Well-known IDs rely on that new authority, not on the random field, which is 0 in them. Their numbers never come from the counter, so a restore can't reissue one for another object.
   - After a detected restore or clone, the node's well-known IDs (under its authority) change with the new authority, and reserved IDs don't. IDs already minted keep their values; the random field and the new authority keep later IDs distinct.
   - An undetected clone shares its original's well-known IDs, as it would under any rule, since those IDs stay the same across boots.
   - How a node detects a restore or clone, and what carries over, is [0087](0087-restores-copies-and-a-nodes-new-authority.md)'s, which is proposed. A node can detect one only by a sign, such as another serial number of its disk. By default no platform of milestone M3 gives one (its rule 1).
6. **Hard uniqueness.** The realm registry refuses to enroll an authority it already knows, so authorities are unique within a federation.
7. **Well-known system objects**, such as built-in types and interfaces, use a reserved ASPIS authority, so their IDs are identical on every node. The reserved authority is RFC 9562's Max UUID ([0070](0070-the-object-id-format.md), rule 4).
   - Node services that every node runs, such as the entropy service, the memory server and the key service, take reserved IDs too. So they can be named before the entropy gate.
   - A reserved node-service ID always means the local node's service. The location service never resolves it off-node, and it is never a reference to another node's service. A remote node's service is reached by capability. Other nodes name it by the ID of its principal, which its node's authority made ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 4, proposed).
   - A reserved ID is never a principal, so no identity URI or token subject is ever a reserved ID. A reserved node-service ID names a role, never the process that fills it ([0070](0070-the-object-id-format.md), rule 3). A system service that needs a name gets a principal under its node's authority ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 4, proposed).
8. **IDs are names, not permissions.** See [0002](0002-capability-security-model.md).

[0070](0070-the-object-id-format.md) gives the text form, the class registry, the hash encoding, the reserved authority and the well-known table.

## Consequences

- Clock resets, clock rollover and per-tick generation limits can no longer threaten identity.
- IDs sort cleanly and cluster by the authority that minted them, so B-tree indexes fill sequentially.
- The authority doubles as the first hint for where an object lives; a location service tracks objects that have moved.
- The hint doesn't apply to reserved IDs. They name the same object on every node, and a reserved node-service ID always means the local node's service (rule 7).
- The version byte lets the format change later.
- A reference costs 32 bytes instead of 16. The full ID isn't an RFC 9562 UUID, although its authority is one.
- An ID reveals which node minted it, in what order, and its class. That is acceptable only because IDs grant nothing.
- An object's class is fixed for its lifetime.

## References

- [Research notes §2.1, §3.1](../research/aegis-domain-os.md)
- [RFC 9562, Universally Unique IDentifiers](https://www.rfc-editor.org/rfc/rfc9562)
- [0070. The object ID format](0070-the-object-id-format.md)
