<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0021. Entropy: no key before the generator is seeded

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2026-12-24

## Context

The tenet: where in the OS's initialization lifecycle the first certificates are minted decides how much entropy is available when they are, so sufficient entropy, with blocking until there is enough, is a core concern.

Accepted decisions constrain how this works:

- a node mints its permanent genesis key, and so its UUID (universally unique identifier), at first boot ([0001](0001-object-identifiers.md));
- cryptography runs in user-space servers, never in the kernel ([0003](0003-hybrid-post-quantum-cryptography.md), rule 6);
- the boot stub already collects a seed from `EFI_RNG_PROTOCOL` where the firmware offers one ([0006](0006-uefi-boot-image.md), rule 4);
- the first targets are QEMU `virt` and the Raspberry Pi 4 ([0007](0007-initial-hardware-targets.md));
- a realm's first certificates are minted when the realm is created, and a node's first certificate when it first enrolls ([0020](0020-realm-certificate-authority.md)).

Facts this decision relies on (details and sources in the [design note](../design/entropy-and-first-keys.md)):

- **Seeding.** NIST (National Institute of Standards and Technology) Special Publication (SP) 800-90C (final, September 2025) requires at least 3*s*/2 bits of min-entropy to instantiate a DRBG (deterministic random bit generator) at security strength *s*, and at least *s* bits to reseed one.
- **Classes of RBG (random bit generator).** SP 800-90C distinguishes an RBG2(P) construction, seeded from a physical source, from an RBG2(NP), seeded from a non-physical source such as jitter.
- **Strength.** FIPS (Federal Information Processing Standard) 203 and FIPS 204 require an approved RBG of at least 192-bit strength for ML-KEM-768 and for ML-DSA-65 key generation.
- **The risk is real.** In 2012, keys that headless devices generated at first boot, before their generators had enough entropy, exposed the private keys of 0.50% of TLS (Transport Layer Security) hosts.
- **Sources on the first targets.**
  - QEMU offers virtio-rng and, under TCG (its Tiny Code Generator), `RNDR`.
  - The Pi 4 has a hardware generator in its SoC (system on a chip), but its Cortex-A72 cores have no FEAT_RNG, Arm's random number instructions.
  - On both, EDK2 (the open-source reference firmware for the Unified Extensible Firmware Interface) can provide a seed through `EFI_RNG_PROTOCOL`.

## Decision

1. **Each node has one generator, in user space.**
   - An entropy service, which the root server starts first, holds the node's root DRBG at a security strength of 256 bits. That is above the 192 bits that FIPS 203 and 204 require for [0003](0003-hybrid-post-quantum-cryptography.md)'s parameter sets.
   - The service is the only source of randomness for ASPIS code, except for what the boot stub draws from the firmware for its own work (rule 3).
   - The kernel holds no generator. It hands the stub's seed to the entropy service, through the root server, unread ([0076](0076-the-entropy-service.md), rule 1), and keeps no copy.
2. **No random output until the generator is seeded.**
   - Until its DRBG has been instantiated with at least 384 bits (3*s*/2) of credited min-entropy, the service gives no random output. It accepts source input and binds, answers what it is waiting for, and refuses each request for output at once, naming the gate's eventcount, on which the caller's runtime waits ([0076](0076-the-entropy-service.md), rule 4).
   - No request gets weaker output instead.
   - Once the gate opens, ordinary output never pauses again, except after a detected restore, resume or VM (virtual machine) generation change, until the reseed rule 9 requires. Requests for long-lived keys still wait under rule 5. Each reseed adds at least 256 bits.
3. **Nothing needs randomness before the gate.**
   - The boot stub uses the firmware's random numbers only for what it does itself. One such use is the salt and the step of a new disk's passphrase ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 3). They are public and need only be unique, so they need no gate. It draws them by calls of their own, and nothing of them goes into the seed that it hands on. It makes no key from the firmware's numbers.
   - The kernel uses no randomness.
   - The only IDs used before the gate are reserved IDs ([0001](0001-object-identifiers.md), rule 7). Objects under the node's authority get IDs once the genesis key exists ([0001](0001-object-identifiers.md), rule 4).
4. **Only justified estimates are credited.**
   - **Hardware generators that ASPIS drivers read** (virtio-rng, the Pi 4's SoC generator, and `RNDRRS` where the CPU has FEAT_RNG) are physical sources. ASPIS can't see their raw noise, so each is credited at a stated fraction, not a measured rate, once tests modeled on SP 800-90B's health tests pass on its conditioned output ([0076](0076-the-entropy-service.md), rules 2 and 3).
   - **The firmware's seed** is credited only up to a limit set for each platform. ASPIS can't test it, so it never counts as the physical source that rule 5 requires.
   - **CPU timing jitter** is a non-physical source. It is credited only at a rate measured on that platform.
   - **A persisted seed, and entropy an operator supplies,** are mixed in but never credited.
5. **Long-lived keys need a physical source and prediction resistance.**
   - This covers genesis keys ([0001](0001-object-identifiers.md)), CA (certificate authority) keys ([0020](0020-realm-certificate-authority.md)), federation keys ([0017](0017-openid-federation-membership.md)) and the tree-signing key ([0016](0016-authorization-sparse-merkle-tree.md)). It also covers the key of an encrypted volume, which lives as long as the volume ([0077](0077-the-object-store-and-the-storage-servers.md), rule 10).
   - The emergency key of [0098](0098-encrypted-copies-of-crashed-servers.md), rule 3 is a long-lived key too. The administrator's is derived from the passphrase, and isn't minted.
   - So is a node's tunnel key ([0102](0102-a-tunnel-to-the-realm.md), rule 7, proposed), which the tunnel server mints.
   - They are generated only when a physical source has contributed to the DRBG's state, and immediately after a reseed that counts at least 256 bits from healthy physical sources alone. This is modeled on SP 800-90C's RBG2(P), Method 1, but ASPIS doesn't claim RBG2(P): its sources aren't validated ([0076](0076-the-entropy-service.md), rule 7).
   - If no physical source is healthy, the request is refused at once with the eventcount to wait on, the caller's runtime waits, and the service reports what it is waiting for. **The key service is the exception:** one thread serves all its clients, so it doesn't wait in its runtime. It says in its `status` that it waits for entropy, goes on answering, and asks again within 5 seconds ([0086](0086-key-records-and-the-key-service.md), rule 8, proposed).
   - **Every key that the key service stores is made in this way,** the node's operational key too, which isn't in the list above ([0086](0086-key-records-and-the-key-service.md), rule 8, proposed).
   - A long-lived RSA key takes 48 octets from the root for its seed, under this rule's conditions. `aspis-crypto` expands them with rule 8's DRBG to search for primes ([0069](0069-cryptography-libraries.md), rule 3). The search can fail, and the caller then asks for a fresh seed.
   - The random values beside a volume's key aren't long-lived keys: the prefixes of its blocks' numbers and the nonce of its lock. They come from the generator as any other output does, after the gate (rule 2). The salt and the step in its lock are the boot stub's (rule 3).
   - On a first boot the key service mints the genesis key as soon as this rule allows.
   - The genesis key is stored durably before any ID under its authority is written durably, and before enrollment. A crash between minting and storing loses only a key that nothing references, and the next boot mints again.
6. **Creating a realm is a ceremony.**
   - Creating a realm mints its CA root and intermediates, its federation keys, if it needs any then, and its tree-signing key. It is never an automatic step of a node's first boot.
   - The key service has no purpose for a federation key yet ([0086](0086-key-records-and-the-key-service.md), rule 7, proposed). One that is made after the ceremony follows rule 5 like any other key, and needs no second ceremony.
   - It is an explicit ceremony, on a node that meets rule 5.
   - The ceremony may mix in entropy from outside, for example from an HSM (hardware security module), but never credits it.
7. **Each process gets a child generator.**
   - A process that needs randomness gets its own child DRBG, instantiated from the root with 384 bits of seed material. This is SP 800-90C's RBGC tree.
   - Requests for prediction resistance go to the root.
   - The child generator lives in the process's own memory, in pages that `fork` never copies. It re-instantiates when its state is zero or the root's generation word, which counts the root's reseeds and the restores that the service noticed, has changed ([0076](0076-the-entropy-service.md), rule 8).
   - Any other RSA key takes its 48 octets from the child generator of the process that makes it.
8. **The DRBG is HMAC_DRBG with SHA-512** (SP 800-90A Rev. 1): the DRBG built on HMAC (hash-based message authentication code) with the Secure Hash Algorithm's 512-bit function. `aspis-crypto` implements it ([0069](0069-cryptography-libraries.md), rule 2).
   - CTR_DRBG (the counter-mode DRBG) is ruled out because the Pi 4 has no AES (Advanced Encryption Standard) instructions.
   - When SP 800-90A Rev. 2 is final, ASPIS moves to its SHAKE-based DRBG, using the agility of [0003](0003-hybrid-post-quantum-cryptography.md) rule 5.
9. **The root DRBG reseeds** on a timer, from every second early in boot up to every 60 seconds, and a due reseed never blocks output ([0076](0076-the-entropy-service.md), rule 6). It also reseeds before giving any further output after:
   - a detected restore or clone ([0001](0001-object-identifiers.md), rule 5);
   - a resume from suspend;
   - a change of VM generation, where the hypervisor reports one. QEMU's Arm `virt` machine reports none.
   - After any of these, ordinary output pauses until that reseed. It is the only pause of ordinary output after the gate. Each detection also advances the service's restore eventcount, which the key service watches to decide, under [0001](0001-object-identifiers.md), rule 5, whether the node takes a new authority (C25).
10. **The POSIX (Portable Operating System Interface) interfaces wait at the gate too.** `getrandom`, `getentropy`, `/dev/random` and `/dev/urandom` all block until the gate opens, and never after, except during the pause after a detected restore, resume or VM-generation change (rule 9; [0012](0012-posix-compatibility-layer.md)).
11. **Images carry no secrets.** A boot or disk image never contains a genesis key, a CA key or a credited seed. Every node mints its own keys after the gate.
12. **Each platform gets a physical source.**
    - QEMU configurations always attach a virtio-rng device.
    - The Pi 4 gets a user-space driver for its SoC generator.

## Consequences

- **A first boot can wait.**
  - A node with no credited source never opens its gate.
  - A QEMU guest whose CPU lacks FEAT_RNG and has no virtio-rng never opens the gate: jitter is credited 0 on QEMU ([0076](0076-the-entropy-service.md), rule 2). On `max`, which [0036](0036-qemu-configuration-and-test-builds.md), rule 3 runs on every change, `RNDRRS` opens it.
  - This failure is intended: a node that can't get entropy mints no keys.
- **Boot order is fixed.** The entropy service and the RNG (random number generator) drivers start before the key service, the network server and anything that mints IDs. Storage starts after the gate, and mixes in the persisted seed then, uncredited ([0076](0076-the-entropy-service.md), rule 11; [0073](0073-the-root-server-and-the-boot-manifest.md), rule 4).
- **A crash of the entropy service reboots the node.** A restarted service would have lost its generator's state and closed the gate again ([0082](0082-supervision-of-system-servers.md), rule 2).
- **The Pi 4 needs a driver before it can enroll.** Its SoC generator's noise source isn't publicly documented, so its credit rate starts conservatively.
- **Cloned SD (Secure Digital) cards are safe**, because images hold no keys and persisted seeds are never credited.
- **Time is the other first-boot gate.** The Pi 4 has no battery-backed clock, so enrollment also waits for authenticated time ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 7; [0020](0020-realm-certificate-authority.md)). [0088](0088-time-on-a-node-and-between-nodes.md), rule 8, proposed, lists what waits for it. The node starts without it, and refuses only what needs a date.
- **IDs before the gate need no randomness.** Only reserved IDs are used before the gate (rule 3), and they, like the node's well-known IDs, have the random field 0 ([0070](0070-the-object-id-format.md), rule 6). Rule 5 orders storing the genesis key before any ID under its authority is written.
- **Reproducible tests** need a seed hook in test builds that production builds can't contain.

## References

- [Entropy and the first keys: design note](../design/entropy-and-first-keys.md)
- [NIST SP 800-90C](https://csrc.nist.gov/pubs/sp/800/90/c/final), [SP 800-90A Rev. 1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final), [SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final)
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [Heninger et al., "Mining Your Ps and Qs" (2012)](https://factorable.net/)
