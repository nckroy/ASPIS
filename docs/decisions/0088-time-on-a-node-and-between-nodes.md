<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0088. Time on a node and between nodes

- **Status:** Proposed
- **Date:** 2026-12-22

## Context

Certificates and tokens have dates, so a wrong clock opens or closes access. [0015](0015-jwt-tokens-and-oidc-identity.md), rule 7 makes authenticated time a requirement. The [design backlog](../design/design-backlog.md), D77, and the call-language specification, [L34](../design/call-language.md#l34-wall-clock-times-in-messages) and [L38](../design/call-language.md#l38-clock-skew-injection), ask how it works, how a date is written in a message, and how tests make a clock wrong.

Accepted records constrain the answers:

- **The kernel knows no date.** A time service in user space tells it. Deadlines and log records use the node's count, which starts near zero at boot and never goes back ([0051](0051-scheduling-timers-and-deadlines.md), rules 5 and 6).
- **Time doesn't come from firmware.** On QEMU, the machine emulator that ASPIS runs on first, a driver reads the PL031, Arm's real-time clock part. The Raspberry Pi 4 has no such clock ([0039](0039-no-uefi-runtime-services.md), rule 4).
- **Setting the clock must not need a certificate that the node can't check yet** ([0020](0020-realm-certificate-authority.md), Consequences).
- **The first node has nobody to ask.** It makes the realm. Later nodes can ask it.

The work is in two parts. C34a is one node's own clock, which the secure transport (C29) and the realm ceremony (C35) need. C34b is time between nodes, which needs C29 ([build plan](../design/build-plan.md)).

The options considered:

- **Where the first node's time comes from.** The administrator vouches for it (taken here). Public Roughtime servers ([RFC 10049](https://www.rfc-editor.org/rfc/rfc10049), experimental) work without a person, but outsiders see the node's address. Their signatures aren't safe against quantum computers, as section 9.5 of the RFC says. Public servers with Network Time Security (NTS, [RFC 8915](https://www.rfc-editor.org/rfc/rfc8915)) are more precise. They have the same exposure, and need a kind of certificate check that ASPIS doesn't have.
- **What a service without a time answers.** A refusal (chosen), or its best guess with a warning. A caller can forget to look at a warning.
- **How far a hardware clock may move the date.** A fixed window around what a person vouched for (chosen). A limit on each step, or a budget that fills up again every hour, can be got around in small steps.
- **Setting the hardware clock.** Its error is kept as an offset (chosen), and the clock is never written. QEMU forgets a write at its next start, and a driver that only reads needs less authority.
- **A date in a message.** Seconds and nanoseconds in two fields (chosen). One 64-bit count of nanoseconds ends in 2262 or 2554, and an unsigned one can't reach before 1970.

Claude drafted this record. **Its choices are Claude's defaults. The project owner hasn't decided any of them.** One question is the project owner's to answer first, and is open: **where the first node gets the time (Q17).** Rule 3 takes the recommendation given with that question. The edits of accepted records that this one needs are a commit of their own, so that they can be refused alone.

## Decision

**What is built.** C34a's interfaces and logic are built and tested on the host: `interfaces/aspis/time/` and `crates/time` (`aspis-time`). **No program uses them yet.** The time service, the PL031's driver and the stored object come with the rest of C34a, after the root server, the drivers and the storage server. Nothing of C34b is built.

| Rule | Whose | Built on the host | Not built |
|---|---|---|---|
| 1. The date | C34a | The type and its check, and its use in the tree's records | A program that stores a date, and a published interface that uses the type |
| 2. The time service | C34a | The interface, the states, the client | The service |
| 3. The first node's time | C34a | What a confirmation does | The screen that asks a person (C35) |
| 4. The first call | C34b | | All of it |
| 5. The floor and the window | C34a | The rules, the record's form, its reading and writing | The driver, the stored object |
| 6. Several sources | C34b | | All of it |
| 7. Tolerance | C34a | The leeway | Its users: C29, C36, C37 |
| 8. What waits | Each chunk in the table | | All of it |
| 9. Leases | C40, C50 | | All of it |
| 10. Tests | C34a, C34b | The seeded tests | QEMU's part, the hook, lying servers |

1. **One type for a date.**
   - It is `date` of `aspis.time.date/1`: `seconds`, an `i64` of seconds since 1970-01-01T00:00:00Z in Coordinated Universal Time (UTC), and `nanos`, a `u32` below 10^9. Every interface that sends or stores a date is to import it, as `aspis.tree.record` does ([0084](0084-the-authorization-trees-format.md), rule 9, proposed). One doesn't yet: `aspis.keys.record` ([0086](0086-key-records-and-the-key-service.md), proposed) has a type of its own with the same octets, which `aspis.keys.manage` uses too. It is to import this one before it is published.
   - **A date that isn't known is an absent field,** never zero.
   - **There is no field for leap seconds,** and the count leaves them out. Continuous UTC takes effect on 20 May 2027 ([CGPM 2026, Resolution 5](https://www.bipm.org/en/cgpm-2026/resolution-5), of the General Conference on Weights and Measures).
   - The type can't say every limit. `aspis_time::Date` checks a date that comes from elsewhere: from 1970 to the end of 9999, with fewer than 10^9 nanoseconds.
   - The type has a file of its own, because a published interface may import only published ones ([call-language specification](../design/call-language.md#the-lock-and-the-canonical-form)). It can be published before the time service's methods are settled.
2. **The time service says what the date is, and how sure it is.** Its interface is `aspis.time/1`.
   - **`now` answers only when there is a time that may be relied on.** Otherwise it refuses, with `no_time` and the state. `status` gives the best guess, for people and logs.

     | State | When | `now` |
     |---|---|---|
     | `unset` | No time was accepted in this run of the service | Refuses |
     | `synchronized` | A trusted clock agreed in the last 35 seconds, and the uncertainty is at most 5 seconds | Answers |
     | `holdover` | There is a time, but no clock agrees with it now, or there is none | Answers, less and less sure |
     | `unsynchronized` | The uncertainty has passed 60 seconds, or the clock jumped (rule 5) | Refuses |

   - `wait_points` gives an eventcount that advances at each change of state, so nobody has to ask again and again.
   - **The uncertainty is measured against what the administrator vouched for, not against true UTC.** On a realm's first node there is nothing else to compare with. A clock that was confirmed 10 minutes wrong, and has kept to that since, says that it is sure. How the hardware clock drifts later isn't in the uncertainty either.
   - **Time in which the machine stood still isn't in the uncertainty until a reading shows it.** A laptop sleeps, or a virtual machine is paused or goes back to a snapshot, and the node's count stands still. `now` is then behind by all of that, and still says that it is sure: until the hardware clock is read again, up to 10 seconds later, and for as long as there is a date if no clock is read. Nothing bounds this error. A pause of 30 days gives a date that is 30 days old. So a certificate or a token that has expired meanwhile can pass in those seconds. Whether C29 waits for a fresh reading after such a gap is C29's to decide. The interface doesn't say how old the last reading is.
   - **How it grows.** The node's count is taken to drift by at most 100 parts per million, 8.6 seconds a day. That number is a guess for every machine, until C63 measures the Pi 4. A confirmed time starts with 1 second of uncertainty. An honest reading of a trusted clock leaves at most 3 seconds. Without a clock, `now` refuses after 6.6 to 6.8 days.
   - **A date may step back a little** from one call to the next. It is for dates. Whoever measures how long something takes uses the count ([0051](0051-scheduling-timers-and-deadlines.md), rule 6).
3. **The first node's time is vouched for by its administrator (open, Q17).** ASPIS contacts no outside time server unless it is told to.
   - **Nothing is believed before that.** A hardware clock that nobody vouched for changes nothing.
   - `confirm` of `aspis.time.control/1` says that at a given count it was a given time. "Yes, the clock is right" and "no, it is …" are the same call. An answer may take up to an hour.
   - **An answer is refused as `clock_moved` if nothing says that the count has kept up since the moment it speaks of.** The machine may have slept while the person was being asked, and then their answer is behind by all of the sleep. The service holds each reading of the hardware clock, trusted or not, against all the ones before. If one doesn't fit, the clock and the count have moved apart, and an answer about an earlier moment is no longer right. The same goes for a moment before the run's first reading. The person is asked again. If the clock keeps jumping, they give the time themselves, with the count at which they gave it.
   - **It vouches for the hardware clock too,** if that was read in the last 35 seconds. The clock is trusted from then on, with the difference as its offset. The offset isn't rounded away when it is small. Its own error, at most 2.2 seconds, is kept with it and is a part of every later uncertainty.
   - **If it wasn't read in the last 35 seconds, no clock is trusted from then on,** whatever was before, and that is stored. A node whose clock had been trusted for months then has no date after its next start, until a person confirms one. This can happen when somebody confirms while the clock's driver is starting again. So whoever confirms looks at `trusted` afterwards.
   - **The offset is stored only when the next reading has agreed.** The reading beside the confirmation may have come before a pause, or may be the one time that a driver lied. A confirmation is written at once, with the floor alone, and the offset follows some 10 seconds later. `trust_stored` says that it is on the disk. If the next reading doesn't agree, nobody can tell whether the offset or the time is wrong: the clock isn't trusted any more, `now` refuses, and the person is asked again. A new run then has no date either.
   - **A confirmation below the build date is refused, and so is one below the floor (rule 5).** `go_back` lets a person lower the floor, never below the build date. Without it, a wrong year that someone confirmed would be for ever.
   - Confirmations are numbered in each run of the service. The ceremony ends only when its own number is on the disk, and with it the offset, if the node has a clock.
   - What a source is follows from its grant's role, never from what it says. Only the ceremony's grant has the group `confirm`.
4. **The first call to another node (C34b).**
   - A new node asks for the time over ASPIS's own Transport Layer Security (TLS). The call has its own name in TLS's Application-Layer Protocol Negotiation ([RFC 7301](https://www.rfc-editor.org/rfc/rfc7301)), and such a connection carries nothing but the time.
   - The node checks everything about the certificates except the dates. Then it gets the time, and checks the dates against it. If they don't hold, it throws the time away.
   - Later it asks every 15 minutes, over ordinary connections. It calls the same `now`.
5. **A floor, and a window.** They limit what a false time can do.
   - **The floor is a date that no answer is below.** It is the image's build date, or the last stored one if that is later. Each confirmation sets it to the earliest that it can be, and so does an hourly write while there is a time. Only `go_back` lowers it. So a certificate that expired before the floor is refused, whatever the clock says.
   - **The window.** The *anchor* is the time that the last confirmation gave, or the first reading of this run, moved on by the count. A reading must lie wholly within 60 seconds of it, and 100 parts per million of the time since. Only a confirmation or a new run sets a new anchor. So how often a driver reports, and in what steps, makes no difference.
   - **A reading outside the window means that the clock jumped,** in either direction, and also if the reading is below the floor. `now` refuses until a person confirms a time, the service starts again, or the clock is back inside the window as it was at the jump. Waiting doesn't end it.
   - **A reading inside the window and below the floor is passed over.** The clock is a little behind. `now` goes on from the last good reading, in `holdover` after 35 seconds, until the clock is above the floor again. At the start of a run there is no window yet, and every reading below the floor is passed over.
   - **The first reading of a run may be at most 400 days above the floor.** Past that, a person has to confirm. Otherwise one bad clock would raise the stored floor by years.
   - **What a driver that lies can still do:**
     - before anybody has vouched for its clock, nothing;
     - within a run, move the date by up to 60 seconds and 8.6 seconds for each day since the anchor, and make the uncertainty look smaller than it is;
     - around a confirmation, give an offset that is wrong by any amount. It has to tell the same lie before the question, beside the answer and after it, and the person has to confirm a time that the clock doesn't show. One false reading isn't enough. **Such an offset outlives the driver that lied:** when the clock then says the truth, that is a jump, but a new run believes it;
     - **at a start, choose any time from the floor to 400 days above it.** The floor follows, and is stored. It can do that again at the next start. On a first node only a person who looks can tell, and `go_back` undoes it.
   - **What is stored** is the floor, in seconds, and how to trust the hardware clock: its offset and the offset's error. It is attribute `0x100` of the node's own object `0xf002`, which has size 0, so no memory is mapped from it. Its manager's number in the store is `0x0218`, the interface's own.
   - **A record that nobody has read isn't overwritten,** since it may hold a higher floor. Only a person's confirmation may replace one that can't be read: one that doesn't decode, or one that the store calls damaged twice. A failed try is repeated after 5 seconds, then after twice as long each time, up to 5 minutes, for as long as the service runs. During the first try, at most 120 seconds, `confirm` is refused as `loading`.
   - **A stored record may arrive after a confirmation,** when the disk or the node's identity was late. Then the record's trust is dropped, and its floor is held against **the latest that it could be when the person confirmed, as it was then**:

     | The stored floor | What happens |
     |---|---|
     | Not later than that | The confirmation stands. The floor is the later of the two, and is written |
     | Later than that | The person gave a time below a floor that nobody could show them. The floor is the record's, there is no time, and they are asked again. The confirmation is never written |

     So a late record does what the confirmation would have done with the record there. **It isn't held against the estimate at its arrival.** That can be minutes wide by then, and a floor inside it would leave a date that is sure of itself, ahead of the trusted clock, and wrong. The seeded tests showed that with an earlier form of this rule. The present form had no honest reading refused after a late record, in 20,000 seeded runs.
     - A `go_back` given before the record came doesn't count. Nobody knew that floor.
     - If a lying driver has led the date below the late floor since the confirmation, the second row applies too.
   - **An old disk brings an old floor and an old offset.** The old floor makes the check weaker. **The old offset can make the date wrong, while the service says that it is sure:** if the hardware clock was corrected, set or replaced since that disk was written, the date is wrong by the difference, up to 400 days above the old floor. Nothing on the node can tell. So whoever restores a disk confirms the time again.
6. **Several sources (C34b).** With three or more, the time is what the majority agrees on. Two that disagree leave the node `unsynchronized`.
7. **Tolerance.**
   - **A token's dates get a leeway:** the clock's uncertainty, but at least 5 seconds and at most 60. Past 60 seconds `now` refuses, so a check that needs a date fails, and work on the node goes on.
   - **A certificate's dates get none.** They are compared with the best guess. A certificate starts 60 seconds before it is issued ([0083](0083-the-certificate-profile-and-its-library.md), rule 8, proposed), and is to be renewed long before it ends. So leeway would only add risk.
8. **Everything starts without a time, and only what needs a date is refused.** The refusal is at once, and the time service has an eventcount to wait on (rule 2). Nothing in the boot waits for a person.

   | Without a time | |
   |---|---|
   | The boot, the servers, calls and deadlines on the node, storage, the entropy gate | Go on |
   | Log records | Carry the count. A reader turns it into a date once there is one |
   | The node's key and its UUID (C25) | Are made |
   | A new file (C23) | Has no creation date |
   | Signing a root of the authorization tree (C30a) | **Goes on, without a date.** So a revocation never waits for a clock ([0084](0084-the-authorization-trees-format.md), rule 11, proposed). How stale a root without a date counts is C30a's |
   | The realm ceremony (C35) | Asks the administrator for the time first, before it makes any key of the realm |
   | Issuing a certificate, the founding node's first one included (C25, C35, C36) | Refused |
   | Connections that need a certificate's dates (C29) | Refused, but for the first call (rule 4) |
   | Checking a token (C37, C39), and enrollment (C36) | Refused |

9. **Leases use durations, never dates.** A holder counts from before it asked, and the one who grants counts from when it answered, each on its own count. The only clock error that matters is then how far two counts drift apart, 2 milliseconds in 10 seconds at 100 parts per million each. The design research proposes a margin of 10 milliseconds on a lease of 10 seconds. A paused machine breaks any such margin, since its count may stand still, so a lease also needs a fencing number that grows with each holder. The lease protocol is still C40's and C50's (D87).
10. **Tests make clocks wrong in four ways.**
    - Seeded tests on the host run the clock and its record in a model of the world: clocks that drift and jump, machines that pause at any moment, also while a person is being asked, disks that fail, and drivers that lie.
    - QEMU's `-rtc base=` starts the PL031 at another date. A test counts it from the build date, never from a fixed one, which would be in the past one day.
    - A hook in the time service makes the date wrong without its knowing. Only test builds have it.
    - Servers that lie about the time (C34b).

## Consequences

- **D77 is settled in part if this record is accepted,** and L34 and L38 with it. The exact protocol of rules 4 and 6 is C34b's to write down.
- **A realm on a single Pi 4 needs a person after every power cut,** or a small add-on with a battery-backed clock. Its clock is gone when the power is, and there is no other node to ask.
- **A paused virtual machine uses up the window.** Its count stands still, and the hardware clock doesn't. After about 55 seconds of pauses in one run, in one piece or several, dates are refused from the next reading on, until a person confirms or the node starts again. Until that reading they are given, and are wrong by the pause (rule 2). Each day allows 8.6 seconds more. A looser rule would let a broken driver move the date by as much.
- **After a short pause the uncertainty can be too small, even once the clock was read again.** The date is then within 6 seconds of what the clock and its offset say, by the constants, until a later reading corrects it. The seeded tests saw up to 2.9 seconds.
- **A short pause around a confirmation can go into the offset without a sign,** and stays there. What two readings can hide is about 4 seconds, if the clock was read in the hour before, and 17 seconds more for each day in which it wasn't.
- **A pause while a person is asked, on a node whose clock isn't read, is never noticed.** The date is behind by it until somebody confirms again.
- **If the hardware clock stops together with the count, no pause is ever seen.** QEMU can be told to do that, with `-rtc clock=vm`. By default its clock follows the host's.
- **A count that is wrong by more than 100 parts per million shows as a jump after days,** not as a wrong date. At 200 it takes about a week.
- **On QEMU the host tells the time,** and can lie. It can also read the guest's memory.
- **Whoever can write the disk can make the hardware clock trusted.** They can also take the node's keys, while those aren't sealed.
- **Hard to change later:** the date's form once it is published or stored, and the stored record's place and form once a real node has one. A new form can take another attribute. The limits are constants, and the time service's two interfaces stay unpublished until C29 and C35 have used them.
- **Accepted records change with this one,** in a commit of their own:
  - [0015](0015-jwt-tokens-and-oidc-identity.md), rule 7 names this record as the design.
  - [0021](0021-entropy-before-keys.md), Consequences, says that the node starts without a time.
  - [0039](0039-no-uefi-runtime-services.md), rule 4 counts what the founding node's administrator vouches for as authenticated. Without that edit the first node can never have authenticated time.
  - [0051](0051-scheduling-timers-and-deadlines.md), rule 6 cites this record.
  - [0062](0062-core-rules-big-endian-fixed-width.md), Consequences, says where L34 is answered.

  [0070](0070-the-object-id-format.md), rule 5 got its rows with the interfaces: `0x0218`, `0x0228`, `0x0229` and the node object `0xf002`.
- **Three more edits wait for the programs:** [0036](0036-qemu-configuration-and-test-builds.md), rules 2 and 6 (rule 10's test settings), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6 (the PL031's driver) and [0082](0082-supervision-of-system-servers.md), rule 2 (what happens when the service or the driver ends).
- **Still open:**
  - Q17, above. If the answer is public time servers, they become one more kind of source, and rule 3 changes. C34a's code stays;
  - which nodes a node asks, and where it learns of them (C34b, C76);
  - on which boards the 100 parts per million hold (C63).

## References

- [RFC 8915, Network Time Security for the Network Time Protocol](https://www.rfc-editor.org/rfc/rfc8915)
- [RFC 10049, Roughtime](https://www.rfc-editor.org/rfc/rfc10049), experimental, October 2026
- [RFC 7301, TLS Application-Layer Protocol Negotiation](https://www.rfc-editor.org/rfc/rfc7301), updated by [RFC 8447](https://www.rfc-editor.org/rfc/rfc8447)
- [CGPM 2026, Resolution 5](https://www.bipm.org/en/cgpm-2026/resolution-5), on continuous UTC
- [Arm PrimeCell Real Time Clock (PL031), Technical Reference Manual](https://developer.arm.com/documentation/ddi0224/latest/), DDI 0224, and [QEMU 11.1.3's `pl031.c`](https://gitlab.com/qemu-project/qemu/-/blob/v11.1.3/hw/rtc/pl031.c)
- [0015. Security tokens](0015-jwt-tokens-and-oidc-identity.md); [0020. Realm certificate authority](0020-realm-certificate-authority.md); [0021. Entropy](0021-entropy-before-keys.md); [0039. No UEFI runtime services](0039-no-uefi-runtime-services.md); [0051. Scheduling, the timer and deadlines](0051-scheduling-timers-and-deadlines.md); [0067. The ASPIS IDL](0067-the-aspis-idl.md); [0070. The object ID format](0070-the-object-id-format.md); [0077. The object store](0077-the-object-store-and-the-storage-servers.md)
- [Design backlog](../design/design-backlog.md): D77, D87
- [Call-language specification](../design/call-language.md#open-questions): L34, L38
