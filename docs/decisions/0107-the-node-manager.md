<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0107. The node manager

- **Status:** Accepted
- **Date:** 2026-12-26, updated 2027-01-01

## Context

A person who is logged in to a node wants to know its date, its network and its servers, to read its log, to set its clock and to turn it off. The commands for this are in [0105](0105-the-command-language.md): `date`, `netstat`, `pst`, `logs`, `calendar` and `shut`.

The servers that know these things, or do them, take sessions from the boot manifest alone:

- the root server's `aspis.root/1`, which shuts the node down ([0081](0081-shutdown-reboot-and-power.md), rule 3), and its `aspis.status/1` ([0096](0096-logs-crash-records-and-health-on-one-node.md), rule 11);
- the time service's `aspis.time/1`, and the group of `aspis.time.control/1` that sets the clock ([0088](0088-time-on-a-node-and-between-nodes.md), rule 3);
- the IP server's `aspis.net.udp/1` ([0089](0089-node-networking.md));
- the kernel's log ring ([0042](0042-log-ring-and-panic-path.md)).

They start before the policy decision point, and most of them must work without it. Whoever holds such a session may do all that it is for. So a person can't be given one.

The ways that were compared:

- **Each of these servers checks people itself.** The root server and the time service would then depend on the policy decision point, which they start or give the date to. The kernel's log has no server that could ask.
- **The shell holds the sessions.** Then every person who has a shell has them.
- **One server holds them, and checks each person** (chosen). It is one more program that must be trusted, and the only one that joins people with these rights.

The project owner accepted this record on 2026-12-31. **What they decided in it:**

- The node manager checks whether a person may turn a node off, and the root server asks no policy decision point (rules 4 and 7; 2026-12-30).
- Its share in production is 5% of core 1 (Consequences; 2026-12-30).
- It may read the system log, to show it to people who may see it (rules 5 and 9; 2026-12-31).

**Everything else in this record is Claude's default.**

## Decision

1. **The node manager is the one server through which a person asks something of a node, or does something with it.** It serves `aspis.node/1`, and no person and no person's program gets a session with the servers behind it.
2. **It has one object, the node,** which is `0xf000` under the node's authority ([0050](0050-ids-for-kernel-objects.md), rule 6), of the type `aspis.node`.
3. **Every bind needs tokens.** The node manager checks them, and asks the policy decision point about the person, as [0099](0099-the-token-profile-and-login.md), rules 24 to 28, say. It has no grant that gets anything without tokens. Whoever may not see the node is told that it isn't there.
4. **There is one action group for each command,** since a person is allowed or refused by group. None includes another.

   | Group | Command | What the node manager asks |
   |---|---|---|
   | `time` | `date` | the time service |
   | `set_time` | `calendar` | the time service's control |
   | `network` | `netstat` | the IP server |
   | `servers` | `pst` | the root server's `aspis.status/1`, and the process manager's ([0113](0113-the-process-manager-and-a-logins-programs.md), proposed) |
   | `logs` | `logs` | the kernel's log ring |
   | `shutdown` | `shut` | the root server's `aspis.root/1` |
   | `fonts` | `lfont` | the font service's `aspis.font/1`, its list and what its font disk has ([0109](0109-fonts-are-bound-late.md)) |
   | `set_fonts` | `fl`, `dlfont`, `stfont` | the same, to load a font, take one away and choose the one of windows |

   In a new realm, administrators have all of them on each node, and every person whom the realm knows has `time`, `network`, `servers` and `fonts` ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11).
5. **What it holds comes from the boot manifest:** grants on the policy decision point (role 6), the time service (`read`), its control (`confirm`), the IP server (`observe`), the entropy service (`draw`), the font service (`read` and `change`, without waiting for it) and the process manager (`programs`, for `aspis.status/1`), and the routes `root`, `status`, `log_read` and `log` ([0073](0073-the-root-server-and-the-boot-manifest.md), rules 5 and 8). It is `never_debug`, since a debugger would have all of this.
6. **Setting the clock back takes a second question.** A time before the clock's floor is refused with `before_floor`, which names that floor, unless the request has `go_back`. The shell sends `go_back` only after the person has answered a question that names the floor. Once the clock is set, the node manager asks for the date anew at once, since tokens are judged by it.
   - **It can't give a node its first date.** Without a date no token can be checked, so nobody gets in. The ceremony asks for the first date. On a node that has lost its date, the login pad asks an administrator ([0099](0099-the-token-profile-and-login.md), rule 20). *Both are built, in test images.*
7. **A shutdown by a person has the reason `operator`.** `aspis.root/1` has no field for a person.
8. **The node manager's log says who** turned the node off, set its clock, or loaded, took away or chose a font, by object ID. It knows no names. That line is lost when the node goes off, until the log is kept on the disk (rule 9).
9. **A search of the log reads the kernel's ring** and keeps nothing between two answers. The caller sends back the place to go on from.
   - It gives at most 10,000 lines in all, 32 in an answer, and says how many were overwritten while it ran.
   - Characters that would act on a screen are taken out of every line.
   - A line's date is the time service's best guess from the line's count. A search by date is refused with `no_date` while the node has none.
   - The ring holds what was written since the node started. The log collector's store will hold more ([0096](0096-logs-crash-records-and-health-on-one-node.md), C74).
10. **One thread serves everybody,** so no caller may hold it for long.
    - **A change of the fonts is a task at the font service,** since the check of a file may take many seconds. The command asks how it goes, and the node manager waits for none.
    - Each call to another server has 3 s, and all that one request makes have 10 s together. After that the answer is `no_answer`, which says that what was asked may have been done. The node manager never repeats a change by itself. `servers` answers with the entries that it has by then, and the caller asks for the rest.
    - **`servers` has the programs too** (C49a; [0113](0113-the-process-manager-and-a-logins-programs.md), rule 14, proposed). They come after the servers, with the kind `program`: so far these are the shells. The grant on the process manager says `start_without`, so a node that has none, or whose process manager doesn't answer, shows its servers alone. Whoever may use `pst` sees the programs of whoever is logged in at the screen, by name and state, and not whose they are or what they do.
    - It serves at priority 120, as the process manager does, which it calls: no server may call one that runs lower ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 8).
    - It has 2 grants and 16 sessions at most, and 4 buffers for long answers.
    - **One person has at most 6 of the sessions.** The next one ends that person's session that was used least recently ([0099](0099-the-token-profile-and-login.md), rule 28).
11. **A node goes on without it.** It is restarted when it ends, it isn't critical, and a boot doesn't wait for it ([0082](0082-supervision-of-system-servers.md), rule 2). The power key and the boot monitor still turn the node off.
12. **`aspis.node/1` can be called on the same node alone** (`[local]`), since its times are values of the node's count. It stays unpublished until the shell's commands have used it.

## Consequences

- **It is built, and runs in test images alone** (C39a): `crates/node-manager` and `programs/node-manager`. No production table has it. A production build says that nobody knows yet which node this is, and ends. Before production has it, it needs the policy decision point with a tree in the node's store, the node's identity from the key service, and a person who can log in.
- **It has much of what matters on a node.** A fault in it could shut the node down, set its clock or show its log. It has no storage and no way to the network. What it can do to fonts reaches the screen of everybody on the node.
- **Its share in production is 5% of core 1** (the project owner, 2026-12-30), 1 ms in every 20 ms. In QEMU on the development Mac, with 4 cores, a bind took 0.34 to 0.63 s, and 0.22 to 0.41 s of that was the client's own signature. The administrator's first call on a session took up to 0.16 s, and the first page of the log 0.34 to 0.51 s. The guest's took up to 0.26 s, since they were the first of all. Nothing was measured on hardware.
- **It used 480,128 of its 1,048,576 octets of heap and 464,232 of its 786,432 octets of stack** in the boot test.
- **Its longest turn is 18 s,** by its limits and not by a measurement: a question about the session to a policy decision point that hangs, the date, and then 10 s for its own calls to the other servers. A bind takes up to 16 s. So the root server waits 60 s for its answer that it still takes calls.
- **Every other manager notices a clock that was set up to 5 s later** ([0099](0099-the-token-profile-and-login.md)). A person who binds something else just then may be refused, and a second try works.
- **Records that changed with this one:** 0036, rule 5; 0070, rule 5; 0073, rules 2, 5, 6 and 8; 0081, rule 3; 0082, rules 2 and 7; 0085, rule 9; 0088, rule 3; 0092, rules 2 to 4 and 11; 0096, rule 11; and 0099, rule 27.
- **Still open:**
  - its priority in production: 120 in test images;
  - whether a shutdown's record should name the person, which takes a field in `aspis.root/1`;
  - commands for a node from another node of the realm (C29's calls carry no person's tokens yet);
  - which programs `pst` shows whom, once commands are programs (C49a's second half) and a node has more than one person at a time;
  - how a node's administrator changes the limits on windows and shells, which the project owner decided on 2026-12-31 that they can ([0106](0106-dm-pads-and-keys.md), rule 14, proposed; not built), and whether this server takes part in it.

## References

- [0042. The log ring and the panic path](0042-log-ring-and-panic-path.md); [0050. IDs for kernel objects](0050-ids-for-kernel-objects.md); [0070. The object ID format](0070-the-object-id-format.md); [0073. The root server and the boot manifest](0073-the-root-server-and-the-boot-manifest.md); [0081. Shutdown, reboot and power](0081-shutdown-reboot-and-power.md); [0082. Supervision of system servers](0082-supervision-of-system-servers.md); [0085. Cedar schemas](0085-cedar-schemas-and-the-authzen-profile.md); [0088. Time](0088-time-on-a-node-and-between-nodes.md); [0089. Node networking](0089-node-networking.md); [0092. The node PDP](0092-the-node-pdp-and-the-policy-service.md); [0096. Logs, crash records and health](0096-logs-crash-records-and-health-on-one-node.md); [0099. The token profile and login](0099-the-token-profile-and-login.md); [0105. The command language](0105-the-command-language.md); [0109. Fonts are bound late](0109-fonts-are-bound-late.md)
- `interfaces/aspis/node/v1.idl` and `interfaces/aspis/status/v1.idl`
