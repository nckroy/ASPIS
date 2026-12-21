\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

------------------------------ MODULE ReplyCache ------------------------------
(***************************************************************************)
(* The call protocol's reply cache (ADR 0071, rules 1 to 6; call-language *)
(* specification, "Request IDs" and "The reply cache"; ADR 0068, rule 10): *)
(* a request that changes something runs at most once, though its client   *)
(* may send it again under the same request ID, though a queued message    *)
(* arrives late, and though the server forgets an answer as soon as the    *)
(* kernel says that a caller on the same node has it.  specs/README.md     *)
(* maps each property to the rule it checks.                               *)
(*                                                                         *)
(* One badge, whose holder makes one call for each ID in Ids, and sends    *)
(* each up to MaxSends times.  The whole state is one record, s, and every *)
(* action is written as s' = [s EXCEPT ...], so that a state projected     *)
(* from the Rust (crates/call) is one expression.                          *)
(*                                                                         *)
(* The kernel, or a network server, carries one copy of an ID at a time:   *)
(* the client waits for one kernel call.  A remote session's network       *)
(* server may lose an answer, and may rebuild a deadline up to Skew later  *)
(* than the client's.  Copies that a network delays past their call's end  *)
(* aren't modeled: C29 builds the network server that must prevent them.   *)
(*                                                                         *)
(* The server may run several requests at once.  C18's runs one at a time, *)
(* so its behaviors are a part of these.                                   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Ids,         \* request IDs, numbers from 1
    OneWay,      \* those whose method is one-way
    MaxSends,    \* how often an ID is sent
    Deadlines,   \* the deadlines a call may have, 0 for none
    MaxTime,     \* the last count at which a client starts a send
    Allowance,   \* how long past its deadline an answer is kept
    Window,      \* how long the answer to a call without one is kept
    KWindow,     \* how long after the first send the kernel carries a retry
                 \* of a call without a deadline
    Late,        \* how late the kernel's timer may take a queued call back
    Skew,        \* how much later a rebuilt deadline may be
    Cells,       \* cache cells
    WithHostile  \* whether another holder of the badge uses the same IDs

\* What limits::check asks of a server's Timing, and ADR 0071, rule 4 of a
\* network server.  At Allowance + 1 a rebuilt deadline is still safe: an
\* entry goes only when its time has passed.
ASSUME Timing ==
    /\ KWindow + Late <= Window
    /\ Skew <= Allowance + 1

ASSUME OneWay \subseteq Ids /\ 0 \notin Ids

Max(a, b) == IF a >= b THEN a ELSE b

\* No message arrives after this, and no method runs on after it.
LastArrival == MaxTime + Late
\* So every entry's time passes before the clock stops.
Horizon == LastArrival + Max(Window, Skew + Allowance) + 1
Time == 0..Horizon

Results == {"ok", "failed"}

VARIABLE s

(***************************************************************************)
(* now: the clock.  remote: the session is remote.  dl: each call's        *)
(* deadline in its header.                                                 *)
(*                                                                         *)
(* The client: sends, how often it sent the ID; first, when it did first,  *)
(* for a call without a deadline, whose retries need it; may, an earlier   *)
(* send of it may have run; out, what the call came to: "ok" or "failed",  *)
(* "nothing" for a refused or unreachable call, "unknown" for an           *)
(* indeterminate one, and "sent" for a one-way message that was delivered. *)
(*                                                                         *)
(* The kernel: fly, the send under way: queued until count kdl (0 for no   *)
(* deadline), served, when it was delivered and its caller waits, or       *)
(* answered, with the answer ans.                                          *)
(*                                                                         *)
(* The server: ent, the entry of the ID: running, done with result r, or   *)
(* seen, a one-way request's mark; for the client's own body, "a", or the  *)
(* other holder's, "b"; and when it goes, exp, which is 0 while a request  *)
(* without a deadline runs.  con: the kernel said that a caller has the    *)
(* answer.  free: cells.                                                   *)
(*                                                                         *)
(* History: runs, how often the client's request ran; res, how it ended;   *)
(* hostile, the other holder has used the ID.                              *)
(***************************************************************************)
NoFly == [st |-> "none", kdl |-> 0, ans |-> "none"]
NoEnt == [st |-> "none", dig |-> "a", r |-> "none", exp |-> 0]

Start(rem, dls) ==
    [ now     |-> 0,
      remote  |-> rem,
      dl      |-> dls,
      sends   |-> [i \in Ids |-> 0],
      first   |-> [i \in Ids |-> 0],
      may     |-> [i \in Ids |-> FALSE],
      out     |-> [i \in Ids |-> "none"],
      fly     |-> [i \in Ids |-> NoFly],
      ent     |-> [i \in Ids |-> NoEnt],
      con     |-> [i \in Ids |-> FALSE],
      free    |-> Cells,
      runs    |-> [i \in Ids |-> 0],
      res     |-> [i \in Ids |-> "none"],
      hostile |-> [i \in Ids |-> FALSE] ]

Init == \E rem \in BOOLEAN, dls \in [Ids -> Deadlines]: s = Start(rem, dls)

TypeOK ==
    /\ s.now     \in Time
    /\ s.remote  \in BOOLEAN
    /\ s.dl      \in [Ids -> Deadlines]
    /\ s.sends   \in [Ids -> 0..MaxSends]
    /\ s.first   \in [Ids -> 0..MaxTime]
    /\ s.may     \in [Ids -> BOOLEAN]
    /\ s.out     \in [Ids -> {"none", "nothing", "unknown", "sent"} \cup Results]
    /\ s.fly     \in [Ids -> [st: {"none", "queued", "served", "answered"}, kdl: Time,
                              ans: {"none", "refused", "sent"} \cup Results]]
    /\ s.ent     \in [Ids -> [st: {"none", "running", "done", "seen"}, dig: {"a", "b"},
                              r: {"none"} \cup Results, exp: Time]]
    /\ s.con     \in [Ids -> BOOLEAN]
    /\ s.free    \in 0..Cells
    /\ s.runs    \in [Ids -> 0..(MaxSends + 1)]
    /\ s.res     \in [Ids -> {"none"} \cup Results]
    /\ s.hostile \in [Ids -> BOOLEAN]

(***************************************************************************)
(* The client.                                                             *)
(***************************************************************************)
\* The call has no answer yet that spends its ID, and no send under way.
Between(i) == s.sends[i] > 0 /\ s.fly[i].st = "none" /\ s.out[i] = "none"

\* The kernel takes a message only before its deadline.
Send(i, kdl) ==
    /\ s.sends[i] < MaxSends
    /\ s.now <= MaxTime
    /\ kdl = 0 \/ s.now < kdl

Call(i) ==
    /\ s.sends[i] = 0
    /\ Send(i, s.dl[i])
    /\ s' = [s EXCEPT !.sends[i] = 1,
                      !.first[i] = IF s.dl[i] = 0 THEN s.now ELSE 0,
                      !.fly[i] = [NoFly EXCEPT !.st = "queued", !.kdl = s.dl[i]]]

\* The same ID and deadline (ADR 0071, rule 5).  A call without a deadline
\* gets one from the kernel, so that no copy outlives the window.
RetryLimit(i) == IF s.dl[i] = 0 THEN s.first[i] + KWindow ELSE s.dl[i]

Retry(i) ==
    /\ Between(i)
    /\ Send(i, RetryLimit(i))
    /\ s' = [s EXCEPT !.sends[i] = @ + 1,
                      !.fly[i] = [NoFly EXCEPT !.st = "queued", !.kdl = RetryLimit(i)]]

\* The kernel gives the call back without an answer: the client canceled it,
\* or its deadline passed.  It says whether the message was delivered.  A
\* remote caller may still wait when the server's answer has gone.
Stop(i) ==
    /\ \/ s.fly[i].st \in {"queued", "served"}
       \/ s.remote /\ s.fly[i].st = "answered"
    /\ s' = [s EXCEPT !.fly[i] = NoFly,
                      !.may[i] = @ \/ s.fly[i].st # "queued"]

\* The client reads its answer.  A refusal says that this send ran nothing,
\* and leaves the ID in use.  Any other answer spends it, even one that is
\* of no use, as when the kernel dropped its capabilities.
Receive(i) ==
    /\ s.fly[i].st = "answered"
    /\ LET a == s.fly[i].ans IN
       IF a = "refused"
       THEN s' = [s EXCEPT !.fly[i] = NoFly]
       ELSE \E o \in {a} \cup (IF a = "sent" THEN {} ELSE {"unknown"}):
              s' = [s EXCEPT !.fly[i] = NoFly, !.out[i] = o]

\* The client stops trying, and says what it knows of all its sends.
GiveUp(i) ==
    /\ Between(i)
    /\ s' = [s EXCEPT !.out[i] = IF s.may[i] THEN "unknown" ELSE "nothing"]

(***************************************************************************)
(* The server.                                                             *)
(***************************************************************************)
Expires(d) == IF d = 0 THEN s.now + Window ELSE d + Allowance

\* The answer reaches whoever waits, and the kernel says so, unless the
\* caller is a network server's.
Answered(st, i, a) ==
    IF i \in OneWay THEN [st EXCEPT !.fly[i] = [NoFly EXCEPT !.st = "answered", !.ans = "sent"]]
    ELSE [st EXCEPT !.fly[i] = [NoFly EXCEPT !.st = "answered", !.ans = a],
                    !.con[i] = @ \/ (~s.remote /\ st.ent[i].st = "done" /\ a \in Results)]

\* The server receives the request, with the deadline d.
Deliver(i) ==
    /\ s.fly[i].st = "queued"
    /\ s.now <= LastArrival
    /\ s.fly[i].kdl = 0 \/ s.now <= s.fly[i].kdl + Late
    /\ \E d \in IF s.dl[i] = 0 THEN {0}
                ELSE s.dl[i]..(s.dl[i] + IF s.remote THEN Skew ELSE 0):
       LET e == s.ent[i] IN
       \* Late: never run, and answered (rule 6).
       IF d # 0 /\ s.now >= d THEN s' = Answered(s, i, "refused")
       ELSE IF e.st = "none" THEN
            IF i \in OneWay
            THEN s' = Answered(
                   [s EXCEPT !.ent[i] = [st |-> "seen", dig |-> "a", r |-> "none",
                                         exp |-> Expires(d)],
                             !.runs[i] = @ + 1], i, "sent")
            ELSE IF s.free = 0 THEN s' = Answered(s, i, "refused")
            ELSE s' = [s EXCEPT !.ent[i] = [st |-> "running", dig |-> "a", r |-> "none",
                                            exp |-> IF d = 0 THEN 0 ELSE d + Allowance],
                                !.free = @ - 1,
                                !.fly[i] = [NoFly EXCEPT !.st = "served"]]
       ELSE IF e.dig = "a" /\ e.st = "done" THEN s' = Answered(s, i, e.r)
       \* It runs now, or the ID came with another request.
       ELSE s' = Answered(s, i, "refused")

\* A method ends, or stops half way, which is "failed".  Its answer goes to
\* the caller, if one still waits.
Finish(i, r) ==
    /\ s.ent[i].st = "running"
    /\ LET e == s.ent[i]
           own == e.dig = "a"
           st == [s EXCEPT
                   !.ent[i] = [e EXCEPT !.st = "done", !.r = r,
                                        !.exp = IF @ = 0 THEN Expires(0) ELSE @],
                   !.runs[i] = IF own THEN @ + 1 ELSE @,
                   !.res[i] = IF own /\ @ = "none" THEN r ELSE @]
       IN s' = IF own /\ s.fly[i].st = "served" THEN Answered(st, i, r)
               \* The other holder has its answer, or has gone.
               ELSE IF own THEN st
               ELSE [st EXCEPT !.con[i] = ~s.remote]

\* A method refuses: nothing ran, so nothing is kept.
Refuse(i) ==
    /\ s.ent[i].st = "running"
    /\ LET st == [s EXCEPT !.ent[i] = NoEnt, !.free = @ + 1]
       IN s' = IF s.ent[i].dig = "a" /\ s.fly[i].st = "served"
               THEN Answered(st, i, "refused") ELSE st

Forget(i) ==
    s' = [s EXCEPT !.ent[i] = NoEnt,
                   !.con[i] = FALSE,
                   !.free = IF s.ent[i].st = "done" THEN @ + 1 ELSE @]

\* The runtime hears that the caller has the answer, and frees its entry at
\* once (rule 4).
Confirm(i) == s.con[i] /\ s.ent[i].st = "done" /\ Forget(i)

Expire(i) == s.ent[i].st \in {"done", "seen"} /\ s.now > s.ent[i].exp /\ Forget(i)

\* Another holder of the badge sends the ID with another request.  It never
\* sends the client's own: that is a request of its own, under authority it
\* holds, and running it again harms nobody else (rule 5).
HostileSend(i) ==
    /\ WithHostile /\ ~s.hostile[i]
    /\ i \notin OneWay
    /\ s.now <= MaxTime
    /\ s' = IF s.ent[i].st # "none" \/ s.free = 0
            THEN [s EXCEPT !.hostile[i] = TRUE]
            ELSE [s EXCEPT !.hostile[i] = TRUE,
                           !.ent[i] = [st |-> "running", dig |-> "b", r |-> "none", exp |-> 0],
                           !.free = @ - 1]

Tick ==
    /\ s.now < Horizon
    /\ s.now = LastArrival => \A i \in Ids: s.ent[i].st # "running"
    /\ s' = [s EXCEPT !.now = @ + 1]

Next ==
    \/ Tick
    \/ \E i \in Ids:
         \/ Call(i) \/ Retry(i) \/ Stop(i) \/ Receive(i) \/ GiveUp(i)
         \/ Deliver(i) \/ (\E r \in Results: Finish(i, r)) \/ Refuse(i)
         \/ Confirm(i) \/ Expire(i) \/ HostileSend(i)

Spec == Init /\ [][Next]_s

Fair ==
    /\ WF_s(Tick)
    /\ \A i \in Ids: WF_s(Expire(i)) /\ WF_s(\E r \in Results: Finish(i, r))

LiveSpec == Spec /\ Fair

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
AtMostOnce == \A i \in Ids: s.runs[i] <= 1

\* An answer that says what the method did is that of its one run.
ReplayEqualsFirst ==
    \A i \in Ids:
        /\ s.fly[i].ans \in Results => s.runs[i] = 1 /\ s.fly[i].ans = s.res[i]
        /\ s.out[i] \in Results => s.runs[i] = 1 /\ s.out[i] = s.res[i]

\* It holds ever after, so no copy that was given up runs later either.
RefusedMeansNothingRan ==
    \A i \in Ids:
        s.out[i] = "nothing" =>
            /\ s.runs[i] = 0
            /\ ~(s.ent[i].st = "running" /\ s.ent[i].dig = "a")

CellsAccounted ==
    s.free + Cardinality({i \in Ids: s.ent[i].st \in {"running", "done"}}) = Cells

\* The client's own request i starts.
Starts(i) == s.ent[i].st = "none" /\ s'.ent[i].st \in {"running", "seen"} /\ s'.ent[i].dig = "a"

LateNeverRuns ==
    [][\A i \in Ids: Starts(i) /\ s.dl[i] # 0
           => s.now < s.dl[i] + IF s.remote THEN Skew ELSE 0]_s

\* An answer goes before its time only when its caller has it, on this node.
Early(i) == s.ent[i].st \in {"done", "seen"} /\ s'.ent[i].st = "none" /\ s.now <= s.ent[i].exp

NoEarlyReleaseRemote == [][s.remote => \A i \in Ids: ~Early(i)]_s

EarlyOnlyAfterReceipt ==
    [][\A i \in Ids: Early(i) =>
           /\ s.ent[i].st = "done"
           /\ \/ s.ent[i].dig = "b"
              \/ s.fly[i].st = "answered"
              \/ s.out[i] \notin {"none", "nothing"}]_s

EntriesEnd ==
    \A i \in Ids: s.ent[i].st \in {"done", "seen"} ~> s.ent[i].st = "none"

RunningEnds == \A i \in Ids: s.ent[i].st = "running" ~> s.ent[i].st # "running"

=============================================================================
