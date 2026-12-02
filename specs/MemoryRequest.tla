\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

---------------------------- MODULE MemoryRequest ----------------------------
(***************************************************************************)
(* Memory requests (C16; ADR 0058, rules 6 and 7; ADR 0056, rule 4;       *)
(* kernel specification, "Memory requests and reclaim", "Ending a job",   *)
(* K51 and K54; ADR 0068, rule 10): the one memory request of a paying    *)
(* job J, carried by a faulting thread, joined by later faults, answered   *)
(* by a memory server by sequence number, withdrawn, timed out, canceled, *)
(* ended by the loss of J's memory endpoint or by J's end, with its        *)
(* decided waiters ended one a step from the work list.  The properties    *)
(* are the kernel specification's "Model checking" bullets for C16;       *)
(* specs/README.md maps each to its operator.                              *)
(*                                                                         *)
(* Threads 1..NT fault on pages of an object of J, so J pays for them      *)
(* (the paying job is the object's, never the thread's); the threads in   *)
(* KT are another job's, the others J's.  J's free pages are a count,      *)
(* free: a fault with a free page takes it and goes on; with none, it asks *)
(* J for memory.  Give adds a page, as a lend or a page freed elsewhere    *)
(* does, up to Pool.                                                       *)
(*                                                                         *)
(* The record: rec is idle, queued (a carrier's request is on the memory  *)
(* endpoint's queue), received, or decided, "repeat" or "refused", while   *)
(* the work list ends its waiters one a step.  A thread's st is run, wait, *)
(* the memory fault it took (atlimit, refused, timedout, canceled,         *)
(* norequest) or an unmapped fault, until a handler resumes it, or dead,   *)
(* killed by J's end.  The waiters are the threads whose st is wait: all   *)
(* wait on J's record.  cause is a refused record's cause; atlim whether a *)
(* limit bound when the server received the request (K54); binds whether  *)
(* one binds now.  srv is the request the memory server holds: none, the  *)
(* record's current one (fresh), or one the record has moved past (stale): *)
(* the sequence number, abstracted, so an answer to a stale one must      *)
(* change nothing.  Timeouts are abstract: a waiter may time out at any    *)
(* step (Expire), and weak fairness makes it time out eventually.          *)
(*                                                                         *)
(* The whole state is one record, s, so a trace from the Rust (crates/kvm, *)
(* module memreq) is one expression.  act names the step that made the     *)
(* state, for the action properties; the safety models leave it out of    *)
(* their VIEW.                                                             *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    NT,          \* threads
    Pool,        \* the most free pages J holds
    KT,          \* the threads of another job, not J's
    WithUnset,   \* whether J's memory endpoint is unset and set again,
                 \* and its badge's sends canceled
    WithLimit,   \* whether a limit comes to bind and stops binding
    WithEnd      \* whether J ends

ASSUME KT \subseteq 1..NT

Threads == 1..NT
JT == Threads \ KT
Faults == {"atlimit", "refused", "timedout", "canceled", "norequest", "unmapped"}

VARIABLE s, act

vars == <<s, act>>

InitState ==
    [ free    |-> 0,
      rec     |-> "idle",
      carrier |-> 0,
      cause   |-> "none",
      atlim   |-> FALSE,
      binds   |-> FALSE,
      srv     |-> "none",
      ep      |-> TRUE,
      job     |-> "live",      \* live, dying, ended
      st      |-> [t \in Threads |-> "run"] ]

Init == s = InitState /\ act = <<"other", 0>>

Waiters(r) == {t \in Threads : r.st[t] = "wait"}
Outstanding == {"queued", "received"}
Decided == {"repeat", "refused"}

\* The outstanding request ends as decided d, with cause c for a refusal:
\* an unreceived carrier leaves the queue, the server's copy goes stale,
\* and the record goes to the work list, or idle if no one waits.
Decide(r, d, c) ==
    LET r1 == [r EXCEPT !.carrier = 0, !.atlim = FALSE,
                        !.srv = IF @ = "fresh" THEN "stale" ELSE @]
    IN IF Waiters(r) = {} THEN [r1 EXCEPT !.rec = "idle", !.cause = "none"]
       ELSE [r1 EXCEPT !.rec = d, !.cause = c]

\* The decided record's waiter t ends as decided: it repeats its access, or
\* takes its memory fault; with the last, the record is idle.
EndOne(r, t) ==
    LET r1 == [r EXCEPT !.st[t] = IF r.rec = "repeat" THEN "run" ELSE r.cause]
    IN IF Waiters(r1) = {} THEN [r1 EXCEPT !.rec = "idle", !.cause = "none"] ELSE r1

(***************************************************************************)
(* Touch(t): thread t accesses a page of J's object (the Rust's            *)
(* memreq::request, after the fault path found no free page).  A page      *)
(* already mapped changes nothing, a step the trace's stutter allows.      *)
(***************************************************************************)
TouchEffects(r, t) ==
    IF r.job = "ended" THEN {[r EXCEPT !.st[t] = "unmapped"]}
    ELSE IF r.free > 0 THEN {[r EXCEPT !.free = @ - 1]}
    \* A dying job sends nothing, and no fault joins.
    ELSE IF r.job = "dying" THEN {[r EXCEPT !.st[t] = "refused"]}
    ELSE IF ~r.ep THEN {[r EXCEPT !.st[t] = "norequest"]}
    \* Help first (K23): one waiter of the decided request ends, and the
    \* access is retried.
    ELSE IF r.rec \in Decided THEN {EndOne(r, u) : u \in Waiters(r)}
    ELSE IF r.rec \in Outstanding THEN {[r EXCEPT !.st[t] = "wait"]}
    ELSE {[r EXCEPT !.st[t] = "wait", !.rec = "queued", !.carrier = t]}

Touch(t) ==
    /\ s.st[t] = "run"
    /\ s' \in TouchEffects(s, t)

\* The memory server receives the queued request: the record says whether
\* a limit binds now (K54).
Receive ==
    /\ s.rec = "queued"
    /\ s' = [s EXCEPT !.rec = "received", !.carrier = 0, !.srv = "fresh",
                      !.atlim = s.binds]

\* The memory server answers the request it holds: a stale one is refused
\* and changes nothing; the current one decides.
AnswerFresh(a) ==
    /\ s.srv = "fresh"
    /\ LET r == [s EXCEPT !.srv = "none"]
       IN s' = IF a = "refused"
               THEN Decide(r, "refused", IF s.atlim THEN "atlimit" ELSE "refused")
               ELSE Decide(r, "repeat", "none")

AnswerStale ==
    /\ s.srv = "stale"
    /\ s' = [s EXCEPT !.srv = "none"]

\* A page comes free in J: lent, or freed elsewhere.
Give ==
    /\ s.job # "ended" /\ s.free < Pool
    /\ s' = [s EXCEPT !.free = @ + 1]

\* The work list ends one decided waiter's wait.
WorkUnit ==
    /\ s.rec \in Decided
    /\ \E u \in Waiters(s) : s' = EndOne(s, u)

\* A fetch timeout or a cancel detaches a waiter: a decided one ends as
\* decided; an outstanding one's takes a memory fault, c, and as the
\* carrier passes the request to another waiter, or, the last, withdraws
\* it.  A received request stays, waiters or none.
Detached(r, t, c) ==
    LET r1 == [r EXCEPT !.st[t] = c]
        others == Waiters(r1)
    IN
    IF r.rec \in Decided THEN {EndOne(r, t)}
    ELSE IF r.rec = "queued" /\ r.carrier = t THEN
        IF others = {} THEN {[r1 EXCEPT !.rec = "idle", !.carrier = 0]}
        ELSE {[r1 EXCEPT !.carrier = u] : u \in others}
    ELSE {r1}

Expire(t) ==
    /\ s.st[t] = "wait"
    /\ s' \in Detached(s, t, "timedout")

Cancel(t) ==
    /\ s.st[t] = "wait"
    /\ s' \in Detached(s, t, "canceled")

\* A handler resumes a faulted thread.
Handle(t) ==
    /\ s.st[t] \in Faults
    /\ s' = [s EXCEPT !.st[t] = "run"]

\* J's memory endpoint is unset (or its copy unbound): its request,
\* received or not, ends, and its waiters repeat.  A manager sets a new
\* one.  Canceling the endpoint's sends under J's badge withdraws an
\* unreceived request the same way.
Unset ==
    /\ WithUnset /\ s.ep /\ s.job = "live"
    /\ LET r == [s EXCEPT !.ep = FALSE]
       IN s' = IF s.rec \in Outstanding THEN Decide(r, "repeat", "none") ELSE r

SetEp ==
    /\ WithUnset /\ ~s.ep /\ s.job = "live"
    /\ s' = [s EXCEPT !.ep = TRUE]

BadgeCancel ==
    /\ WithUnset /\ s.rec = "queued"
    /\ s' = Decide(s, "repeat", "none")

\* A limit of J's, or an ancestor's, comes to bind, or stops.
SetLimit ==
    /\ WithLimit /\ s.job = "live"
    /\ s' = [s EXCEPT !.binds = ~@]

\* J's end: marked dying, then its record finished one unit a step (an
\* outstanding request ends, then each waiter, of any job, ends as
\* decided), then the rest of the end: J's threads die, its object is
\* destroyed, its pages and memory endpoint go.
EndStart ==
    /\ WithEnd /\ s.job = "live"
    /\ s' = [s EXCEPT !.job = "dying"]

EndUnit ==
    /\ s.job = "dying"
    /\ IF s.rec \in Outstanding THEN s' = Decide(s, "repeat", "none")
       ELSE IF s.rec \in Decided THEN \E u \in Waiters(s) : s' = EndOne(s, u)
       ELSE s' = [s EXCEPT !.job = "ended", !.free = 0, !.ep = FALSE,
                           !.st = [t \in Threads |-> IF t \in JT THEN "dead" ELSE s.st[t]]]

\* A step that the action properties don't tell apart.
Other(A) == A /\ act' = <<"other", 0>>

Next ==
    \/ \E t \in Threads : Touch(t) /\ act' = <<"touch", t>>
    \/ \E t \in Threads : Cancel(t) /\ act' = <<"cancel", t>>
    \/ AnswerStale /\ act' = <<"stale", 0>>
    \/ \E a \in {"lent", "freed", "refused"} : Other(AnswerFresh(a))
    \/ \E t \in Threads : Other(Expire(t) \/ Handle(t))
    \/ Other(Receive \/ Give \/ WorkUnit \/ Unset \/ SetEp \/ BadgeCancel
             \/ SetLimit \/ EndStart \/ EndUnit)

Spec == Init /\ [][Next]_vars

\* The per-change models' VIEW: act names a step, not a state.
View == s

\* Liveness: the work list runs, every waiter's timeout comes, and an end
\* goes on; the memory server need never answer.
Fairness ==
    /\ WF_vars(Other(WorkUnit))
    /\ WF_vars(Other(EndUnit))
    /\ \A t \in Threads : WF_vars(Other(Expire(t)))

LiveSpec == Spec /\ Fairness

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
TypeOK ==
    /\ s.free \in 0..Pool
    /\ s.rec \in {"idle"} \cup Outstanding \cup Decided
    /\ s.carrier \in 0..NT
    /\ s.cause \in {"none", "atlimit", "refused"}
    /\ s.atlim \in BOOLEAN /\ s.binds \in BOOLEAN /\ s.ep \in BOOLEAN
    /\ s.srv \in {"none", "fresh", "stale"}
    /\ s.job \in {"live", "dying", "ended"}
    /\ s.st \in [Threads -> {"run", "wait", "dead"} \cup Faults]

\* One request per job: a queued request has one carrier, waiting on it,
\* and only a queued one has a carrier.
CarrierIsWaiter ==
    /\ (s.rec = "queued") <=> (s.carrier # 0)
    /\ s.carrier # 0 => s.st[s.carrier] = "wait"

\* No thread waits on an idle record; a decided one has a waiter, else it
\* is idle; only a refused one has a cause, and only a received one a
\* limit's mark.
IdleHasNoWaiters == s.rec = "idle" => Waiters(s) = {}
DecidedHasWaiters == s.rec \in Decided => Waiters(s) # {}
CauseOnlyRefused == (s.rec = "refused") <=> (s.cause # "none")
LimitOnlyReceived == s.atlim => s.rec = "received"

\* An outstanding request has J's memory endpoint, whose loss ends it; the
\* server's fresh request is the record's received one.
OutstandingHasEndpoint == s.rec \in Outstanding => s.ep
FreshIsReceived == s.srv = "fresh" => s.rec = "received"

\* An ended job's record has no carrier and no waiter, and its threads are
\* dead.
RecordEmptyAtEnd ==
    s.job = "ended" => /\ s.rec = "idle" /\ s.carrier = 0 /\ Waiters(s) = {}
                       /\ \A t \in JT : s.st[t] = "dead"

Invariants ==
    /\ TypeOK /\ CarrierIsWaiter /\ IdleHasNoWaiters /\ DecidedHasWaiters
    /\ CauseOnlyRefused /\ LimitOnlyReceived /\ OutstandingHasEndpoint
    /\ FreshIsReceived /\ RecordEmptyAtEnd

\* No request is made, and no fault joins one, once J's end has begun.
NoRequestWhileDying ==
    [][/\ (s.rec \notin Outstanding /\ s'.rec = "queued") => s.job = "live"
       /\ \A t \in Threads : (s.st[t] # "wait" /\ s'.st[t] = "wait") => s.job = "live"]_s

\* An answer to a request the record has moved past changes nothing.
StaleAnswerRefused == [][act' = <<"stale", 0>> => s' = [s EXCEPT !.srv = "none"]]_vars

\* Each memory wait ends once, as its record says: a decided waiter as
\* decided, by its unit, a help, a timeout or a cancel; an outstanding
\* one's only by its own timeout or cancel.
WaitEndsAsDecided ==
    [][\A t \in Threads :
        (s.st[t] = "wait" /\ s'.st[t] # "wait") =>
            CASE s.rec = "repeat" -> s'.st[t] = "run"
              [] s.rec = "refused" -> s'.st[t] = s.cause
              [] OTHER -> s'.st[t] \in {"timedout", "canceled"}]_s

\* A refusal is "at limit" exactly when a limit bound at receipt.
RefusalNamesTheLimit ==
    [][(s.rec = "received" /\ s'.rec = "refused") =>
           s'.cause = IF s.atlim THEN "atlimit" ELSE "refused"]_s

\* A memory fault takes nothing.
MemFaultTakesNothing ==
    [][\A t \in Threads : (s.st[t] \notin Faults /\ s'.st[t] \in Faults) => s'.free = s.free]_s

\* Every memory wait ends, even with a server that never answers; and
\* every end ends.
WaitsEnd == \A t \in Threads : s.st[t] = "wait" ~> s.st[t] # "wait"
EndEnds == s.job = "dying" ~> s.job = "ended"

=============================================================================
