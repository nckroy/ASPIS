\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

---------------------------- MODULE PassiveGuardian ----------------------------
(***************************************************************************)
(* A passive server and its guardian, over a calls-only endpoint (ADR      *)
(* 0051, rule 3; ADR 0054, rule 2; ADR 0068, rule 10).  The worker runs on *)
(* its callers' scheduling contexts.  A caller may leave, or run out of    *)
(* budget, at any step of its request; the guardian, on a context of its   *)
(* own, then lends the worker the one spare context, and the worker's next *)
(* receive on the calls-only endpoint gives it up again.                   *)
(*                                                                         *)
(* The state of the donation protocol is SchedDonation's record s, and     *)
(* every step here is made of its effects, with the take-back in batches.  *)
(* The programs' own state is the record g.                                *)
(*                                                                         *)
(* Threads: the callers 1..NT-2, the guardian NT-1 and the worker NT.      *)
(* Context i is bound to thread i at the start, so the worker begins on    *)
(* the last one, the spare.  Reply object 1 is the worker's, 2 the         *)
(* guardian's.                                                             *)
(*                                                                         *)
(* What is left out.  The callers have one priority, so the endpoint's     *)
(* queue is first come, first served; with several, a caller may wait as   *)
(* long as others above it keep calling.  The end of a caller's thread is  *)
(* its cancel, as far as the server sees.  The guardian's deadline for the *)
(* start isn't modeled: past it, the process ends.  The guardian's own     *)
(* budget only delays its steps.                                           *)
(***************************************************************************)
EXTENDS SchedDonation

ASSUME NT = NS /\ NT >= 3 /\ NR = 2 /\ TepInit = {NT}

Callers == 1..(NT - 2)
G == NT - 1
W == NT
Spare == NS
RW == 1
RG == 2

(***************************************************************************)
(* q: the callers queued on the endpoint, the oldest first.                *)
(*                                                                         *)
(* pc: what the worker does next, when it runs: "boot", its program's      *)
(* start, then the plain send "started"; "first", its first receive;       *)
(* "serve", a request's method, then a read of the guardian's count;       *)
(* "answer", reply_recv; and "check", which comes when reply_recv returned *)
(* with the next request: the count is read again.                         *)
(*                                                                         *)
(* gs: what the guardian does next: "recv", reply_recv on the timeout      *)
(* endpoint; else what it got there, or how far it is with that.           *)
(*                                                                         *)
(* The count of rescues only grows, and is only compared for equality, so  *)
(* the state holds the comparisons: moved, whether it differs from the     *)
(* value the worker holds for the request it answers next, or answered     *)
(* last; movedn, the same for the request that comes after that one.       *)
(*                                                                         *)
(* History: prev, whether the last answer reached its caller ("got") or    *)
(* not ("lost"), until the check; lied, whether a check ever took a lost   *)
(* answer for one that arrived.                                            *)
(***************************************************************************)
VARIABLE g

vars == <<s, g>>

PInit ==
    /\ Init
    /\ g = [q |-> << >>, pc |-> "boot", gs |-> "recv", moved |-> FALSE,
            movedn |-> FALSE, prev |-> "none", lied |-> FALSE]

PTypeOK ==
    /\ g.q \in Seq(Callers) /\ Len(g.q) <= Cardinality(Callers)
    /\ g.pc \in {"boot", "first", "serve", "answer", "check"}
    /\ g.gs \in {"recv", "started", "withdrawn", "timeout", "unbound",
                 "notspare", "deleted"}
    /\ g.moved \in BOOLEAN /\ g.movedn \in BOOLEAN /\ g.lied \in BOOLEAN
    /\ g.prev \in {"none", "got", "lost"}

Without(q, c) == SelectSeq(q, LAMBDA x: x # c)

\* The step's end, for one that may send the guardian something: if the
\* guardian waits, it gets the worker's fault or its "started" at once.
Post(st, h) ==
    IF st.ts[G] = "recv" /\ st.ts[W] = "send"
    THEN /\ s' = [EndWait(EndWait(st, W, "replied"), G, "replied") EXCEPT
                    !.rst[RG] = "idle", !.rserver[RG] = Nil]
         /\ g' = [h EXCEPT !.gs = "started"]
    ELSE IF st.ts[G] = "recv" /\ st.ts[W] = "fault"
    THEN /\ s' = DeliverEffect(st, W, G)
         /\ g' = [h EXCEPT !.gs = st.fk[W]]
    ELSE s' = st /\ g' = h

(***************************************************************************)
(* The callers.                                                            *)
(***************************************************************************)
\* A call is delivered at once to a worker that waits, or queued.
PCall(c) ==
    /\ Runs(s, c)
    /\ IF s.ts[W] = "recv"
       THEN s' = CallEffect(s, c, W) /\ UNCHANGED g
       ELSE /\ s' = [s EXCEPT !.ts[c] = "send", !.res[c] = "none"]
            /\ g' = [g EXCEPT !.q = Append(g.q, c)]

\* The caller's deadline passes, or its call is canceled: the two differ
\* only in the result, which nothing here reads.
Leave(c) ==
    /\ s.ts[c] \in {"send", "call"}
    /\ s' = EndAnyWait(s, c, "canceled", TB)
    /\ g' = [g EXCEPT !.q = Without(g.q, c)]

\* The caller loses its context, whatever its call's state.  On a
\* calls-only endpoint what waits is a call, so it ends "canceled".
Lose(c) ==
    /\ s.home[c] = c
    /\ s' \in UnbindOutcomes(s, c, TB)
    /\ s'.ts[c] = "ready"
    /\ g' = [g EXCEPT !.q = Without(g.q, c)]

\* It is given its context again.
Regain(c) == BindSC(c, c) /\ UNCHANGED g

(***************************************************************************)
(* The kernel.                                                             *)
(***************************************************************************)
\* The step of the take-back's walk, which sends "context withdrawn".
PWalk ==
    \E w \in s.walks: Post(WalkStepEffect(s, w), g)

\* The budget the worker runs on ends: its caller's, or the spare's.
PBudget ==
    /\ Runs(s, W)
    /\ Post([s EXCEPT !.ts[W] = "fault", !.fk[W] = "timeout"], g)

\* A receive on the calls-only endpoint gives up the receiver's own
\* context, before anything is delivered to it.
GiveUp(st) ==
    LET c == HomeOf(st, W) IN
    IF c # Nil /\ CtxOf(st, W) = c THEN UnbindEffect(st, c, TB) ELSE st

\* reply_recv, or a first receive, by the worker: the reply if there is
\* one to make, the context given up, and the queue's head delivered.
WorkerReceives(h) ==
    LET st1 == IF ReplyApplies(s, W, RW) THEN ReplyEffect(s, W, RW) ELSE s
        st2 == GiveUp(RecvEffect(st1, W, RW))
    IN /\ s.ralive[RW] /\ st1.rst[RW] \in {"idle", "invalid"}
       /\ IF g.q = << >>
          THEN s' = st2 /\ g' = h
          ELSE /\ s' = DeliverEffect(st2, Head(g.q), W)
               /\ g' = [h EXCEPT !.q = Tail(g.q)]

(***************************************************************************)
(* The worker's program.                                                   *)
(***************************************************************************)
WStarted ==
    /\ g.pc = "boot"
    /\ Post([s EXCEPT !.ts[W] = "send", !.res[W] = "none"],
            [g EXCEPT !.pc = "first"])

\* No request has come yet, so the count can't move between the read of it
\* and this receive: one step.
WFirst ==
    /\ g.pc = "first"
    /\ WorkerReceives([g EXCEPT !.pc = "check", !.moved = FALSE,
                                !.movedn = FALSE])

\* The method, then the read of the count that comes just before
\* reply_recv, for the request that reply_recv will bring.
WServe ==
    /\ g.pc = "serve"
    /\ g' = [g EXCEPT !.pc = "answer", !.movedn = FALSE]
    /\ UNCHANGED s

WAnswer ==
    /\ g.pc = "answer"
    /\ LET reached == s.rcaller[RW] # Nil IN
       WorkerReceives([g EXCEPT !.pc = "check",
                                !.prev = IF reached THEN "got" ELSE "lost"])

\* The count is read again.  If it is what it was before the request that
\* was just answered came, that answer arrived, and the core forgets it.
\* The new request keeps the value read before its own reply_recv: one read
\* here would miss that its caller has already left.
WCheck ==
    /\ g.pc = "check"
    /\ g' = [g EXCEPT !.pc = "serve", !.prev = "none",
                      !.lied = g.lied \/ (~g.moved /\ g.prev = "lost"),
                      !.moved = g.movedn, !.movedn = FALSE]
    /\ UNCHANGED s

WorkerStep == Runs(s, W) /\ (WStarted \/ WFirst \/ WServe \/ WAnswer \/ WCheck)

(***************************************************************************)
(* The guardian's program: one wait, and the plan for each fault.          *)
(***************************************************************************)
\* reply_recv on the timeout endpoint, always.  A fault or "started" that
\* waits there is delivered at once.
GReceive ==
    /\ g.gs \in {"recv", "started"}
    /\ LET st1 == IF ReplyApplies(s, G, RG) THEN ReplyEffect(s, G, RG) ELSE s
       IN /\ st1.rst[RG] \in {"idle", "invalid"}
          /\ Post(RecvEffect(st1, G, RG), [g EXCEPT !.gs = "recv"])

\* Context withdrawn: the caller left.  Count it, then lend the spare.
GRescue ==
    /\ g.gs = "withdrawn"
    /\ BindSC(Spare, W)
    /\ g' = [g EXCEPT !.gs = "recv", !.moved = TRUE,
                      !.movedn = g.pc \in {"answer", "check"}]

\* Timeout: unbinding the spare tells whose budget ended.
GUnbind ==
    /\ g.gs = "timeout"
    /\ IF s.home[Spare] = W
       THEN /\ s' = UnbindEffect(s, Spare, TB)
            /\ g' = [g EXCEPT !.gs = "unbound"]
       ELSE /\ g' = [g EXCEPT !.gs = "notspare"]
            /\ UNCHANGED s

\* The spare's: bind it again, and the worker goes on at the next refill.
GBindAgain ==
    /\ g.gs = "unbound"
    /\ BindSC(Spare, W)
    /\ g' = [g EXCEPT !.gs = "recv"]

\* The caller's: delete the worker's reply object, which ends the call.
GDelete ==
    /\ g.gs = "notspare"
    /\ s' = DestroyReplyEffect(s, RW, TB)
    /\ g' = [g EXCEPT !.gs = "deleted"]

\* Then make a new one in the same slot.
GMake ==
    /\ g.gs = "deleted"
    /\ s' = [s EXCEPT !.ralive[RW] = TRUE]
    /\ g' = [g EXCEPT !.gs = "recv"]

GuardianStep ==
    /\ Runs(s, G)
    /\ GReceive \/ GRescue \/ GUnbind \/ GBindAgain \/ GDelete \/ GMake

PNext ==
    \/ \E c \in Callers: PCall(c) \/ Leave(c) \/ Lose(c) \/ Regain(c)
    \/ PWalk \/ PBudget \/ WorkerStep \/ GuardianStep

(***************************************************************************)
(* The kernel's walk and the guardian go on.  The worker goes on although  *)
(* its budget may end again and again: a budget gives it some progress, so *)
(* a program that is let run time after time takes its next step (strong   *)
(* fairness).  Nothing makes a caller call, or stay, or leave.             *)
(***************************************************************************)
PFairness == WF_vars(PWalk) /\ WF_vars(GuardianStep) /\ SF_vars(WorkerStep)

PSafe == PInit /\ [][PNext]_vars
PSpec == PSafe /\ PFairness

(***************************************************************************)
(* Safety.                                                                 *)
(***************************************************************************)
\* An answer that the worker counts as arrived did arrive.
CountedAnswersArrived == ~g.lied

\* The worker is never ready without a context, except between a caller's
\* leaving and the walk step that sends "context withdrawn".  While a
\* fault is delivered, the guardian holds it.
WorkerNeverStuck ==
    /\ s.ts[W] = "ready" /\ CtxOf(s, W) = Nil => Owed(s, W)
    /\ s.ts[W] = "call" =>
         /\ s.flt[W] # "none" /\ s.rst[RG] = "pending" /\ s.rcaller[RG] = W
         /\ s.ts[G] = "ready"

\* The spare is bound only to the worker, and only before its first
\* receive or while it finishes a request that lost its caller.
SpareOnlyWithoutCaller ==
    s.home[Spare] # Nil =>
        /\ s.home[Spare] = W /\ s.ts[W] # "recv"
        /\ g.pc \in {"boot", "first"} \/ s.rcaller[RW] = Nil

\* A caller has its context, if it is bound to one, unless its delivered
\* call has lent it: a queued caller, and one whose call has ended.
CallerHasItsContext ==
    \A c \in Callers:
        s.ts[c] # "call" /\ s.home[c] = c => s.holder[c] = c

\* What waits in the queue is a call that will lend a context; and every
\* call that the worker serves does.
CallsAlwaysDonate ==
    /\ \A c \in Callers: /\ s.ts[c] = "send" <=> c \in Range(g.q)
                         /\ s.ts[c] = "send" => s.holder[c] = c
    /\ s.rst[RW] = "pending" => s.rsc[RW] # Nil
    /\ s.ts[W] = "recv" => g.q = << >> /\ CtxOf(s, W) = Nil

PInvariants ==
    /\ PTypeOK /\ WorkerNeverStuck /\ SpareOnlyWithoutCaller
    /\ CallerHasItsContext /\ CallsAlwaysDonate

(***************************************************************************)
(* Liveness.                                                               *)
(***************************************************************************)
\* The worker reaches its first receive.
WorkerStarts == <>(g.pc \notin {"boot", "first"})

\* It comes back to its receive from every request.
WorkerReturns == g.pc \in {"serve", "answer"} ~> g.pc = "check"

\* The spare is always given up in the end, for a wait or for a caller's
\* context.  (The guardian's unbinding for a moment doesn't count.)
SpareComesBack ==
    []<>(s.home[Spare] = Nil /\ (s.ts[W] = "recv" \/ Live(s, RW)))

\* A queued caller is served, or leaves; and a call that is served ends.
CallsEnd == \A c \in Callers:
    /\ c \in Range(g.q) ~> c \notin Range(g.q)
    /\ s.ts[c] = "call" ~> s.ts[c] # "call"

=============================================================================
