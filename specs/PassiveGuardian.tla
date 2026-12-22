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
(* budget only delays its steps.  And nothing cancels the worker or ends   *)
(* the endpoint.  While the worker waits, it has no context, and the end   *)
(* of the wait brings it none: it would be ready for good without one, and *)
(* no fault is owed to it, so the guardian hears nothing.  The process is  *)
(* ended through its job then.                                             *)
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
(* "got", a request's method, once the receive has brought one; "answer",  *)
(* reply_recv; and "again", a plain receive, which comes when reply_recv   *)
(* said that its answer had no caller and received nothing.                *)
(*                                                                         *)
(* gs: what the guardian does next: "recv", reply_recv on the timeout      *)
(* endpoint; else what it got there, or how far it is with that.           *)
(***************************************************************************)
VARIABLE g

vars == <<s, g>>

PInit ==
    /\ Init
    /\ g = [q |-> << >>, pc |-> "boot", gs |-> "recv"]

PTypeOK ==
    /\ g.q \in Seq(Callers) /\ Len(g.q) <= Cardinality(Callers)
    /\ g.pc \in {"boot", "first", "got", "answer", "again"}
    /\ g.gs \in {"recv", "started", "withdrawn", "timeout", "unbound",
                 "notspare", "deleted"}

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

\* The budget the worker runs on ends: its caller's, or the spare's.  It may
\* be the first step after a delivery: a call that lends a context whose
\* budget is spent brings the timeout with it (ADR 0051, rule 3).
PBudget ==
    /\ Runs(s, W)
    /\ Post([s EXCEPT !.ts[W] = "fault", !.fk[W] = "timeout"], g)

\* A receive on the calls-only endpoint gives up the receiver's own
\* context, before anything is delivered to it.
GiveUp(st) ==
    LET c == HomeOf(st, W) IN
    IF c # Nil /\ CtxOf(st, W) = c THEN UnbindEffect(st, c, TB) ELSE st

\* reply_recv, or a plain receive, by the worker: the reply if there is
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

WFirst ==
    /\ g.pc = "first"
    /\ WorkerReceives([g EXCEPT !.pc = "got"])

\* The method.  Its caller may leave before its first step, or its budget
\* end.
WServe ==
    /\ g.pc = "got"
    /\ g' = [g EXCEPT !.pc = "answer"]
    /\ UNCHANGED s

\* On a calls-only endpoint, an answer with no caller receives nothing, and
\* the worker is told.  A reply object whose call is gone is free then.
WAnswer ==
    /\ g.pc = "answer"
    /\ IF s.rcaller[RW] # Nil
       THEN WorkerReceives([g EXCEPT !.pc = "got"])
       ELSE /\ s.ralive[RW] /\ s.rst[RW] \in {"idle", "invalid"}
            /\ s' = IF ReplyApplies(s, W, RW) THEN ReplyEffect(s, W, RW)
                                              ELSE s
            /\ g' = [g EXCEPT !.pc = "again"]

\* It is on the spare then, and this receive gives it up.
WAgain ==
    /\ g.pc = "again"
    /\ WorkerReceives([g EXCEPT !.pc = "got"])

WorkerStep == Runs(s, W) /\ (WStarted \/ WFirst \/ WServe \/ WAnswer \/ WAgain)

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

\* Context withdrawn: the caller left.  Lend the spare.
GRescue ==
    /\ g.gs = "withdrawn"
    /\ BindSC(Spare, W)
    /\ g' = [g EXCEPT !.gs = "recv"]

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
\* The worker learns of each answer whether it arrived.  It forgets one that
\* did, whose caller's wait ended "replied" in the same step, and keeps one
\* that nobody had.
AnswersJudgedRight ==
    [][g.pc = "answer" /\ g'.pc # "answer" =>
         LET c == s.rcaller[RW] IN
         IF g'.pc = "got" THEN c # Nil /\ s'.res[c] = "replied"
                          ELSE c = Nil]_vars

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
WorkerReturns == g.pc \in {"answer", "again"} ~> g.pc = "got"

\* The spare is always given up in the end, for a wait or for a caller's
\* context.  (The guardian's unbinding for a moment doesn't count.)
SpareComesBack ==
    []<>(s.home[Spare] = Nil /\ (s.ts[W] = "recv" \/ Live(s, RW)))

\* A queued caller is served, or leaves; and a call that is served ends.
CallsEnd == \A c \in Callers:
    /\ c \in Range(g.q) ~> c \notin Range(g.q)
    /\ s.ts[c] = "call" ~> s.ts[c] # "call"

=============================================================================
