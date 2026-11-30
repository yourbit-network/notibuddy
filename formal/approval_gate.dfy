/*
 * Module: ApprovalGate
 *
 * Mirrors production policy logic in:
 *   - src/approval.ts      (judge, waitForDecision, ApprovalSpec, DecisionOutcome)
 *   - src/client.ts        (reply timestamp lifetime checks, line 698)
 *   - src/groups.ts        (group response timestamp lifetime checks, line 98)
 *   - src/gate.ts          (gateExitCode, runGateCommand)
 *   - src/hook.ts          (mapDecisionToVerdict, runHook)
 *   - src/hook-agents.ts   (HookVerdict, renderClaudePermission)
 *   - src/screen-client.ts (verifyScreenSettlement, 3-trigger auth & unavailable dismiss)
 *
 * Safety properties proven over all finite event traces:
 *   1. TerminalStateNeverFlips:
 *        Once a gate leaves Pending (Approved, Rejected, Expired, or Failed),
 *        no subsequent event can alter its state.
 *   2. ApprovedRequiresPolicyEvidence:
 *        Reaching Approved from Pending(p) guarantees the recorded evidence
 *        satisfies Authorized(p, evidence, observedNowSec): valid signature,
 *        all three production timestamp boundaries (createdAtSec + 120 >= p.createdAtSec,
 *        createdAtSec < p.deadlineSec, createdAtSec <= observedNowSec + 120),
 *        exact ExpectedApproveAction(p), and device authentication whenever
 *        p.requiresAuth holds.
 *   3. TimestampBoundariesEnforced:
 *        Exact deadlineSec is rejected as expired; timestamps earlier than
 *        p.createdAtSec - 120 or later than observedNowSec + 120 are rejected;
 *        exact +-120s clock-skew endpoints inside the lifetime are accepted.
 *   4. DiffNeverApprovedByApplyOrUppercase:
 *        When p.isDiff is true, Approved is only reachable with
 *        LowercaseApprove ("approve"), never ApproveLabel ("Approve") or
 *        ApplyLabel ("Apply").
 *   5. AuthRequiredNeverApprovedWithoutBio:
 *        When p.requiresAuth is true, Approved always carries authenticated == true.
 *   6. DeclineTakesPrecedenceOverMissingAuth:
 *        Exact judge() branch ordering: a validly signed non-empty declining
 *        action with authenticated == false under requiresAuth == true yields
 *        Rejected(UserDeclined) (HookVerdict.Deny), never Rejected(MissingAuth)
 *        (HookVerdict.Passthrough). Empty/missing action maps to WrongAction
 *        (HookVerdict.Passthrough).
 *   7. GateExitZeroIffApproved:
 *        The CLI gate exit code is 0 if and only if the final state is Approved.
 *   8. HookAllowOnlyOnApprovedAndDenyOnlyOnUserDecline:
 *        The hook adapter emits Allow iff Approved and Deny iff Rejected(UserDeclined);
 *        every other outcome fails closed to Passthrough.
 *   9. ForgedRepliesAloneNeverApprove:
 *        A trace whose Reply events all have invalid signatures never approves.
 *  10. SensitiveNonDeclineScreenRequiresAuth, DeclineScreenExemptFromAuth,
 *      UnavailableScreenNeverResolves:
 *        Certified screen settlement enforces 3-trigger authentication
 *        (sensitive || requiresAuth || requireBio) for all non-decline roles,
 *        exempts DeclineRole from authentication, and maps unavailable-template
 *        dismissal to ScreenUnavailable (never ScreenResolved).
 *
 * Assumptions / Outside the Model:
 *   - Elliptic-curve signature verification (P-256 ECDSA), HPKE decryption,
 *     canonical JSON wire parsing, OS wall-clock accuracy, process signal
 *     delivery, and filesystem persistence are modeled as abstract event
 *     inputs and verified separately by runtime/crypto tests ([INV-01]..[INV-06]).
 */
module ApprovalGate {

  const CLOCK_SKEW_SEC: nat := 120

  datatype GatePolicy = GatePolicy(
    requiresAuth: bool,
    isDiff: bool,
    createdAtSec: nat,
    deadlineSec: nat
  )

  predicate ValidPolicy(p: GatePolicy) {
    p.createdAtSec <= p.deadlineSec
  }

  datatype ActionKind =
    | ApproveLabel
    | LowercaseApprove
    | ApplyLabel
    | Decline
    | OtherNonEmpty
    | EmptyOrMissing

  predicate IsNonEmptyAction(a: ActionKind) {
    !a.EmptyOrMissing?
  }

  datatype SignedReply = SignedReply(
    createdAtSec: nat,
    signatureValid: bool,
    action: ActionKind,
    authenticated: bool
  )

  datatype Event =
    | Tick(tickNowSec: nat)
    | Reply(reply: SignedReply, observedNowSec: nat)
    | Cancel
    | RelayError

  datatype RejectReason =
    | UserDeclined
    | MissingAuth
    | WrongAction
    | Cancelled

  datatype State =
    | Pending(policy: GatePolicy)
    | Approved(policy: GatePolicy, evidence: SignedReply, observedNowSec: nat)
    | Rejected(reason: RejectReason)
    | Expired
    | Failed

  datatype HookVerdict =
    | Allow
    | Deny
    | Passthrough

  function ExpectedApproveAction(p: GatePolicy): ActionKind {
    if p.isDiff then LowercaseApprove else ApproveLabel
  }

  predicate ValidReplyTimestamp(p: GatePolicy, r: SignedReply, observedNowSec: nat) {
    r.createdAtSec + CLOCK_SKEW_SEC >= p.createdAtSec &&
    r.createdAtSec < p.deadlineSec &&
    r.createdAtSec <= observedNowSec + CLOCK_SKEW_SEC
  }

  predicate Authorized(p: GatePolicy, r: SignedReply, observedNowSec: nat) {
    ValidPolicy(p) &&
    ValidReplyTimestamp(p, r, observedNowSec) &&
    r.signatureValid &&
    r.action == ExpectedApproveAction(p) &&
    (!p.requiresAuth || r.authenticated)
  }

  function Step(s: State, e: Event): State {
    match s {
      case Pending(p) =>
        match e {
          case Tick(tickNowSec) =>
            if tickNowSec >= p.deadlineSec then Expired else Pending(p)
          case Cancel =>
            Rejected(Cancelled)
          case RelayError =>
            Failed
          case Reply(r, obsNow) =>
            if !r.signatureValid then
              Pending(p)
            else if r.createdAtSec >= p.deadlineSec then
              Expired
            else if r.createdAtSec + CLOCK_SKEW_SEC < p.createdAtSec || r.createdAtSec > obsNow + CLOCK_SKEW_SEC then
              Failed
            else if r.action != ExpectedApproveAction(p) then
              Rejected(if IsNonEmptyAction(r.action) then UserDeclined else WrongAction)
            else if p.requiresAuth && !r.authenticated then
              Rejected(MissingAuth)
            else
              Approved(p, r, obsNow)
        }
      case Approved(_, _, _) => s
      case Rejected(_) => s
      case Expired => s
      case Failed => s
    }
  }

  function Run(s: State, trace: seq<Event>): State
    decreases |trace|
  {
    if |trace| == 0 then
      s
    else
      Run(Step(s, trace[0]), trace[1..])
  }

  function GateExitCode(s: State): nat {
    match s {
      case Approved(_, _, _) => 0
      case Rejected(_) => 2
      case Expired => 3
      case Pending(_) => 1
      case Failed => 1
    }
  }

  function HookDecision(s: State): HookVerdict {
    match s {
      case Approved(_, _, _) => Allow
      case Rejected(UserDeclined) => Deny
      case Rejected(MissingAuth) => Passthrough
      case Rejected(WrongAction) => Passthrough
      case Rejected(Cancelled) => Passthrough
      case Expired => Passthrough
      case Pending(_) => Passthrough
      case Failed => Passthrough
    }
  }

  predicate PolicyInvariant(p: GatePolicy, s: State) {
    ValidPolicy(p) &&
    (s.Pending? ==> s.policy == p) &&
    (s.Approved? ==> s.policy == p && Authorized(p, s.evidence, s.observedNowSec))
  }

  lemma PolicyInvariantPreserved(p: GatePolicy, s: State, trace: seq<Event>)
    requires PolicyInvariant(p, s)
    ensures PolicyInvariant(p, Run(s, trace))
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert PolicyInvariant(p, next);
      PolicyInvariantPreserved(p, next, trace[1..]);
    }
  }

  lemma TerminalStateNeverFlips(s: State, trace: seq<Event>)
    requires !s.Pending?
    ensures Run(s, trace) == s
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert next == s;
      TerminalStateNeverFlips(next, trace[1..]);
    }
  }

  lemma ApprovedRequiresPolicyEvidence(p: GatePolicy, trace: seq<Event>)
    requires ValidPolicy(p)
    ensures var final := Run(Pending(p), trace);
            final.Approved? ==>
              final.policy == p &&
              Authorized(p, final.evidence, final.observedNowSec)
  {
    PolicyInvariantPreserved(p, Pending(p), trace);
  }

  lemma TimestampBoundariesEnforced(p: GatePolicy, r: SignedReply, obsNow: nat)
    requires ValidPolicy(p)
    requires r.signatureValid
    requires r.action == ExpectedApproveAction(p)
    requires !p.requiresAuth || r.authenticated
    ensures r.createdAtSec == p.deadlineSec ==> Step(Pending(p), Reply(r, obsNow)) == Expired
    ensures r.createdAtSec + CLOCK_SKEW_SEC < p.createdAtSec ==>
              !Step(Pending(p), Reply(r, obsNow)).Approved?
    ensures r.createdAtSec > obsNow + CLOCK_SKEW_SEC ==>
              !Step(Pending(p), Reply(r, obsNow)).Approved?
    ensures (r.createdAtSec + CLOCK_SKEW_SEC == p.createdAtSec &&
             r.createdAtSec < p.deadlineSec &&
             r.createdAtSec <= obsNow + CLOCK_SKEW_SEC) ==>
              Step(Pending(p), Reply(r, obsNow)) == Approved(p, r, obsNow)
    ensures (r.createdAtSec == obsNow + CLOCK_SKEW_SEC &&
             r.createdAtSec + CLOCK_SKEW_SEC >= p.createdAtSec &&
             r.createdAtSec < p.deadlineSec) ==>
              Step(Pending(p), Reply(r, obsNow)) == Approved(p, r, obsNow)
  {
    var next := Step(Pending(p), Reply(r, obsNow));
    assert r.createdAtSec == p.deadlineSec ==> next == Expired;
    assert r.createdAtSec + CLOCK_SKEW_SEC < p.createdAtSec ==> !next.Approved?;
    assert r.createdAtSec > obsNow + CLOCK_SKEW_SEC ==> !next.Approved?;
  }

  lemma DiffNeverApprovedByApplyOrUppercase(p: GatePolicy, trace: seq<Event>)
    requires ValidPolicy(p)
    requires p.isDiff
    ensures var final := Run(Pending(p), trace);
            final.Approved? ==>
              final.evidence.action == LowercaseApprove &&
              final.evidence.action != ApproveLabel &&
              final.evidence.action != ApplyLabel
  {
    ApprovedRequiresPolicyEvidence(p, trace);
  }

  lemma AuthRequiredNeverApprovedWithoutBio(p: GatePolicy, trace: seq<Event>)
    requires ValidPolicy(p)
    requires p.requiresAuth
    ensures var final := Run(Pending(p), trace);
            final.Approved? ==> final.evidence.authenticated
  {
    ApprovedRequiresPolicyEvidence(p, trace);
  }

  lemma DeclineTakesPrecedenceOverMissingAuth(p: GatePolicy, r: SignedReply, obsNow: nat)
    requires ValidPolicy(p)
    requires p.requiresAuth
    requires r.signatureValid
    requires ValidReplyTimestamp(p, r, obsNow)
    requires r.action != ExpectedApproveAction(p)
    requires IsNonEmptyAction(r.action)
    requires !r.authenticated
    ensures var next := Step(Pending(p), Reply(r, obsNow));
            next == Rejected(UserDeclined) &&
            next != Rejected(MissingAuth) &&
            HookDecision(next) == Deny &&
            HookDecision(next) != Passthrough
  {
    var next := Step(Pending(p), Reply(r, obsNow));
    assert next == Rejected(UserDeclined);
    assert HookDecision(next) == Deny;
  }

  lemma EmptyActionMapsToWrongActionPassthrough(p: GatePolicy, r: SignedReply, obsNow: nat)
    requires ValidPolicy(p)
    requires r.signatureValid
    requires ValidReplyTimestamp(p, r, obsNow)
    requires r.action == EmptyOrMissing
    ensures var next := Step(Pending(p), Reply(r, obsNow));
            next == Rejected(WrongAction) &&
            HookDecision(next) == Passthrough
  {
    var next := Step(Pending(p), Reply(r, obsNow));
    assert r.action != ExpectedApproveAction(p);
    assert !IsNonEmptyAction(r.action);
    assert next == Rejected(WrongAction);
    assert HookDecision(next) == Passthrough;
  }

  lemma GateExitZeroIffApproved(p: GatePolicy, trace: seq<Event>)
    ensures var final := Run(Pending(p), trace);
            (GateExitCode(final) == 0) <==> final.Approved?
  {
    var final := Run(Pending(p), trace);
    assert final.Approved? ==> GateExitCode(final) == 0;
    assert !final.Approved? ==> GateExitCode(final) != 0;
  }

  lemma HookAllowOnlyOnApprovedAndDenyOnlyOnUserDecline(p: GatePolicy, trace: seq<Event>)
    requires ValidPolicy(p)
    ensures var final := Run(Pending(p), trace);
            (HookDecision(final) == Allow <==> final.Approved?) &&
            (HookDecision(final) == Deny <==> final == Rejected(UserDeclined)) &&
            (HookDecision(final) == Allow ==> Authorized(p, final.evidence, final.observedNowSec))
  {
    ApprovedRequiresPolicyEvidence(p, trace);
  }

  lemma ForgedRepliesAloneNeverApproveFrom(p: GatePolicy, s: State, trace: seq<Event>)
    requires !s.Approved?
    requires s.Pending? ==> s.policy == p
    requires forall idx :: 0 <= idx < |trace| ==> (trace[idx].Reply? ==> !trace[idx].reply.signatureValid)
    ensures !Run(s, trace).Approved?
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert trace[0].Reply? ==> !trace[0].reply.signatureValid;
      assert !next.Approved?;
      assert forall idx :: 0 <= idx < |trace[1..]| ==> (trace[1..][idx].Reply? ==> !trace[1..][idx].reply.signatureValid);
      ForgedRepliesAloneNeverApproveFrom(p, next, trace[1..]);
    }
  }

  lemma ForgedRepliesAloneNeverApprove(p: GatePolicy, trace: seq<Event>)
    requires forall idx :: 0 <= idx < |trace| ==> (trace[idx].Reply? ==> !trace[idx].reply.signatureValid)
    ensures !Run(Pending(p), trace).Approved?
  {
    ForgedRepliesAloneNeverApproveFrom(p, Pending(p), trace);
  }

  /*
   * Certified Screen 3-Trigger Auth & Unavailable-Dismiss Model
   * Mirrors src/screen-client.ts (verifyScreenSettlement, lines 1020, 1055-1064).
   */

  datatype ScreenActionRole =
    | PrimaryRole
    | SecondaryRole
    | DestructiveRole
    | DeclineRole

  datatype ScreenPolicy = ScreenPolicy(
    sensitive: bool,
    requiresAuth: bool,
    requireBio: bool,
    actionRole: ScreenActionRole
  )

  datatype ScreenSettlementInput = ScreenSettlementInput(
    sigValid: bool,
    isUnavailable: bool,
    renderDigestValid: bool,
    formValid: bool,
    predicatesSatisfied: bool,
    authenticated: bool
  )

  datatype ScreenOutcome =
    | ScreenResolved(authenticated: bool)
    | ScreenUnavailable
    | ScreenSettlementUnverified

  function ScreenAuthRequired(sp: ScreenPolicy): bool {
    sp.actionRole != DeclineRole &&
    (sp.sensitive || sp.requiresAuth || sp.requireBio)
  }

  function SettleScreen(sp: ScreenPolicy, inp: ScreenSettlementInput): ScreenOutcome {
    if !inp.sigValid then
      ScreenSettlementUnverified
    else if inp.isUnavailable then
      ScreenUnavailable
    else if !inp.renderDigestValid || !inp.formValid || !inp.predicatesSatisfied then
      ScreenSettlementUnverified
    else if ScreenAuthRequired(sp) && !inp.authenticated then
      ScreenSettlementUnverified
    else
      ScreenResolved(inp.authenticated)
  }

  lemma SensitiveNonDeclineScreenRequiresAuth(sp: ScreenPolicy, inp: ScreenSettlementInput)
    requires sp.actionRole != DeclineRole
    requires sp.sensitive || sp.requiresAuth || sp.requireBio
    ensures ScreenAuthRequired(sp)
    ensures SettleScreen(sp, inp).ScreenResolved? ==> inp.authenticated
    ensures !inp.authenticated ==> !SettleScreen(sp, inp).ScreenResolved?
  {
    assert ScreenAuthRequired(sp);
    if !inp.authenticated {
      var res := SettleScreen(sp, inp);
      assert !res.ScreenResolved?;
    }
  }

  lemma DeclineScreenExemptFromAuth(sp: ScreenPolicy, inp: ScreenSettlementInput)
    requires sp.actionRole == DeclineRole
    requires inp.sigValid
    requires !inp.isUnavailable
    requires inp.renderDigestValid
    requires inp.formValid
    requires inp.predicatesSatisfied
    requires !inp.authenticated
    ensures !ScreenAuthRequired(sp)
    ensures SettleScreen(sp, inp) == ScreenResolved(false)
  {
    assert !ScreenAuthRequired(sp);
    assert SettleScreen(sp, inp) == ScreenResolved(false);
  }

  lemma UnavailableScreenNeverResolves(sp: ScreenPolicy, inp: ScreenSettlementInput)
    requires inp.isUnavailable
    ensures !SettleScreen(sp, inp).ScreenResolved?
    ensures inp.sigValid ==> SettleScreen(sp, inp) == ScreenUnavailable
    ensures !inp.sigValid ==> SettleScreen(sp, inp) == ScreenSettlementUnverified
  {
    var res := SettleScreen(sp, inp);
    assert !res.ScreenResolved?;
  }
}
