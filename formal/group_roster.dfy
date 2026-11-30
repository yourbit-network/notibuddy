/*
 * Module: GroupRoster
 *
 * Mirrors production policy logic in:
 *   - src/groups.ts          (verifyRecipients, recipientCheckpoint, openGroupResponsePlaintext)
 *   - src/companion-grant.ts (validCompanionGrant, companionGrantInput)
 *   - src/recipient-store.ts (RecipientStore.read, RecipientStore.remember)
 *
 * Safety properties proven over all finite event traces:
 *   1. CheckpointGenerationMonotonic:
 *        Once a recipient checkpoint exists, no sequence of roster updates or
 *        responses can clear it or decrease its generation.
 *   2. SameGenerationNoEquivocation:
 *        If the final checkpoint remains at the initial generation, its roster
 *        fingerprint is identical to the initial checkpoint fingerprint.
 *   3. CompanionAdmissionRequiresDualProof:
 *        An active companion in any reachable state always satisfies full dual
 *        proof admission: distinct device ID from primary, strictly positive
 *        generation (generation > 0), exact generation match, account/parent
 *        binding, full cross-slot key disjointness across companion and primary
 *        encryption/signing keys, valid parent and child signatures, positive
 *        enrollment deadline (not used as active membership TTL), and at least
 *        one permitted companion capability.
 *   4. GenerationZeroNeverAdmitsCompanion:
 *        No manifest at generation 0 can ever admit a companion device.
 *   5. CompanionCannotEscalatePrimitives:
 *        A companion response is never accepted for Form, Diff, or Screen
 *        primitives across any event trace.
 *   6. UnrecognizedReceiptNeverAccepted:
 *        Any response carrying a peer receipt outside the sealed request
 *        deliveries is rejected by both AcceptResponse and OpenInFlightReply.
 *   7. PrimaryAlwaysRetained:
 *        The pinned primary device ID and primary key slots are immutable and
 *        always retained in the active verified roster across all traces.
 *   8. InFlightRequestPinnedToSealedSnapshot:
 *        An in-flight request sealed at generation G is strictly pinned to its
 *        sealed snapshot: even after liveState advances to a newer generation
 *        G' > G with a brand-new Watch W2, W2 can never settle the request
 *        sealed at generation G, nor can any response from generation G'.
 *
 * Assumptions / Outside the Model:
 *   - P-256 ECDSA verification, SHA-256 fingerprint collision resistance, HPKE
 *     encryption/decryption, atomic lockfile I/O, and wire-format parsing are
 *     represented as abstract booleans/integers and verified separately by
 *     runtime/crypto tests ([INV-01]..[INV-06]).
 */
module GroupRoster {

  datatype Primitive =
    | Approval
    | TextInput
    | TimerControl
    | Form
    | Diff
    | Screen

  datatype CompanionGrant = CompanionGrant(
    deviceId: nat,
    encKey: nat,
    sigKey: nat,
    accountBound: bool,
    parentBound: bool,
    generation: nat,
    parentSigValid: bool,
    childSigValid: bool,
    enrollmentExpiresAt: nat,
    canApproval: bool,
    canTextInput: bool,
    canTimerControl: bool
  )

  datatype RosterManifest = RosterManifest(
    primaryId: nat,
    primaryEncKey: nat,
    primarySigKey: nat,
    generation: nat,
    fingerprint: nat,
    hasCompanion: bool,
    companion: CompanionGrant
  )

  datatype Checkpoint = Checkpoint(
    hasCheckpoint: bool,
    generation: nat,
    fingerprint: nat
  )

  datatype VerifiedRoster = VerifiedRoster(
    primaryId: nat,
    primaryEncKey: nat,
    primarySigKey: nat,
    generation: nat,
    fingerprint: nat,
    hasCompanion: bool,
    companion: CompanionGrant
  )

  datatype ResponseMsg = ResponseMsg(
    responderId: nat,
    responseGen: nat,
    fromCompanion: bool,
    sigValid: bool,
    withinLifetime: bool,
    receiptsInDeliveries: bool,
    primitive: Primitive
  )

  datatype InFlightRequest = InFlightRequest(
    sealedGen: nat,
    hasCompanion: bool,
    companionId: nat
  )

  datatype RosterEvent =
    | UpdateRoster(manifest: RosterManifest)
    | ReceiveResponse(msg: ResponseMsg)

  datatype RosterState = RosterState(
    primaryId: nat,
    primaryEncKey: nat,
    primarySigKey: nat,
    minGen: nat,
    checkpoint: Checkpoint,
    active: VerifiedRoster,
    lastAcceptedFromCompanion: bool,
    lastAcceptedPrimitive: Primitive,
    hasAccepted: bool
  )

  predicate DistinctCrossSlotKeys(
    primaryEncKey: nat,
    primarySigKey: nat,
    compEncKey: nat,
    compSigKey: nat
  ) {
    primaryEncKey != primarySigKey &&
    compEncKey != compSigKey &&
    compEncKey != primaryEncKey &&
    compEncKey != primarySigKey &&
    compSigKey != primaryEncKey &&
    compSigKey != primarySigKey
  }

  /*
   * Mirrors validCompanionGrant (src/companion-grant.ts) + verifyRecipients (src/groups.ts).
   * Note: enrollmentExpiresAt > 0 is checked syntactically, and intentionally NOT compared
   * against wall-clock time (enrollment expiry is not an active membership TTL, src/groups.ts:45).
   */
  predicate ValidCompanion(
    primaryId: nat,
    primaryEncKey: nat,
    primarySigKey: nat,
    gen: nat,
    c: CompanionGrant
  ) {
    c.deviceId != primaryId &&
    c.accountBound &&
    c.parentBound &&
    c.generation > 0 &&
    c.generation == gen &&
    DistinctCrossSlotKeys(primaryEncKey, primarySigKey, c.encKey, c.sigKey) &&
    c.parentSigValid &&
    c.childSigValid &&
    c.enrollmentExpiresAt > 0 &&
    (c.canApproval || c.canTextInput || c.canTimerControl)
  }

  predicate CompanionAllowsPrimitive(c: CompanionGrant, prim: Primitive) {
    match prim {
      case Approval => c.canApproval
      case TextInput => c.canTextInput
      case TimerControl => c.canTimerControl
      case Form => false
      case Diff => false
      case Screen => false
    }
  }

  predicate AcceptManifest(st: RosterState, m: RosterManifest) {
    st.primaryEncKey != st.primarySigKey &&
    m.primaryId == st.primaryId &&
    m.primaryEncKey == st.primaryEncKey &&
    m.primarySigKey == st.primarySigKey &&
    m.generation >= st.minGen &&
    (!st.checkpoint.hasCheckpoint || (
      m.generation >= st.checkpoint.generation &&
      (m.generation == st.checkpoint.generation ==> m.fingerprint == st.checkpoint.fingerprint)
    )) &&
    (!m.hasCompanion || ValidCompanion(st.primaryId, st.primaryEncKey, st.primarySigKey, m.generation, m.companion))
  }

  predicate AcceptResponse(st: RosterState, r: ResponseMsg) {
    r.sigValid &&
    r.responseGen == st.active.generation &&
    r.withinLifetime &&
    r.receiptsInDeliveries &&
    (if r.fromCompanion then
       st.active.hasCompanion &&
       r.responderId == st.active.companion.deviceId &&
       CompanionAllowsPrimitive(st.active.companion, r.primitive)
     else
       r.responderId == st.primaryId)
  }

  function SealInFlightRequest(st: RosterState): InFlightRequest {
    InFlightRequest(
      st.active.generation,
      st.active.hasCompanion,
      if st.active.hasCompanion then st.active.companion.deviceId else st.primaryId
    )
  }

  /*
   * Mirrors openGroupResponsePlaintext (src/groups.ts:92-108):
   * Verification is bound strictly to the sealed in-flight request snapshot `req`,
   * never to `liveState.active` (only the immutable `liveState.primaryId` is read).
   */
  predicate OpenInFlightReply(req: InFlightRequest, liveState: RosterState, msg: ResponseMsg) {
    msg.sigValid &&
    msg.withinLifetime &&
    msg.receiptsInDeliveries &&
    msg.responseGen == req.sealedGen &&
    (if msg.fromCompanion then
       req.hasCompanion &&
       msg.responderId == req.companionId &&
       msg.responderId != liveState.primaryId &&
       (msg.primitive == Approval || msg.primitive == TextInput || msg.primitive == TimerControl)
     else
       msg.responderId == liveState.primaryId)
  }

  function ApplyRoster(st: RosterState, m: RosterManifest): RosterState {
    if AcceptManifest(st, m) then
      st.(
        checkpoint := Checkpoint(true, m.generation, m.fingerprint),
        active := VerifiedRoster(
          m.primaryId,
          m.primaryEncKey,
          m.primarySigKey,
          m.generation,
          m.fingerprint,
          m.hasCompanion,
          m.companion
        )
      )
    else
      st
  }

  function ApplyResponse(st: RosterState, r: ResponseMsg): RosterState {
    if AcceptResponse(st, r) then
      st.(
        lastAcceptedFromCompanion := r.fromCompanion,
        lastAcceptedPrimitive := r.primitive,
        hasAccepted := true
      )
    else
      st
  }

  function Step(st: RosterState, ev: RosterEvent): RosterState {
    match ev {
      case UpdateRoster(m) => ApplyRoster(st, m)
      case ReceiveResponse(r) => ApplyResponse(st, r)
    }
  }

  function Run(st: RosterState, trace: seq<RosterEvent>): RosterState
    decreases |trace|
  {
    if |trace| == 0 then
      st
    else
      Run(Step(st, trace[0]), trace[1..])
  }

  lemma CheckpointGenerationMonotonic(st: RosterState, trace: seq<RosterEvent>)
    requires st.checkpoint.hasCheckpoint
    ensures var final := Run(st, trace);
            final.checkpoint.hasCheckpoint &&
            final.checkpoint.generation >= st.checkpoint.generation
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(st, trace) == st;
    } else {
      var next := Step(st, trace[0]);
      assert next.checkpoint.hasCheckpoint;
      assert next.checkpoint.generation >= st.checkpoint.generation;
      CheckpointGenerationMonotonic(next, trace[1..]);
    }
  }

  lemma SameGenerationNoEquivocation(st: RosterState, trace: seq<RosterEvent>)
    requires st.checkpoint.hasCheckpoint
    ensures var final := Run(st, trace);
            final.checkpoint.hasCheckpoint &&
            (final.checkpoint.generation == st.checkpoint.generation ==>
              final.checkpoint.fingerprint == st.checkpoint.fingerprint)
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(st, trace) == st;
    } else {
      var next := Step(st, trace[0]);
      assert next.checkpoint.hasCheckpoint;
      assert next.checkpoint.generation >= st.checkpoint.generation;
      assert next.checkpoint.generation == st.checkpoint.generation ==>
        next.checkpoint.fingerprint == st.checkpoint.fingerprint;
      CheckpointGenerationMonotonic(next, trace[1..]);
      SameGenerationNoEquivocation(next, trace[1..]);
    }
  }

  lemma CompanionAdmissionRequiresDualProof(st: RosterState, trace: seq<RosterEvent>)
    requires st.active.hasCompanion ==>
      ValidCompanion(st.primaryId, st.primaryEncKey, st.primarySigKey, st.active.generation, st.active.companion)
    ensures var final := Run(st, trace);
            final.active.hasCompanion ==>
              ValidCompanion(st.primaryId, st.primaryEncKey, st.primarySigKey, final.active.generation, final.active.companion) &&
              final.active.generation > 0 &&
              final.active.companion.encKey != final.active.companion.sigKey &&
              final.active.companion.encKey != st.primaryEncKey &&
              final.active.companion.encKey != st.primarySigKey &&
              final.active.companion.sigKey != st.primaryEncKey &&
              final.active.companion.sigKey != st.primarySigKey
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(st, trace) == st;
    } else {
      var next := Step(st, trace[0]);
      assert next.primaryId == st.primaryId;
      assert next.primaryEncKey == st.primaryEncKey;
      assert next.primarySigKey == st.primarySigKey;
      CompanionAdmissionRequiresDualProof(next, trace[1..]);
    }
  }

  lemma GenerationZeroNeverAdmitsCompanion(st: RosterState, m: RosterManifest)
    requires m.generation == 0
    requires m.hasCompanion
    ensures !AcceptManifest(st, m)
    ensures ApplyRoster(st, m) == st
  {
    assert !ValidCompanion(st.primaryId, st.primaryEncKey, st.primarySigKey, m.generation, m.companion);
    assert !AcceptManifest(st, m);
  }

  lemma EnrollmentExpiryDoesNotBlockActiveCompanion(
    st: RosterState,
    m: RosterManifest,
    nowSec: nat
  )
    requires st.primaryEncKey != st.primarySigKey
    requires m.primaryId == st.primaryId
    requires m.primaryEncKey == st.primaryEncKey
    requires m.primarySigKey == st.primarySigKey
    requires m.generation > 0
    requires m.generation >= st.minGen
    requires !st.checkpoint.hasCheckpoint || m.generation > st.checkpoint.generation
    requires m.hasCompanion
    requires m.companion.deviceId != st.primaryId
    requires m.companion.accountBound && m.companion.parentBound
    requires m.companion.generation == m.generation
    requires DistinctCrossSlotKeys(st.primaryEncKey, st.primarySigKey, m.companion.encKey, m.companion.sigKey)
    requires m.companion.parentSigValid && m.companion.childSigValid
    requires m.companion.canApproval || m.companion.canTextInput || m.companion.canTimerControl
    requires 0 < m.companion.enrollmentExpiresAt && m.companion.enrollmentExpiresAt <= nowSec
    ensures AcceptManifest(st, m)
    ensures var next := ApplyRoster(st, m);
            next.active.hasCompanion &&
            next.active.companion == m.companion
  {
    assert ValidCompanion(st.primaryId, st.primaryEncKey, st.primarySigKey, m.generation, m.companion);
    assert AcceptManifest(st, m);
  }

  lemma CompanionCannotEscalatePrimitives(st: RosterState, trace: seq<RosterEvent>)
    requires (st.hasAccepted && st.lastAcceptedFromCompanion) ==>
      st.lastAcceptedPrimitive != Form &&
      st.lastAcceptedPrimitive != Diff &&
      st.lastAcceptedPrimitive != Screen
    ensures var final := Run(st, trace);
            (final.hasAccepted && final.lastAcceptedFromCompanion) ==>
              final.lastAcceptedPrimitive != Form &&
              final.lastAcceptedPrimitive != Diff &&
              final.lastAcceptedPrimitive != Screen
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(st, trace) == st;
    } else {
      var next := Step(st, trace[0]);
      CompanionCannotEscalatePrimitives(next, trace[1..]);
    }
  }

  lemma UnrecognizedReceiptNeverAccepted(req: InFlightRequest, st: RosterState, r: ResponseMsg)
    requires !r.receiptsInDeliveries
    ensures !AcceptResponse(st, r)
    ensures !OpenInFlightReply(req, st, r)
    ensures ApplyResponse(st, r) == st
  {
    assert !AcceptResponse(st, r);
    assert !OpenInFlightReply(req, st, r);
  }

  lemma PrimaryAlwaysRetained(st: RosterState, trace: seq<RosterEvent>)
    requires st.active.primaryId == st.primaryId
    requires st.active.primaryEncKey == st.primaryEncKey
    requires st.active.primarySigKey == st.primarySigKey
    ensures var final := Run(st, trace);
            final.primaryId == st.primaryId &&
            final.primaryEncKey == st.primaryEncKey &&
            final.primarySigKey == st.primarySigKey &&
            final.active.primaryId == st.primaryId &&
            final.active.primaryEncKey == st.primaryEncKey &&
            final.active.primarySigKey == st.primarySigKey
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(st, trace) == st;
    } else {
      var next := Step(st, trace[0]);
      assert next.primaryId == st.primaryId;
      assert next.primaryEncKey == st.primaryEncKey;
      assert next.primarySigKey == st.primarySigKey;
      assert next.active.primaryId == st.primaryId;
      assert next.active.primaryEncKey == st.primaryEncKey;
      assert next.active.primarySigKey == st.primarySigKey;
      PrimaryAlwaysRetained(next, trace[1..]);
    }
  }

  lemma InFlightRequestPinnedToSealedSnapshot(
    st: RosterState,
    trace: seq<RosterEvent>,
    w2Id: nat,
    msg: ResponseMsg
  )
    requires st.active.primaryId == st.primaryId
    requires st.active.primaryEncKey == st.primaryEncKey
    requires st.active.primarySigKey == st.primarySigKey
    requires var req := SealInFlightRequest(st);
             var liveState := Run(st, trace);
             liveState.active.generation > req.sealedGen &&
             liveState.active.hasCompanion &&
             liveState.active.companion.deviceId == w2Id &&
             (!req.hasCompanion || w2Id != req.companionId)
    ensures var req := SealInFlightRequest(st);
            var liveState := Run(st, trace);
            ((msg.fromCompanion && msg.responderId == w2Id) ==> !OpenInFlightReply(req, liveState, msg)) &&
            (msg.responseGen == liveState.active.generation ==> !OpenInFlightReply(req, liveState, msg))
  {
    PrimaryAlwaysRetained(st, trace);
    var req := SealInFlightRequest(st);
    var liveState := Run(st, trace);
    assert liveState.primaryId == st.primaryId;
    if msg.fromCompanion && msg.responderId == w2Id {
      assert !req.hasCompanion || msg.responderId != req.companionId;
      assert !OpenInFlightReply(req, liveState, msg);
    }
    if msg.responseGen == liveState.active.generation {
      assert msg.responseGen != req.sealedGen;
      assert !OpenInFlightReply(req, liveState, msg);
    }
  }
}
