/*
 * Module: CredentialMonotonicity
 *
 * Mirrors production policy logic in:
 *   - src/credential-recovery.ts (openCredentialRecord, recoverCredentials)
 *   - src/config.ts              (DestinationStore.prepare, DestinationStore.rotateCredentials)
 *   - src/protocol.ts            (validateRequestSettings)
 *
 * Safety properties proven over all finite event traces:
 *   1. ValidStatePreserved:
 *        Protocol version stays in {1, 2}, v1 always keeps minRecipientGen == 0,
 *        and epoch 0 keeps pairingToken == token.
 *   2. RequestProtocolNeverDowngrades:
 *        No sequence of pairing repairs or credential rotations lowers requestProtocol.
 *   3. MinRecipientGenNeverDecreases:
 *        No sequence of pairing repairs or credential rotations lowers minRecipientGen.
 *   4. CredentialEpochMonotonic:
 *        No sequence of pairing repairs or credential rotations decreases credentialEpoch.
 *   5. ForgedOrReplayedRotationNeverChangesState:
 *        Any rotation record with invalid signature, invalid AAD, invalid secret
 *        length, mismatched device/sender identity, or non-increasing epoch
 *        (epoch <= credentialEpoch) is rejected and leaves state unchanged.
 *   6. AcceptedRotationStrictlyAdvancesEpoch:
 *        Every accepted rotation strictly advances credentialEpoch, updates token,
 *        and leaves pairingToken, identity, and protocol settings untouched.
 *   7. IdentityImmutableAcrossTrace:
 *        Both senderKeyId and deviceId remain invariant across all finite traces.
 *   8. PairingTokenImmutableAcrossTrace:
 *        The initial pairingToken remains completely unchanged across any sequence
 *        of repairs, epoch 0 -> 1 -> 2 -> 3 rotations, and locked concurrent rotations.
 *   9. SameEpochTokenNeverOverwritten:
 *        Replaying or racing a rotation at the current credentialEpoch never
 *        overwrites the persisted token on disk.
 *  10. ConcurrentWinnerPreserved:
 *        Under RotateUnderLock, once a winner persists epoch E_w with token T_w,
 *        any concurrent loser with epoch <= E_w leaves disk untouched and
 *        converges cleanly to the winner's persisted record.
 *  11. RepairPreservesRotatedCredential:
 *        Re-sharing the original pairingToken bundle via prepare() to upgrade
 *        requestProtocol (1 -> 2) succeeds and preserves the already-rotated
 *        token, credentialEpoch, and pairingToken.
 *
 * Assumptions / Outside the Model:
 *   - HPKE decryption, P-256 ECDSA verification over the derived epoch hash,
 *     canonical base64url decoding, relay URL normalization, and atomic
 *     lockfile-guarded disk writes are abstracted as boolean preconditions and
 *     verified separately by runtime/crypto tests ([INV-01]..[INV-06]).
 */
module CredentialMonotonicity {

  datatype DestState = DestState(
    senderKeyId: nat,
    deviceId: nat,
    token: nat,
    pairingToken: nat,
    requestProtocol: nat,
    minRecipientGen: nat,
    credentialEpoch: nat
  )

  datatype RepairBundle = RepairBundle(
    deviceId: nat,
    bundleToken: nat,
    labelMatches: bool,
    relayMatches: bool,
    requestProtocol: nat,
    minRecipientGen: nat
  )

  datatype RotationRecord = RotationRecord(
    deviceId: nat,
    senderKeyId: nat,
    sigValid: bool,
    aadValid: bool,
    secretLenValid: bool,
    epoch: nat,
    nextToken: nat
  )

  datatype LockRotateResult =
    | LockRejected(disk: DestState)
    | LockConverged(disk: DestState, returned: DestState)
    | LockRotated(disk: DestState, returned: DestState)

  datatype CredEvent =
    | AttemptRepair(bundle: RepairBundle)
    | AttemptRotation(rec: RotationRecord)
    | AttemptLockRotate(nextSenderKeyId: nat, nextEpoch: nat, nextToken: nat)

  predicate ValidState(s: DestState) {
    (s.requestProtocol == 1 || s.requestProtocol == 2) &&
    (s.requestProtocol == 1 ==> s.minRecipientGen == 0) &&
    (s.credentialEpoch == 0 ==> s.pairingToken == s.token)
  }

  predicate CanApplyRepair(s: DestState, b: RepairBundle) {
    b.deviceId == s.deviceId &&
    (b.bundleToken == s.pairingToken || b.bundleToken == s.token) &&
    b.labelMatches &&
    b.relayMatches &&
    (b.requestProtocol == 1 || b.requestProtocol == 2) &&
    (b.requestProtocol == 1 ==> b.minRecipientGen == 0) &&
    b.requestProtocol >= s.requestProtocol &&
    b.minRecipientGen >= s.minRecipientGen
  }

  function ApplyRepair(s: DestState, b: RepairBundle): DestState {
    if CanApplyRepair(s, b) then
      s.(
        requestProtocol := b.requestProtocol,
        minRecipientGen := b.minRecipientGen
      )
    else
      s
  }

  predicate CanApplyRotation(s: DestState, r: RotationRecord) {
    r.deviceId == s.deviceId &&
    r.senderKeyId == s.senderKeyId &&
    r.sigValid &&
    r.aadValid &&
    r.secretLenValid &&
    r.epoch > s.credentialEpoch
  }

  function ApplyRotation(s: DestState, r: RotationRecord): DestState {
    if CanApplyRotation(s, r) then
      s.(
        token := r.nextToken,
        credentialEpoch := r.epoch
      )
    else
      s
  }

  /*
   * Mirrors DestinationStore.rotateCredentials (src/config.ts:140-156):
   * - Rejects epoch < 1 or mismatched senderKeyId without modifying disk.
   * - If disk.credentialEpoch >= nextEpoch, leaves disk untouched and converges
   *   the caller to the winner's disk record (no rollback, no same-epoch overwrite).
   * - Otherwise persists nextToken and nextEpoch while keeping pairingToken fixed.
   */
  function RotateUnderLock(
    disk: DestState,
    nextSenderKeyId: nat,
    nextEpoch: nat,
    nextToken: nat
  ): LockRotateResult {
    if nextEpoch < 1 || disk.senderKeyId != nextSenderKeyId then
      LockRejected(disk)
    else if disk.credentialEpoch >= nextEpoch then
      LockConverged(disk, disk)
    else
      var updated := disk.(
        token := nextToken,
        credentialEpoch := nextEpoch
      );
      LockRotated(updated, updated)
  }

  function Step(s: DestState, e: CredEvent): DestState {
    match e {
      case AttemptRepair(b) => ApplyRepair(s, b)
      case AttemptRotation(r) => ApplyRotation(s, r)
      case AttemptLockRotate(sk, ep, tok) => RotateUnderLock(s, sk, ep, tok).disk
    }
  }

  function Run(s: DestState, trace: seq<CredEvent>): DestState
    decreases |trace|
  {
    if |trace| == 0 then
      s
    else
      Run(Step(s, trace[0]), trace[1..])
  }

  lemma ValidStatePreserved(s: DestState, trace: seq<CredEvent>)
    requires ValidState(s)
    ensures ValidState(Run(s, trace))
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert ValidState(next);
      ValidStatePreserved(next, trace[1..]);
    }
  }

  lemma RequestProtocolNeverDowngrades(s: DestState, trace: seq<CredEvent>)
    ensures Run(s, trace).requestProtocol >= s.requestProtocol
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert next.requestProtocol >= s.requestProtocol;
      RequestProtocolNeverDowngrades(next, trace[1..]);
    }
  }

  lemma MinRecipientGenNeverDecreases(s: DestState, trace: seq<CredEvent>)
    ensures Run(s, trace).minRecipientGen >= s.minRecipientGen
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert next.minRecipientGen >= s.minRecipientGen;
      MinRecipientGenNeverDecreases(next, trace[1..]);
    }
  }

  lemma CredentialEpochMonotonic(s: DestState, trace: seq<CredEvent>)
    ensures Run(s, trace).credentialEpoch >= s.credentialEpoch
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert next.credentialEpoch >= s.credentialEpoch;
      CredentialEpochMonotonic(next, trace[1..]);
    }
  }

  lemma ForgedOrReplayedRotationNeverChangesState(s: DestState, r: RotationRecord)
    requires !r.sigValid ||
             !r.aadValid ||
             !r.secretLenValid ||
             r.deviceId != s.deviceId ||
             r.senderKeyId != s.senderKeyId ||
             r.epoch <= s.credentialEpoch
    ensures !CanApplyRotation(s, r)
    ensures ApplyRotation(s, r) == s
  {
    assert !CanApplyRotation(s, r);
    assert ApplyRotation(s, r) == s;
  }

  lemma AcceptedRotationStrictlyAdvancesEpoch(s: DestState, r: RotationRecord)
    requires CanApplyRotation(s, r)
    ensures var next := ApplyRotation(s, r);
            next.credentialEpoch > s.credentialEpoch &&
            next.token == r.nextToken &&
            next.pairingToken == s.pairingToken &&
            next.senderKeyId == s.senderKeyId &&
            next.deviceId == s.deviceId &&
            next.requestProtocol == s.requestProtocol &&
            next.minRecipientGen == s.minRecipientGen
  {
    var next := ApplyRotation(s, r);
    assert next.credentialEpoch == r.epoch;
    assert r.epoch > s.credentialEpoch;
    assert next.pairingToken == s.pairingToken;
  }

  lemma IdentityImmutableAcrossTrace(s: DestState, trace: seq<CredEvent>)
    ensures var final := Run(s, trace);
            final.senderKeyId == s.senderKeyId &&
            final.deviceId == s.deviceId
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert next.senderKeyId == s.senderKeyId;
      assert next.deviceId == s.deviceId;
      IdentityImmutableAcrossTrace(next, trace[1..]);
    }
  }

  lemma PairingTokenImmutableAcrossTrace(s: DestState, trace: seq<CredEvent>)
    ensures Run(s, trace).pairingToken == s.pairingToken
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(s, trace) == s;
    } else {
      var next := Step(s, trace[0]);
      assert next.pairingToken == s.pairingToken;
      PairingTokenImmutableAcrossTrace(next, trace[1..]);
    }
  }

  lemma SameEpochTokenNeverOverwritten(
    disk: DestState,
    nextSenderKeyId: nat,
    nextEpoch: nat,
    nextToken: nat,
    r: RotationRecord
  )
    requires disk.credentialEpoch == nextEpoch
    requires r.epoch == disk.credentialEpoch
    ensures RotateUnderLock(disk, nextSenderKeyId, nextEpoch, nextToken).disk == disk
    ensures RotateUnderLock(disk, nextSenderKeyId, nextEpoch, nextToken).disk.token == disk.token
    ensures (nextEpoch >= 1 && disk.senderKeyId == nextSenderKeyId) ==>
              RotateUnderLock(disk, nextSenderKeyId, nextEpoch, nextToken) == LockConverged(disk, disk)
    ensures ApplyRotation(disk, r) == disk
    ensures ApplyRotation(disk, r).token == disk.token
  {
    assert !CanApplyRotation(disk, r);
    assert ApplyRotation(disk, r) == disk;
  }

  lemma ConcurrentWinnerPreserved(
    initial: DestState,
    sk: nat,
    winEpoch: nat,
    winToken: nat,
    loseEpoch: nat,
    loseToken: nat
  )
    requires ValidState(initial)
    requires sk == initial.senderKeyId
    requires winEpoch > initial.credentialEpoch
    requires loseEpoch >= 1 && loseEpoch <= winEpoch
    ensures var winRes := RotateUnderLock(initial, sk, winEpoch, winToken);
            winRes.LockRotated? &&
            winRes.disk.credentialEpoch == winEpoch &&
            winRes.disk.token == winToken &&
            winRes.disk.pairingToken == initial.pairingToken &&
            var loseRes := RotateUnderLock(winRes.disk, sk, loseEpoch, loseToken);
            loseRes == LockConverged(winRes.disk, winRes.disk) &&
            loseRes.disk.token == winToken &&
            loseRes.disk.credentialEpoch == winEpoch &&
            loseRes.disk.pairingToken == initial.pairingToken &&
            loseRes.returned == winRes.disk
  {
    var winRes := RotateUnderLock(initial, sk, winEpoch, winToken);
    assert winEpoch >= 1;
    assert winRes.LockRotated?;
    assert winRes.disk.credentialEpoch == winEpoch;
    var loseRes := RotateUnderLock(winRes.disk, sk, loseEpoch, loseToken);
    assert loseRes == LockConverged(winRes.disk, winRes.disk);
  }

  lemma RepairPreservesRotatedCredential(s: DestState, b: RepairBundle)
    requires ValidState(s)
    requires s.credentialEpoch > 0
    requires s.requestProtocol == 1
    requires b.deviceId == s.deviceId
    requires b.bundleToken == s.pairingToken
    requires b.labelMatches
    requires b.relayMatches
    requires b.requestProtocol == 2
    ensures CanApplyRepair(s, b)
    ensures var next := ApplyRepair(s, b);
            ValidState(next) &&
            next.requestProtocol == 2 &&
            next.minRecipientGen == b.minRecipientGen &&
            next.token == s.token &&
            next.credentialEpoch == s.credentialEpoch &&
            next.pairingToken == s.pairingToken
  {
    assert s.minRecipientGen == 0;
    assert CanApplyRepair(s, b);
    var next := ApplyRepair(s, b);
    assert next.requestProtocol == 2;
    assert next.token == s.token;
    assert next.credentialEpoch == s.credentialEpoch;
    assert next.pairingToken == s.pairingToken;
  }
}
