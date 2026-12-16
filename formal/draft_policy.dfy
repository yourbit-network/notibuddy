/*
 * Module: DraftPolicy
 *
 * Mirrors production policy logic in:
 *   - src/mcp.ts (MAX_DRY_RUN_DRAFTS, DRY_RUN_DRAFT_TTL_MS,
 *                 prepareDryRunDraftArgs, resolveDryRunDraft, storeDryRunDraft)
 *
 * Safety & liveness properties proven over all finite event traces:
 *   1. DraftStoreBounded:
 *        The active dry-run draft cache never exceeds MAX_DRAFTS (8) entries.
 *   2. NoRedeemedIdInActiveEntries:
 *        Active draft entries and previously redeemed draft IDs remain strictly
 *        disjoint across all Store and Redeem traces.
 *   3. SingleUseRedemption:
 *        Any draft ID already in the redeemed set can never resolve again.
 *   4. RedeemConsumesDraftAcrossFutureTrace:
 *        Once a draft is successfully redeemed, its ID is removed from active
 *        entries, recorded in redeemed, and can never be redeemed again after
 *        any subsequent sequence of Store/Redeem events.
 *   5. ExactExpiryBoundaryPrunedAndUnredeemable:
 *        At d.expiresAt == now (exact TTL boundary), the draft is expired,
 *        pruned from active entries, and cannot be redeemed.
 *   6. RedemptionNeverDowngradesAuthOrPrivacy:
 *        Successful redemption never downgrades requiresAuth or sensitive from
 *        true to false.
 *   7. RedemptionNeverRedirectsCanonicalDestination:
 *        Every draft carries a canonical resolved destination ID (boundTo: nat),
 *        and every successful redemption preserves that exact canonical targetTo.
 *   8. ModifiedScreenNeverRedeemsAndPreservesDraft:
 *        Attempting to redeem a live draft with a modified screen payload fails
 *        closed without consuming or deleting the validated draft.
 *   9. PruneBeforeEvictPreservesLiveDraft:
 *        When the store holds 8 entries whose oldest entry is expired (<= now)
 *        and whose remaining 7 entries are live (> now), storing a 9th draft
 *        prunes the expired entry first and preserves all 7 live drafts.
 *  10. PolicyUpgradeSucceeds:
 *        Redeeming an unexpired, unmodified draft while upgrading requiresAuth
 *        (false -> true) or sensitive (false -> true), or omitting overrides on
 *        a requiresAuth == true draft, succeeds and consumes the draft.
 *
 * Assumptions / Outside the Model:
 *   - Cryptographic randomness of generated draft IDs (randomBytes), canonical
 *     JSON serialization (canonJson), wall-clock monotonicity (Date.now), and
 *     MCP JSON-RPC argument schema parsing are modeled as abstract values and
 *     verified separately by runtime/integration tests ([INV-01]..[INV-06]).
 */
module DraftPolicy {

  datatype Option<T> =
    | None
    | Some(val: T)

  datatype Draft = Draft(
    id: nat,
    requiresAuth: bool,
    sensitive: bool,
    boundTo: nat,
    screenHash: nat,
    titleHash: nat,
    presentationHash: Option<nat>,
    expiresAt: nat
  )

  datatype RedeemReq = RedeemReq(
    id: nat,
    now: nat,
    reqRequiresAuth: Option<bool>,
    reqSensitive: Option<bool>,
    reqTo: Option<nat>,
    screenHashOverride: Option<nat>,
    titleHashOverride: Option<nat>,
    presentationHashOverride: Option<nat>
  )

  datatype ResolvedCall = ResolvedCall(
    requiresAuth: bool,
    sensitive: bool,
    targetTo: nat,
    screenHash: nat,
    titleHash: nat,
    presentationHash: Option<nat>
  )

  datatype DraftEvent =
    | Store(draft: Draft, now: nat)
    | Redeem(req: RedeemReq)

  datatype DraftStoreState = DraftStoreState(
    entries: seq<Draft>,
    redeemed: set<nat>,
    lastResolved: Option<ResolvedCall>,
    lastRedeemedId: Option<nat>,
    lastRedeemedSource: Option<Draft>
  )

  const MAX_DRAFTS: nat := 8

  function PruneExpired(entries: seq<Draft>, now: nat): seq<Draft>
    decreases |entries|
  {
    if |entries| == 0 then
      []
    else if entries[0].expiresAt <= now then
      PruneExpired(entries[1..], now)
    else
      [entries[0]] + PruneExpired(entries[1..], now)
  }

  predicate ContainsId(entries: seq<Draft>, targetId: nat) {
    exists idx :: 0 <= idx < |entries| && entries[idx].id == targetId
  }

  predicate UniqueIds(entries: seq<Draft>) {
    forall i, j :: 0 <= i < |entries| && 0 <= j < |entries| && i != j ==> entries[i].id != entries[j].id
  }

  function FindById(entries: seq<Draft>, targetId: nat): Option<Draft>
    decreases |entries|
  {
    if |entries| == 0 then
      None
    else if entries[0].id == targetId then
      Some(entries[0])
    else
      FindById(entries[1..], targetId)
  }

  function RemoveById(entries: seq<Draft>, targetId: nat): seq<Draft>
    decreases |entries|
  {
    if |entries| == 0 then
      []
    else if entries[0].id == targetId then
      RemoveById(entries[1..], targetId)
    else
      [entries[0]] + RemoveById(entries[1..], targetId)
  }

  function EvictOldestToCap(entries: seq<Draft>, cap: nat): seq<Draft>
    decreases |entries|
  {
    if |entries| <= cap then
      entries
    else
      EvictOldestToCap(entries[1..], cap)
  }

  function StoreDraft(st: DraftStoreState, d: Draft, now: nat): DraftStoreState {
    var pruned := PruneExpired(st.entries, now);
    if d.id in st.redeemed || ContainsId(pruned, d.id) then
      st.(
        entries := pruned,
        lastResolved := None,
        lastRedeemedId := None,
        lastRedeemedSource := None
      )
    else
      var trimmed := EvictOldestToCap(pruned, MAX_DRAFTS - 1);
      st.(
        entries := trimmed + [d],
        lastResolved := None,
        lastRedeemedId := None,
        lastRedeemedSource := None
      )
  }

  predicate CanRedeem(d: Draft, req: RedeemReq) {
    d.id == req.id &&
    d.expiresAt > req.now &&
    !(d.requiresAuth && req.reqRequiresAuth == Some(false)) &&
    !(d.sensitive && req.reqSensitive == Some(false)) &&
    !(req.reqTo.Some? && req.reqTo.val != d.boundTo) &&
    !(req.screenHashOverride.Some? && req.screenHashOverride != Some(d.screenHash)) &&
    !(req.titleHashOverride.Some? && req.titleHashOverride != Some(d.titleHash)) &&
    !(req.presentationHashOverride.Some? && req.presentationHashOverride != d.presentationHash)
  }

  function MergeCall(d: Draft, req: RedeemReq): ResolvedCall {
    var effAuth := match req.reqRequiresAuth {
      case Some(v) => v
      case None => d.requiresAuth
    };
    var effSensitive := match req.reqSensitive {
      case Some(v) => v
      case None => d.sensitive
    };
    var effTo := match req.reqTo {
      case Some(v) => v
      case None => d.boundTo
    };
    ResolvedCall(effAuth, effSensitive, effTo, d.screenHash, d.titleHash, d.presentationHash)
  }

  function RedeemDraft(st: DraftStoreState, req: RedeemReq): DraftStoreState {
    var pruned := PruneExpired(st.entries, req.now);
    match FindById(pruned, req.id) {
      case None =>
        st.(
          entries := pruned,
          lastResolved := None,
          lastRedeemedId := None,
          lastRedeemedSource := None
        )
      case Some(d) =>
        if CanRedeem(d, req) then
          st.(
            entries := RemoveById(pruned, d.id),
            redeemed := st.redeemed + {d.id},
            lastResolved := Some(MergeCall(d, req)),
            lastRedeemedId := Some(d.id),
            lastRedeemedSource := Some(d)
          )
        else
          st.(
            entries := pruned,
            lastResolved := None,
            lastRedeemedId := None,
            lastRedeemedSource := None
          )
    }
  }

  function Step(st: DraftStoreState, ev: DraftEvent): DraftStoreState {
    match ev {
      case Store(d, now) => StoreDraft(st, d, now)
      case Redeem(req) => RedeemDraft(st, req)
    }
  }

  function Run(st: DraftStoreState, trace: seq<DraftEvent>): DraftStoreState
    decreases |trace|
  {
    if |trace| == 0 then
      st
    else
      Run(Step(st, trace[0]), trace[1..])
  }

  lemma PruneExpiredProperties(entries: seq<Draft>, now: nat)
    ensures var pruned := PruneExpired(entries, now);
            |pruned| <= |entries| &&
            (forall idx :: 0 <= idx < |pruned| ==>
              pruned[idx].expiresAt > now &&
              exists origIdx :: 0 <= origIdx < |entries| && entries[origIdx] == pruned[idx])
    decreases |entries|
  {
    if |entries| == 0 {
      assert PruneExpired(entries, now) == [];
    } else {
      PruneExpiredProperties(entries[1..], now);
      var tailPruned := PruneExpired(entries[1..], now);
      if entries[0].expiresAt <= now {
        forall idx | 0 <= idx < |tailPruned|
          ensures tailPruned[idx].expiresAt > now &&
                  exists origIdx :: 0 <= origIdx < |entries| && entries[origIdx] == tailPruned[idx]
        {
          var subIdx :| 0 <= subIdx < |entries[1..]| && entries[1..][subIdx] == tailPruned[idx];
          assert entries[subIdx + 1] == tailPruned[idx];
        }
      } else {
        var res := [entries[0]] + tailPruned;
        forall idx | 0 <= idx < |res|
          ensures res[idx].expiresAt > now &&
                  exists origIdx :: 0 <= origIdx < |entries| && entries[origIdx] == res[idx]
        {
          if idx == 0 {
            assert entries[0] == res[0];
          } else {
            var subIdx :| 0 <= subIdx < |entries[1..]| && entries[1..][subIdx] == tailPruned[idx - 1];
            assert entries[subIdx + 1] == res[idx];
          }
        }
      }
    }
  }

  lemma PruneExpiredIdentityWhenAllLive(entries: seq<Draft>, now: nat)
    requires forall idx :: 0 <= idx < |entries| ==> entries[idx].expiresAt > now
    ensures PruneExpired(entries, now) == entries
    decreases |entries|
  {
    if |entries| == 0 {
      assert PruneExpired(entries, now) == [];
    } else {
      assert entries[0].expiresAt > now;
      assert forall idx :: 0 <= idx < |entries[1..]| ==> entries[1..][idx].expiresAt > now;
      PruneExpiredIdentityWhenAllLive(entries[1..], now);
      assert PruneExpired(entries, now) == [entries[0]] + entries[1..];
      assert [entries[0]] + entries[1..] == entries;
    }
  }

  lemma LiveUniqueDraftFoundAfterPrune(entries: seq<Draft>, now: nat, pos: nat)
    requires UniqueIds(entries)
    requires 0 <= pos < |entries|
    requires entries[pos].expiresAt > now
    ensures FindById(PruneExpired(entries, now), entries[pos].id) == Some(entries[pos])
    decreases |entries|
  {
    if pos == 0 {
      assert entries[0].expiresAt > now;
      var pruned := PruneExpired(entries, now);
      assert pruned == [entries[0]] + PruneExpired(entries[1..], now);
      assert FindById(pruned, entries[0].id) == Some(entries[0]);
    } else {
      var tail := entries[1..];
      assert UniqueIds(tail) by {
        forall i, j | 0 <= i < |tail| && 0 <= j < |tail| && i != j
          ensures tail[i].id != tail[j].id
        {
          assert tail[i] == entries[i + 1];
          assert tail[j] == entries[j + 1];
        }
      }
      assert tail[pos - 1] == entries[pos];
      LiveUniqueDraftFoundAfterPrune(tail, now, pos - 1);
      if entries[0].expiresAt <= now {
        assert PruneExpired(entries, now) == PruneExpired(tail, now);
      } else {
        assert entries[0].id != entries[pos].id;
        assert PruneExpired(entries, now) == [entries[0]] + PruneExpired(tail, now);
        assert FindById(PruneExpired(entries, now), entries[pos].id) ==
          FindById(PruneExpired(tail, now), entries[pos].id);
      }
    }
  }

  lemma EvictOldestProperties(entries: seq<Draft>, cap: nat)
    ensures |EvictOldestToCap(entries, cap)| <= cap
    ensures |EvictOldestToCap(entries, cap)| <= |entries|
    ensures forall idx :: 0 <= idx < |EvictOldestToCap(entries, cap)| ==>
              EvictOldestToCap(entries, cap)[idx] in entries
    decreases |entries|
  {
    if |entries| <= cap {
      assert EvictOldestToCap(entries, cap) == entries;
    } else {
      EvictOldestProperties(entries[1..], cap);
      assert EvictOldestToCap(entries, cap) == EvictOldestToCap(entries[1..], cap);
      forall idx | 0 <= idx < |EvictOldestToCap(entries, cap)|
        ensures EvictOldestToCap(entries, cap)[idx] in entries
      {
        assert EvictOldestToCap(entries[1..], cap)[idx] in entries[1..];
      }
    }
  }

  lemma RemoveByIdProperties(entries: seq<Draft>, targetId: nat)
    ensures var rem := RemoveById(entries, targetId);
            |rem| <= |entries| &&
            !ContainsId(rem, targetId) &&
            (forall idx :: 0 <= idx < |rem| ==>
              rem[idx].id != targetId &&
              exists origIdx :: 0 <= origIdx < |entries| && entries[origIdx] == rem[idx])
    decreases |entries|
  {
    if |entries| == 0 {
      assert RemoveById(entries, targetId) == [];
    } else {
      RemoveByIdProperties(entries[1..], targetId);
      var tailRem := RemoveById(entries[1..], targetId);
      if entries[0].id == targetId {
        forall idx | 0 <= idx < |tailRem|
          ensures tailRem[idx].id != targetId &&
                  exists origIdx :: 0 <= origIdx < |entries| && entries[origIdx] == tailRem[idx]
        {
          var subIdx :| 0 <= subIdx < |entries[1..]| && entries[1..][subIdx] == tailRem[idx];
          assert entries[subIdx + 1] == tailRem[idx];
        }
      } else {
        var res := [entries[0]] + tailRem;
        forall idx | 0 <= idx < |res|
          ensures res[idx].id != targetId &&
                  exists origIdx :: 0 <= origIdx < |entries| && entries[origIdx] == res[idx]
        {
          if idx == 0 {
            assert entries[0] == res[0];
          } else {
            var subIdx :| 0 <= subIdx < |entries[1..]| && entries[1..][subIdx] == tailRem[idx - 1];
            assert entries[subIdx + 1] == res[idx];
          }
        }
      }
    }
  }

  lemma FindByIdProperties(entries: seq<Draft>, targetId: nat)
    ensures match FindById(entries, targetId) {
              case None => !ContainsId(entries, targetId)
              case Some(found) => found.id == targetId && ContainsId(entries, targetId)
            }
    decreases |entries|
  {
    if |entries| == 0 {
      assert !ContainsId(entries, targetId);
    } else if entries[0].id == targetId {
      assert entries[0].id == targetId;
    } else {
      FindByIdProperties(entries[1..], targetId);
      match FindById(entries[1..], targetId) {
        case None =>
          forall idx | 0 <= idx < |entries|
            ensures entries[idx].id != targetId
          {
            if idx > 0 {
              assert entries[idx] == entries[1..][idx - 1];
            }
          }
        case Some(found) =>
          var subIdx :| 0 <= subIdx < |entries[1..]| && entries[1..][subIdx].id == targetId;
          assert entries[subIdx + 1].id == targetId;
      }
    }
  }

  lemma StepPreservesBound(st: DraftStoreState, ev: DraftEvent)
    requires |st.entries| <= MAX_DRAFTS
    ensures |Step(st, ev).entries| <= MAX_DRAFTS
  {
    match ev {
      case Store(d, now) =>
        var pruned := PruneExpired(st.entries, now);
        PruneExpiredProperties(st.entries, now);
        if !(d.id in st.redeemed || ContainsId(pruned, d.id)) {
          EvictOldestProperties(pruned, MAX_DRAFTS - 1);
        }
      case Redeem(req) =>
        var pruned := PruneExpired(st.entries, req.now);
        PruneExpiredProperties(st.entries, req.now);
        match FindById(pruned, req.id) {
          case None => {}
          case Some(found) =>
            if CanRedeem(found, req) {
              RemoveByIdProperties(pruned, found.id);
            }
        }
    }
  }

  lemma DraftStoreBounded(st: DraftStoreState, trace: seq<DraftEvent>)
    requires |st.entries| <= MAX_DRAFTS
    ensures |Run(st, trace).entries| <= MAX_DRAFTS
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(st, trace) == st;
    } else {
      StepPreservesBound(st, trace[0]);
      DraftStoreBounded(Step(st, trace[0]), trace[1..]);
    }
  }

  lemma StepPreservesDisjointAndRedeemedMonotonic(st: DraftStoreState, ev: DraftEvent)
    requires forall idx :: 0 <= idx < |st.entries| ==> st.entries[idx].id !in st.redeemed
    ensures var next := Step(st, ev);
            st.redeemed <= next.redeemed &&
            (forall idx :: 0 <= idx < |next.entries| ==> next.entries[idx].id !in next.redeemed)
  {
    match ev {
      case Store(d, now) =>
        var pruned := PruneExpired(st.entries, now);
        PruneExpiredProperties(st.entries, now);
        if !(d.id in st.redeemed || ContainsId(pruned, d.id)) {
          EvictOldestProperties(pruned, MAX_DRAFTS - 1);
        }
      case Redeem(req) =>
        var pruned := PruneExpired(st.entries, req.now);
        PruneExpiredProperties(st.entries, req.now);
        match FindById(pruned, req.id) {
          case None => {}
          case Some(found) =>
            if CanRedeem(found, req) {
              RemoveByIdProperties(pruned, found.id);
            }
        }
    }
  }

  lemma NoRedeemedIdInActiveEntries(st: DraftStoreState, trace: seq<DraftEvent>)
    requires forall idx :: 0 <= idx < |st.entries| ==> st.entries[idx].id !in st.redeemed
    ensures var final := Run(st, trace);
            st.redeemed <= final.redeemed &&
            (forall idx :: 0 <= idx < |final.entries| ==> final.entries[idx].id !in final.redeemed)
    decreases |trace|
  {
    if |trace| == 0 {
      assert Run(st, trace) == st;
    } else {
      StepPreservesDisjointAndRedeemedMonotonic(st, trace[0]);
      NoRedeemedIdInActiveEntries(Step(st, trace[0]), trace[1..]);
    }
  }

  lemma SingleUseRedemption(st: DraftStoreState, req: RedeemReq)
    requires forall idx :: 0 <= idx < |st.entries| ==> st.entries[idx].id !in st.redeemed
    requires req.id in st.redeemed
    ensures RedeemDraft(st, req).lastResolved == None
  {
    var pruned := PruneExpired(st.entries, req.now);
    PruneExpiredProperties(st.entries, req.now);
    FindByIdProperties(pruned, req.id);
    assert !ContainsId(pruned, req.id);
    assert FindById(pruned, req.id) == None;
  }

  lemma ExactExpiryBoundaryPrunedAndUnredeemable(st: DraftStoreState, req: RedeemReq)
    requires forall idx :: 0 <= idx < |st.entries| && st.entries[idx].id == req.id ==>
               st.entries[idx].expiresAt <= req.now
    ensures var next := RedeemDraft(st, req);
            next.lastResolved == None &&
            !ContainsId(next.entries, req.id)
  {
    var pruned := PruneExpired(st.entries, req.now);
    PruneExpiredProperties(st.entries, req.now);
    FindByIdProperties(pruned, req.id);
    assert !ContainsId(pruned, req.id);
    assert FindById(pruned, req.id) == None;
  }

  lemma RedeemConsumesDraftAcrossFutureTrace(
    st: DraftStoreState,
    req: RedeemReq,
    trace: seq<DraftEvent>,
    replay: RedeemReq
  )
    requires forall idx :: 0 <= idx < |st.entries| ==> st.entries[idx].id !in st.redeemed
    requires RedeemDraft(st, req).lastResolved.Some?
    requires replay.id == req.id
    ensures var st1 := RedeemDraft(st, req);
            req.id in st1.redeemed &&
            !ContainsId(st1.entries, req.id) &&
            RedeemDraft(Run(st1, trace), replay).lastResolved == None
  {
    var pruned := PruneExpired(st.entries, req.now);
    PruneExpiredProperties(st.entries, req.now);
    FindByIdProperties(pruned, req.id);
    var st1 := RedeemDraft(st, req);
    match FindById(pruned, req.id) {
      case None =>
        assert false;
      case Some(found) =>
        assert found.id == req.id;
        assert CanRedeem(found, req);
        RemoveByIdProperties(pruned, found.id);
        assert req.id in st1.redeemed;
        assert !ContainsId(st1.entries, req.id);
        StepPreservesDisjointAndRedeemedMonotonic(st, Redeem(req));
        NoRedeemedIdInActiveEntries(st1, trace);
        var st2 := Run(st1, trace);
        assert replay.id in st2.redeemed;
        SingleUseRedemption(st2, replay);
    }
  }

  lemma RedemptionNeverDowngradesAuthOrPrivacy(st: DraftStoreState, req: RedeemReq)
    ensures var next := RedeemDraft(st, req);
            (next.lastResolved.Some? && next.lastRedeemedSource.Some?) ==>
              ((next.lastRedeemedSource.val.requiresAuth ==> next.lastResolved.val.requiresAuth) &&
               (next.lastRedeemedSource.val.sensitive ==> next.lastResolved.val.sensitive))
  {
    var pruned := PruneExpired(st.entries, req.now);
    match FindById(pruned, req.id) {
      case None =>
        assert RedeemDraft(st, req).lastResolved == None;
      case Some(found) =>
        if CanRedeem(found, req) {
          var merged := MergeCall(found, req);
          assert found.requiresAuth ==> merged.requiresAuth;
          assert found.sensitive ==> merged.sensitive;
        } else {
          assert RedeemDraft(st, req).lastResolved == None;
        }
    }
  }

  lemma RedemptionNeverRedirectsCanonicalDestination(st: DraftStoreState, req: RedeemReq)
    ensures var next := RedeemDraft(st, req);
            (next.lastResolved.Some? && next.lastRedeemedSource.Some?) ==>
              next.lastResolved.val.targetTo == next.lastRedeemedSource.val.boundTo
  {
    var pruned := PruneExpired(st.entries, req.now);
    match FindById(pruned, req.id) {
      case None =>
        assert RedeemDraft(st, req).lastResolved == None;
      case Some(found) =>
        if CanRedeem(found, req) {
          var merged := MergeCall(found, req);
          assert merged.targetTo == found.boundTo;
        } else {
          assert RedeemDraft(st, req).lastResolved == None;
        }
    }
  }

  lemma ModifiedScreenNeverRedeemsAndPreservesDraft(st: DraftStoreState, req: RedeemReq)
    requires var pruned := PruneExpired(st.entries, req.now);
             FindById(pruned, req.id).Some? &&
             req.screenHashOverride.Some? &&
             req.screenHashOverride != Some(FindById(pruned, req.id).val.screenHash)
    ensures var next := RedeemDraft(st, req);
            next.lastResolved == None &&
            FindById(next.entries, req.id) == FindById(PruneExpired(st.entries, req.now), req.id) &&
            next.redeemed == st.redeemed
  {
    var pruned := PruneExpired(st.entries, req.now);
    var found := FindById(pruned, req.id).val;
    assert !CanRedeem(found, req);
    var next := RedeemDraft(st, req);
    assert next.lastResolved == None;
    assert next.entries == pruned;
    assert next.redeemed == st.redeemed;
  }

  lemma PruneBeforeEvictPreservesLiveDraft(st: DraftStoreState, dNew: Draft, now: nat)
    requires |st.entries| == MAX_DRAFTS
    requires st.entries[0].expiresAt <= now
    requires forall idx :: 1 <= idx < MAX_DRAFTS ==> st.entries[idx].expiresAt > now
    requires dNew.id !in st.redeemed
    requires forall idx :: 1 <= idx < MAX_DRAFTS ==> st.entries[idx].id != dNew.id
    ensures var next := StoreDraft(st, dNew, now);
            |next.entries| == MAX_DRAFTS &&
            next.entries[..MAX_DRAFTS - 1] == st.entries[1..] &&
            next.entries[MAX_DRAFTS - 1] == dNew &&
            (forall idx :: 1 <= idx < MAX_DRAFTS ==> st.entries[idx] in next.entries)
  {
    var tail := st.entries[1..];
    assert forall idx :: 0 <= idx < |tail| ==> tail[idx].expiresAt > now by {
      forall idx | 0 <= idx < |tail|
        ensures tail[idx].expiresAt > now
      {
        assert tail[idx] == st.entries[idx + 1];
      }
    }
    PruneExpiredIdentityWhenAllLive(tail, now);
    var pruned := PruneExpired(st.entries, now);
    assert pruned == tail;
    assert |pruned| == MAX_DRAFTS - 1;
    assert !ContainsId(pruned, dNew.id) by {
      forall idx | 0 <= idx < |pruned|
        ensures pruned[idx].id != dNew.id
      {
        assert pruned[idx] == st.entries[idx + 1];
      }
    }
    assert EvictOldestToCap(pruned, MAX_DRAFTS - 1) == pruned;
    var next := StoreDraft(st, dNew, now);
    assert next.entries == tail + [dNew];
    forall idx | 1 <= idx < MAX_DRAFTS
      ensures st.entries[idx] in next.entries
    {
      assert next.entries[idx - 1] == st.entries[idx];
    }
  }

  lemma ModifiedVisibleMetadataNeverRedeemsAndPreservesDraft(st: DraftStoreState, req: RedeemReq)
    requires var pruned := PruneExpired(st.entries, req.now);
             FindById(pruned, req.id).Some? &&
             ((req.titleHashOverride.Some? &&
               req.titleHashOverride != Some(FindById(pruned, req.id).val.titleHash)) ||
              (req.presentationHashOverride.Some? &&
               req.presentationHashOverride != FindById(pruned, req.id).val.presentationHash))
    ensures var next := RedeemDraft(st, req);
            next.lastResolved == None &&
            FindById(next.entries, req.id) == FindById(PruneExpired(st.entries, req.now), req.id) &&
            next.redeemed == st.redeemed
  {
    var pruned := PruneExpired(st.entries, req.now);
    var found := FindById(pruned, req.id).val;
    assert !CanRedeem(found, req);
    var next := RedeemDraft(st, req);
    assert next.lastResolved == None;
    assert next.entries == pruned;
    assert next.redeemed == st.redeemed;
  }

  lemma RedemptionPreservesVisibleContent(st: DraftStoreState, req: RedeemReq)
    ensures var next := RedeemDraft(st, req);
            (next.lastResolved.Some? && next.lastRedeemedSource.Some?) ==>
              (next.lastResolved.val.screenHash == next.lastRedeemedSource.val.screenHash &&
               next.lastResolved.val.titleHash == next.lastRedeemedSource.val.titleHash &&
               next.lastResolved.val.presentationHash == next.lastRedeemedSource.val.presentationHash)
  {
    var pruned := PruneExpired(st.entries, req.now);
    match FindById(pruned, req.id) {
      case None =>
        assert RedeemDraft(st, req).lastResolved == None;
      case Some(found) =>
        if CanRedeem(found, req) {
          var merged := MergeCall(found, req);
          assert merged.screenHash == found.screenHash;
          assert merged.titleHash == found.titleHash;
          assert merged.presentationHash == found.presentationHash;
        } else {
          assert RedeemDraft(st, req).lastResolved == None;
        }
    }
  }

  lemma PolicyUpgradeSucceeds(st: DraftStoreState, pos: nat, req: RedeemReq)
    requires UniqueIds(st.entries)
    requires 0 <= pos < |st.entries|
    requires var d := st.entries[pos];
             d.id == req.id &&
             d.expiresAt > req.now &&
             (req.reqRequiresAuth == None || req.reqRequiresAuth == Some(true) || !d.requiresAuth) &&
             (req.reqSensitive == None || req.reqSensitive == Some(true) || !d.sensitive) &&
             (req.reqTo == None || req.reqTo == Some(d.boundTo)) &&
             (req.screenHashOverride == None || req.screenHashOverride == Some(d.screenHash)) &&
             (req.titleHashOverride == None || req.titleHashOverride == Some(d.titleHash)) &&
             (req.presentationHashOverride == None || req.presentationHashOverride == d.presentationHash)
    ensures var d := st.entries[pos];
            var next := RedeemDraft(st, req);
            next.lastResolved.Some? &&
            next.lastRedeemedId == Some(d.id) &&
            d.id in next.redeemed &&
            !ContainsId(next.entries, d.id) &&
            next.lastResolved.val.targetTo == d.boundTo &&
            next.lastResolved.val.screenHash == d.screenHash &&
            next.lastResolved.val.titleHash == d.titleHash &&
            next.lastResolved.val.presentationHash == d.presentationHash &&
            ((!d.requiresAuth && req.reqRequiresAuth == Some(true)) ==> next.lastResolved.val.requiresAuth) &&
            ((!d.sensitive && req.reqSensitive == Some(true)) ==> next.lastResolved.val.sensitive) &&
            ((d.requiresAuth && req.reqRequiresAuth == None) ==> next.lastResolved.val.requiresAuth) &&
            ((d.sensitive && req.reqSensitive == None) ==> next.lastResolved.val.sensitive)
  {
    var d := st.entries[pos];
    LiveUniqueDraftFoundAfterPrune(st.entries, req.now, pos);
    var pruned := PruneExpired(st.entries, req.now);
    assert FindById(pruned, req.id) == Some(d);
    assert CanRedeem(d, req);
    RemoveByIdProperties(pruned, d.id);
    var next := RedeemDraft(st, req);
    assert next.lastResolved == Some(MergeCall(d, req));
  }
}
