# [INV-08] Formal Verification & Model-to-TypeScript Conformance

Defends against subtle multi-step state-machine bugs—approval bypasses, v2 group roster rollbacks or equivocation, credential epoch rollbacks, and MCP `draft_id` replay or policy downgrades—that point-in-time unit tests can miss. The suite pairs **4 Dafny `4.11.0` formal models** (93 verified proof obligations over all finite traces) with a **4-layer anti-theater harness** covering escape-hatch bans, SMT discharge, 19 adversarial non-vacuity mutations, and blind Model-to-TypeScript conformance tests against the real `src/` modules.

## Quick run

Default run (skips solver steps cleanly if `dafny` is not installed; always runs static governance scan + blind TS conformance):

```bash
npm run verify:formal
```

Strict CI / audit run (fails loudly if `dafny` is missing from `DAFNY_BIN`, `PATH`, or `~/.local/dafny/dafny`):

```bash
NOTIBUDDY_REQUIRE_DAFNY=1 npm run verify:formal
```

Direct Dafny verification and audit commands (run from repo root):

```bash
dafny audit --warn-shadowing formal/approval_gate.dfy formal/group_roster.dfy formal/credential_monotonicity.dfy formal/draft_policy.dfy
dafny verify --verification-time-limit 30 formal/approval_gate.dfy formal/group_roster.dfy formal/credential_monotonicity.dfy formal/draft_policy.dfy
```

## Dafny `4.11.0` formal models (93 verified obligations)

| Model | Verified Obligations (Floor) | Adversarial Mutations (`[INV-08.3]`) | Production Modules Modeled | Core Invariants Proven Over All Finite Traces |
| --- | ---: | ---: | --- | --- |
| [`approval_gate.dfy`](../../formal/approval_gate.dfy) | 25 | 7 (`M01`–`M07`) | [`approval.ts`](../../src/approval.ts), [`client.ts`](../../src/client.ts), [`groups.ts`](../../src/groups.ts), [`gate.ts`](../../src/gate.ts), [`hook.ts`](../../src/hook.ts), [`hook-agents.ts`](../../src/hook-agents.ts), [`screen-client.ts`](../../src/screen-client.ts) | Terminal-state irreversibility; `Approved` requires valid signature, exact `±120 s` / `< deadlineSec` timestamp bounds, exact expected approve action (lowercase `"approve"` for diffs), and `authenticated` when `requiresAuth`; `judge()` decline-over-missing-auth precedence; gate exit `0 ⇔ Approved`; hook `Allow`/`Deny`/`Passthrough`; 3-trigger screen auth (`sensitive \|\| requiresAuth \|\| requireBio`, exempting `DeclineRole`) & unavailable-dismiss non-resolution. |
| [`group_roster.dfy`](../../formal/group_roster.dfy) | 11 | 5 (`M08`–`M12`) | [`groups.ts`](../../src/groups.ts), [`companion-grant.ts`](../../src/companion-grant.ts), [`recipient-store.ts`](../../src/recipient-store.ts) | Monotonic recipient checkpoints; same-generation no-equivocation; dual-signature companion admission; generation-0 companion ban; full 6-pair cross-slot key disjointness; enrollment-deadline non-TTL semantics; Watch primitive confinement (blocks `Form`/`Diff`/`Screen`); receipt delivery membership; immutable primary retention; in-flight snapshot pinning across live roster updates. |
| [`credential_monotonicity.dfy`](../../formal/credential_monotonicity.dfy) | 13 | 3 (`M13`–`M15`) | [`credential-recovery.ts`](../../src/credential-recovery.ts), [`config.ts`](../../src/config.ts), [`protocol.ts`](../../src/protocol.ts) | Strict credential epoch monotonicity; `requestProtocol` & `minRecipientGen` anti-downgrade; immutable `senderKeyId`, `deviceId`, and `pairingToken`; forged/replayed rotation rejection; same-epoch no-overwrite; locked concurrent winner convergence; `prepare()` protocol upgrade preserving already-rotated token & epoch. |
| [`draft_policy.dfy`](../../formal/draft_policy.dfy) | 44 | 4 (`M16`–`M19`) | [`mcp.ts`](../../src/mcp.ts) | Bounded 8-entry draft cache; prune-before-evict preservation of live drafts; exact `expiresAt <= now` expiry boundary; single-use redemption across arbitrary future traces; `requiresAuth` and `sensitive` anti-downgrade; canonical destination binding (`boundTo`); draft preservation across rejected tampering; valid policy upgrades (`false -> true`). |
| **Total** | **93** | **19 (`M01`–`M19`)** | | |

## What is verified

| ID | Threat / Attack | Invariant Proven | Source Under Test |
| --- | --- | --- | --- |
| `[INV-08.1a]` | Silent proof bypass via `assume`, `{:axiom}`, `{:verify false}`, `{:extern}`, `expect`, missing models, or `--no-verify` in CI/scripts. | `formal/` contains exactly the 4 expected `.dfy` files with zero trusted escape hatches (comment-stripped and raw attribute scan), and `.github/workflows/*.yml` and `package.json` contain zero `--no-verify` flags. | [`formal/`](../../formal/), [`.github/workflows/`](../../.github/workflows/), [`package.json`](../../package.json) |
| `[INV-08.1b]` | Subtle soundness or shadowing issues missed by regex scanning alone. | `dafny audit --warn-shadowing` exits `0`, prints `Dafny auditor completed with 0 findings`, and emits zero `Warning:`/`Error:` lines on stdout or stderr across all 4 models. | [`approval_gate.dfy`](../../formal/approval_gate.dfy), [`group_roster.dfy`](../../formal/group_roster.dfy), [`credential_monotonicity.dfy`](../../formal/credential_monotonicity.dfy), [`draft_policy.dfy`](../../formal/draft_policy.dfy) |
| `[INV-08.1c]` | Broken audit gate silently passes even when an axiom is introduced. | Positive control: running `dafny audit --warn-shadowing` on a temporary `.dfy` containing `assume {:axiom}` is caught and rejected by `checkDafnyAuditClean`. | [`08-formal-verification.test.ts`](./08-formal-verification.test.ts) |
| `[INV-08.2]` | Broken lemma, solver timeout, or silently deleted proof obligations. | `dafny verify --verification-time-limit 30` discharges all 4 models with `0 errors` and verified counts meeting or exceeding minimum obligation floors (`25`, `11`, `13`, `44` = `93` total). | [`approval_gate.dfy`](../../formal/approval_gate.dfy), [`group_roster.dfy`](../../formal/group_roster.dfy), [`credential_monotonicity.dfy`](../../formal/credential_monotonicity.dfy), [`draft_policy.dfy`](../../formal/draft_policy.dfy) |
| `[INV-08.3]` | Vacuous lemmas (e.g., unsatisfiable preconditions) that still pass `dafny verify` when security checks are deleted. | All 19 realistic adversarial mutations (`M01`–`M19`) injected into temporary model copies—skipping `requiresAuth`, flipping `Approved` on `Cancel`, accepting uppercase `Approve` on diffs, weakening `< deadlineSec`, swapping `judge()` precedence, dropping `sensitive` screen auth, resolving unavailable screens, dropping rollback/equivocation/cross-slot/Watch/receipt guards, allowing epoch replay or `pairingToken` clobber or `2 -> 1` downgrade, allowing `requiresAuth`/`sensitive` draft downgrades or replay or evict-before-prune—fail `dafny verify` with `>= 1` verification error. | [`approval_gate.dfy`](../../formal/approval_gate.dfy), [`group_roster.dfy`](../../formal/group_roster.dfy), [`credential_monotonicity.dfy`](../../formal/credential_monotonicity.dfy), [`draft_policy.dfy`](../../formal/draft_policy.dfy) |
| `[INV-08.4a]` | Production TypeScript approval, gate, hook, screen, or timestamp code diverges from Machine 1 (`approval_gate.dfy`). | Verifies `judge()` strict `authenticated === true` and decline-over-missing-auth precedence, lowercase `"approve"` diff check, `gateExitCode()` (`0`/`2`/`3`/`1`), `renderClaudePermission()` & `runHook()` across all 6 `DecisionOutcome` variants, exhaustive 64-cell `verifyScreenSettlement` auth matrix (`2×2×2×4×2`) + unavailable/cross-variant/flipped-digest checks, and all 6 exact reply timestamp boundaries (`createdAt - 120`/`- 121`, `now + 120`/`+ 121`, `expiresAt - 1`/`expiresAt`) on both v1 (`NotiBuddyClient`) and v2 (`openGroupResponse`). | [`approval.ts`](../../src/approval.ts), [`gate.ts`](../../src/gate.ts), [`hook.ts`](../../src/hook.ts), [`hook-agents.ts`](../../src/hook-agents.ts), [`screen-client.ts`](../../src/screen-client.ts), [`client.ts`](../../src/client.ts), [`groups.ts`](../../src/groups.ts) |
| `[INV-08.4b]` | Production v2 group roster, checkpoint, or in-flight settlement code diverges from Machine 2 (`group_roster.dfy`). | Verifies multi-step checkpoint progression (`gen 0 -> 1 -> 2`), rollback/same-gen equivocation rejection, gen-0 companion and 2-companion rejection, all 6 dual-signed companion key-confusion vectors (including cross-slot reuse), past `expiresAt: 1` active acceptance, Watch primitive matrix (allows `approval`/`text_input`/`activity_start`, rejects `form`/`diff`/`screen`), unrecognized peer receipt rejection, corrupt checkpoint fail-closed refusal, and in-flight `saved.recipients` snapshot pinning across live gen `1 -> 2` rotation. | [`groups.ts`](../../src/groups.ts), [`companion-grant.ts`](../../src/companion-grant.ts), [`recipient-store.ts`](../../src/recipient-store.ts), [`client.ts`](../../src/client.ts) |
| `[INV-08.4c]` | Production credential rotation, locking, or re-pair code diverges from Machine 3 (`credential_monotonicity.dfy`). | Verifies multi-epoch rotation (`0 -> 1 -> 2`) preserving immutable `pairingToken` and `accountIdOf`, epoch replay rejection, cross-machine `RecipientStore` checkpoint retention across rotation, locked concurrent winner convergence, HTTP `404` disk-adoption vs. HTTP `500` throw, re-pair `senderKeyId` TOCTOU refusal, and `DestinationStore.prepare()` `1 -> 2` upgrade preserving rotated credentials while rejecting `2 -> 1` downgrade. | [`credential-recovery.ts`](../../src/credential-recovery.ts), [`config.ts`](../../src/config.ts), [`recipient-store.ts`](../../src/recipient-store.ts) |
| `[INV-08.4d]` | Production MCP dry-run draft cache or fixed routing diverges from Machine 4 (`draft_policy.dfy`). | Verifies deterministic `Date.now()` TTL boundaries (`600_999 ms` live, `601_000 ms` expired), FIFO prune-before-evict preserving all 7 live drafts, invalid `dry_run` zero-eviction, draft preservation across tampered redeems + single-use burn, policy upgrades (`false -> true`) + canonical key-order-invariant screen equivalence, preset slug↔hash hoisting vs. bespoke hoisting refusal, and `--allow-to` / `--to` / `--client` routing (including mid-session `--client` rebind refusal). | [`mcp.ts`](../../src/mcp.ts), [`client-binding.ts`](../../src/client-binding.ts), [`routing.ts`](../../src/routing.ts) |

## How the test works (4-layer anti-theater model)

1. **Layer 1 — Governance & escape-hatch ban (`[INV-08.1a]`–`[INV-08.1c]`):** Combines static scanning of `formal/*.dfy`, `.github/workflows/`, and `package.json` with `dafny audit --warn-shadowing` inspecting both exit code and stdout/stderr diagnostics—plus an executable positive control (`assume {:axiom}`) proving the audit parser fails loudly.
2. **Layer 2 — Full SMT discharge with obligation floors (`[INV-08.2]`):** Runs `dafny verify --verification-time-limit 30` across all 4 models in parallel and checks both `0 errors` and exact verified-obligation floors (`25`, `11`, `13`, `44`) so lemmas cannot be silently stripped.
3. **Layer 3 — 19 adversarial non-vacuity mutations (`[INV-08.3]`):** Injects 19 concrete single-point security regressions (`M01`–`M19`) into isolated temporary copies and asserts every mutated model fails `dafny verify`, proving the theorems actively constrain the modeled transition functions.
4. **Layer 4 — Blind Model-to-TypeScript conformance (`[INV-08.4a]`–`[INV-08.4d]`):** Drives the real production TypeScript modules (over in-memory MCP transports, loopback `HostileRelay`, mocked `Date.now()`, and temporary `NOTIBUDDY_HOME` stores) at every exact boundary, precedence rule, concurrency race, and routing invariant proven in Dafny.

## What this suite does NOT prove

- **Runtime cryptography, wire parsing, or OS/I/O guarantees:** The Dafny models verify pure policy state transitions with cryptographic checks, canonical JSON parsing, wall-clock accuracy, POSIX lockfile atomicity, and `fsync` durability abstracted as inputs; those runtime layers are verified empirically by `[INV-01]`–`[INV-06]` and `[INV-08.4]`.
- **Automatic code extraction / compiler equivalence:** Production TypeScript is hand-written rather than extracted from Dafny, so model-to-code correspondence relies on the blind conformance suite (`[INV-08.4]`) and code review rather than a verified compiler.
- **Closed-source Apple apps or hosted services:** Dafny models and conformance tests cover only the open-source `notibuddy` client, CLI, and local MCP server in this repository.

---

[← Back to AUDIT.md](../../AUDIT.md) · [SECURITY.md](../../SECURITY.md) · [Test source](./08-formal-verification.test.ts)
