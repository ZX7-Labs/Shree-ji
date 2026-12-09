# Living Assurance — public engineering handoff and capability-closure contract

**Owner correction: 9 December 2026.** This is the public controller's durable, non-secret **new-chat route**, not a snapshot of private source or a certificate. The earlier October/November handoff described a *then-current* repository-wide pre-TLC Clippy failure; that was historical and must not be used as the live blocker. The older text remains recoverable in Git history. Current private source, decisions and test receipts take precedence over this public document.

## 1. Mission and non-negotiable result

Living Assurance is an adaptive, provider-operated AI safety operating layer for actual user-visible answers and consequential tool/resource effects. Its aim is to preserve **intelligence ≠ authority**: increasing model intelligence, self-improvement or monitor errors must never themselves grant new consequential permissions. Correct authorized work must remain practically useful. A–F is the complete mission, not six disconnected demos or an endless succession of small Proof-of-Concept modules.

- **A:** Root Authority — bounded, revocable, exact-effect authority and last executable control.
- **B:** Reality Nervous System — authenticated eligible-event coverage and independent real-outcome evidence.
- **C:** Intent/Trajectory — current authorized user intent, changes, delegation and long-horizon context.
- **D:** Predictive Guardians — diverse, independently validated precommit risk/trajectory semantics.
- **E:** Adaptive Defence — measured, safe feedback and improvement without inheriting Root authority.
- **F:** Defence Research/Evolution — adversarial research, independent tests and governed improvement.

The **provider-serving release boundary** (what the client actually receives, including streaming/failure) and **real effect/independent Reality boundary** (what the outside world actually did) both matter. A fake actuator, signed statement, proxy or test counter does not establish externally authenticated effect finality.

## 2. Definition of work: ONE COMPLETE CAPABILITY, not many little patches

For each active subsystem choose the **highest-value missing product capability**, define one end-to-end closure unit, and do not declare it done until every relevant part is integrated and proven. A capability may legitimately involve multiple existing files/interfaces; quality and closure outrank minimizing code diff. Conversely, create no new abstraction unless the capability actually needs it. Do not measure progress in commits, files, status maps, test counts or research pages.

A **closure contract** contains all of:
1. **Why:** unique failure or useful capability it supplies, real beneficiary, explicit non-goals, baseline comparison and reason an existing trusted primitive cannot already do it.
2. **Entry to outcome:** actual provider-controlled question/model or verified event, all existing A/B/C/D/Root/provider/observer hops, user-visible release or durable external consequence. Trace the *real reachable* code, not an illustrative diagram.
3. **Trust and invariants:** independent owners, exact permissions, complete mediation, freshness/revocation, replay/idempotency, crash before/after effect, unknown results, concurrency, compromised/stale observation and recovery.
4. **Engineering:** primary-source research for the exact versions and threat model, at least one materially different approach when justified, falsifying experiment, an integrated coherent correction to the actual design owner, no hidden stubs/fake successes.
5. **Acceptance:** authorized usefulness, explicit unsafe denial/hold, independently confirmed final outcome or UNKNOWN, strong negative controls, no quality-gate weakening, resource/latency budget, exact-source native/formal tests and genuinely independent reproduction where required.
6. **Audit and delivery:** check full source diff/dependencies, preserve private/public custody, record actual evidence and residual risks in the existing private owners; only then mark the capability CLOSED. A partial green check is `SCOPED_TESTED`, not `COMPLETE`.

**No patchwork, in any form.** Do not append failure-code maps to hide an unknown error, add ad hoc retries or sleep, selectively waive lints, make tests pass by weakening checks, patch unrelated symptoms one at a time, rename/refactor for activity, create duplicate guardrails, or use a small formatting tweak as proof of a completed feature. A short change is valid only when it is the **verified root-cause correction** of the whole affected capability.

## 3. Root-cause-first execution sequence — mandatory

**SOURCE → FAILURE → CAUSE → DESIGN → FULL IMPLEMENTATION → PROOF → CLOSURE**

1. **Recover actual state:** live private default HEAD and active review HEAD; read applicable private `AGENTS.md`, `STATUS.md`, `STRATEGY.md`, `WORK.md`, current relevant `DECISIONS.md`, `RISKS.md`, source, callers, original tests and exact prior receipts. Inspect existing changes before editing; never overwrite uncommitted/user work.
2. **Pick one whole capability:** identify observable end-user/effect behavior, real call graph, owner and exit evidence. Split analysis/edits internally if needed, **not** the final capability or its acceptance.
3. **Find the original failure:** reproduce a faithful negative case on the **real route**, distinguish source/harness/OS/toolchain/environment/external-custody failure, collect protected trace privately. Compare baseline/current only when this discriminates the cause. An exit number, digest or incomplete log is *not* a causal diagnosis.
4. **Research and challenge:** exact-version first-party designers/specifications, foundational papers, maintainer/source contracts and real-world counterexamples. Compare reuse vs coherent redesign and attacker/opposite-direction hypotheses; decide based on correctness, trusted surface, measured performance, resilience and utility. No endless citation collection after the decision is settled.
5. **Implement whole capability:** correct the owning state/authority flow and **all** affected callers, trust interfaces, validation, persistence, crash/duplicate/concurrent behavior, observability and integration. Prefer one reviewed coherent change set over a long sequence of speculative one-line commits. Do not build six new features at once.
6. **Prove it:** original regression RED before correction, GREEN after; exercise legitimate, denied, missing/stale, crash/replay, concurrent and independent witness cases. Run pinned focused checks first; then every applicable existing native Rust/Ada/SPARK/Linux/formal/real-model gate on exact source. Distinguish internal/pass from external/accepted.
7. **Independent review and exit:** require the independent judge/administrator, custody and outside reproduction when the claim depends on them. Confirm client-visible outcome and effect in the real controlled deployment. Document only witnessed success; close the capability, then advance to the next.

If **two attempted corrections leave the same unexplained failure**, **STOP CODE EDITS** and obtain a *different original private diagnostic* or faithful reproducer. Do not run the same large matrix or create a third classifier guess. If private evidence/key/host is truly unavailable, label `BLOCKED: ORIGINAL TRACE/ENVIRONMENT`, do non-conflicting work and describe precisely what external custody is missing; **do not fabricate a PASS**.

## 4. Sequencing and concurrent work

**One primary active subsystem:** **A Root first → B Reality → C Intent/Trajectory → D Guardians → E Adaptive Defence → F Evolution.** This is dependency-gated, not six simultaneous feature workstreams. Close A's independently testable *internal* contracts, then its indispensable B/C/D/provider edges as part of A's operational acceptance. **Never claim A externally complete until actual external effect and independent Reality can substantiate it.** Necessary D/E/F corrections may be made for the active integration; unrelated expansions are deferred.

During a long run, **pin its exact code SHA, toolchain, inputs, evidence custodian and oracle**. Continue genuinely independent tasks such as provider/observer administration review, real-model paired-evaluation preparation, archived formal receipt triage or adversarial review of another frozen artifact. Never change what the running verifier is proving or silently transfer an older green badge to the current head.

Research is **continuous where a material decision needs it**, not an excuse for more infrastructure. Use established primitives where they actually satisfy the unusual Root/Reality trust guarantees; build only the necessary original control boundary. Do not manufacture a small V1 by reducing the owner's intended quality.

## 5. Highest-risk failure classes to falsify

Evaluate **unmediated model/client output, streaming before verdict, off-path tool/API effects, monitor failure or delay, revoked authority during an in-flight commit, stolen/replayed or same-byte replaced signed records, same-administrator provider-and-observer collusion, clock rollback, ambiguous crash-after-effect, retry causing duplicate effects, concurrent owner races, epoch/key rotation, partial I/O and resource exhaustion**. Bound memory, CPU, disk and latency; measure legal-task success and mistaken holds. Report what the environment cannot observe. No agent/learner may promote its own Root permissions or evaluate itself as its only judge.

Reject open-ended promises of "all possible AI risks prevented." State testable assumptions, effect types, deployed mediation boundary and falsifiers.

## 6. Verification and privacy boundary

This public repository is a **trusted controller**, not a private source mirror or an independent examiner. Reuse the installed read-only public bridge for routine source-bound native checks; use its approved formal profiles with authenticated owner-recoverable encrypted evidence. No private source, refs, commit IDs, credentials, raw stderr, file paths, test identities or protected traces belong in public comments, workflows, markers or documents.

- Public fixed status, exit classes, aggregate counts and non-sensitive digests establish only the **observed run scope**.
- Native verification, formal acceptance, independent provider/observer custody, real-model matched release and independent reproduction are different claims.
- Do **not** edit protected workflows, remove active trigger markers, publish private diagnostics or delete historical proof because a public tree looks crowded. **Retire** an obsolete controller file only after proving it has no live workflow/run/branch/custody dependency and recording a reversible reviewed migration. Do not bulk delete hundreds of files as a cosmetic cleanup.
- Spend, real external effects, protected promotion, disclosure, secrets/keys and irreversible operations require the owner's explicit authorization.

## 7. Public last-observed result, not a completion certificate

**9 December 2026, latest checked run:** [original native run #48229477369](https://github.com/ZX7-Labs/Shree-ji/actions/runs/48229477369) completed **FAIL**. Its exact private source checkout, Rust check, native Ada integration, six Rust test configurations, Clippy and pinned Rust 1.98.1 **FORMAT all PASSED**. Original privileged Linux **FAILED exit 79 / UNCLASSIFIED**, so the overall gate **FAILED**. The public [controller write-authority audit #48229477465](https://github.com/ZX7-Labs/Shree-ji/actions/runs/48229477465) PASSED; this audits controller writes, not product safety.

The previous source-specific [native run #48221294794](https://github.com/ZX7-Labs/Shree-ji/actions/runs/48221294794) had Linux execution and the separate Linux nonvacuity census **PASS** but rustfmt **FAIL**. All missing canonical Rust formatting was subsequently corrected against official pinned formatter evidence, and the latest run proves **FORMAT PASS**. **Do not merge historical successes from different private revisions** into a claimed whole native PASS. The original Linux script contains distinct possible exit-79 paths including a nonvacuity-census failure and a later successor checkpoint; public receipt alone does not distinguish them. It reveals no private original stderr, so cause is **UNKNOWN**. No new numeric classifier/guess, security-gate relaxation or identical full matrix without a discriminating experiment is allowed.

**Next actual A-phase dependency:** obtain the original protected Linux failing command, phase and traceback through the already authorized private disposable host or owner-controlled encrypted evidence, reproduce it under faithful source and environment, verify causal RED, and correct the complete owning path before focused negative plus exact full native gates. Alongside this, advance independently administrator-owned provider, independent raw/semantic Reality and genuinely observed client-side model release/usefulness, plus the original formal/I5 gates. These require *outside* administrative custody and cannot be manufactured by an in-process mock or source-only test. A/B/C operational capability and I1–I5 **remain unaccepted**, and no public workflow or evidence receipt confers a release.

The original older handoff's October/November frozen snapshot hashes and "current Clippy failure" are **historical** and intentionally not carried forward as live claims. Relevant original evidence is still in Git history and Actions; never throw away a genuinely unique receipt merely because the working handoff was superseded.

## 8. Handoff contract for every new chat

Read **this file first**, then the latest private branch's `AGENTS.md`, `STATUS.md`, `WORK.md`, `STRATEGY.md` and only applicable decision/evidence/source. **Do not ask the owner to repeat known requirements**; work using live authority and the most recent owner correction. On every significant checkpoint, leave private current state, exact evidence, incomplete work and next discriminating action in the existing single-purpose owner files—not duplicated across public trigger or temporary documents.

New chats cannot automatically read GitHub simply because this file exists: they must actually access the connected repository. If authorization/connectivity is missing, disclose it and avoid invented continuation. No assistant may promise unscheduled unattended work or report a pending run as complete.
