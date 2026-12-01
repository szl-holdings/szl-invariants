# LEADERS-STUDY: szl-invariants (tranche 7c, 2026-12-01)

Status: PROPOSE-ONLY research card. Study proposal only: not an approved plan, not an implementation; nothing here authorizes any change to this repository. Merge or close is an owner decision. Scope: public-surface study (GitHub + published standards). Detection rule: every technique carries a source + an applicability test; unverifiable claims are marked unverified and not adopted.

## Repository under study (measured 2026-12-01)

szl-invariants: PyPI-published package (badge at study time) with benchmarks/, torch-ext/, tests/, scripts/; OpenSSF Scorecard badge displayed. Fresh docs listing 2026-12-01: no study of any name; zero open PRs at qualification.

## Domain leaders (invariant testing / security posture / publish provenance)

L1. OpenSSF Scorecard posture pattern. Source: https://github.com/ossf/scorecard . Absorb candidate: keep scorecard-driven posture items visible and dated. Test: scorecard evidence links to runs, never to claims.
L2. Cedar / cedar-spec differential randomized testing. Source: https://github.com/cedar-policy/ceder-spec and https://arxiv.org/abs/2407.01688 . Absorb candidate: counterexample-driven refutation for invariant checks. Test: generated counterexamples must fail the invariant; an invariant that never fails a generated attack is untested, not proven.
L3. FlashAttention-4 backend-specialization receipts. Source: https://arxiv.org/abs/2603.05451 . Absorb candidate: signed benchmark receipts for torch-ext lanes (device/clocks/dtype/shape/tolerances). Test: fail-closed to reference; never speed-as-correctness.
L4. PEP 740 package attestation + PyPI Trusted Publisher. Source: https://peps.python.org/pep-0740/ . Absorb candidate: publish-attestation checklist for future releases. NOTE: PyPI Trusted Publisher grants are OWNER-CREDENTIAL and standing-held; this card proposes nothing that touches them.

## UNAPPROVED absorb candidates (none approved by this card)

A1. Invariant negative-vector suite sketch. A2. Benchmark-receipt checklist for benchmarks/ lanes. A3. Scorecard posture gap list (dated). A4. Publish-attestation release-checklist note (owner-gated where credentials are involved).

## Honest gaps

No adversarial audit exists. Admin resistance UNVERIFIED. Benchmark coverage UNMEASURED beyond the repo's own artifacts. Energy/carbon: UNAVAILABLE (not measured). PyPI release state cited from badge at study time, independently UNVERIFIED. This study is UNSIGNED, not an authorization artifact, not Khipu, not a merge approval. Same-day observations can drift; re-verify before any use.

## Doctrine preserves

Fail-closed stays the default. Invariants are evidence, never authorization. Credential-touching operations remain owner-gated. MEASURED-only claims. Research pilot only; no obligation, no deadline.
