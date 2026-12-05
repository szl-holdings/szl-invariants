# PROPOSE: szl-governed-receipt-profile/v1 adapter design

- **Status:** PROPOSE-ONLY design document. No runtime code, schema, or verifier changes in this PR. Stays OPEN for owner adjudication.
- **Profile:** szl-governed-receipt-profile/v1, hosted at governed-receipt-spec docs/szl-receipt-v1-profile.md (PR #66, squash tip 126a16e370447cd43828c424cfc51f011f4f38a0).
- **Design provenance:** OUROBOROS lane-C Kimi advisory nonces DPASSC1-DESIGN-7a4e19 (unified design), DPASSC2R-RECONCILE-4d9f2a (reconciliation ruling: profile over format), DPASSC3-ADAPTERS-8c21e7 (this adapter design). Receipts in SZLHOLDINGS/wave-logs mesh/2026-12-04/ouroboros/lane-c-*/.
- **No deployment witness:** nothing here claims this adapter is deployed, signed, trusted, or executed. Qualification, when it exists, is replay of the complete pinned fixture matrix per profile section 10.

## Adapter scope

Propose-only verifier-backed policy gate consuming receipt shape results, malformed-receipt VIOLATED behavior, and eight-report compatibility.

## Non-goals

- No change to tests/test_receipt_shape.py or production invariant enforcement in this design PR.
- No merger of receipt qualification with GovernedAction PASS, INCOMPLETE, FAIL, or UNSIGNED semantics (7).
- No conversion of advisory Lambda or unavailable energy into a pass condition (6).
- No browser-path conformance, partial-fixture qualification, or deployment claim (2,10,11).

## Design (proposed)

- Define evaluate_receipt_gate(receipt,verification_result,qualification)->GateResult with allowed outcomes PASS, VIOLATED, and UNAVAILABLE.
- Input verification_result includes commitment_checks, chain_checks, key_mode, signature_outcome, executed_checks, and pinned revisions (5,10).
- Malformed receipts, duplicate keys, non-finite floats, bad commitments, and broken chains map to VIOLATED and fail closed (3,9.4).
- Shape compatibility remains a separate predicate; a well-shaped receipt is not thereby signature-verified or policy-compliant (5,7).
- A GovernedAction reference is data only; its verdict is neither imported nor combined into receipt qualification (7).
- Require key_mode wording integrity-only or signature-verified; SKIP cannot satisfy a policy requiring signature-verified (5).
- Policy input shape {require_signature,require_complete_chain,required_profile,allowed_schema_labels}; unknown labels fail closed unless explicitly allowed (12).
- Lambda remains advisory and energy must be MEASURED or UNAVAILABLE; neither is synthesized into a gate score (6,9.1).
- Emit gate evidence with rule_id, inputs_sha256, verifier_revision, and result; DERIVED only when deterministic algorithm and version are recorded (9.1).
- Qualification requires the full pinned fixture replay; eight-report compatibility is an additional regression suite, not a subset shortcut (10,12).

## Test plan (proposed conformance vectors)

- Retain malformed-receipt VIOLATED cases and add bad PAE, payloadSha256, prev, seq, reorder, and filtered-subset fixtures (3,12).
- Run eight-report compatibility fixtures and assert unchanged report shape plus explicit new gate metadata.
- Assert integrity-only and SKIP are never rendered as authenticated and cannot pass require_signature (5).
- Assert GovernedAction verdicts do not alter receipt gate outcomes and merged-validator attempts are rejected (7).
- Assert NaN and Infinity are VIOLATED, while null plus UNAVAILABLE follows the declared policy (9.4).
- Reject qualification records missing revisions, key mode, or executed checks and reject partial matrix runs (10).

## Migration note

Existing shape checks and eight-report consumers remain valid; the adapter adds an explicit gate result and does not reinterpret legacy unsigned receipts (5,7,9).

## Cross-repo note

All five designs are PROPOSE-ONLY under section 11: owner adjudication is required, no runtime changes or deployment witnesses are claimed, and qualification uses only the complete pinned offline fixture replay (10).
