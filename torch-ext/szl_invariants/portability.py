# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar · ORCID 0009-0001-0110-4173
"""Portability chain over recorded run_invariants reports (FA4/TK lane).

Doctrine (inherits the kernel's HONEST SCOPE BOX):
- FAIL-CLOSED. Every structural doubt is a typed ChainError with a stable
  code, or an honest rejected verification verdict; nothing is waived.
- PARITY IS COMPUTED, NEVER ASSERTED. A record carries no report parameter:
  the recorded report is produced by RUNNING the kernel itself, and every
  verification re-runs the kernel and compares canonical bytes. Any report
  the kernel honestly emits — including VIOLATED, NO_DATA, KEY_ROTATED and
  UNAVAILABLE — is valid recorded evidence; reproducing the same report is a
  parity PASS. Statuses are never coerced. No manufactured green.
- PROBE-FREE VERIFICATION. verify_receipts re-renders the bundle and re-runs
  the kernel in-package. No network, no clock, no environment probes gate
  the verdict. The chain is sealed with an honest UNSIGNED_HONEST signature:
  this module never signs anything, and signature material other than
  UNSIGNED_HONEST fails closed.
- RUN-RELATIVE PATHS. Artifact paths are run-relative POSIX paths. Windows
  backslashes are normalized to "/", drive prefixes and absolute paths are
  refused, traversal components are refused. No Windows path ever enters
  canonical bytes.
- HONESTY BOUNDARY (inherited from the kernel): a parity-PASS receipt is NOT
  proof that the recorded rows describe a real computation, and NO receipt
  authorizes trust, admission, or promotion. production_admission stays
  NOT_EVALUATED by construction, and Λ (governance trust) stays Conjecture 1
  — untouched by this module and by the kernel it replays.
- wall_ms timings are REPORTED, never gating.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

from . import (
    INVARIANT_IDS,
    _build_demo_chain,
    canonical_json,
    list_checks,
    recompute_row_hash,
    run_invariants,
    sha256_hex,
)

__all__ = [
    "CHAIN_KIND",
    "ChainError",
    "GENESIS",
    "LABELS_HONESTY",
    "LAMBDA_STATUS",
    "PRODUCTION_ADMISSION",
    "UNSIGNED_HONEST",
    "build_chain",
    "build_synth_rundir",
    "make_record",
    "normalize_relpath",
    "probe_engines",
    "probe_machine",
    "record_id",
    "replay_record",
    "strict_load",
    "synth_fixture_set",
    "verify_receipts",
]

CHAIN_KIND = "szl-invariants/portability-chain/v1"
GENESIS = "0" * 64
UNSIGNED_HONEST = "UNSIGNED_HONEST"
PRODUCTION_ADMISSION = "NOT_EVALUATED"
LAMBDA_STATUS = "Conjecture 1 (open) — untouched by these invariants"

SYNTH_SPEC_FLAGS = (
    "clean_chain",
    "tamper_tail",
    "failure_shape_violation",
    "lineage_violation",
    "multi_run",
)

LABELS_HONESTY = {
    "labels": {
        "recorded_report": "kernel-computed, embedded verbatim, never a parameter",
        "parity": "recomputed by re-running the kernel on every verify",
        "inputs": "sha256 over strict canonical record bytes, keyed by run-relative POSIX path",
        "self_hash": "sha256 over canonical chain bytes with self_hash blanked",
        "signature": "UNSIGNED_HONEST: this module never signs; anything else fails closed",
        "wall_ms": "reported, never gating",
        "production_admission": "NOT_EVALUATED; no receipt authorizes trust, admission, or promotion",
        "lambda_status": "Conjecture 1 (open) — untouched; no invariant proves or upgrades Λ",
    }
}


class ChainError(Exception):
    """Fail-closed structural error with a stable code."""


def _sha256_hex(data) -> str:
    return hashlib.sha256(data).hexdigest()


def _strict_canon(obj) -> bytes:
    """Canonical bytes via the kernel idiom, refusing NaN/Infinity.

    Delegates ordering/separators/encoding to the kernel's canonical_json;
    only adds the finite-number refusal so a chain can never seal
    non-finite JSON, and a type refusal so non-JSON values never enter
    canonical bytes.
    """
    try:
        json.dumps(obj, allow_nan=False)
    except ValueError as exc:
        raise ChainError("NONFINITE_REFUSED") from exc
    try:
        return canonical_json(obj).encode("utf-8")
    except TypeError as exc:
        raise ChainError("CANON_TYPE_REFUSED") from exc


def _bad_constant(name):
    raise ChainError("STRICT_LOAD_NONFINITE")


def strict_load(text):
    """JSON load refusing duplicate keys, NaN and Infinity. Fail-closed."""

    def _no_dupes(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                raise ChainError("STRICT_LOAD_DUPLICATE_KEY")
            seen.add(key)
        return dict(pairs)

    if not isinstance(text, str):
        raise ChainError("STRICT_LOAD_MALFORMED")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_bad_constant)
    except ChainError:
        raise
    except Exception as exc:
        raise ChainError("STRICT_LOAD_MALFORMED") from exc


def normalize_relpath(path) -> str:
    """Run-relative POSIX path; backslashes normalized, drives refused."""
    if not isinstance(path, str) or not path:
        raise ChainError("RELPATH_MALFORMED")
    if ":" in path:
        raise ChainError("RELPATH_DRIVE_PREFIX_REFUSED")
    if path.startswith("/") or path.startswith("\\"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    norm = path.replace("\\", "/")
    if norm.startswith("/"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    parts = norm.split("/")
    if ".." in parts:
        raise ChainError("RELPATH_TRAVERSAL_REFUSED")
    if any(part == "" for part in parts):
        raise ChainError("RELPATH_MALFORMED")
    return norm


def _validate_rows(value, where):
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise ChainError(where + ":ROWS_MALFORMED")
    for row in value:
        if not isinstance(row, dict):
            raise ChainError(where + ":ROWS_ROW_MALFORMED")
    return list(value)


def _validate_samples(value, where):
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise ChainError(where + ":SAMPLES_MALFORMED")
    for sample in value:
        if not isinstance(sample, dict):
            raise ChainError(where + ":SAMPLES_ENTRY_MALFORMED")
    return list(value)


def _validate_record_shape(record, where):
    if not isinstance(record, dict):
        raise ChainError(where + ":RECORD_MALFORMED")
    for field in ("relpath", "rows", "samples", "pubkey", "recorded_report"):
        if field not in record:
            raise ChainError(where + ":RECORD_MISSING_FIELD:" + field)
    normalize_relpath(record["relpath"])
    _validate_rows(record["rows"], where)
    _validate_samples(record["samples"], where)
    pubkey = record["pubkey"]
    if pubkey is not None and not isinstance(pubkey, str):
        raise ChainError(where + ":RECORD_PUBKEY_MALFORMED")
    if not isinstance(record["recorded_report"], dict):
        raise ChainError(where + ":RECORD_REPORT_MALFORMED")


def make_record(relpath, rows, samples=None, pubkey=None):
    """Build a record by RUNNING the kernel. No report parameter."""
    rel = normalize_relpath(relpath)
    checked_rows = _validate_rows(rows, "RECORD")
    checked_samples = _validate_samples(samples, "RECORD")
    if pubkey is not None and not isinstance(pubkey, str):
        raise ChainError("RECORD_PUBKEY_MALFORMED")
    report = run_invariants(checked_rows, samples=checked_samples, pubkey=pubkey)
    return {
        "relpath": rel,
        "rows": checked_rows,
        "samples": checked_samples,
        "pubkey": pubkey,
        "recorded_report": report,
    }


def record_id(record) -> str:
    """Deterministic record identity: sha256 over strict canonical bytes."""
    _validate_record_shape(record, "RECORD")
    return _sha256_hex(_strict_canon(record))


def replay_record(record):
    """Re-run the kernel in-package and COMPUTE parity. Never trusted."""
    _validate_record_shape(record, "REPLAY")
    replayed = run_invariants(
        record["rows"], samples=record["samples"], pubkey=record["pubkey"]
    )
    parity = canonical_json(replayed) == canonical_json(record["recorded_report"])
    return {"relpath": record["relpath"], "parity": bool(parity), "replayed_report": replayed}


def _validate_spec(spec, where):
    if not isinstance(spec, dict):
        raise ChainError(where + ":SPEC_MALFORMED")
    for flag in SYNTH_SPEC_FLAGS:
        if flag not in spec:
            raise ChainError(where + ":SPEC_MISSING_FLAG:" + flag)
        if not isinstance(spec[flag], bool):
            raise ChainError(where + ":SPEC_FLAG_NOT_BOOL:" + flag)
    for key in spec:
        if key not in SYNTH_SPEC_FLAGS:
            raise ChainError(where + ":SPEC_UNKNOWN_FLAG:" + key)


def build_chain(records, spec, prev=GENESIS):
    """Seal records into an honest unsigned chain."""
    _validate_spec(spec, "BUILD")
    if not isinstance(records, (list, tuple)) or len(records) == 0:
        raise ChainError("BUILD:NO_RECORDS")
    if not isinstance(prev, str) or len(prev) != 64:
        raise ChainError("BUILD:PREV_MALFORMED")
    seen = set()
    inputs = {}
    checked = []
    for record in records:
        _validate_record_shape(record, "BUILD")
        rel = record["relpath"]
        if rel in seen:
            raise ChainError("BUILD:DUPLICATE_RELPATH:" + rel)
        seen.add(rel)
        checked.append(record)
        inputs[rel] = _sha256_hex(_strict_canon(record))
    chain = {
        "kind": CHAIN_KIND,
        "spec": spec,
        "inputs": inputs,
        "records": checked,
        "prev": prev,
        "signature": UNSIGNED_HONEST,
        "production_admission": PRODUCTION_ADMISSION,
        "lambda_status": LAMBDA_STATUS,
        "labels": LABELS_HONESTY["labels"],
        "self_hash": "",
    }
    chain["self_hash"] = _sha256_hex(_strict_canon(chain))
    return chain


def _hash_is_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def verify_receipts(chain):
    """Fail-closed, probe-free verification: re-render bundle, re-run kernel."""
    t0 = time.monotonic()
    fail_reasons = []

    def verdict(decision):
        return {
            "decision": decision,
            "fail_reasons": fail_reasons,
            "n_audited": n_audited,
            "parity_pass": parity_pass,
            "wall_ms": reported_ms,
            "production_admission": PRODUCTION_ADMISSION,
            "lambda_status": LAMBDA_STATUS,
        }

    n_audited = 0
    parity_pass = 0
    reported_ms = None

    if not isinstance(chain, dict):
        raise ChainError("VERIFY:CHAIN_MALFORMED")
    if chain.get("kind") != CHAIN_KIND:
        raise ChainError("VERIFY:KIND_MISMATCH")
    if chain.get("signature") != UNSIGNED_HONEST:
        fail_reasons.append("SIGNATURE_NOT_UNSIGNED_HONEST")

    spec = chain.get("spec")
    inputs = chain.get("inputs")
    records = chain.get("records")
    prev = chain.get("prev")
    self_hash = chain.get("self_hash")

    spec_ok = True
    try:
        _validate_spec(spec, "VERIFY")
    except ChainError as exc:
        spec_ok = False
        fail_reasons.append(str(exc))
    if not _hash_is_hex64(prev or ""):
        fail_reasons.append("PREV_MALFORMED")
    if not _hash_is_hex64(self_hash or ""):
        fail_reasons.append("SELF_HASH_MALFORMED")

    recomputed = dict(chain) if isinstance(chain, dict) else {}
    if recomputed:
        recomputed["self_hash"] = ""
        try:
            expect = _sha256_hex(_strict_canon(recomputed))
        except ChainError as exc:
            expect = None
            fail_reasons.append("CHAIN_NONFINITE:" + str(exc))
        if expect is not None and self_hash != expect:
            fail_reasons.append("SELF_HASH_MISMATCH")

    if not isinstance(inputs, dict):
        fail_reasons.append("INPUTS_MALFORMED")
    if not isinstance(records, list) or not records:
        fail_reasons.append("RECORDS_MALFORMED")
        records = []

    seen = set()
    for index, record in enumerate(records):
        where = "VERIFY:RECORD[%d]" % index
        try:
            _validate_record_shape(record, where)
        except ChainError as exc:
            fail_reasons.append(str(exc))
            continue
        rel = record["relpath"]
        if rel in seen:
            fail_reasons.append(where + ":DUPLICATE_RELPATH")
            continue
        seen.add(rel)
        n_audited += 1
        try:
            rendered = _sha256_hex(_strict_canon(record))
        except ChainError as exc:
            fail_reasons.append(where + ":NONFINITE:" + str(exc))
            continue
        if not isinstance(inputs, dict) or inputs.get(rel) != rendered:
            fail_reasons.append(where + ":INPUT_HASH_MISMATCH")
            continue
        try:
            outcome = replay_record(record)
        except ChainError as exc:
            fail_reasons.append(where + ":REPLAY:" + str(exc))
            continue
        if outcome["parity"]:
            parity_pass += 1
        else:
            fail_reasons.append(where + ":PARITY_FAIL")

    if spec_ok and isinstance(inputs, dict) and seen:
        for rel in inputs:
            if rel not in seen:
                fail_reasons.append("VERIFY:INPUT_ORPHAN:" + str(rel))

    reported_ms = round((time.monotonic() - t0) * 1000.0, 3)
    decision = "VERIFIED" if not fail_reasons else "REJECTED"
    return verdict(decision)


def _failure_shape_row():
    """A failed run that dishonestly claims a serve: failure-shape VIOLATED."""
    return {
        "id": 4,
        "endpoint": "/api/run",
        "mode": "planner",
        "requestedProvider": "auto",
        "servedProvider": "sovereign",
        "model": "own-metal",
        "servedNode": "tower",
        "demo": False,
        "ok": False,
        "latencyMs": 5,
        "error": "boom",
        "loopSteps": 1,
        "receiptId": None,
        "receiptJson": None,
        "signature": None,
        "keyId": None,
        "goalSha256": None,
        "outputSha256": None,
        "prevHash": None,
        "rowHash": None,
    }


def synth_fixture_set(spec):
    """Deterministic fixtures chosen by bool flags.

    Every fixture is replayable with or without the optional cryptography
    backend: none of them supplies a public key, so the ed25519 invariant
    and latent coverage are honestly UNAVAILABLE everywhere and the reports
    are environment-deterministic. Honest VIOLATED reports (tamper,
    failure-shape corruption, unlinkable lineage) are valid recorded
    evidence — reproducing them is a parity PASS, never a manufactured
    green.
    """
    _validate_spec(spec, "SYNTH")
    fixtures = []
    if spec["clean_chain"]:
        fixtures.append(("clean", _build_demo_chain(False), None))
    if spec["tamper_tail"]:
        fixtures.append(("tampered", _build_demo_chain(True), None))
    if spec["failure_shape_violation"]:
        rows = _build_demo_chain(False)
        rows.append(_failure_shape_row())
        fixtures.append(("failshape", rows, None))
    if spec["lineage_violation"]:
        samples = [{"sampleId": "s-1", "receiptId": "r-404"}]
        fixtures.append(("lineage", _build_demo_chain(False), samples))
    if spec["multi_run"]:
        fixtures.append(("clean-run2", _build_demo_chain(False), None))
    if not fixtures:
        raise ChainError("SYNTH:NO_FIXTURES_SELECTED")
    return fixtures


def build_synth_rundir(root, spec):
    """Render fixture files under root/runs/<name>/ and return records.

    Returns (records, relpaths). Ledger rows are written as strict canonical
    JSONL (one row per line, the kernel's export idiom); a samples.json is
    written only when the fixture supplies samples. relpaths are
    run-relative POSIX paths and the records embed the same inputs they
    render, so replay never depends on the filesystem.
    """
    fixtures = synth_fixture_set(spec)
    if not isinstance(root, str) or not root:
        raise ChainError("SYNTH:ROOT_MALFORMED")
    records = []
    relpaths = []
    for name, rows, samples in fixtures:
        rel_rows = "runs/%s/rows.jsonl" % name
        path_rows = os.path.join(root, rel_rows.replace("/", os.sep))
        os.makedirs(os.path.dirname(path_rows), exist_ok=True)
        with open(path_rows, "wb") as handle:
            for row in rows:
                handle.write(_strict_canon(row))
                handle.write(b"\n")
        relpaths.append(rel_rows)
        if samples is not None:
            rel_samples = "runs/%s/samples.json" % name
            path_samples = os.path.join(root, rel_samples.replace("/", os.sep))
            with open(path_samples, "wb") as handle:
                handle.write(_strict_canon(samples))
            relpaths.append(rel_samples)
        records.append(
            make_record("runs/%s/report.json" % name, rows, samples=samples, pubkey=None)
        )
    return records, relpaths


def probe_engines():
    """MEASURE the kernel's own deterministic controls c1-c10.

    Probes are measurements, not assertions of quality: each control
    reports ok honestly. Every probe is crypto-free (no public key is
    involved), so the set replays identically in every environment.
    """
    probes = []

    def measure(pid, fn):
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001 - probe must never crash the bundle
            ok, detail = False, "EXC:" + type(exc).__name__
        probes.append({"probe": pid, "ok": bool(ok), "detail": str(detail)})

    def _c1():
        obj = {"b": 1, "a": 2}
        one = canonical_json(obj)
        two = canonical_json(obj)
        return one == two and isinstance(one, str), "canon_determinism"

    def _c2():
        return canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}', "canon_sorted_compact"

    def _c3():
        return (
            sha256_hex("abc")
            == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "sha256_hex_mirror",
        )

    def _c4():
        row = {"endpoint": "/api/run", "ok": True, "latencyMs": 7}
        return (
            recompute_row_hash("genesis", row)
            == sha256_hex("genesis|" + sha256_hex(canonical_json({
                "endpoint": "/api/run",
                "mode": None,
                "requestedProvider": None,
                "servedProvider": None,
                "model": None,
                "servedNode": None,
                "demo": None,
                "ok": True,
                "latencyMs": 7,
                "error": None,
            }))),
            "rowhash_chain_idiom",
        )

    def _c5():
        report = run_invariants(_build_demo_chain(False))
        chain = next(
            i for i in report["invariants"] if i["id"] == "receipt-chain-continuity"
        )
        return chain["status"] == "HOLDS", "clean_chain:" + chain["status"]

    def _c6():
        report = run_invariants(_build_demo_chain(True))
        chain = next(
            i for i in report["invariants"] if i["id"] == "receipt-chain-continuity"
        )
        return chain["status"] == "VIOLATED", "tampered_chain:" + chain["status"]

    def _c7():
        report = run_invariants(_build_demo_chain(False))
        ed = next(
            i for i in report["invariants"] if i["id"] == "receipt-ed25519-verify"
        )
        latent = report["latentVerification"]
        return (
            ed["status"] == "UNAVAILABLE"
            and latent["status"] == "UNAVAILABLE"
            and latent["verifiedRatio"] is None,
            "no_pubkey_unavailable_never_coerced",
        )

    def _c8():
        report = run_invariants(_build_demo_chain(False))
        fly = next(i for i in report["invariants"] if i["id"] == "flywheel-lineage")
        return fly["status"] == "UNAVAILABLE", "no_samples_unavailable"

    def _c9():
        report = run_invariants(None)
        return (
            report["status"] == "UNAVAILABLE"
            and report["summary"] == {"total": 0, "holds": 0, "violated": 0, "indeterminate": 0}
            and report["invariants"] == [],
            "rows_none_nothing_fabricated",
        )

    def _c10():
        registry = [check["id"] for check in list_checks()]
        return (
            len(INVARIANT_IDS) == 8
            and registry == list(INVARIANT_IDS)
            and len(set(INVARIANT_IDS)) == 8,
            "invariant_registry:%d" % len(INVARIANT_IDS),
        )

    measure("c1_canon_determinism", _c1)
    measure("c2_canon_sorted_compact", _c2)
    measure("c3_sha256_hex_mirror", _c3)
    measure("c4_rowhash_chain_idiom", _c4)
    measure("c5_clean_chain_holds", _c5)
    measure("c6_tampered_chain_violated", _c6)
    measure("c7_ed25519_unavailable_without_pubkey", _c7)
    measure("c8_lineage_unavailable_without_samples", _c8)
    measure("c9_rows_none_report_unavailable", _c9)
    measure("c10_invariant_registry_complete", _c10)

    return {
        "probes": probes,
        "n_total": len(probes),
        "n_ok": sum(1 for p in probes if p["ok"]),
        "all_ok": all(p["ok"] for p in probes),
    }


def probe_machine():
    """Machine facts, number-or-UNAVAILABLE. Reported, never gating."""
    cpu = os.cpu_count()
    if isinstance(cpu, int) and cpu > 0:
        cpu_report = cpu
    else:
        cpu_report = "UNAVAILABLE"
    ram_report = "UNAVAILABLE"  # no stdlib RAM probe; honest unavailable
    return {"cpu": cpu_report, "ram": ram_report}
