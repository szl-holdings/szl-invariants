# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar · ORCID 0009-0001-0110-4173
"""Adversarial test suite for the szl-invariants portability chain (FA4/TK lane).

Every vector is deterministic and offline. The suite asserts:
- records embed kernel-computed reports (never a report parameter)
- parity is recomputed on every replay; honest VIOLATED / NO_DATA /
  UNAVAILABLE / KEY_ROTATED reports are valid evidence, never coerced
- the chain is fail-closed: tamper, forge, orphan, or go nonfinite and it rejects
- probes measure the kernel's own controls honestly
- no receipt authorizes trust: production_admission stays NOT_EVALUATED and
  Λ stays Conjecture 1 — untouched

Crypto-dependent tests (real Ed25519 paths) are guarded by HAS_CRYPTO so the
suite runs in good faith everywhere: with the cryptography backend they run
fully; without it the backend-conditional tests are honest environment
skips, disclosed on the PR.
"""

import base64
import copy
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "torch-ext"))

import pytest  # noqa: E402

import szl_invariants as si  # noqa: E402
from szl_invariants import portability as sp  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    HAS_CRYPTO = True
except Exception:  # noqa: BLE001 - honest environment probe, disclosed
    HAS_CRYPTO = False

SPEC_ALL = {
    "clean_chain": True,
    "tamper_tail": True,
    "failure_shape_violation": True,
    "lineage_violation": True,
    "multi_run": True,
}

SPEC_MIN = {
    "clean_chain": True,
    "tamper_tail": False,
    "failure_shape_violation": False,
    "lineage_violation": False,
    "multi_run": False,
}


def _clean_record(relpath="runs/clean/report.json"):
    return sp.make_record(relpath, si._build_demo_chain(False), samples=None, pubkey=None)


def _chain_with_clean_record():
    record = _clean_record()
    chain = sp.build_chain([record], SPEC_MIN)
    return chain, record


def _inv_status(report, inv_id):
    return next(i for i in report["invariants"] if i["id"] == inv_id)["status"]


# --- strict_load -----------------------------------------------------------


def test_strict_load_accepts_plain_object():
    obj = sp.strict_load('{"a": 1, "b": [true, null, "x"]}')
    assert obj == {"a": 1, "b": [True, None, "x"]}


def test_strict_load_refuses_duplicate_keys():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": 1, "a": 2}')
    assert "STRICT_LOAD_DUPLICATE_KEY" in str(caught.value)


def test_strict_load_refuses_nan():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": NaN}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_infinity():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": Infinity}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_neg_infinity():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": -Infinity}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_malformed_text():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": 1,,}')
    assert "STRICT_LOAD_MALFORMED" in str(caught.value)


def test_strict_load_refuses_non_string():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load({"a": 1})
    assert "STRICT_LOAD_MALFORMED" in str(caught.value)


# --- normalize_relpath ------------------------------------------------------


def test_normalize_backslash_to_posix():
    assert sp.normalize_relpath("runs\\clean\\report.json") == "runs/clean/report.json"


def test_normalize_refuses_drive_prefix():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("C:/runs/report.json")
    assert "RELPATH_DRIVE_PREFIX_REFUSED" in str(caught.value)


def test_normalize_refuses_absolute():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("/runs/report.json")
    assert "RELPATH_ABSOLUTE_REFUSED" in str(caught.value)
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath("\\runs\\report.json")


def test_normalize_refuses_traversal():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("runs/../report.json")
    assert "RELPATH_TRAVERSAL_REFUSED" in str(caught.value)


def test_normalize_refuses_empty_and_non_string():
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath("")
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath(None)


def test_normalize_refuses_empty_component():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("runs//report.json")
    assert "RELPATH_MALFORMED" in str(caught.value)


# --- make_record -----------------------------------------------------------


def test_make_record_runs_kernel_and_embeds_report():
    record = _clean_record()
    report = record["recorded_report"]
    assert record["relpath"] == "runs/clean/report.json"
    assert report["label"] == "MEASURED"
    assert report["status"] == "OK"
    assert report["summary"]["total"] == 8
    assert report["summary"]["violated"] == 0
    assert _inv_status(report, "receipt-chain-continuity") == "HOLDS"


def test_make_record_reject_path_is_valid_evidence():
    record = sp.make_record(
        "runs/tampered/report.json", si._build_demo_chain(True), samples=None, pubkey=None
    )
    report = record["recorded_report"]
    assert _inv_status(report, "receipt-chain-continuity") == "VIOLATED"
    assert report["summary"]["violated"] == 1  # honest VIOLATED, never coerced


def test_make_record_rows_none_whole_report_unavailable():
    record = sp.make_record("runs/none/report.json", None, samples=None, pubkey=None)
    report = record["recorded_report"]
    assert report["status"] == "UNAVAILABLE"
    assert report["invariants"] == []
    assert report["summary"] == {"total": 0, "holds": 0, "violated": 0, "indeterminate": 0}
    outcome = sp.replay_record(record)
    assert outcome["parity"] is True  # reproducing UNAVAILABLE is a parity PASS


def test_make_record_refuses_non_list_rows():
    with pytest.raises(sp.ChainError) as caught:
        sp.make_record("runs/x/report.json", "not-a-list")
    assert "ROWS_MALFORMED" in str(caught.value)


def test_make_record_refuses_non_dict_row():
    with pytest.raises(sp.ChainError) as caught:
        sp.make_record("runs/x/report.json", [{"id": 1}, "not-a-dict"])
    assert "ROWS_ROW_MALFORMED" in str(caught.value)


def test_make_record_refuses_non_dict_sample():
    with pytest.raises(sp.ChainError) as caught:
        sp.make_record("runs/x/report.json", [], samples=["not-a-dict"])
    assert "SAMPLES_ENTRY_MALFORMED" in str(caught.value)


def test_make_record_normalizes_relpath():
    record = sp.make_record("runs\\clean\\report.json", si._build_demo_chain(False))
    assert record["relpath"] == "runs/clean/report.json"


def test_make_record_deterministic():
    one = _clean_record()
    two = _clean_record()
    assert si.canonical_json(one) == si.canonical_json(two)


# --- replay / record_id ----------------------------------------------------


def test_replay_parity_pass_on_honest_record():
    assert sp.replay_record(_clean_record())["parity"] is True


def test_replay_parity_fail_on_tampered_report():
    record = _clean_record()
    record["recorded_report"]["summary"]["violated"] = 3
    assert sp.replay_record(record)["parity"] is False


def test_replay_parity_fail_on_tampered_rows():
    record = _clean_record()
    record["rows"][-1]["model"] = "TAMPERED-AFTER-RECORDING"
    assert sp.replay_record(record)["parity"] is False


def test_replay_rejects_missing_fields():
    record = _clean_record()
    del record["recorded_report"]
    with pytest.raises(sp.ChainError) as caught:
        sp.replay_record(record)
    assert "RECORD_MISSING_FIELD" in str(caught.value)


def test_record_id_changes_on_tamper():
    record = _clean_record()
    before = sp.record_id(record)
    record["rows"][-1]["model"] = "TAMPERED"
    assert sp.record_id(record) != before


# --- build_chain -----------------------------------------------------------


def test_build_chain_basic_fields():
    chain, _ = _chain_with_clean_record()
    assert chain["kind"] == sp.CHAIN_KIND
    assert chain["spec"] == SPEC_MIN
    assert chain["prev"] == sp.GENESIS
    assert chain["signature"] == sp.UNSIGNED_HONEST
    assert chain["production_admission"] == "NOT_EVALUATED"
    assert chain["lambda_status"] == sp.LAMBDA_STATUS
    assert chain["labels"] == sp.LABELS_HONESTY["labels"]
    assert len(chain["records"]) == 1


def test_build_chain_inputs_are_record_hashes():
    chain, record = _chain_with_clean_record()
    assert chain["inputs"]["runs/clean/report.json"] == sp.record_id(record)


def test_build_chain_refuses_empty_records():
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([], SPEC_MIN)
    assert "BUILD:NO_RECORDS" in str(caught.value)


def test_build_chain_refuses_non_bool_spec():
    spec = dict(SPEC_MIN)
    spec["clean_chain"] = 1
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_FLAG_NOT_BOOL" in str(caught.value)


def test_build_chain_refuses_unknown_spec_flag():
    spec = dict(SPEC_MIN)
    spec["extra_flag"] = True
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_UNKNOWN_FLAG" in str(caught.value)


def test_build_chain_refuses_missing_spec_flag():
    spec = dict(SPEC_MIN)
    del spec["clean_chain"]
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_MISSING_FLAG" in str(caught.value)


def test_build_chain_refuses_duplicate_relpath():
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record(), _clean_record()], SPEC_MIN)
    assert "BUILD:DUPLICATE_RELPATH" in str(caught.value)


def test_build_chain_prev_linking():
    chain1, _ = _chain_with_clean_record()
    record2 = sp.make_record(
        "runs/second/report.json", si._build_demo_chain(False), samples=None, pubkey=None
    )
    chain2 = sp.build_chain([record2], SPEC_MIN, prev=chain1["self_hash"])
    assert chain2["prev"] == chain1["self_hash"]


def test_build_chain_self_hash_blank_idiom():
    chain, _ = _chain_with_clean_record()
    recomputed = copy.deepcopy(chain)
    recomputed["self_hash"] = ""
    expected = sp._sha256_hex(sp._strict_canon(recomputed))
    assert chain["self_hash"] == expected


def test_build_chain_refuses_nonfinite_record():
    rows = si._build_demo_chain(False)
    rows[0]["latencyMs"] = float("nan")
    record = sp.make_record("runs/nan/report.json", rows, samples=None, pubkey=None)
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([record], SPEC_MIN)
    assert "NONFINITE_REFUSED" in str(caught.value)


# --- verify_receipts -------------------------------------------------------


def test_verify_honest_chain_verified():
    chain, _ = _chain_with_clean_record()
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "VERIFIED"
    assert verdict["fail_reasons"] == []
    assert verdict["n_audited"] == 1
    assert verdict["parity_pass"] == 1
    assert verdict["production_admission"] == "NOT_EVALUATED"
    assert verdict["lambda_status"] == sp.LAMBDA_STATUS


def test_verify_tampered_record_rejects():
    chain, _ = _chain_with_clean_record()
    chain["records"][0]["recorded_report"]["summary"]["violated"] = 2
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    # tampering a sealed record breaks the input hash before parity is reached
    assert any("INPUT_HASH_MISMATCH" in r for r in verdict["fail_reasons"])
    assert any("SELF_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_parity_fail_with_consistent_hash():
    # parity-fail path: report tampered but the input hash re-rendered to
    # match, so verification reaches the replay and computes parity False
    chain, _ = _chain_with_clean_record()
    record = chain["records"][0]
    record["recorded_report"]["summary"]["violated"] = 2
    chain["inputs"][record["relpath"]] = sp.record_id(record)
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("PARITY_FAIL" in r for r in verdict["fail_reasons"])
    assert verdict["parity_pass"] == 0


def test_verify_tampered_inputs_rejects():
    chain, _ = _chain_with_clean_record()
    chain["records"][0]["rows"][-1]["model"] = "TAMPERED-AFTER-SEAL"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("INPUT_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_orphan_input_rejects():
    chain, _ = _chain_with_clean_record()
    chain["inputs"]["runs/ghost/report.json"] = "0" * 64
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("INPUT_ORPHAN" in r for r in verdict["fail_reasons"])


def test_verify_missing_record_input_rejects():
    chain, _ = _chain_with_clean_record()
    del chain["inputs"]["runs/clean/report.json"]
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("INPUT_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_wrong_kind_raises():
    chain, _ = _chain_with_clean_record()
    chain["kind"] = "other/v9"
    with pytest.raises(sp.ChainError) as caught:
        sp.verify_receipts(chain)
    assert "KIND_MISMATCH" in str(caught.value)


def test_verify_forged_signature_rejects():
    chain, _ = _chain_with_clean_record()
    chain["signature"] = "MERKLE_SIGNED_BY_SOMEONE"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("SIGNATURE_NOT_UNSIGNED_HONEST" in r for r in verdict["fail_reasons"])


def test_verify_self_hash_mismatch_rejects():
    chain, _ = _chain_with_clean_record()
    chain["self_hash"] = "f" * 64
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("SELF_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_lambda_status_tamper_rejects():
    chain, _ = _chain_with_clean_record()
    chain["lambda_status"] = "Conjecture 2 (upgraded by this chain)"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("SELF_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_bad_prev_rejects():
    chain, _ = _chain_with_clean_record()
    chain["prev"] = "xyz"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("PREV_MALFORMED" in r for r in verdict["fail_reasons"])


def test_verify_non_dict_raises():
    with pytest.raises(sp.ChainError) as caught:
        sp.verify_receipts(["not", "a", "chain"])
    assert "VERIFY:CHAIN_MALFORMED" in str(caught.value)


def test_verify_production_admission_stays_not_evaluated():
    chain, _ = _chain_with_clean_record()
    chain["production_admission"] = "ADMIT"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    # the honest verdict itself never carries admission
    assert verdict["production_admission"] == "NOT_EVALUATED"


def test_verify_wall_ms_reported_never_gates():
    chain, _ = _chain_with_clean_record()
    verdict = sp.verify_receipts(chain)
    assert verdict["wall_ms"] is None or isinstance(verdict["wall_ms"], (int, float))
    assert verdict["decision"] == "VERIFIED"  # timing never influenced it


def test_verify_rejects_records_without_list():
    chain, _ = _chain_with_clean_record()
    chain["records"] = {"relpath": "runs/clean/report.json"}
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("RECORDS_MALFORMED" in r for r in verdict["fail_reasons"])


def test_verify_shape_error_recorded_and_not_audited():
    # a structurally broken record is recorded as a fail reason and never
    # counted as audited; the input hash is re-rendered to match so the
    # verdict comes from the record-shape refusal itself
    chain, _ = _chain_with_clean_record()
    record = chain["records"][0]
    record["rows"] = "not-a-list"
    record["recorded_report"] = {"status": "FAKE"}
    chain["inputs"][record["relpath"]] = sp._sha256_hex(sp._strict_canon(record))
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("ROWS_MALFORMED" in r for r in verdict["fail_reasons"])
    assert verdict["n_audited"] == 0


# --- synth fixtures --------------------------------------------------------


def test_synth_fixture_set_deterministic():
    one = sp.synth_fixture_set(SPEC_ALL)
    two = sp.synth_fixture_set(SPEC_ALL)
    assert si.canonical_json(one) == si.canonical_json(two)


def test_synth_all_flags_fixture_names():
    names = [name for name, _, _ in sp.synth_fixture_set(SPEC_ALL)]
    assert names == ["clean", "tampered", "failshape", "lineage", "clean-run2"]


def test_synth_no_fixtures_selected_raises():
    spec = {flag: False for flag in sp.SYNTH_SPEC_FLAGS}
    with pytest.raises(sp.ChainError) as caught:
        sp.synth_fixture_set(spec)
    assert "SYNTH:NO_FIXTURES_SELECTED" in str(caught.value)


def test_synth_fixture_statuses_measured():
    for name, rows, samples in sp.synth_fixture_set(SPEC_ALL):
        record = sp.make_record(
            "runs/%s/report.json" % name, rows, samples=samples, pubkey=None
        )
        report = record["recorded_report"]
        if name == "clean":
            assert report["status"] == "OK"
            assert _inv_status(report, "receipt-chain-continuity") == "HOLDS"
        elif name == "tampered":
            assert _inv_status(report, "receipt-chain-continuity") == "VIOLATED"
        elif name == "failshape":
            assert _inv_status(report, "ledger-failure-shape") == "VIOLATED"
        elif name == "lineage":
            assert _inv_status(report, "flywheel-lineage") == "VIOLATED"
        # ed25519 is honestly UNAVAILABLE everywhere: no fixture supplies a key
        assert _inv_status(report, "receipt-ed25519-verify") == "UNAVAILABLE"


def test_build_synth_rundir_writes_canonical_files(tmp_path):
    records, relpaths = sp.build_synth_rundir(str(tmp_path), SPEC_ALL)
    assert len(records) == 5
    assert "runs/clean/rows.jsonl" in relpaths
    assert "runs/lineage/samples.json" in relpaths
    rows_path = os.path.join(str(tmp_path), "runs", "clean", "rows.jsonl")
    loaded = si.load_jsonl(rows_path)
    assert si.canonical_json(loaded) == si.canonical_json(si._build_demo_chain(False))


def test_synth_rundir_records_replay_parity(tmp_path):
    records, _ = sp.build_synth_rundir(str(tmp_path), SPEC_ALL)
    for record in records:
        assert sp.replay_record(record)["parity"] is True


def test_synth_chain_round_trip_verified(tmp_path):
    records, _ = sp.build_synth_rundir(str(tmp_path), SPEC_ALL)
    chain = sp.build_chain(records, SPEC_ALL)
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "VERIFIED"
    assert verdict["n_audited"] == 5
    assert verdict["parity_pass"] == 5


# --- probes ----------------------------------------------------------------


def test_probe_engines_measures_ten_controls():
    result = sp.probe_engines()
    assert result["n_total"] == 10
    assert [p["probe"] for p in result["probes"]][0] == "c1_canon_determinism"
    assert [p["probe"] for p in result["probes"]][-1] == "c10_invariant_registry_complete"


def test_probe_engines_all_ok():
    result = sp.probe_engines()
    assert result["all_ok"] is True
    assert result["n_ok"] == 10


def test_probe_engines_deterministic():
    one = sp.probe_engines()
    two = sp.probe_engines()
    assert si.canonical_json(one) == si.canonical_json(two)


def test_probe_machine_cpu_number_or_unavailable():
    machine = sp.probe_machine()
    assert isinstance(machine["cpu"], int) or machine["cpu"] == "UNAVAILABLE"


def test_probe_machine_ram_number_or_unavailable():
    machine = sp.probe_machine()
    assert isinstance(machine["ram"], int) or machine["ram"] == "UNAVAILABLE"


def test_labels_honesty_map():
    labels = sp.LABELS_HONESTY["labels"]
    for key in (
        "recorded_report",
        "parity",
        "inputs",
        "self_hash",
        "signature",
        "wall_ms",
        "production_admission",
        "lambda_status",
    ):
        assert key in labels
    assert "NOT_EVALUATED" in labels["production_admission"]
    assert "Conjecture 1" in labels["lambda_status"]


# --- crypto-dependent paths (honest environment skips) ----------------------


def _spki_b64(priv):
    pub = priv.public_key()
    der = pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii")


def _signed_rows(priv, receipt_id="r-1"):
    spki = _spki_b64(priv)
    kid = si.keyid_from_spki(spki)
    receipt_json = si.canonical_json(
        {
            "receiptId": receipt_id,
            "goalSha256": "aa" * 32,
            "outputSha256": "bb" * 32,
            "keyId": kid,
        }
    )
    signature = base64.b64encode(priv.sign(receipt_json.encode("utf-8"))).decode("ascii")
    row = {
        "id": 1,
        "endpoint": "/api/run",
        "mode": "planner",
        "requestedProvider": "auto",
        "servedProvider": "sovereign",
        "model": "own-metal",
        "servedNode": "tower",
        "demo": False,
        "ok": True,
        "latencyMs": 120,
        "error": None,
        "loopSteps": 1,
        "receiptId": receipt_id,
        "receiptJson": receipt_json,
        "signature": signature,
        "keyId": kid,
        "goalSha256": "aa" * 32,
        "outputSha256": "bb" * 32,
    }
    return [row], spki


def _priv_from_tag(tag):
    # deterministic, exactly 32 bytes (Ed25519 seed length) from any tag
    material = (tag * 8).encode("utf-8")[:32]
    return Ed25519PrivateKey.from_private_bytes(material)


if HAS_CRYPTO:

    def test_crypto_signed_rows_ed25519_holds_and_latent_measured():
        priv = _priv_from_tag("portability-a")
        rows, spki = _signed_rows(priv)
        record = sp.make_record("runs/signed/report.json", rows, samples=None, pubkey=spki)
        report = record["recorded_report"]
        assert _inv_status(report, "receipt-ed25519-verify") == "HOLDS"
        assert report["latentVerification"]["status"] == "MEASURED"
        assert report["latentVerification"]["verifiedRatio"] == 1.0
        assert sp.replay_record(record)["parity"] is True

    def test_crypto_rotated_key_is_key_rotated():
        priv = _priv_from_tag("portability-a")
        other = _priv_from_tag("portability-b")
        rows, _ = _signed_rows(priv)
        report = si.run_invariants(rows, samples=None, pubkey=_spki_b64(other))
        assert _inv_status(report, "receipt-ed25519-verify") == "KEY_ROTATED"

    def test_crypto_bad_signature_is_violated():
        priv = _priv_from_tag("portability-a")
        rows, spki = _signed_rows(priv)
        rows[0]["signature"] = base64.b64encode(b"\x01" * 64).decode("ascii")
        report = si.run_invariants(rows, samples=None, pubkey=spki)
        assert _inv_status(report, "receipt-ed25519-verify") == "VIOLATED"

    def test_crypto_signed_chain_round_trip_verified():
        priv = _priv_from_tag("portability-a")
        rows, spki = _signed_rows(priv)
        record = sp.make_record("runs/signed/report.json", rows, samples=None, pubkey=spki)
        chain = sp.build_chain([record], SPEC_MIN)
        verdict = sp.verify_receipts(chain)
        assert verdict["decision"] == "VERIFIED"
        assert verdict["parity_pass"] == 1

else:

    def test_no_crypto_backend_honest_environment_disclosure():
        # runs only where the optional backend is absent; the kernel itself
        # reports ed25519 as UNAVAILABLE there and never coerces a pass
        assert HAS_CRYPTO is False
        rows = si._build_demo_chain(False)
        report = si.run_invariants(rows, samples=None, pubkey="irrelevant-without-backend")
        assert _inv_status(report, "receipt-ed25519-verify") == "UNAVAILABLE"
