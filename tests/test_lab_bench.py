"""Lab benchmark statistics and the results guards (ADR-0016). No Docker needed."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from janus.lab.bench import PLAN, Case, ResultsError, measurement, readme_block, summarize, validate

ROOT = Path(__file__).parent.parent


def test_summarize_median_iqr_and_ops() -> None:
    s = summarize([1000, 2000, 3000, 4000, 5000])  # ns
    assert (s["median_us"], s["p25_us"], s["p75_us"], s["iqr_us"]) == (3.0, 2.0, 4.0, 2.0)
    assert s["ops_per_sec"] == round(1e6 / 3.0, 2)
    assert (s["min_us"], s["max_us"]) == (1.0, 5.0)
    with pytest.raises(ValueError, match="at least 4"):
        summarize([1, 2, 3])


def test_outliers_do_not_move_the_median() -> None:
    base = summarize([1000] * 99 + [1000])
    spiky = summarize([1000] * 99 + [9_000_000])
    assert base["median_us"] == spiky["median_us"] == 1.0


def _harness(case: Case, **over: Any) -> dict[str, Any]:
    h = {"algorithm": case.algorithm, "operation": case.operation, "warmup": case.warmup,
         "iterations": case.iterations, "ns": [1000 + i for i in range(case.iterations)],
         "sizes": {"public_key_raw": 1568, "public_key_spki": 1590, "private_key_raw": 3168,
                   "ciphertext": 1568, "shared_secret": 32},
         "openssl": "OpenSSL 3.5.9 29 Sep 2026"}  # fmt: skip
    return {**h, **over}


def test_measurement_enforces_the_fixed_plan() -> None:
    case = PLAN[0]
    row = measurement(case, _harness(case))
    assert (row["iterations"], row["warmup"]) == (case.iterations, case.warmup)
    with pytest.raises(ResultsError, match="different warm-up/iteration"):
        measurement(case, _harness(case, iterations=5))
    with pytest.raises(ResultsError, match="sample count"):
        measurement(case, _harness(case, ns=[1, 2, 3, 4]))
    with pytest.raises(ResultsError, match="does not match"):
        measurement(case, _harness(case, operation="sign"))


def _results() -> dict[str, Any]:
    case = PLAN[0]
    return {
        "generated_at": "2026-12-04",
        "image": "alpine/openssl@sha256:2d53",
        "hardware": {
            "cpu_model": "Test CPU",
            "arch": "aarch64",
            "os": "Darwin 25",
            "container_arch": "aarch64",
        },
        "measurements": [measurement(case, _harness(case))],
    }


@pytest.mark.parametrize(
    ("patch", "message"),
    [
        (lambda r: r["hardware"].update(container_arch="x86_64"), "emulated timings"),
        (lambda r: r["hardware"].pop("cpu_model"), "hardware.cpu_model missing"),
        (lambda r: r["measurements"][0].update(openssl="OpenSSL 3.5.10 1 Dec 2026"), "pinned"),
        (lambda r: r["measurements"].append({**r["measurements"][0], "openssl": "OpenSSL 3.6.0"}),
         "pinned"),
    ],
)  # fmt: skip
def test_validate_refuses_untrustworthy_results(patch: Any, message: str) -> None:
    r = copy.deepcopy(_results())
    patch(r)
    with pytest.raises(ResultsError, match=message):
        validate(r)
    with pytest.raises(ResultsError):
        readme_block(r)


def test_readme_block_names_the_machine_and_warns() -> None:
    md = readme_block(_results())
    assert "Measured on **Test CPU** (aarch64" in md
    assert "not comparable" in md
    assert "| ML-KEM-1024 | keygen |" in md


def test_committed_results_file_is_valid_if_present() -> None:
    path = ROOT / "lab" / "results.json"
    if not path.is_file():
        pytest.skip("run `make lab-bench` to produce lab/results.json")
    results = json.loads(path.read_text(encoding="utf-8"))
    validate(results)
    assert [(m["algorithm"], m["operation"]) for m in results["measurements"]] == [
        (c.algorithm, c.operation) for c in PLAN
    ]
    sizes = {m["algorithm"]: m["sizes"] for m in results["measurements"]}
    assert sizes["ML-KEM-1024"]["ciphertext"] == 1568  # FIPS 203 Table 3
    assert sizes["ML-DSA-87"]["signature"] == 4627  # FIPS 204 Table 2
    assert sizes["SLH-DSA-SHA2-256s"]["signature"] == 29792  # FIPS 205 Table 2


def test_readme_sizes_do_not_depend_on_the_variable_der_length() -> None:
    def results(der_len: int) -> dict[str, Any]:
        case = Case("ECDSA-P384", "sign", 1, 4)
        sizes = {
            "public_key_raw": 97,
            "public_key_spki": 120,
            "private_key_raw": 48,
            "signature": der_len,
            "signature_raw": 96,
            "signature_encoding": "der",
        }
        r = _results()
        r["measurements"] = [measurement(case, _harness(case, ns=[1000] * 4, sizes=sizes))]
        return r

    a, b = readme_block(results(102)), readme_block(results(104))
    assert a == b
    assert "| ECDSA-P384 | 97 / 120 | 48 | 96 (sig, r‖s; DER length varies) |" in a
