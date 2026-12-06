"""Mutation check (CLAUDE.md quality bar): break the code on purpose, run the tests that
must catch it, always restore. Exit 0 only if every mutation is caught.

    make mutation        # or: uv run python scripts/mutation_check.py
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# (name, file, exact text to replace, replacement, tests that must fail[, extra env])
M = [
    (
        "M1 worst-case rule disabled",
        "src/janus/risk/scoring.py",
        "strength_unknown = c.key_size is None and c.parameter_set is None",
        "strength_unknown = False",
        [
            "tests/test_risk_scoring.py::test_effective_risk",
            "tests/test_risk_scoring.py::test_missing_parameters_never_lower_priority",
        ],
    ),
    (
        "M2 risk term inverted",
        "src/janus/risk/scoring.py",
        "clamp(r * (w.risk",
        "clamp((1 - r) * (w.risk",
        [
            "tests/test_risk_scoring.py::test_worse_risk_class_never_lowers",
            "tests/test_risk_scoring.py::test_pinned_scores",
        ],
    ),
    (
        "M3 deadline pressure sign flipped",
        "src/janus/risk/scoring.py",
        "clamp(1.0 - months_remaining(as_of, deadline) / horizon_months)",
        "clamp(months_remaining(as_of, deadline) / horizon_months)",
        [
            "tests/test_risk_scoring.py::test_more_deadline_pressure_never_lowers",
            "tests/test_risk_scoring.py::test_documented_worked_examples",
        ],
    ),
    (
        "M4 Mosca made non-strict",
        "src/janus/risk/scoring.py",
        "return shelf_life_years + migration_years > years_to_crqc",
        "return shelf_life_years + migration_years >= years_to_crqc",
        ["tests/test_risk_scoring.py::test_mosca_is_strict_and_d_clamps"],
    ),
    (
        "M5 weight-sum check removed",
        "src/janus/risk/config.py",
        "        if abs(total - 1.0) > WEIGHT_TOLERANCE:",
        "        if False:",
        [
            "tests/test_risk_config.py::test_weights_must_sum_to_one",
            "tests/test_risk_config.py::test_invalid_risk_models_rejected",
        ],
    ),
    (
        "M6 R monotonicity check removed",
        "src/janus/risk/config.py",
        "        if any(a < b for a, b in pairwise(r)):",
        "        if False:",
        ["tests/test_risk_config.py::test_invalid_risk_models_rejected"],
    ),
    (
        "M7 migration coverage check removed",
        "src/janus/risk/migration.py",
        "covered = any(rule.id in m.ids for m in specific)",
        "covered = True",
        ["tests/test_risk_config.py::test_invalid_migration_maps_rejected"],
    ),
    (
        "M8 plan sorted ascending",
        "src/janus/risk/plan.py",
        "key=lambda i: (-i.priority, i.asset",
        "key=lambda i: (i.priority, i.asset",
        [
            "tests/test_plan.py::test_plan_items_grouping_and_ordering",
            "tests/test_plan.py::test_plan_on_corpus_matches_snapshot",
        ],
    ),
    (
        "M9 member order not normalised",
        "src/janus/risk/plan.py",
        "        members.sort(key=lambda m: m[0].id)\n",
        "",
        ["tests/test_plan.py::test_plan_is_deterministic_under_input_order"],
    ),
    (
        "M10 CNSA findings not skipped",
        "src/janus/risk/plan.py",
        "        if f.cnsa2_compliant:",
        "        if False:",
        ["tests/test_plan.py::test_plan_items_grouping_and_ordering"],
    ),
    (
        "M11 asset exposure ignored",
        "src/janus/risk/assets.py",
        "exposure = pick(spec.exposure if spec else None,",
        "exposure = pick(None,",
        ["tests/test_risk_config.py::test_resolve_with_and_without_asset_file"],
    ),
    (
        "M12 wall-clock read added to src",
        "src/janus/risk/scoring.py",
        "def clamp(value: float",
        "def _leak() -> object:\n    import datetime\n\n"
        "    return datetime.datetime.now()\n\n\ndef clamp(value: float",
        ["tests/test_plan.py::test_no_wall_clock_reads_in_src_except_cli"],
    ),
    (
        "M13 raw firmware scan parses ELF",
        "src/janus/detectors/firmware/detector.py",
        "obs = self.analyzer.observe(path.read_bytes(), rel, parse=False)",
        "obs = self.analyzer.observe(path.read_bytes(), rel, parse=True)",
        [
            "tests/test_detector_firmware.py::test_raw_scan_never_parses_elf_or_reports_linked_libraries"
        ],
    ),
    (
        "M14 CI digest drift",
        ".github/workflows/ci.yml",
        "unblob@sha256:b1c02f12",
        "unblob@sha256:00000000",
        ["tests/test_firmware_limits.py::test_ci_pins_the_same_unblob_image"],
    ),
    (
        "M15 additive formula restored",
        "src/janus/risk/scoring.py",
        "return 100.0 * clamp(r * (w.risk + w.exposure * e + w.hndl * h + w.deadline * d))",
        "return 100.0 * clamp(w.risk * r + w.exposure * e + w.hndl * h + w.deadline * d)",
        [
            "tests/test_risk_scoring.py::test_zero_risk_scores_zero_in_any_context",
            "tests/test_risk_scoring.py::test_each_risk_class_stays_in_its_band",
            "tests/test_risk_scoring.py::test_pinned_scores",
        ],
    ),
    (
        "M16 allowlist: resolved IPs not checked",
        "src/janus/tls/allowlist.py",
        "bad = sorted(a for a in set(addresses) if not entry.contains(a))",
        "bad: list[str] = []",
        [
            "tests/test_tls.py::test_every_resolved_address_must_be_allowed",
            "tests/test_tls.py::test_rebinding_guard_refuses_before_any_handshake",
        ],
    ),
    (
        "M17 allowlist: unknown host allowed",
        "src/janus/tls/allowlist.py",
        "entry = next((t for t in self.targets if t.host == h), None)",
        "entry = next((t for t in self.targets if t.host == h), self.targets[0])",
        [
            "tests/test_tls.py::test_deny_by_default_and_ports",
            "tests/test_tls.py::test_refused_targets_cause_no_network_activity",
        ],
    ),
    (
        "M18 HTML autoescape off",
        "src/janus/report/html.py",
        "autoescape=True,",
        "autoescape=False,",
        ["tests/test_reports_phase6.py::test_html_escapes_hostile_file_names_and_evidence"],
    ),
    (
        "M19 HTML external stylesheet added",
        "src/janus/report/templates/report.html.j2",
        '<meta name="referrer" content="no-referrer">',
        '<meta name="referrer" content="no-referrer">\n'
        '<link rel="stylesheet" href="https://cdn.example/x.css">',
        ["tests/test_reports_phase6.py::test_html_is_self_contained_with_csp"],
    ),
    (
        "M20 SARIF absolute paths allowed",
        "src/janus/report/sarif.py",
        '    if p.is_absolute() or ".." in p.parts or not p.parts:',
        "    if not p.parts:",
        ["tests/test_reports_phase6.py::test_sarif_never_emits_absolute_or_escaping_paths"],
    ),
    (
        "M21 TLS connects to hostname, not verified IP",
        "src/janus/tls/scanner.py",
        "ip = verified[0]",
        "ip = host",
        ["tests/test_tls.py::test_scan_classifies_classic_and_hybrid"],
    ),
    (
        "M22 TLS arbitrary groups allowed",
        "src/janus/tls/probe.py",
        "        if groups not in (None, CLASSICAL_GROUPS, PQC_GROUPS):",
        "        if False:",
        ["tests/test_tls.py::test_prober_limits_and_validation"],
    ),
    (
        "M23 HTML deadline view drops empty 2030 group",
        "src/janus/report/html.py",
        "groups=_deadline_view(plan),",
        "groups=plan.groups,",
        [
            "tests/test_reports_phase6.py::test_html_always_shows_both_deadlines_and_all_four_sections"
        ],
    ),
    (
        "M24 lab: tamper is a no-op",
        "src/janus/lab/pqc.py",
        "    data[offset % len(data)] ^= 0x01\n    path.write_bytes(bytes(data))\n"
        "    if path.read_bytes() == before:",
        "    path.write_bytes(bytes(data))\n    if False:",
        [
            "tests/test_lab.py::test_kem_tampered_ciphertext_gives_a_different_secret",
            "tests/test_lab.py::test_tampered_signature_fails_verification",
        ],
        {"JANUS_LAB_TESTS": "1"},
    ),
    (
        "M25 lab: verification result ignored",
        "src/janus/lab/pqc.py",
        "    return s.ok(",
        "    return True or s.ok(",
        ["tests/test_lab.py::test_tampered_message_fails_verification"],
        {"JANUS_LAB_TESTS": "1"},
    ),
    (
        "M26 lab: KAT seed order wrong (FIPS 205)",
        "src/janus/lab/pqc.py",
        '("skSeed", "skPrf", "pkSeed")',
        '("pkSeed", "skPrf", "skSeed")',
        ["tests/test_lab.py::test_acvp_known_answer"],
        {"JANUS_LAB_TESTS": "1"},
    ),
    (
        "M27 lab-bench: emulation guard removed",
        "src/janus/lab/bench.py",
        '    if hw["arch"] != hw["container_arch"]:',
        "    if False:",
        ["tests/test_lab_bench.py::test_validate_refuses_untrustworthy_results"],
    ),
    (
        "M28 lab-bench: unpinned OpenSSL accepted",
        "src/janus/lab/bench.py",
        '    if len(versions) != 1 or not next(iter(versions)).startswith(PINNED_OPENSSL + " "):',
        "    if not versions:",
        ["tests/test_lab_bench.py::test_validate_refuses_untrustworthy_results"],
    ),
    (
        "M29 holdout v2: tampered file accepted",
        "scripts/fetch_holdout_v2.py",
        '            elif digest != entry["sha256"]:',
        "            elif False:",
        ["tests/test_fetch_holdout_v2.py::test_tampered_file_is_refused"],
    ),
    (
        "M30 CLI --fail-on ignored",
        "src/janus/cli.py",
        "    hits = sum(1 for f in result.findings if f.quantum_risk in gate)",
        "    hits = 0",
        ["tests/test_cli.py::test_fail_on_exits_1_only_for_listed_risk_classes"],
    ),
    (
        "M31 CLI --exclude directory not pruned",
        "src/janus/engine.py",
        "            if d not in excludes and (here / d).relative_to(root).as_posix()"
        " not in exclude_paths",
        "            if d not in excludes",
        ["tests/test_cli.py::test_exclude_prunes_relative_directories_and_files"],
    ),
    (
        "M32 CLI --exclude accepts '..'",
        "src/janus/cli.py",
        '            if p.is_absolute() or ".." in p.parts or value.startswith("~"):',
        '            if p.is_absolute() or value.startswith("~"):',
        ["tests/test_cli.py::test_exclude_refuses_paths_outside_the_target"],
    ),
    (
        "M33 action: input interpolated into shell",
        "action.yml",
        'janus scan "$JANUS_PATH" --format none',
        'janus scan "${{ inputs.path }}" --format none',
        ["tests/test_action.py::test_inputs_never_interpolated_into_shell"],
    ),
    (
        "M34 action: upload-sarif pinned by tag",
        "action.yml",
        "github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934",
        "github/codeql-action/upload-sarif@v4",
        [
            "tests/test_action.py::test_third_party_actions_are_pinned_by_full_commit_sha_listed_in_the_adr"
        ],
    ),
    (
        "M35 image runs as root",
        "Dockerfile",
        "USER 10001:10001",
        "USER root",
        ["tests/test_container_image.py::test_runtime_stage_is_non_root_and_runs_janus"],
    ),
    (
        "M36 release: build-push pinned by tag",
        ".github/workflows/release.yml",
        "docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc",
        "docker/build-push-action@v7",
        [
            "tests/test_release_workflow.py::test_every_action_is_pinned_by_full_commit_sha_listed_in_the_adr"
        ],
    ),
    (
        "M37 release: pushes on branches, not only tags",
        ".github/workflows/release.yml",
        'tags: ["v*"]',
        'tags: ["v*"]\n    branches: [main]',
        ["tests/test_release_workflow.py::test_runs_only_on_version_tags"],
    ),
    (
        "M38 source: `when` guard ignored",
        "src/janus/detectors/source/detector.py",
        "        if rule.when is None:\n            return True",
        "        if True:\n            return True",
        ["tests/test_detector_source.py::test_openssl3_param_rule_needs_an_algorithm_key"],
    ),
    (
        "M39 rules: Go ecdsa.VerifyASN1 dropped from the family",
        "src/janus/rules/source_apis.yaml",
        "crypto/ecdsa.Verify, crypto/ecdsa.VerifyASN1,",
        "crypto/ecdsa.Verify,",
        [
            "tests/test_detector_source.py::test_usage_fixture_matches_markers_exactly"
            "[source/go/signing_families.go]"
        ],
    ),
    (
        "M40 rules: OpenSSL 3 raw-key name rule dropped",
        "src/janus/rules/source_apis.yaml",
        "        - calls: [EVP_PKEY_new_raw_private_key_ex, EVP_PKEY_new_raw_public_key_ex]\n"
        "          name: {arg: 1}\n",
        "",
        [
            "tests/test_detector_source.py::test_usage_fixture_matches_markers_exactly"
            "[source/c/openssl3_names.c]"
        ],
    ),
    (
        "M41 source: reference inside a consumed argument reported twice",
        "src/janus/detectors/source/detector.py",
        "            if any(a <= ref.start_byte and ref.end_byte <= b for a, b in self.consumed):",
        "            if False:",
        [
            "tests/test_detector_source.py::test_usage_fixture_matches_markers_exactly"
            "[source/go/hash_constants.go]"
        ],
    ),
    (
        "M42 rules: Go crypto.Hash constants not recognised",
        "src/janus/rules/source_apis.yaml",
        "        - call_regex: '^crypto\\.(?P<name>MD4|",
        "        - call_regex: '^cryptoX\\.(?P<name>MD4|",
        [
            "tests/test_detector_source.py::test_usage_fixture_matches_markers_exactly"
            "[source/go/hash_constants.go]"
        ],
    ),
    (
        "M43 names: '-x' cipher exclusion ignored",
        "src/janus/detectors/names.py",
        "            out = [s - gone if isinstance(s, frozenset) else s for s in out]",
        "            out = list(out)",
        ["tests/test_names.py::test_cipher_keywords_expand_per_token_and_honour_exclusions"],
    ),
    (
        "M44 names: strength selectors expanded like family keywords",
        "src/janus/detectors/names.py",
        "    if not all(p in aliases for p in parts):\n        return None",
        "    if not all(p in aliases for p in parts):\n        return frozenset(suites)",
        ["tests/test_names.py::test_cipher_keywords_expand_per_token_and_honour_exclusions"],
    ),
    (
        "M45 engine: unresolved sites counted as findings",
        "src/janus/engine.py",
        "            observations = [o for o in observations if not o.unresolved]",
        "            observations = list(observations)",
        ["tests/test_unresolved.py::test_unresolved_call_is_a_site_not_a_finding"],
    ),
    (
        "M46 sarif: unresolved sites dropped from SARIF",
        "src/janus/report/sarif.py",
        "    for u in result.unresolved:  # ADR-0022",
        "    for u in []:  # ADR-0022",
        ["tests/test_unresolved.py::test_every_report_lists_unresolved_sites"],
    ),
    (
        "M47 source: local-object attribute treated as an algorithm name",
        "src/janus/detectors/source/detector.py",
        "        return head not in self.imports and not self.resolve(v.text)",
        "        return False",
        ["tests/test_detector_source.py::test_attribute_of_a_local_object_is_unresolved"],
    ),
    (
        "M48 source: assignment in another function leaks into this one",
        "src/janus/detectors/source/detector.py",
        "            if len(self.assigns.get(name, [])) > 1:",
        "            if False:",
        ["tests/test_constant_propagation.py::test_assignment_in_another_function_does_not_leak"],
    ),
    (
        "M49 source: partly known values reported as one exact algorithm",
        "src/janus/detectors/source/detector.py",
        '    return Val("multi", alts=tuple(known))',
        "    return known[0]",
        ["tests/test_constant_propagation.py::test_partly_known_assignments_give_candidates"],
    ),
    (
        "M50 source: C array declarator not unwrapped",
        "src/janus/detectors/source/detector.py",
        'decl.type in ("pointer_declarator", "array_declarator")',
        'decl.type in ("pointer_declarator",)',
        ["tests/test_constant_propagation.py::test_c_array_initialised_from_a_literal"],
    ),
    (
        "M51 sarif: candidate shown as a confirmed finding",
        "src/janus/report/sarif.py",
        '        possible = "Possible: " if is_candidate(f) else ""',
        '        possible = ""',
        ["tests/test_constant_propagation.py::test_candidates_are_shown_as_possible_everywhere"],
    ),
    (
        "M52 source: Go table call reported as a confirmed finding",
        "src/janus/detectors/source/detector.py",
        'candidate=("table", names)',
        "candidate=None",
        ["tests/test_go_tables.py::test_positional_and_keyed_literals_feed_the_field"],
    ),
    (
        "M53 source: promoted field of an embedded struct ignored",
        "src/janus/detectors/source/detector.py",
        "            values += self._table(emb, parts[1])",
        "            values += []",
        ["tests/test_go_tables.py::test_promoted_field_of_an_embedded_struct"],
    ),
    (
        "M54 source: constant inside a matched callee reported twice",
        "src/janus/detectors/source/detector.py",
        "                self.consumed.append((fn.start_byte, fn.end_byte))",
        "                pass",
        ["tests/test_go_tables.py::test_literal_hash_new_call_is_one_finding"],
    ),
    (
        "M55 source: regex capture group not used as a domain",
        "src/janus/detectors/source/detector.py",
        "        options = _capture_group(pattern, n)",
        "        options: list[str] = []",
        ["tests/test_js_concatenation.py::test_regex_group_through_an_object_table_of_functions"],
    ),
    (
        "M56 source: unknown caller argument ignored when building a domain",
        "src/janus/detectors/source/detector.py",
        '        if not vals or any(v.kind not in (*_NAMED, "multi") for v in vals):',
        '        vals = [v for v in vals if v.kind in (*_NAMED, "multi")]\n        if not vals:',
        ["tests/test_js_concatenation.py::test_one_unknown_caller_makes_the_domain_unknown"],
    ),
    (
        "M57 source: algorithm repeated once per concatenation alternative",
        "src/janus/detectors/source/detector.py",
        "                names = list(dict.fromkeys(names))",
        "                names = list(names)",
        ["tests/test_js_concatenation.py::test_regex_group_through_an_object_table_of_functions"],
    ),
    (
        "M58 readme: v3 baseline and release columns swapped",
        "scripts/benchmark.py",
        '    return f"{b} | {_pct(after.get(key))}"',
        '    return f"{_pct(after.get(key))} | {b}"',
        ["tests/test_benchmark_readme.py::test_v3_is_the_headline_with_the_baseline_beside_it"],
    ),
    (
        "M59 readme: generalisation sentence dropped",
        "scripts/benchmark.py",
        "    if not (base and dev2_before and dev2_after):\n        return []",
        "    if True:\n        return []",
        ["tests/test_benchmark_readme.py::test_v3_is_the_headline_with_the_baseline_beside_it"],
    ),
    (
        "M63 ci: lab/ scanned by the dogfood job",
        ".github/workflows/ci.yml",
        "            tests\n            lab\n",
        "            tests\n",
        ["tests/test_action.py::test_dogfood_excludes_trees_that_use_crypto_on_purpose"],
    ),
    (
        "M60 source: a project function's result named as the algorithm",
        "src/janus/detectors/source/detector.py",
        "                if self._api_call(callee):",
        "                if True:",
        [
            "tests/test_detector_source.py::test_decoys_produce_zero_findings"
            "[source/c/project_function_decoy.c]"
        ],
    ),
    (
        "M61 sarif: unmatched rule described by the first finding's name",
        "src/janus/report/sarif.py",
        "                    if c.rule_id\n",
        "                    if True\n",
        ["tests/test_reports_phase6.py::test_unmatched_rule_description_is_not_a_finding_name"],
    ),
    (
        "M62 sarif: unresolved notes lose their fingerprint",
        "src/janus/report/sarif.py",
        '                "partialFingerprints": {"janusUnresolvedId/v1": _unresolved_id(u)},\n',
        "",
        ["tests/test_reports_phase6.py::test_sarif_validates_and_uses_relative_paths"],
    ),
]


def _drop_bytecode(path: Path) -> None:
    for pyc in (path.parent / "__pycache__").glob(f"{path.stem}.*.pyc"):
        pyc.unlink(missing_ok=True)


def main() -> int:
    ok = True
    for name, rel, old, new, tests, *extra in M:
        path = ROOT / rel
        orig = path.read_text(encoding="utf-8")
        if old not in orig:
            print(f"STALE   {name}: mutation target not found in {rel}")
            ok = False
            continue
        try:
            path.write_text(orig.replace(old, new, 1), encoding="utf-8")
            # Never cache mutant bytecode: a same-length mutation restored within the same
            # second passes the .pyc mtime+size check and would keep running afterwards.
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **(extra[0] if extra else {})}
            run = subprocess.run(
                [sys.executable, "-m", "pytest", "--no-cov", "-q", "-x", *tests],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            lines = [ln for ln in run.stdout.splitlines() if ln.strip()]
            caught = run.returncode != 0
            ok &= caught
            print(f"{'CAUGHT' if caught else 'MISSED'}  {name:38} -> {lines[-1] if lines else ''}")
        finally:
            path.write_text(orig, encoding="utf-8")
            _drop_bytecode(path)
    print("ALL MUTATIONS CAUGHT" if ok else "SOME MUTATIONS MISSED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
