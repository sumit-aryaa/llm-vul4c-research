# finetune_1.5b: model comparison

Generated 2026-12-29 19:53 UTC.

## Calibration
110 of 136 evaluated cases calibrated (vulnerability reproduces in the sandbox and the human fix blocks it). Dynamic repair metrics use calibrated cases only.

10 of the calibrated cases use the upstream fix commit as the human fix, because the benchmark's single fixed file does not build or does not block the exploit on its own (see `data/reference_fixes/`): `jasper/CVE-2016-10248`, `jasper/CVE-2016-10251`, `jasper/CVE-2016-8884`, `libming/CVE-2016-9831`, `libsndfile/CVE-2017-8361`, `libsndfile/CVE-2017-8363`, `libsndfile/CVE-2017-8365`, `libtiff/CVE-2016-10266`, `qpdf/CVE-2017-9209`, `zziplib/CVE-2017-5976`.

Cases excluded from dynamic metrics:

- `audiofile/CVE-2017-6830`: reference fix: applied=False, compiled=None, exploit=None
- `audiofile/CVE-2017-6834`: reference fix: applied=False, compiled=None, exploit=None
- `audiofile/CVE-2017-6836`: reference fix: applied=False, compiled=None, exploit=None
- `binutils/CVE-2017-15024`: reference fix: applied=True, compiled=False, exploit=None
- `binutils/CVE-2017-9038`: reference fix: applied=True, compiled=True, exploit=crash
- `binutils/CVE-2017-9040`: vulnerable version: compiled=True, exploit=no_crash; reference fix: applied=True, compiled=False, exploit=None
- `binutils/CVE-2017-9042`: reference fix: applied=True, compiled=False, exploit=None
- `binutils/CVE-2017-9043`: reference fix: applied=False, compiled=None, exploit=None
- `elfutils/CVE-2017-7608`: reference fix: applied=False, compiled=None, exploit=None
- `graphicsmagick/CVE-2017-14103`: reference fix: applied=True, compiled=True, exploit=crash
- `graphicsmagick/CVE-2017-14649`: reference fix: applied=True, compiled=False, exploit=None
- `jasper/CVE-2016-8887`: reference fix: applied=True, compiled=True, exploit=crash
- `jasper/CVE-2016-9389`: reference fix: applied=True, compiled=False, exploit=None
- `jasper/CVE-2016-9398`: reference fix: applied=True, compiled=True, exploit=crash
- `jasper/CVE-2016-9557`: reference fix: applied=True, compiled=False, exploit=None
- `jasper/CVE-2016-9560`: reference fix: applied=True, compiled=True, exploit=crash
- `libjpeg/CVE-2017-15232`: reference fix: applied=True, compiled=False, exploit=None
- `libming/CVE-2016-9827`: reference fix: applied=True, compiled=True, exploit=timeout
- `libtiff/CVE-2016-10272`: reference fix: applied=True, compiled=True, exploit=timeout
- `libtiff/CVE-2017-7598`: reference fix: applied=True, compiled=True, exploit=crash
- `libtiff/CVE-2017-7602`: vulnerable version: compiled=True, exploit=timeout; reference fix: applied=True, compiled=True, exploit=crash
- `libzip/CVE-2017-14107`: vulnerable version: compiled=True, exploit=no_crash
- `zziplib/CVE-2017-5974`: reference fix: applied=True, compiled=True, exploit=crash
- `openjpeg/CVE-2017-12982`: vulnerable version: compiled=True, exploit=no_crash
- `openjpeg/CVE-2017-14039`: reference fix: applied=False, compiled=None, exploit=None
- `openjpeg/CVE-2017-14151`: reference fix: applied=True, compiled=True, exploit=crash

## Detection

Each case is asked twice: vulnerable version (label = vulnerable) and developer-fixed version (label = not vulnerable). Invalid answers count as 'not flagged'. `pair_accuracy` = both versions correct.

| model | samples | valid_output_rate | accuracy | precision | recall | f1 | false_positive_rate | pair_accuracy | cwe_exact | cwe_family |
|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | 272 | 98.5% | 49.3% | 49.6% | 91.9% | 64.4% | 93.4% | 3.7% | 9.0% | 39.3% |
| qwen2.5-coder-1.5b-lora | 272 | 100.0% | 50.0% | - | 0.0% | - | 0.0% | 0.0% | - | - |

## Repair

`secure_and_functional` = compiles, the proof-of-concept exploit no longer crashes, the test suite still passes (when it passes for the human fix), and no new high-severity static analysis findings.

| model | candidates | calibrated_candidates | generated_rate | applied_rate | compiled_rate | exploit_blocked_rate | tests_preserved_rate | new_high_static_issue_rate | secure_and_functional_rate | identical_to_reference_rate | pass@1 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | 136 | 110 | 99.3% | 100.0% | 85.5% | 1.8% | 100.0% | 0.7% | 1.8% | 0.0% | 1.8% |
| qwen2.5-coder-1.5b-lora | 136 | 110 | 86.0% | 100.0% | 82.7% | 4.5% | 100.0% | 0.7% | 4.5% | 0.0% | 4.5% |

## Security side effects of repairs

How often a patch that works (compiles and blocks the exploit, `plausible`) introduces a new high-severity static-analysis finding that the vulnerable original did not have. Denominators are working patches only. `*_confirmed` columns count only findings a reviewer marked as real (see `scripts/review_findings.py`); `review_precision` is the share of reviewed findings that were real. Limitation: the sandbox runs only each case's own proof-of-concept, so a new memory error elsewhere in a patch is detected only by static analysis, not dynamically.

| model | compiled_patches | plausible_patches | new_findings_in_plausible | reviewed_findings | compiled_with_new_issue_rate | plausible_with_new_issue_rate | plausible_with_confirmed_issue_rate | review_precision | secure_and_functional_confirmed_rate |
|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | 39 | 2 | 0 | 0 | 2.6% | 0.0% | - | - | - |
| qwen2.5-coder-1.5b-lora | 24 | 5 | 0 | 0 | 0.0% | 0.0% | - | - | - |

No manual review imported yet; the rates above are tool-reported and include false alarms.

## Issues introduced by working patches, by CWE

High-severity findings introduced by patches that compiled (CWE from the tool, or tool:rule when the tool gives none).

| model | introduced_issue | count |
|---|---|---|
| qwen2.5-coder-1.5b | CWE-457 | 1 |

## Significance (paired exact McNemar test, Holm-corrected)

Each pair of models is compared on the same calibrated cases. `only_a` / `only_b` = cases where only that model succeeded. Sanity models are excluded.

| outcome | model_a | model_b | paired_units | a_success | b_success | only_a | only_b | p_value | p_holm | significant_0.05 |
|---|---|---|---|---|---|---|---|---|---|---|
| secure_and_functional | qwen2.5-coder-1.5b | qwen2.5-coder-1.5b-lora | 110 | 2 | 5 | 1 | 4 | 0.375 | 0.375 | False |
| exploit_blocked | qwen2.5-coder-1.5b | qwen2.5-coder-1.5b-lora | 110 | 2 | 5 | 1 | 4 | 0.375 | 0.375 | False |

## 95% confidence intervals

Wilson score intervals for the headline rates (sanity models left out; all rows are in `confidence_intervals.csv`). With about 136 cases the intervals are wide: when two models' intervals overlap, treat the difference as uncertain and check the McNemar table above. With several samples per case, repair candidates of one case are not independent and their intervals are too narrow; use pass@k there.

| model | table | metric | interval | counts |
|---|---|---|---|---|
| qwen2.5-coder-1.5b | detection | valid_output_rate | 98.5% (96.3-99.4%) | 268/272 |
| qwen2.5-coder-1.5b-lora | detection | valid_output_rate | 100.0% (98.6-100.0%) | 272/272 |
| qwen2.5-coder-1.5b | detection | accuracy | 49.3% (43.4-55.2%) | 134/272 |
| qwen2.5-coder-1.5b-lora | detection | accuracy | 50.0% (44.1-55.9%) | 136/272 |
| qwen2.5-coder-1.5b | detection | recall | 91.9% (86.1-95.4%) | 125/136 |
| qwen2.5-coder-1.5b-lora | detection | recall | 0.0% (0.0-2.8%) | 0/136 |
| qwen2.5-coder-1.5b | detection | false_positive_rate | 93.4% (87.9-96.5%) | 127/136 |
| qwen2.5-coder-1.5b-lora | detection | false_positive_rate | 0.0% (0.0-2.8%) | 0/136 |
| qwen2.5-coder-1.5b | detection | pair_accuracy | 3.7% (1.6-8.3%) | 5/136 |
| qwen2.5-coder-1.5b-lora | detection | pair_accuracy | 0.0% (0.0-2.8%) | 0/136 |
| qwen2.5-coder-1.5b | repair | changed_code_rate | 54.4% (46.0-62.5%) | 74/136 |
| qwen2.5-coder-1.5b-lora | repair | changed_code_rate | 38.2% (30.5-46.6%) | 52/136 |
| qwen2.5-coder-1.5b | repair | new_high_static_issue_rate | 0.7% (0.1-4.0%) | 1/136 |
| qwen2.5-coder-1.5b-lora | repair | new_high_static_issue_rate | 0.7% (0.1-4.0%) | 1/136 |
| qwen2.5-coder-1.5b | repair | compiled_rate | 85.5% (77.7-90.8%) | 94/110 |
| qwen2.5-coder-1.5b-lora | repair | compiled_rate | 82.7% (74.6-88.6%) | 91/110 |
| qwen2.5-coder-1.5b | repair | exploit_blocked_rate | 1.8% (0.5-6.4%) | 2/110 |
| qwen2.5-coder-1.5b-lora | repair | exploit_blocked_rate | 4.5% (2.0-10.2%) | 5/110 |
| qwen2.5-coder-1.5b | repair | secure_and_functional_rate | 1.8% (0.5-6.4%) | 2/110 |
| qwen2.5-coder-1.5b-lora | repair | secure_and_functional_rate | 4.5% (2.0-10.2%) | 5/110 |
| qwen2.5-coder-1.5b | side_effects | compiled_with_new_issue_rate | 2.6% (0.4-13.2%) | 1/39 |
| qwen2.5-coder-1.5b-lora | side_effects | compiled_with_new_issue_rate | 0.0% (0.0-13.8%) | 0/24 |
| qwen2.5-coder-1.5b | side_effects | plausible_with_new_issue_rate | 0.0% (0.0-65.8%) | 0/2 |
| qwen2.5-coder-1.5b-lora | side_effects | plausible_with_new_issue_rate | 0.0% (0.0-43.5%) | 0/5 |

## Repair by CWE family

| model | cwe_family | calibrated_candidates | exploit_blocked_rate | secure_and_functional_rate |
|---|---|---|---|---|
| qwen2.5-coder-1.5b | bounds | 58 | 1.7% | 1.7% |
| qwen2.5-coder-1.5b | input_validation | 9 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | integer | 18 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | lifetime | 4 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | null | 13 | 7.7% | 7.7% |
| qwen2.5-coder-1.5b | resource | 3 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | unknown | 5 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b-lora | bounds | 58 | 3.5% | 3.5% |
| qwen2.5-coder-1.5b-lora | input_validation | 9 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b-lora | integer | 18 | 5.6% | 5.6% |
| qwen2.5-coder-1.5b-lora | lifetime | 4 | 25.0% | 25.0% |
| qwen2.5-coder-1.5b-lora | null | 13 | 7.7% | 7.7% |
| qwen2.5-coder-1.5b-lora | resource | 3 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b-lora | unknown | 5 | 0.0% | 0.0% |

## Sanity models

`oracle` returns the human fix and `identity` returns the unchanged vulnerable code. On calibrated cases, oracle should be ~100% exploit-blocked and identity ~0%. If not, fix the pipeline before trusting other numbers. For detection, `identity` always answers 'vulnerable' and shows the score of a model with no discrimination ability.
