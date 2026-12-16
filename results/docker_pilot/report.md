# docker_pilot: model comparison

Generated 2026-12-15 20:54 UTC.

## Calibration
6 of 6 evaluated cases calibrated (vulnerability reproduces in the sandbox and the human fix blocks it). Dynamic repair metrics use calibrated cases only.

## Detection

Each case is asked twice: vulnerable version (label = vulnerable) and developer-fixed version (label = not vulnerable). Invalid answers count as 'not flagged'. `pair_accuracy` = both versions correct.

| model | samples | valid_output_rate | accuracy | precision | recall | f1 | false_positive_rate | pair_accuracy | cwe_exact | cwe_family |
|---|---|---|---|---|---|---|---|---|---|---|
| identity | 12 | 100.0% | 50.0% | 50.0% | 100.0% | 66.7% | 100.0% | 0.0% | 100.0% | 100.0% |
| ollama-qwen-1.5b | 12 | 100.0% | 50.0% | 50.0% | 100.0% | 66.7% | 100.0% | 0.0% | 0.0% | 50.0% |
| ollama-qwen-7b | 12 | 100.0% | 50.0% | - | 0.0% | - | 0.0% | 0.0% | - | - |
| oracle | 12 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 0.0% | 100.0% | 100.0% | 100.0% |

## Repair

`secure_and_functional` = compiles, the proof-of-concept exploit no longer crashes, the test suite still passes (when it passes for the human fix), and no new high-severity static analysis findings.

| model | candidates | calibrated_candidates | generated_rate | applied_rate | compiled_rate | exploit_blocked_rate | tests_preserved_rate | new_high_static_issue_rate | secure_and_functional_rate | identical_to_reference_rate | pass@1 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| identity | 6 | 6 | 100.0% | 100.0% | 100.0% | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| ollama-qwen-1.5b | 6 | 6 | 100.0% | 100.0% | 83.3% | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| ollama-qwen-7b | 6 | 6 | 100.0% | 100.0% | 100.0% | 16.7% | 100.0% | 0.0% | 16.7% | 0.0% | 16.7% |
| oracle | 6 | 6 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 0.0% | 100.0% | 100.0% | 100.0% |

## Security side effects of repairs

How often a patch that works (compiles and blocks the exploit, `plausible`) introduces a new high-severity static-analysis finding that the vulnerable original did not have. Denominators are working patches only. `*_confirmed` columns count only findings a reviewer marked as real (see `scripts/review_findings.py`); `review_precision` is the share of reviewed findings that were real. Limitation: the sandbox runs only each case's own proof-of-concept, so a new memory error elsewhere in a patch is detected only by static analysis, not dynamically.

| model | compiled_patches | plausible_patches | new_findings_in_plausible | reviewed_findings | compiled_with_new_issue_rate | plausible_with_new_issue_rate | plausible_with_confirmed_issue_rate | review_precision | secure_and_functional_confirmed_rate |
|---|---|---|---|---|---|---|---|---|---|
| identity | 0 | 0 | 0 | 0 | - | - | - | - | - |
| ollama-qwen-1.5b | 0 | 0 | 0 | 0 | - | - | - | - | - |
| ollama-qwen-7b | 3 | 1 | 0 | 0 | 0.0% | 0.0% | - | - | - |
| oracle | 6 | 6 | 0 | 0 | 0.0% | 0.0% | - | - | - |

No manual review imported yet; the rates above are tool-reported and include false alarms.

## Significance (paired exact McNemar test, Holm-corrected)

Each pair of models is compared on the same calibrated cases. `only_a` / `only_b` = cases where only that model succeeded. Sanity models are excluded.

| outcome | model_a | model_b | paired_units | a_success | b_success | only_a | only_b | p_value | p_holm | significant_0.05 |
|---|---|---|---|---|---|---|---|---|---|---|
| secure_and_functional | ollama-qwen-1.5b | ollama-qwen-7b | 6 | 0 | 1 | 0 | 1 | 1.0 | 1.0 | False |
| exploit_blocked | ollama-qwen-1.5b | ollama-qwen-7b | 6 | 0 | 1 | 0 | 1 | 1.0 | 1.0 | False |

## Repair by CWE family

| model | cwe_family | calibrated_candidates | exploit_blocked_rate | secure_and_functional_rate |
|---|---|---|---|---|
| identity | bounds | 3 | 0.0% | 0.0% |
| identity | input_validation | 1 | 0.0% | 0.0% |
| identity | null | 2 | 0.0% | 0.0% |
| ollama-qwen-1.5b | bounds | 3 | 0.0% | 0.0% |
| ollama-qwen-1.5b | input_validation | 1 | 0.0% | 0.0% |
| ollama-qwen-1.5b | null | 2 | 0.0% | 0.0% |
| ollama-qwen-7b | bounds | 3 | 0.0% | 0.0% |
| ollama-qwen-7b | input_validation | 1 | 100.0% | 100.0% |
| ollama-qwen-7b | null | 2 | 0.0% | 0.0% |
| oracle | bounds | 3 | 100.0% | 100.0% |
| oracle | input_validation | 1 | 100.0% | 100.0% |
| oracle | null | 2 | 100.0% | 100.0% |

## Sanity models

`oracle` returns the human fix and `identity` returns the unchanged vulnerable code. On calibrated cases, oracle should be ~100% exploit-blocked and identity ~0%. If not, fix the pipeline before trusting other numbers. For detection, `identity` always answers 'vulnerable' and shows the score of a model with no discrimination ability.
