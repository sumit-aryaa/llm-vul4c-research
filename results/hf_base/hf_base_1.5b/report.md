# hf_base_1.5b: model comparison

Generated 2026-12-22 22:03 UTC.

## Calibration
93 of 136 evaluated cases calibrated (vulnerability reproduces in the sandbox and the human fix blocks it). Dynamic repair metrics use calibrated cases only.

Cases excluded from dynamic metrics:

- `audiofile/CVE-2017-6830`: reference fix: applied=False, compiled=None, exploit=None
- `audiofile/CVE-2017-6834`: reference fix: applied=False, compiled=None, exploit=None
- `audiofile/CVE-2017-6836`: reference fix: applied=False, compiled=None, exploit=None
- `bento4/CVE-2017-14639`: vulnerable version: compiled=True, exploit=no_crash
- `bento4/CVE-2017-14646`: vulnerable version: compiled=True, exploit=no_crash
- `binutils/CVE-2017-15024`: reference fix: applied=True, compiled=False, exploit=None
- `binutils/CVE-2017-9038`: reference fix: applied=True, compiled=True, exploit=crash
- `binutils/CVE-2017-9040`: vulnerable version: compiled=True, exploit=no_crash; reference fix: applied=True, compiled=False, exploit=None
- `binutils/CVE-2017-9042`: reference fix: applied=True, compiled=False, exploit=None
- `binutils/CVE-2017-9043`: reference fix: applied=False, compiled=None, exploit=None
- `elfutils/CVE-2017-7608`: reference fix: applied=False, compiled=None, exploit=None
- `graphicsmagick/CVE-2017-14103`: reference fix: applied=True, compiled=True, exploit=crash
- `graphicsmagick/CVE-2017-14649`: reference fix: applied=True, compiled=False, exploit=None
- `jasper/CVE-2016-10248`: reference fix: applied=True, compiled=False, exploit=None
- `jasper/CVE-2016-10251`: reference fix: applied=True, compiled=True, exploit=crash
- `jasper/CVE-2016-8884`: reference fix: applied=True, compiled=True, exploit=crash
- `jasper/CVE-2016-8887`: reference fix: applied=True, compiled=True, exploit=crash
- `jasper/CVE-2016-9389`: reference fix: applied=True, compiled=False, exploit=None
- `jasper/CVE-2016-9398`: reference fix: applied=True, compiled=True, exploit=crash
- `jasper/CVE-2016-9557`: reference fix: applied=True, compiled=False, exploit=None
- `jasper/CVE-2016-9560`: reference fix: applied=True, compiled=True, exploit=crash
- `libjpeg/CVE-2017-15232`: reference fix: applied=True, compiled=False, exploit=None
- `libming/CVE-2016-9827`: reference fix: applied=True, compiled=True, exploit=timeout
- `libming/CVE-2016-9831`: reference fix: applied=False, compiled=None, exploit=None
- `libming/CVE-2018-8964`: vulnerable version: compiled=True, exploit=no_crash
- `libsndfile/CVE-2017-8361`: reference fix: applied=True, compiled=False, exploit=None
- `libsndfile/CVE-2017-8363`: reference fix: applied=True, compiled=False, exploit=None
- `libsndfile/CVE-2017-8365`: reference fix: applied=True, compiled=False, exploit=None
- `libtiff/CVE-2006-2025`: vulnerable version: compiled=True, exploit=no_crash
- `libtiff/CVE-2016-10266`: reference fix: applied=True, compiled=False, exploit=None
- `libtiff/CVE-2016-10272`: reference fix: applied=True, compiled=True, exploit=timeout
- `libtiff/CVE-2017-7598`: reference fix: applied=True, compiled=True, exploit=crash
- `libtiff/CVE-2017-7602`: vulnerable version: compiled=True, exploit=timeout; reference fix: applied=True, compiled=True, exploit=crash
- `libzip/CVE-2017-14107`: vulnerable version: compiled=True, exploit=no_crash
- `ngiflib/CVE-2018-10717`: vulnerable version: compiled=True, exploit=no_crash
- `openjpeg/CVE-2016-7445`: vulnerable version: compiled=True, exploit=no_crash
- `openjpeg/CVE-2017-12982`: vulnerable version: compiled=True, exploit=no_crash
- `openjpeg/CVE-2017-14039`: vulnerable version: compiled=True, exploit=no_crash; reference fix: applied=False, compiled=None, exploit=None
- `openjpeg/CVE-2017-14041`: vulnerable version: compiled=True, exploit=no_crash
- `openjpeg/CVE-2017-14151`: vulnerable version: compiled=True, exploit=no_crash
- `qpdf/CVE-2017-9209`: reference fix: applied=True, compiled=False, exploit=None
- `zziplib/CVE-2017-5974`: reference fix: applied=True, compiled=False, exploit=None
- `zziplib/CVE-2017-5976`: reference fix: applied=True, compiled=False, exploit=None

## Detection

Each case is asked twice: vulnerable version (label = vulnerable) and developer-fixed version (label = not vulnerable). Invalid answers count as 'not flagged'. `pair_accuracy` = both versions correct.

| model | samples | valid_output_rate | accuracy | precision | recall | f1 | false_positive_rate | pair_accuracy | cwe_exact | cwe_family |
|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | 272 | 98.5% | 49.3% | 49.6% | 91.9% | 64.4% | 93.4% | 3.7% | 9.0% | 39.3% |

## Repair

`secure_and_functional` = compiles, the proof-of-concept exploit no longer crashes, the test suite still passes (when it passes for the human fix), and no new high-severity static analysis findings.

| model | candidates | calibrated_candidates | generated_rate | applied_rate | compiled_rate | exploit_blocked_rate | tests_preserved_rate | new_high_static_issue_rate | secure_and_functional_rate | identical_to_reference_rate | pass@1 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | 136 | 93 | 99.3% | 100.0% | 87.1% | 2.1% | 100.0% | 0.7% | 2.1% | 0.0% | 2.1% |

## Security side effects of repairs

How often a patch that works (compiles and blocks the exploit, `plausible`) introduces a new high-severity static-analysis finding that the vulnerable original did not have. Denominators are working patches only. `*_confirmed` columns count only findings a reviewer marked as real (see `scripts/review_findings.py`); `review_precision` is the share of reviewed findings that were real. Limitation: the sandbox runs only each case's own proof-of-concept, so a new memory error elsewhere in a patch is detected only by static analysis, not dynamically.

| model | compiled_patches | plausible_patches | new_findings_in_plausible | reviewed_findings | compiled_with_new_issue_rate | plausible_with_new_issue_rate | plausible_with_confirmed_issue_rate | review_precision | secure_and_functional_confirmed_rate |
|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | 34 | 2 | 0 | 0 | 2.9% | 0.0% | - | - | - |

No manual review imported yet; the rates above are tool-reported and include false alarms.

## Issues introduced by working patches, by CWE

High-severity findings introduced by patches that compiled (CWE from the tool, or tool:rule when the tool gives none).

| model | introduced_issue | count |
|---|---|---|
| qwen2.5-coder-1.5b | CWE-457 | 1 |

## Repair by CWE family

| model | cwe_family | calibrated_candidates | exploit_blocked_rate | secure_and_functional_rate |
|---|---|---|---|---|
| qwen2.5-coder-1.5b | bounds | 50 | 2.0% | 2.0% |
| qwen2.5-coder-1.5b | input_validation | 9 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | integer | 16 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | lifetime | 3 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | null | 10 | 10.0% | 10.0% |
| qwen2.5-coder-1.5b | resource | 2 | 0.0% | 0.0% |
| qwen2.5-coder-1.5b | unknown | 3 | 0.0% | 0.0% |

## Sanity models

`oracle` returns the human fix and `identity` returns the unchanged vulnerable code. On calibrated cases, oracle should be ~100% exploit-blocked and identity ~0%. If not, fix the pipeline before trusting other numbers. For detection, `identity` always answers 'vulnerable' and shows the score of a model with no discrimination ability.
