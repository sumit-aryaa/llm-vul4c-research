# Multi-Model Evaluation Pipeline (Detection + Repair)

This pipeline compares several LLMs on real Vul4C vulnerabilities. It sends the same inputs to every model, collects detection verdicts and repair patches, and checks each patch in four ways: compilation, the proof-of-concept exploit, the project's test suite, and differential static analysis.

```text
Vul4C case ──► region extraction ──► prompts (identical for all models)
                                        │
             ┌──────────────────────────┼───────────────────────────┐
         detection                    repair                      models
  (vulnerable + fixed version)   (vulnerable version)   local HF · Ollama · OpenAI · Anthropic · Gemini
             │                          │                      + oracle / identity sanity models
     JSON parse + validate      splice regions ─► unified diff
             │                          │
             │          ┌───────────────┴──────────────────┐
             │   Docker sandbox (vul4c/vul4c:4.0)    host static analysis
             │   calibrate: unpatched crashes?        cppcheck + flawfinder
             │              human fix blocks it?      (new findings vs original)
             │   apply ─► compile ─► exploit ─► tests
             └──────────────► metrics + report (CSV, Markdown) ◄──────┘
```

## Files

| File | Role |
|---|---|
| `pipeline/run_experiment.py` | Orchestrator CLI (stages: generate, evaluate, report). Resumable. |
| `pipeline/llm_clients.py` | One interface for every model provider, plus the `oracle` and `identity` sanity models. |
| `pipeline/patch_manager.py` | Finds the function(s) changed by the human fix, splices model output back in, and writes diffs. |
| `pipeline/task_prompts.py` | Detection and repair prompts. |
| `pipeline/vul4c_runner.py` | Docker sandbox driving the `vul4c` CLI, with calibration. |
| `pipeline/static_analysis.py` | Differential cppcheck and flawfinder analysis. |
| `pipeline/metrics.py` | Detection and repair metrics, side-effect metrics, McNemar tests, Cohen's kappa. |
| `pipeline/review.py`, `scripts/review_findings.py` | Manual review of introduced findings (export a blinded sheet, import verdicts). |
| `config/experiment.json` | Models, cases, and settings. |
| `training/` | Leak-free fine-tuning dataset builder and LoRA/QLoRA training script (see `notes/finetuning.md`). |
| `scripts/check_eval_environment.sh` | Pre-flight check, plus an optional one-case sandbox smoke test. |

## Methodological choices (state these in the paper)

1. **Same input for every model.** Each model sees only the function(s) that the developer fix changed. If no enclosing function is found, it sees a window of ±30 lines. This is *perfect fault localization*, as in the Vul4C/SoK evaluation. It removes context-length differences between models, but it tells the model where the bug is.
2. **Balanced detection.** Each case is asked twice: once on the vulnerable version (label: vulnerable) and once on the developer-fixed version (label: not vulnerable). `pair_accuracy` requires both answers to be correct, so a model that always says "vulnerable" scores 0%.
3. **Invalid output is a failure.** A detection answer that isn't a valid JSON assessment counts as "not flagged". A repair answer with missing regions keeps the original code for those regions.
4. **Calibration.** A case counts for dynamic repair metrics only if (a) the exploit crashes the unpatched build in the sandbox, and (b) the human fix applies, compiles, and stops the crash. Excluded cases and the reasons are listed in `report.md`.
5. **Functional check.** "Tests preserved" is judged only when the human fix passes the test suite. Otherwise it is reported as unknown, not counted as a failure.
6. **New security issues.** These are findings that appear in the patched file but not in the vulnerable original. Findings are matched by tool, rule, and source line, so moved code doesn't count. "High" means a cppcheck error or warning, or a flawfinder level of 3 or above.
7. **Headline metric:** `secure_and_functional` means the patch compiles, the exploit is blocked, tests aren't broken, and there are no new high-severity findings.
8. **Sanity models.** On calibrated cases, `oracle` (returns the human fix) must score about 100% and `identity` (returns the unchanged code) about 0%. If not, there is a pipeline or environment problem, not a model result.

Plausible is not the same as correct. A patch that blocks one PoC may still be incomplete. Use `identical_to_reference_rate` and a manual review of a sample of plausible patches, as the SoK paper does, before claiming correctness.

### How model answers are read

Small models often repeat parts of the prompt inside their answer, for example `[BEGIN UNTRUSTED SOURCE CODE]`, the `### File:` heading or a second opening code fence. The parser removes such echoed prompt lines from the start and end of a code block and then takes the code. It never removes plain blank lines: a region may begin or end with a blank line, and an unchanged answer must go back into the file byte for byte. Otherwise the `identity` sanity model would count as a patch. A test checks this round trip for `identity` and `oracle` on every benchmark case (`VUL4C_BENCHMARK_ROOT=/path/to/Vul4C-Benchmark python3 -m unittest tests.test_patch_extraction`).

An answer that is cut off by the output-token limit is used as far as it goes. It normally fails to compile and counts as a failed repair.

### Repair prompt versions (frozen)

The repair instructions exist in two frozen versions, selected with `repair.prompt_version` in the config and recorded in every repair record of `generations.jsonl`:

| Version | Text | Used for |
|---|---|---|
| `v1` (default) | Short prompt: "Fix the security vulnerability with a minimal change." | The Qwen2.5-Coder 1.5B and 7B baselines in `results/`, and every model that is compared with them. |
| `v2` | Longer "surgical repair" prompt. It tells the model not to return the code unchanged. | The Docker pilot (`config/docker_pilot.json`) only. |

All models in one comparison must use the same version. Results from `v1` and `v2` must not appear in the same table. To study the prompt's effect, run both versions on the same models and report it as a separate ablation. Don't edit the text of `v1` or `v2`; add a `v3` instead. A test pins the hash of both prompts.

### Deviations from the Vul4C build recipe

`scripts/patch_pilot_metadata.py` runs inside the container before checkout and changes the build and test commands of 47 entries. Under WSL Docker, several `./configure` scripts hung when the sanitizers were active during configuration, and some test suites fail with sanitizers on.

| Project (entries) | Change |
|---|---|
| elfutils (5) | `./configure` runs without AddressSanitizer; `make` still builds with AddressSanitizer. The no-flags build has no sanitizers. |
| binutils (18) | `./configure` runs without sanitizers, then `make configure-host`, then `make` with the case's original sanitizer flags. For 5 cases whose original `make` had no `CFLAGS` (CVE-2017-14940, 9040, 15024, 14745, 10372), `make` gets `CFLAGS="-ldl -lutil <sanitizers> -g"`, which drops `-Wno-error`, `-fstack-protector-all` and `-fno-omit-frame-pointer` from the original configure flags. Exploit commands run with `ASAN_OPTIONS=detect_leaks=0`, except CVE-2017-15023 (below). |
| jasper (17), imagemagick (4), libdwarf (3) | Sanitizers are removed from the no-flags build used for the test suite, as the Vul4C README intends. Parallel make is capped at `-j2`. |

The sandbox also changes how every command runs (`pipeline/vul4c_runner.py`): commands run under `setarch x86_64 -R` (address randomisation off; older AddressSanitizer builds fail on newer kernels) with `--security-opt seccomp=unconfined`, and with `ASAN_OPTIONS=detect_leaks=0` by default, so a memory leak alone does not count as a crash.

**Leak-only case.** The proof-of-concept of binutils CVE-2017-15023 shows up only as a LeakSanitizer report. Its exploit command therefore runs with `ASAN_OPTIONS=detect_leaks=1`; with leak detection off it could never reproduce and would drop out of calibration. Leaks introduced by model patches elsewhere are not detected dynamically.

All of this applies to the unpatched build, the human fix and every model's patch alike, so calibration and all models see the same build. The host copy of the benchmark is not modified. Both `config/experiment.json` and `config/docker_pilot.json` apply it. Report these changes as deviations from Vul4C in the paper.

## How patches are applied (and why not `vul4c apply`)

The `vul4c` source (`Vul4C_Src/vul4c_tools.py`) shows three things that matter:

- `vul4c apply` patches only one file per case. Its hunk parser skips `@@ -N +N @@` headers and misplaces later hunks when earlier ones change the line count.
- `vul4c reproduce` and `vul4c test` always exit with code 0. The pipeline reads the exploit outcome from sanitizer output, and test results from the automake `# PASS: / # FAIL:` summary of `make check`.
- `vul4c compile` exits non-zero when the build fails.

The pipeline therefore writes each patched file directly into `source/<path>`, byte for byte, when the checked-out file matches the benchmark's OLD file (checked by sha256). Otherwise it applies the patch as a unified diff with GNU `patch`. Each variant is restored from a pristine backup to the same absolute path, because autotools records absolute paths. Indexed pairs such as `sfconvert.c_OLD-1` / `_OLD-2` are successive patches to one file, so they are merged: first OLD to last NEW.

Line endings are handled explicitly. Prompts show region code exactly, including trailing blank lines and spaces. Model answers are converted to the file's own line endings (CRLF or LF). The sandbox accepts a checkout whose line endings differ from the benchmark copy, for example a Windows clone with `core.autocrlf`, by matching the LF and CRLF forms of the OLD file. Returning the unchanged code (`identity`) or the human fix (`oracle`) reproduces the original or fixed file byte for byte in all 136 cases. A test guards this.

The evaluate stage rebuilds every candidate patch from the raw model output stored in `generations.jsonl`. After a pipeline fix, delete `evaluations.jsonl` (and `calibration.jsonl` if the sandbox setup changed) and re-run `--stage evaluate`; the models don't need to be queried again.

`tests_preserved` compares the candidate's test summary with the human fix's summary. It is true when the candidate passes at least as many tests and has no more failures or errors. If no summary is printed, the result is unknown.

## Upstream fix commits as the human fix (`data/reference_fixes/`)

In the first full run, 33 of the 136 cases failed calibration on the human-fix side: the benchmark's NEW file did not build (15), built but did not block the exploit (11), or could not be applied (7). The cause is in how Vul4C stores a fix. NEW is the file as it was at the fix commit, which is often 10 to 40 commits (up to several hundred) after the vulnerable checkout. So NEW also carries unrelated later changes, and it can depend on other files the fix commit changed, such as a new error constant in a header or a new struct field. Writing NEW over the checkout then breaks the build.

`scripts/find_reference_fixes.py` finds the upstream fix commit for these cases and keeps that commit's own diff, source files only (ChangeLog, tests and data are left out):

| Method | How the commit is found |
|---|---|
| `file-match` | The first commit after the vulnerable one where the file equals NEW, ignoring whitespace. |
| `pickaxe` | The first later commit that adds one of NEW's distinctive added lines (`git log -S`). |
| `sibling` | Another case with the same vulnerable commit has a fix commit that touches this file. |

A diff is kept only if it applies to the vulnerable commit. The result is one `<CVE>.diff` per case plus `manifest.json`, which records the commit, the method, the commit subject and the files. `not_used` in the manifest lists the cases that were checked but not recovered, with the reason.

The sandbox applies the diff at the root of `source/` with GNU `patch` (a dry run first, so a failed diff leaves nothing half-applied). This replaces the benchmark NEW file as the human fix, and also as the `oracle`'s answer. Calibration in Docker still decides: a case counts only if the exploit crashes the vulnerable build and the upstream fix blocks it. A wrong commit is therefore excluded, not counted.

- Cases without a manifest entry keep the benchmark NEW file, so the 93 cases already calibrated are unchanged.
- Each calibration record stores `reference_source` (`benchmark_file` or `upstream_commit:<sha>`). When it differs from the current manifest, the evaluate stage calibrates that case again and re-runs its candidates that were skipped as not calibrated. Nothing has to be deleted.
- Models still edit only the one benchmark file. Where the upstream fix also changed a header, a model has to fix the vulnerability inside that file. Report this in the paper.
- Set `"reference_fixes": null` in a config to turn this off.

Current data: 17 cases (jasper 6, libsndfile 3, libtiff 3, libming 2, zziplib 2, qpdf 1). Not recovered: binutils (4, its GitHub mirror could not be cloned here; re-run the script with `--any-host` on a machine that reaches sourceware.org), audiofile (3, the fixes were never merged upstream), graphicsmagick and elfutils (3, Mercurial or tarball sources), and 3 cases with no matching commit or a fix that does not apply. The 10 cases whose exploit does not crash even the vulnerable build cannot be recovered this way.

## Security side effects and manual review

The research question "does fixing one vulnerability introduce another?" is answered in the report section **Security side effects of repairs**:

- `plausible_with_new_issue_rate`: of the patches that compile and block the exploit, the share that introduce at least one new high-severity static-analysis finding. This is the headline number. Its denominator is working patches only.
- `compiled_with_new_issue_rate`: the same rate, over all patches that compile.
- `introduced_issues_by_cwe.csv`: which kinds of issues (by CWE) each model introduces.

Static analysers report false alarms, so confirm the findings by hand before claiming them:

```bash
python3 scripts/review_findings.py export --config config/experiment.json
#  -> results/experiments/<name>/review/review_sheet.csv   (one row per finding)
#  -> results/experiments/<name>/review/review_packet.html (finding, code context, full patch)
```

Model names are replaced by codes (M1, M2, ...) and rows are shuffled, so reviewers don't know which model wrote each patch. The key is in `review/model_key.json`; don't share it with reviewers. Two people fill `reviewer_1` and `reviewer_2` independently with `real`, `false_alarm` or `unsure`, then settle disagreements in `final`. Re-exporting after a new run keeps the verdicts already entered.

```bash
python3 scripts/review_findings.py import --config config/experiment.json
python3 pipeline/run_experiment.py --config config/experiment.json --stage report
```

The report then adds `plausible_with_confirmed_issue_rate`, `secure_and_functional_confirmed_rate`, `review_precision` (the share of tool findings that were real), and Cohen's kappa between the reviewers. Report all of these in the paper. By default the export covers plausible patches only; `--include compiled` or `--include all` widens it.

## Confidence intervals

Every report has a section **95% confidence intervals** and a file `confidence_intervals.csv`: one row per model and headline rate (detection accuracy, recall, false-positive rate, pair accuracy; changed-code, compile, exploit-blocked and secure-and-functional rates; side-effect rates), with the count behind it (`k/n`) and a Wilson score interval. Wilson intervals stay inside 0–100% and behave well for small samples and for rates near 0%, which is the usual situation here.

With 136 cases the intervals are wide (a 12% rate on 100 cases is 7.0–19.8%). Report them next to every rate in the paper. When two models' intervals overlap, use the McNemar test below rather than the point estimates. With several samples per case the candidates of one case are not independent, so their intervals are too narrow; use pass@k for those.

## Second detection benchmark: PrimeVul test split

`scripts/eval_primevul_detection.py` runs detection on PrimeVul's held-out **test** split (fine-tuning uses only its train and valid files). It uses the same detection prompt, parser and metrics as Vul4C, asks about both versions of each pair, and reports 95% intervals. Pairs that share a CVE or identical code with a Vul4C case are removed, and functions longer than 300 lines are skipped as in training; all counts go to `manifest.json`. There is no repair on PrimeVul, because it has no exploits or build scripts to validate patches.

```bash
python3 scripts/eval_primevul_detection.py --config config/experiment.json \
    --input primevul_test_paired.jsonl --models oracle identity ollama-qwen-1.5b \
    --vul4c-root ~/SoK/Vul4C-Benchmark --out results/primevul_detection
```

It answers the "only 136 cases" concern for detection: several hundred more labelled pairs, and for the fine-tuned model a test on data like its training data (PrimeVul) next to the out-of-distribution test (Vul4C). `oracle` must score 100% pair accuracy and `identity` 50% accuracy with a 100% false-positive rate. PrimeVul's labels are automatic, so a small share is wrong; state this in the paper. The run is resumable, and `--max-pairs N` picks the same subset on every machine.

## Significance testing

`significance.csv` and the report compare every pair of real models on the same calibrated cases, using a paired exact McNemar test with Holm correction for multiple comparisons. Two outcomes are tested: `secure_and_functional` and `exploit_blocked`. Sanity models are excluded. With few cases, most differences will not be significant; report that honestly.

## Setup (once, on the GPU machine)

```bash
sudo apt install cppcheck
pip install flawfinder
pip install bitsandbytes          # only for 4-bit 7B models
# Docker Desktop with WSL integration, or docker.io inside WSL
bash scripts/check_eval_environment.sh                # pulls vul4c/vul4c:4.0
bash scripts/check_eval_environment.sh CVE-2017-6832  # one-case sandbox smoke test
export ANTHROPIC_API_KEY=...   # only for the API models you enable
```

If the `vul4c` command is missing inside the image, mount the SoK repo and install it through `sandbox.mounts` and `sandbox.setup_commands` (the check script prints the exact lines). The tool also needs `~/vul4c_data/vul4c.ini` with `VUL4C_PATH` pointing at the SoK folder, because it copies each case's exploit from `<VUL4C_PATH>/Vul4C-Benchmark`. For example:

```json
"mounts": ["/path/to/SoK-main:/sok"],
"setup_commands": ["mkdir -p ~/vul4c_data && printf '[VUL4C]\\nVUL4C_PATH = /sok\\n' > ~/vul4c_data/vul4c.ini && cd /sok && pip install ."]
```

## Running

1. Edit `config/experiment.json`: set `benchmark_root`, then choose `cases` (an empty list means all 144) and set `"enabled": true` on the models you want.
2. Pilot on one case, using the sanity models first:
   ```bash
   python3 pipeline/run_experiment.py --config config/experiment.json --stage all --models oracle identity
   ```
   Check `results/experiments/pilot_multi_model/report.md`: oracle should be 100% secure_and_functional and identity 0%.
3. Add real models:
   ```bash
   python3 pipeline/run_experiment.py --config config/experiment.json --stage generate --models qwen2.5-coder-1.5b
   python3 pipeline/run_experiment.py --config config/experiment.json --stage evaluate
   python3 pipeline/run_experiment.py --config config/experiment.json --stage report
   ```
   Local models are loaded one at a time, and each is unloaded before the next starts. Every stage skips work that has already been done, so you can stop a run and restart it.
4. Static analysis only (no Docker): add `--no-docker` to the evaluate stage.
5. Adding the Docker results to a run that was evaluated with `--no-docker`: run the evaluate stage again without `--no-docker`. Records with status `not_run` are evaluated again, and the new record replaces the old one in the report. A case whose container failed to start is calibrated again. Nothing has to be deleted, and no model is queried again.

Before the full run, do the five-case pilot: `python3 pipeline/run_experiment.py --config config/docker_pilot.json --stage all`. In its `report.md`, `oracle` must be about 100% secure_and_functional and `identity` about 0% on the calibrated cases.

In `sandbox.mounts`, `${REPO_ROOT}` stands for this repository, so the same config works on every machine.

## Outputs (`results/experiments/<experiment_name>/`)

- `generations.jsonl`: every prompt result. Each record has the raw output, parse status, patch, and token counts.
- `calibration.jsonl`: per-case sandbox calibration, with log tails.
- `evaluations.jsonl`: per-candidate results for apply, compile, exploit, tests, and static findings.
- `report.md`, `detection_summary.csv`, `repair_summary.csv`, `repair_by_cwe_family.csv`, `repair_side_effects.csv`, `introduced_issues_by_cwe.csv`, `significance.csv`, `summary.json`.
- `review/`: `review_sheet.csv`, `review_packet.html`, `model_key.json`, and `verdicts.json` after import.

## Known limitations

- Vul4C sanitizer flags can break some test suites, so tests run after recompiling with `--no-flags`, following the Vul4C README.
- 8 of the 144 cases are skipped because the code the fix changed is over 600 lines (`max_total_region_lines`); they are listed in `cases.json`. 136 cases remain.
- For 60 files the dataset gives no repository path (`Vul4C.json` records one file per case), so the path is looked up inside the container by file name. If a name is ambiguous, the case shows up as an apply failure in calibration.
- The CWE ground truth is the benchmark's label (for example, CWE-20 for a heap overflow). Report the `cwe_family` score alongside `cwe_exact`.
- Static analysis runs on single files without the project's build context, so it is a differential signal, not a full audit.
- New vulnerabilities are detected dynamically only if the case's own proof-of-concept triggers them. The sandbox runs one exploit per case, so a new memory error elsewhere in a patch is caught only by static analysis. Confirm such findings manually, as described above.

## Human review of patches that block the exploit (`scripts/review_patches.py`)

A patch can stop the exploit, and pass the tests, by refusing valid input or deleting code. Two people therefore judge every such patch.

1. Each reviewer follows `results/patch_review/HOW_TO_REVIEW.md` alone, without AI. The packet shows the patch, the original code and the developers' fix, and hides the model.
2. Each fills in only their own sheet, `reviewer_1.csv` or `reviewer_2.csv`: `real_fix`, `breaks_function` or `unsure`, plus a one-line reason.
3. `python3 scripts/review_patches.py import` reports agreement and Cohen's kappa, and writes the disagreements to `final.csv`. Settle those together, then import again. `verdicts.json` has the counts per model.

After new Docker results, run `export` again with the new result folder added. Verdicts already entered are kept.

## DeepSeek V4 Pro through OpenRouter (`config/deepseek.json`)

The model snapshot and the provider are fixed and thinking is off. Both DeepSeek configs use the repaired exploit recipes (`notes/calibration_failures.md`), so they cover cases that the older runs lack. Until the older models are re-tested on those cases, compare models only on the cases they share. The API key is read from `OPENROUTER_API_KEY`; never write it in a file that is committed.

```bash
read -rs OPENROUTER_API_KEY && export OPENROUTER_API_KEY     # paste the key, press Enter; it is not shown
C=config/deepseek.json
python3 pipeline/run_experiment.py --config $C --stage generate --max-cases 3 --benchmark-root "$BENCH"   # 9 paid requests
python3 pipeline/run_experiment.py --config $C --stage generate --benchmark-root "$BENCH"                 # the rest
```

Check after the first command: in `results/deepseek_v4_pro/generations.jsonl` the `served` field should name the DeepSeek provider and show 0 reasoning tokens, and no record should have `finish_reason` "error". Then run `--stage evaluate` and `--stage report` on the Docker machine. `config/deepseek_pass5.json` does the same with five repair attempts per case.

## Large models through Command Code GOAT (`config/goat.json`)

An alternative to OpenRouter for DeepSeek V4 Pro, Mistral Large 4 and Qwen3.8 Max (0902). Status on 1 January 2027: tested only against a local stand-in server, not with a real key.

Before paying, ask Command Code whether scripted research use is allowed: their terms restrict automated requests, although the plan includes API access.

```bash
read -rs COMMANDCODE_API_KEY && export COMMANDCODE_API_KEY     # paste the key, press Enter; it is not shown
C=config/goat.json
python3 scripts/probe_api_models.py --config $C                                                          # at most 7 tiny requests per model
python3 pipeline/run_experiment.py --config $C --stage generate --max-cases 3 --benchmark-root "$BENCH"   # 9 requests per model
python3 pipeline/run_experiment.py --config $C --stage generate --benchmark-root "$BENCH"                 # the rest
```

**Stop after the probe unless the line "as in config" says `off` for each model you want to run.** The configs send `reasoning_effort: "off"`, but public sources disagree on whether the service accepts it. If another setting works, put it in `extra_body` in both GOAT configs. If a model always reasons, leave it out or run it elsewhere: the Qwen2.5-Coder results are without reasoning.

Differences from the OpenRouter setup, to report in the paper:

- The DeepSeek and Mistral model names have no version date, and the service does not let us choose the host. Record the run dates and the `served` model name.
- The service does not say what it charges per request, so check the cost on its usage page.
- Requests can be refused by its content policy. These are stored as errors and asked again on the next run; count any that remain.

Use one service per model. Do not mix answers from GOAT and OpenRouter under one model name. `config/goat_pass5.json` asks for five repair attempts per case.
