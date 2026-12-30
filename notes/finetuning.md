# Fine-tuning (LoRA) without test-set leakage

**Goal:** test whether fine-tuning improves vulnerability detection and repair. The fine-tuned model is compared with its own base model on the same Vul4C cases.

**Rule:** Vul4C is the test set and is never used for training. Training data comes from another dataset, and everything that overlaps with Vul4C is removed first.

```text
PrimeVul / MegaVul pairs ──► training/build_finetune_dataset.py ──► data/finetune/{train,valid}.jsonl + manifest.json
                              (Vul4C overlap removed)                     │
                                                                          ▼
                                                   training/train_lora.py ──► checkpoints/<name>/ (LoRA adapter)
                                                                          │
                                         config/experiment.json "adapter" ▼
                                         pipeline/run_experiment.py (same prompts, same cases)
```

## Running it on Kaggle (free GPU)

`notebooks/kaggle_finetune.ipynb` runs steps 1–4 below on a free Kaggle T4, with no setup beyond uploading the benchmark:

1. Kaggle **Settings → Phone verification** (unlocks GPU and internet).
2. The notebook downloads the benchmark from the official Vul4C repository (`SoK-Vul4C/SoK`, pinned to commit `88676eb`). Its `Vul4C-Benchmark/` and `Vul4C_Src/` match `dataset/vul4c_sources_only.tar.gz` (the official copy also has the exploit files). To use your own copy, add it as an input.
3. **Create → New notebook → File → Import notebook**, and import `notebooks/kaggle_finetune.ipynb` (or its GitHub link). **Settings → Accelerator: GPU T4 x2, Internet: on.**
4. Set `MODE` in the first code cell and click **Save Version → Save & Run All (Commit)**. It runs in the background for up to 12 hours.

| `MODE` | What it does | Time on a T4 (estimate) |
|---|---|---|
| `trial` | Builds the dataset, trains on 2,000 examples into `ckpt/<run>-trial`. Check that the loss goes down and note the time per step. | ~1 hour |
| `train` | Full training into `ckpt/<run>`. Stops itself after `TIME_BUDGET_HOURS` and keeps its checkpoints. | one or more runs |
| `generate` | Detection and repair answers on all Vul4C cases for the base model and the fine-tuned model, both through `hf_local`, repair prompt `v1`. Then detection on PrimeVul's held-out test split for both models (`PRIMEVUL_DETECTION`, results in `results/primevul_detection/`). | several hours |

To continue an unfinished `train` or `generate` run: **Add Input → Your Work →** the previous version of the notebook, then run again. Checkpoints, the built dataset and finished answers in the inputs are picked up automatically. Training resumes from the newest checkpoint, and generation skips answers already done.

Afterwards, download `results/<experiment>/generations.jsonl` from the last version's output, put it in `results/<experiment>/` on the WSL machine, and run the Docker `evaluate` and `report` stages there, as for the other baselines. Each run writes `run_info_<mode>.json` with the repository commit, GPU and PrimeVul file hashes; keep these for the paper.

The notebook downloads PrimeVul from the Hugging Face mirror `colin/PrimeVul`. To use another copy, add a Kaggle dataset holding `primevul_train_paired.jsonl` and `primevul_valid_paired.jsonl` as an input; files found in the inputs are used instead of the download.

## 1. Get the training data

The recommended source is **PrimeVul (paired)**: about 5,480 vulnerable/fixed function pairs in C/C++, with CWE and CVE labels. The paired files are `primevul_train_paired.jsonl` and `primevul_valid_paired.jsonl`. Download them from the PrimeVul GitHub repository (DLVulDet/PrimeVul), which links to the data, or from a Hugging Face mirror.

MegaVul, or any JSONL with `func_before` / `func_after` records, also works. The loader recognises common field names (`commit_id`/`commit_hash`, `project`/`repo_name`, `cve`/`cve_id`, `cwe`/`cwe_ids`, ...). Unrecognised records are counted in the manifest, so check it after the first run.

## 2. Build the dataset (removes Vul4C overlap)

```bash
python3 training/build_finetune_dataset.py \
    --input primevul_train_paired.jsonl primevul_valid_paired.jsonl \
    --vul4c-root /path/to/SoK/Vul4C-Benchmark \
    --out data/finetune
```

A training pair is removed when any of the following holds:

| Reason (in `manifest.json`) | Check |
|---|---|
| `removed_leak_cve` | Same CVE ID as a Vul4C case |
| `removed_leak_commit` | Commit hash appears in Vul4C metadata |
| `removed_leak_project` | Same project as a Vul4C case (libtiff, jasper, binutils, ...); on by default |
| `removed_leak_identical_code` | Vulnerable or fixed function identical to a Vul4C region (ignoring whitespace and comments) |
| `removed_too_long` | Function longer than 300 lines (the evaluation's region limit) |
| `removed_no_code_change`, `removed_duplicate_pair` | Data cleaning |

Each pair becomes three examples, and their prompts come from the **same functions the evaluation uses** (`pipeline/task_prompts.py`):

- detection on the vulnerable version, with answer `{"is_vulnerable": true, "cwe": ...}`;
- detection on the fixed version, with answer `{"is_vulnerable": false, ...}`;
- repair, with the fixed function as the answer.

The validation split is grouped by commit. Report the numbers in `manifest.json` in the paper.

## 3. Train

```bash
# Qwen2.5-Coder-1.5B on a 6 GB GPU
python3 training/train_lora.py --model Qwen/Qwen2.5-Coder-1.5B-Instruct \
    --data data/finetune --output checkpoints/qwen1.5b-lora --gradient-checkpointing

# Qwen2.5-Coder-7B: QLoRA on a 16 GB GPU (free Colab or Kaggle T4)
pip install bitsandbytes
python3 training/train_lora.py --model Qwen/Qwen2.5-Coder-7B-Instruct --qlora \
    --data data/finetune --output checkpoints/qwen7b-qlora --gradient-checkpointing
```

Run with `--dry-run` first. It reports token lengths and how many examples fit within `--max-length` (default 3072); longer examples are skipped, not truncated. For a quick first run, add `--max-train-examples 2000`.

The defaults are LoRA r=16, alpha=32, dropout 0.05 on all attention and MLP projections, learning rate 2e-4 with a cosine schedule, 2 epochs, and an effective batch size of 16. The loss is computed on the answer tokens only. `checkpoints/<name>/training_run.json` records the settings, losses, library versions, the SHA-256 of the data files, and the leakage manifest.

## 4. Evaluate the fine-tuned model

Add an entry to `config/experiment.json`, keeping the same `experiment_name` and `cases` as the base model's run:

```json
{ "name": "qwen1.5b-lora", "provider": "hf_local", "enabled": true,
  "model": "Qwen/Qwen2.5-Coder-1.5B-Instruct", "adapter": "checkpoints/qwen1.5b-lora",
  "torch_dtype": "float16" }
```

Also run the **base** model through `hf_local` (the same entry without `adapter`). Ollama uses its own quantised weights, so comparing an Ollama base model with an `hf_local` fine-tuned model would mix two variables. Then run:

```bash
python3 pipeline/run_experiment.py --config config/experiment.json --stage all \
    --models qwen2.5-coder-1.5b qwen1.5b-lora
```

The report's McNemar table tests whether the difference between base and fine-tuned is significant.

To run the fine-tuned model in Ollama instead, train with `--merge`, convert `checkpoints/<name>/merged` to GGUF with llama.cpp, and import it with a Modelfile. The `hf_local` route is simpler and avoids an extra quantisation step.

## Results of the first full run (Dec 2026)

Qwen2.5-Coder-1.5B, 2 epochs (1,080 steps), final train loss 0.280, validation loss 0.371. Answers are in `results/finetune_1.5b_base_vs_lora/` (Vul4C) and `results/primevul_detection/` (PrimeVul held-out test split).

| Benchmark | Model | Recall | False-positive rate | Accuracy |
|---|---|---|---|---|
| Vul4C (136 cases) | base | 91.9% | 94.1% | 48.9% |
| Vul4C (136 cases) | LoRA | 0.0% | 0.0% | 50.0% |
| PrimeVul (355 pairs) | base | 90.7% | 91.8% | 49.4% |
| PrimeVul (355 pairs) | LoRA | 0.0% | 0.0% | 50.0% |

- **Detection:** neither model separates vulnerable from fixed code. The base model flags almost everything; the LoRA model answers "not vulnerable" every time. The 50% accuracy is not an improvement.
- **Repair:** the LoRA model's answer leaves the code unchanged, or has no usable code, in 90 of 136 cases (base: 62).
- **Repair in Docker** (103 usable cases): `secure_and_functional` is 2 for the base model (1.9%, 95% CI 0.5-6.8) and 3 for the LoRA model (2.9%, 1.0-8.2). The difference is not significant (paired test, p = 1.0). Exploit blocked: 2 and 4 (p = 0.63).
- **Reading the passing patches** (first reading, to be confirmed by a human reviewer): most stop the exploit by rejecting valid input. The LoRA patch for imageworsener CVE-2017-7962 looks for the GIF file signature in the wrong place, so ordinary GIF images would be refused; that case has no test results. The LoRA patch for libtiff CVE-2016-10095 also blocks the exploit, but 69 of 81 tests fail, so it is not counted as a success. Only the LoRA patch for bento4 CVE-2017-14642 looks like a reasonable fix.
- **Lean check** (`scripts/detection_lean.py`, `results/detection_lean/report.md`): the score behind the yes/no answer carries no signal either. AUROC of the LoRA model is 48.3% (46.1-50.5) on Vul4C and 50.3% (49.4-51.2) on PrimeVul test, and moving the decision threshold does not help. Its lean is almost the same number for every function (mean -0.83, standard deviation 0.04 over 1,316 prompts). The raw scores are in the Kaggle version `detection-lean`.
- **Why it always says "no":** the labels are balanced, but the loss is averaged over each answer's tokens, with one example per batch. "Vulnerable" training answers are longer (363 characters on average, 162 for "not vulnerable", validation set), so their true/false token counts for less. For a model that ignores the code, answer lengths alone predict P(true) of about 0.33; the measured value is about 0.30. Equal weights would remove this bias, but would not by themselves add any ability to tell the two versions apart.

Docker evaluation (no GPU or model needed, the Qwen answers are already stored):

```bash
C=config/docker_eval_lora.json
python3 pipeline/run_experiment.py --config $C --stage generate --models oracle identity --benchmark-root "$BENCH"
python3 pipeline/run_experiment.py --config $C --stage evaluate --benchmark-root "$BENCH"
python3 pipeline/run_experiment.py --config $C --stage report --benchmark-root "$BENCH"
```

## Second run: 1.5B and 7B (Dec 2026)

Trained and evaluated on PC-2, on the same training pairs for both sizes. Results are in `results/finetune/`. The 7B model uses 4-bit QLoRA. The 1.5B run is a separate training run from the Kaggle one above. Report both; do not pick the better one.

| Repair, 103 usable cases | Exploit blocked | `secure_and_functional` | Paired test, base vs LoRA |
|---|---|---|---|
| 1.5B base | 2 | 2 | |
| 1.5B LoRA | 4 | 4 | p = 0.63 |
| 7B base (4-bit) | 2 | 2 | |
| 7B LoRA (4-bit) | 8 | 7 | p = 0.063 (fixed), p = 0.031 (exploit blocked) |

- **7B repair is a promising sign, not a proven gain.** The headline metric misses the 0.05 level. The exploit-blocked result passes it alone, but not after correcting for the two model sizes and two outcomes tested here.
- **Detection did not improve.** Both LoRA models answer "not vulnerable" to every prompt, on Vul4C and on PrimeVul. The 7B base flags 10.3% of vulnerable and 14.0% of fixed Vul4C functions. AUROC of the 7B LoRA model is 54.1% on Vul4C (50.2-58.1) and 52.1% on PrimeVul test (49.4-55.0).
- **Reading the seven counted 7B patches** (AI reading, to be confirmed by human reviewers): elfutils CVE-2017-7607 and libzip CVE-2017-12858 equal the developers' fix. elfutils CVE-2017-7611 adds the missing size check. bento4 CVE-2017-14642 (same patch as the base), audiofile CVE-2017-6838 and libming CVE-2016-9264 look plausible but differ from the developers' fix. imagemagick CVE-2017-12877 deletes the image-list clean-up, so it may break normal files.
- libtiff CVE-2016-9273 blocks the exploit but fails 69 of 81 tests, so it is not counted.

### Re-test with the repaired recipes (110 usable cases)

Same stored answers, `results/finetune_repaired/`. These replace the 103-case numbers.

| Model | Exploit blocked | `secure_and_functional` | Paired test on fixed cases, base vs LoRA |
|---|---|---|---|
| 1.5B base | 2 | 2 | |
| 1.5B LoRA, PC-2 run | 5 | 5 | p = 0.38 |
| 1.5B LoRA, Kaggle run | 6 | 5 | p = 0.38 |
| 7B base (4-bit) | 4 | 4 | |
| 7B LoRA (4-bit) | 10 | 9 | p = 0.063 (exploit blocked: p = 0.031) |

The added cases do not change the 7B comparison: base and LoRA both solve the same two of them (bento4 CVE-2017-14639 and CVE-2017-14646).

## Caveats to state in the paper

- PrimeVul labels are automatic. The authors report 86–92% correctness in a manual check, so some training labels are wrong.
- The benign reasoning text in training answers is a fixed sentence, and the vulnerable reasoning text is the CVE description. Only `is_vulnerable` and `cwe` are scored, so this does not affect the metrics.
- Excluding Vul4C projects also removes useful in-domain examples. That is deliberate. `--keep-test-projects` disables this filter (the CVE, commit and identical-code checks still apply), but report it if you use it.
