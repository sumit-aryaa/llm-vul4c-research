# LLM-Based Vulnerability Detection and Repair for C/C++

**Can small open coding LLMs find and fix real C/C++ vulnerabilities, and does fine-tuning help?**

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)
![PyTorch](https://img.shields.io/badge/PyTorch-CUDA-ee4c2c?logo=pytorch)
![Models](https://img.shields.io/badge/LLM-Qwen2.5--Coder%201.5B%20%7C%207B-purple)
![Benchmark](https://img.shields.io/badge/Benchmark-Vul4C-darkgreen)
![Status](https://img.shields.io/badge/Status-Research%20in%20Progress-orange)

This project tests open coding LLMs on real C/C++ vulnerabilities from the [Vul4C benchmark](https://github.com/SoK-Vul4C/SoK). For each case, a model is asked two things:

1. **Detection:** is this function vulnerable, and which CWE is it?
2. **Repair:** rewrite the function so that the vulnerability is gone.

Every repair is checked in a Docker sandbox: does it compile, does the proof-of-concept exploit still crash the program, do the project's tests still pass, and does static analysis find any new high-severity issue? The pipeline then compares base and LoRA fine-tuned models on exactly the same cases and prompts.

## Research questions

1. Can Qwen2.5-Coder 1.5B and 7B tell a vulnerable function from its developer-fixed version?
2. Can they produce a patch that is **secure and functional**: it compiles, blocks the exploit, keeps the tests passing and adds no new high-severity finding?
3. Does LoRA fine-tuning on leak-free training data improve on the same base model?
4. When a patch fixes one vulnerability, how often does it introduce another?

## How the evaluation works

- **Same input for every model.** Each model sees only the function(s) changed by the developer fix (perfect fault localization, as in the Vul4C SoK evaluation).
- **Balanced detection.** Each case is asked twice: on the vulnerable version and on the fixed version. `pair_accuracy` counts a case only when both answers are right, so a model that always says "vulnerable" scores 0%.
- **Calibration.** A case counts for the dynamic repair metrics only if the exploit crashes the unpatched build in the sandbox and the human fix stops the crash.
- **Differential static analysis.** cppcheck and flawfinder run on the original and the patched file; only findings that are new in the patch count.
- **Sanity models.** `oracle` returns the human fix and `identity` returns the unchanged code. They must score about 100% and 0%; otherwise the pipeline, not the model, is at fault.
- **Significance.** Models are compared on the same cases with a paired exact McNemar test (Holm-corrected).

Of the 144 Vul4C cases, 8 are skipped because the changed code is too long, leaving **136 cases**. Full details are in [`notes/evaluation_pipeline.md`](notes/evaluation_pipeline.md).

## Results so far

Status: 31 December 2026. **110 of the 136 cases are usable for repair**: the exploit crashes the unpatched build and the human fix stops it. Three more corrected cases are waiting for a Docker check. No large model has been tested yet.

### Repair (110 usable cases, one answer per case)

| Model | Exploit blocked | Secure and functional | Base vs LoRA |
|---|---|---|---|
| Qwen2.5-Coder-1.5B | 2 (1.8%) | 2 (1.8%) | |
| Qwen2.5-Coder-1.5B + LoRA | 5 (4.5%) | 5 (4.5%) | p = 0.38 |
| Qwen2.5-Coder-7B (4-bit) | 4 (3.6%) | 4 (3.6%) | |
| Qwen2.5-Coder-7B (4-bit) + LoRA | 10 (9.1%) | 9 (8.2%) | p = 0.063 |
| *oracle (human fix)* | 110 (100%) | 109 (99.1%) | |
| *identity (no change)* | 0 | 0 | |

Small models rarely repair real vulnerabilities. Fine-tuning the 7B model looks promising, but the difference is not significant at the 0.05 level (paired exact McNemar test on secure and functional repairs). A second 1.5B training run on Kaggle also gave 5 secure and functional repairs. "Secure and functional" is an automatic check: many cases have no usable tests, and the human review of the patches is not finished.

### Detection (136 cases, 272 prompts)

| Model | Accuracy | Recall | False-positive rate | Pair accuracy |
|---|---|---|---|---|
| Qwen2.5-Coder-1.5B | 49.3% | 91.9% | 93.4% | 3.7% |
| Qwen2.5-Coder-1.5B + LoRA | 50.0% | 0.0% | 0.0% | 0.0% |
| Qwen2.5-Coder-7B (4-bit) | 48.2% | 10.3% | 14.0% | 2.2% |
| Qwen2.5-Coder-7B (4-bit) + LoRA | 50.0% | 0.0% | 0.0% | 0.0% |

No model can tell vulnerable code from fixed code. The 1.5B base model calls almost everything vulnerable; both fine-tuned models call everything safe.

### Reports

- Current results: [1.5B](results/finetune_repaired/finetune_1.5b/report.md), [7B](results/finetune_repaired/finetune_7b/report.md), [1.5B trained on Kaggle](results/finetune_repaired/kaggle_1.5b/report.md)
- Why some cases are not usable: [`notes/calibration_failures.md`](notes/calibration_failures.md)
- Fine-tuning details and the second detection benchmark (PrimeVul): [`notes/finetuning.md`](notes/finetuning.md)
- Older runs, kept for the record: the other folders in `results/` use 6, 93 or 103 usable cases. Do not mix their numbers with the tables above.

## Fine-tuning without test-set leakage

Vul4C is used only as the test set. Training pairs come from PrimeVul (or MegaVul), and every pair that shares a CVE, commit, project or identical code with Vul4C is removed first. The model is then trained with LoRA (or QLoRA for 7B) and evaluated with the same prompts and cases as its base model.

```text
PrimeVul pairs -> training/build_finetune_dataset.py -> data/finetune/ (Vul4C overlap removed)
               -> training/train_lora.py             -> checkpoints/<name>/ (LoRA adapter)
               -> pipeline/run_experiment.py         -> base vs fine-tuned report + McNemar test
```

[`notebooks/kaggle_finetune.ipynb`](notebooks/kaggle_finetune.ipynb) runs dataset building, training and generation on a free Kaggle T4 GPU. See [`notes/finetuning.md`](notes/finetuning.md).

## Repository structure

```text
llm-vul4c-research/
├── config/      # Experiment configs (models, cases, sandbox settings)
├── notebooks/   # Kaggle notebook for fine-tuning and generation
├── notes/       # Detailed guides: dataset, inference, evaluation, fine-tuning
├── pipeline/    # Prompts, model clients, patching, Docker sandbox, static analysis, metrics
├── training/    # Leak-free dataset builder and LoRA/QLoRA training script
├── scripts/     # Environment check, benchmark audit, manual review of findings
├── results/     # Saved runs: generations, evaluations, CSV summaries, reports
├── tests/       # Unit tests
├── cases/  data/  prompts/  research/  architecture/
└── README.md
```

## Getting started

Tested on Ubuntu 24.04 under WSL2 with an NVIDIA GPU.

```bash
git clone https://github.com/sumit-aryaa/llm-vul4c-research.git
cd llm-vul4c-research

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install torch transformers peft flawfinder
sudo apt install cppcheck

# Docker is needed for the compile / exploit / test checks
bash scripts/check_eval_environment.sh                 # pulls vul4c/vul4c:4.0
bash scripts/check_eval_environment.sh CVE-2017-6832   # one-case smoke test

python3 -m unittest discover tests -v
```

You also need a copy of the [Vul4C benchmark](https://github.com/SoK-Vul4C/SoK). In the commands below, replace `/path/to/Vul4C-Benchmark` with its location.

### Rebuild the reported tables

This uses the saved model answers and evaluations. It needs no GPU, API key or Docker. The numbers should come out identical; only the date in `report.md` and the path in `config_used.json` change.

```bash
python3 pipeline/run_experiment.py --config results/finetune_repaired/finetune_7b/config_used.json --benchmark-root /path/to/Vul4C-Benchmark --stage report
```

### Check the sandbox

Five cases with the sanity models only. Expected: `oracle` blocks every exploit and `identity` blocks none.

```bash
python3 pipeline/run_experiment.py --config config/calibration_check.json --benchmark-root /path/to/Vul4C-Benchmark --stage all
```

### Run your own model

1. Copy `config/deepseek.json` to a new file, change `experiment_name`, and replace the DeepSeek entry under `models`. `config/experiment.json` has example entries for local, Ollama and API models.
2. Run the three stages:

```bash
python3 pipeline/run_experiment.py --config config/my_model.json --benchmark-root /path/to/Vul4C-Benchmark --stage generate
python3 pipeline/run_experiment.py --config config/my_model.json --benchmark-root /path/to/Vul4C-Benchmark --stage evaluate
python3 pipeline/run_experiment.py --config config/my_model.json --benchmark-root /path/to/Vul4C-Benchmark --stage report
```

Every stage is resumable. Add `--max-cases 3` for a short trial, or `--no-docker` to the evaluate stage for static analysis only. API keys are read from environment variables; never put them in a config file.

`config/deepseek.json` uses the repaired exploit recipes behind the 110-case results. The older configs, including `config/experiment.json`, use the original recipes and give fewer usable cases.

## Project status

- [x] Benchmark case discovery, metadata extraction and coverage audit
- [x] Multi-model pipeline: detection, repair, Docker sandbox, static analysis, metrics
- [x] Baseline detection and static repair results for Qwen2.5-Coder 1.5B and 7B
- [x] Docker pilot with calibrated cases and sanity models
- [x] Leak-free fine-tuning dataset builder and LoRA/QLoRA training script
- [x] Full Docker evaluation of Qwen2.5-Coder 1.5B and 7B (136 cases, 110 usable)
- [x] Fine-tuned model results and base vs fine-tuned comparison
- [ ] Docker check of three more corrected cases
- [ ] Large models, starting with DeepSeek V4 Pro
- [ ] Human review of the patches that block the exploit (two reviewers)
- [ ] Manual review of new static-analysis findings

## Documentation

| Guide | What it covers |
|---|---|
| [`notes/dataset_preparation.md`](notes/dataset_preparation.md) | Building the case dataset from Vul4C |
| [`notes/baseline_inference.md`](notes/baseline_inference.md) | Loading models and running baseline inference |
| [`notes/evaluation_pipeline.md`](notes/evaluation_pipeline.md) | Sandbox, metrics, method choices and known limitations |
| [`notes/finetuning.md`](notes/finetuning.md) | Leak-free fine-tuning and evaluation of the adapter |
| [`notes/calibration_failures.md`](notes/calibration_failures.md) | Why cases fail calibration, and the crash rule |

## Author

**Sumit Arya**, B.E. Computer Science and Engineering, BMS College of Engineering, Bengaluru

[GitHub](https://github.com/sumit-aryaa) · [LinkedIn](https://www.linkedin.com/in/sumit-arya-6a7b0731b)

## Acknowledgements

- [Vul4C / SoK benchmark](https://github.com/SoK-Vul4C/SoK) for the vulnerabilities, exploits and sandbox image
- [PrimeVul](https://github.com/DLVulDet/PrimeVul) for fine-tuning data
- [Qwen2.5-Coder](https://github.com/QwenLM/Qwen2.5-Coder) models

## Disclaimer

This is ongoing research. The results above are preliminary and come from small samples where noted. A patch that compiles and blocks one exploit is plausible, not proven correct or secure.
