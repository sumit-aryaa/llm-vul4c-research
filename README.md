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

Every repair is checked in a Docker sandbox: does it compile, does the proof-of-concept exploit still crash the program, do the project's tests still pass, and does static analysis find any new high-severity issue? The pipeline then compares the base models, and later a LoRA fine-tuned model, on exactly the same cases and prompts.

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

### Detection: Qwen2.5-Coder 1.5B vs 7B (136 cases, 272 prompts, via Ollama)

| Model | Accuracy | Recall | False-positive rate | Pair accuracy | CWE family match |
|---|---|---|---|---|---|
| Qwen2.5-Coder-1.5B | 50.0% | 99.3% | 99.3% | 0.0% | 47.3% |
| Qwen2.5-Coder-7B | 48.5% | 19.1% | 22.1% | 4.4% | 45.8% |

Neither model can tell vulnerable code from fixed code. The 1.5B model calls almost everything vulnerable; the 7B model calls most things safe. Both are at chance level.

### Repair, static checks only (136 cases, repair prompt `v1`)

| Model | Answer contained code | New high-severity static finding |
|---|---|---|
| Qwen2.5-Coder-1.5B | 94.8% | 2.9% |
| Qwen2.5-Coder-7B | 90.4% | 2.2% |

In half of the cases the 1.5B model returned the vulnerable code unchanged. The compile, exploit and test results for the full set are still to come from the Docker run.

### Docker pilot (6 calibrated cases, repair prompt `v2`)

| Model | Compiled | Exploit blocked | Secure and functional |
|---|---|---|---|
| oracle (human fix) | 6/6 | 6/6 | 6/6 |
| identity (no change) | 6/6 | 0/6 | 0/6 |
| Qwen2.5-Coder-1.5B | 5/6 | 0/6 | 0/6 |
| Qwen2.5-Coder-7B | 6/6 | 1/6 | 1/6 |

The sanity models behave as expected, so the sandbox works end to end. The 1.5B vs 7B difference is not significant on 6 cases (McNemar p = 1.0).

Full reports: [`results/comparison_1.5b_vs_7b/report.md`](results/comparison_1.5b_vs_7b/report.md) and [`results/docker_pilot/report.md`](results/docker_pilot/report.md). Notes on re-scoring after pipeline fixes are in [`results/qwen_1.5b_benchmark/RESCORE_NOTES.md`](results/qwen_1.5b_benchmark/RESCORE_NOTES.md).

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

You also need a copy of the [Vul4C benchmark](https://github.com/SoK-Vul4C/SoK). Set `benchmark_root` in `config/experiment.json` to point at it.

### Run an experiment

```bash
# 1. Check the pipeline with the sanity models first (oracle ~100%, identity ~0%)
python3 pipeline/run_experiment.py --config config/experiment.json --stage all --models oracle identity

# 2. Add a real model
python3 pipeline/run_experiment.py --config config/experiment.json --stage generate --models qwen2.5-coder-1.5b
python3 pipeline/run_experiment.py --config config/experiment.json --stage evaluate
python3 pipeline/run_experiment.py --config config/experiment.json --stage report
```

Every stage is resumable. Add `--no-docker` to the evaluate stage for static analysis only.

## Project status

- [x] Benchmark case discovery, metadata extraction and coverage audit
- [x] Multi-model pipeline: detection, repair, Docker sandbox, static analysis, metrics
- [x] Baseline detection and static repair results for Qwen2.5-Coder 1.5B and 7B
- [x] Docker pilot with calibrated cases and sanity models
- [x] Leak-free fine-tuning dataset builder and LoRA/QLoRA training script
- [ ] Full Docker evaluation on all 136 cases
- [ ] Fine-tuned model results and base vs fine-tuned comparison
- [ ] Manual review of new static-analysis findings

## Documentation

| Guide | What it covers |
|---|---|
| [`notes/dataset_preparation.md`](notes/dataset_preparation.md) | Building the case dataset from Vul4C |
| [`notes/baseline_inference.md`](notes/baseline_inference.md) | Loading models and running baseline inference |
| [`notes/evaluation_pipeline.md`](notes/evaluation_pipeline.md) | Sandbox, metrics, method choices and known limitations |
| [`notes/finetuning.md`](notes/finetuning.md) | Leak-free fine-tuning and evaluation of the adapter |

## Author

**Sumit Arya**, B.E. Computer Science and Engineering, BMS College of Engineering, Bengaluru

[GitHub](https://github.com/sumit-aryaa) · [LinkedIn](https://www.linkedin.com/in/sumit-arya-6a7b0731b)

## Acknowledgements

- [Vul4C / SoK benchmark](https://github.com/SoK-Vul4C/SoK) for the vulnerabilities, exploits and sandbox image
- [PrimeVul](https://github.com/DLVulDet/PrimeVul) for fine-tuning data
- [Qwen2.5-Coder](https://github.com/QwenLM/Qwen2.5-Coder) models

## Disclaimer

This is ongoing research. The results above are preliminary and come from small samples where noted. A patch that compiles and blocks one exploit is plausible, not proven correct or secure.
