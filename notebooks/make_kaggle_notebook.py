"""Writes notebooks/kaggle_finetune.ipynb. Edit this file, not the notebook, then run it from the repository root."""
import nbformat as nbf

md, code = nbf.v4.new_markdown_cell, nbf.v4.new_code_cell
cells = []

cells.append(md("""# LoRA fine-tuning on Kaggle (Vul4C research)

This notebook runs the whole fine-tuning step on a free Kaggle GPU:

1. downloads PrimeVul (paired) and builds the leak-free training set (`training/build_finetune_dataset.py`),
2. trains a LoRA adapter (`training/train_lora.py`),
3. generates detection and repair answers on the 136 Vul4C cases for the **base model and the fine-tuned model**, both through `hf_local`, so fine-tuning is the only difference between them.

The Docker evaluation of those answers runs afterwards on the WSL machine, like the other baselines.

## Before the first run
1. Kaggle **Settings → Phone verification** (needed for GPU and internet).
2. The benchmark is downloaded from the official Vul4C repository (`SoK-Vul4C/SoK`, pinned commit). To use your own copy instead, add it as an input (a folder or `vul4c_sources_only.tar.gz`); an input is used first.
3. **Settings → Accelerator: GPU T4 x2, Internet: on.**

## How to run
* Set `MODE` and the other settings in the next cell.
* For a long run, click **Save Version → Save & Run All (Commit)**. It runs in the background (no browser needed); everything in `/kaggle/working` becomes the version's output.
* A Kaggle session ends after 12 hours, so training stops itself after `TIME_BUDGET_HOURS` and keeps its checkpoints. To continue: **Add Input → Your Work → this notebook's previous version**, and run again. Checkpoints and finished results found in the inputs are picked up automatically (training resumes; generation skips answers that are already done).

Order: `MODE = "trial"` (about 1 hour) → `MODE = "train"` (one or more runs, until it reports *Training finished*) → `MODE = "generate"` (one or more runs).
"""))

cells.append(code('''# ---- Settings ---------------------------------------------------------------
MODE = "trial"            # "trial" (2,000 examples), "train" (full), "generate" or "lean"
BASE_MODEL = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
RUN_NAME = "qwen1.5b-lora"                  # folder name of the adapter under ckpt/
BASE_NAME = "qwen2.5-coder-1.5b-hf"         # model names used in generations.jsonl
LORA_NAME = "qwen2.5-coder-1.5b-lora"
EXPERIMENT_NAME = "finetune_1.5b_base_vs_lora"
TIME_BUDGET_HOURS = 11.0                    # stop before Kaggle's 12-hour limit
SAVE_STEPS = 100                            # checkpoint every N optimizer steps
TRIAL_EXAMPLES = 2000
QLORA = False                               # True for the 7B model (4-bit)
PRIMEVUL_DETECTION = True                   # generate: also run detection on PrimeVul's test split
PRIMEVUL_MAX_PAIRS = None                   # e.g. 300 to cap it; the same pairs are picked every time
REPO_URL = "https://github.com/sumit-aryaa/llm-vul4c-research.git"
REPO_REF = "main"
PRIMEVUL_URL = "https://huggingface.co/datasets/colin/PrimeVul/resolve/main/"
# Used when no benchmark is attached as an input: the official Vul4C repository, pinned.
VUL4C_REPO = "https://github.com/SoK-Vul4C/SoK.git"
VUL4C_COMMIT = "88676eb20acfd6dee7678a4614944d3b5f323638"
'''))

cells.append(code('''# ---- Setup: paths, repository, packages ------------------------------------------
import glob, hashlib, json, os, shutil, subprocess, sys, tarfile, time, zipfile
from pathlib import Path

INPUT = Path(os.environ.get("KAGGLE_INPUT_DIR", "/kaggle/input"))
WORK = Path(os.environ.get("KAGGLE_WORKING_DIR", "/kaggle/working"))
SCRATCH = Path(os.environ.get("SCRATCH_DIR", "/tmp/vul4c"))       # not saved as output
REPO = Path(os.environ.get("REPO_DIR", str(SCRATCH / "llm-vul4c-research")))
WORK.mkdir(parents=True, exist_ok=True); SCRATCH.mkdir(parents=True, exist_ok=True)

def run(cmd, timeout_h=None, check=True, env=None):
    """Run a command and stream its output; returns the exit code."""
    if timeout_h:
        cmd = f"timeout --signal=INT --kill-after=600 {int(timeout_h * 3600)}s {cmd}"
    print("$", cmd, flush=True)
    p = subprocess.Popen(cmd, shell=True, cwd=REPO if REPO.exists() else None, env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in p.stdout:
        print(line, end="", flush=True)
    rc = p.wait()
    if check and rc != 0:
        raise RuntimeError(f"command failed with exit code {rc}")
    return rc

if not REPO.exists():
    run(f"git clone --quiet {REPO_URL} {REPO}")
    run(f"git -C {REPO} checkout --quiet {REPO_REF}")
commit = subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()
print("repository commit:", commit)

run(f"{sys.executable} -m pip install -q peft", check=False)
# Kaggle preinstalls an old torchao; recent peft refuses to load next to it, and it is not needed here.
run(f"{sys.executable} -m pip uninstall -y -q torchao", check=False)
import torch
gpus = torch.cuda.device_count()
print("GPUs:", [torch.cuda.get_device_name(i) for i in range(gpus)] or "none (CPU only)")
if gpus == 0 and not os.environ.get("ALLOW_CPU"):
    raise SystemExit("No GPU. Notebook settings: Accelerator -> GPU T4 x2.")

# One GPU: splitting a small model over two T4s only slows it down.
GPU_ENV = dict(os.environ, CUDA_VISIBLE_DEVICES="0") if gpus else dict(os.environ)

run_info = {"mode": MODE, "repo_commit": commit, "base_model": BASE_MODEL, "run_name": RUN_NAME,
            "gpus": [torch.cuda.get_device_name(i) for i in range(gpus)]}
'''))

cells.append(code('''# ---- Find the Vul4C benchmark among the inputs --------------------------------------
def find_benchmark():
    for d in sorted(INPUT.rglob("Vul4C-Benchmark")):
        if d.is_dir() and any(d.glob("*/*")):
            return d
    for arc in sorted(list(INPUT.rglob("*.tar.gz")) + list(INPUT.rglob("*.tgz")) + list(INPUT.rglob("*.zip"))):
        out = SCRATCH / "bench"
        print("extracting", arc)
        if arc.suffix == ".zip":
            zipfile.ZipFile(arc).extractall(out)
        else:
            with tarfile.open(arc) as t:
                t.extractall(out, filter="data") if hasattr(tarfile, "data_filter") else t.extractall(out)
        hits = [d for d in out.rglob("Vul4C-Benchmark") if d.is_dir()]
        if hits:
            return hits[0]
    # Nothing attached: download Vul4C-Benchmark and Vul4C_Src from the official repository.
    out = SCRATCH / "SoK"
    if not (out / "Vul4C-Benchmark").exists():
        run(f"git clone --quiet --filter=blob:none --sparse --no-checkout {VUL4C_REPO} {out}")
        run(f"git -C {out} sparse-checkout set Vul4C-Benchmark Vul4C_Src")
        run(f"git -C {out} checkout --quiet {VUL4C_COMMIT}")
    run_info["vul4c_source"] = f"{VUL4C_REPO}@{VUL4C_COMMIT}"
    return out / "Vul4C-Benchmark"

BENCH = find_benchmark()
VUL4C_JSON = BENCH.parent / "Vul4C_Src" / "Vul4C.json"
if not VUL4C_JSON.exists():
    hits = list(INPUT.rglob("Vul4C.json")) + list(SCRATCH.rglob("Vul4C.json"))
    VUL4C_JSON = hits[0] if hits else None
print("benchmark:", BENCH, "| cases:", len([d for d in BENCH.glob("*/*") if d.is_dir()]))
print("Vul4C.json:", VUL4C_JSON)
'''))

cells.append(code('''# ---- Restore earlier outputs (checkpoints, results) from previous versions ----------------
def restore(sub):
    """Copy WORK/<sub> from the newest earlier output found in the inputs, if any."""
    target = WORK / sub
    if target.exists():
        return
    found = [p for p in INPUT.rglob(sub) if p.is_dir()]
    if found:
        src = max(found, key=lambda p: p.stat().st_mtime)
        print("restoring", src, "->", target)
        shutil.copytree(src, target)

restore(f"ckpt/{RUN_NAME}")
restore(f"results/{EXPERIMENT_NAME}")
restore("results/primevul_detection")
restore("results/detection_lean")
restore("data/finetune")
ADAPTER = WORK / "ckpt" / RUN_NAME
finished = (ADAPTER / "training_run.json").exists() and (ADAPTER / "adapter_model.safetensors").exists()
print("adapter finished:", finished, "| checkpoints:", sorted(p.name for p in ADAPTER.glob("checkpoint-*")))
'''))

cells.append(code('''# ---- Training data: PrimeVul (paired) -> leak-free train/valid sets ---------------------
DATA = WORK / "data" / "finetune"
if MODE in ("trial", "train") and not (DATA / "train.jsonl").exists():
    pv = SCRATCH / "primevul"; pv.mkdir(exist_ok=True)
    files = ["primevul_train_paired.jsonl", "primevul_valid_paired.jsonl"]
    for f in files:
        local = list(INPUT.rglob(f))            # a PrimeVul Kaggle dataset works too
        if local:
            shutil.copy(local[0], pv / f)
        elif not (pv / f).exists():
            run(f"wget -q -O {pv / f} {PRIMEVUL_URL}{f}")
    run_info["primevul_sha256"] = {f: hashlib.sha256((pv / f).read_bytes()).hexdigest() for f in files}
    args = f"--vul4c-dataset-json {VUL4C_JSON}" if VUL4C_JSON else ""
    run(f"{sys.executable} training/build_finetune_dataset.py --input {pv / files[0]} {pv / files[1]} "
        f"--vul4c-root {BENCH} {args} --out {DATA}")
if (DATA / "manifest.json").exists():
    m = json.loads((DATA / "manifest.json").read_text())
    print(json.dumps({"filtering": m.get("filtering"), "output": m.get("output")}, indent=1))
'''))

cells.append(code('''# ---- Train the LoRA adapter --------------------------------------------------------
if MODE in ("trial", "train"):
    if MODE == "trial":
        ADAPTER = WORK / "ckpt" / f"{RUN_NAME}-trial"
    out = ADAPTER
    extra = f"--max-train-examples {TRIAL_EXAMPLES}" if MODE == "trial" else ""
    extra += " --qlora" if QLORA else ""
    base = (f"{sys.executable} training/train_lora.py --model {BASE_MODEL} --data {DATA} --output {out} "
            f"--gradient-checkpointing --save-steps {SAVE_STEPS} {extra}")
    run(base + " --dry-run", env=GPU_ENV)
    rc = run(base + " --resume", timeout_h=TIME_BUDGET_HOURS, check=False, env=GPU_ENV)
    done = (out / "training_run.json").exists() and (out / "adapter_model.safetensors").exists() and rc == 0
    run_info.update(train_exit_code=rc, training_finished=done)
    if done:
        print("\\nTraining finished:", out)
        print(json.dumps({k: v for k, v in json.loads((out / "training_run.json").read_text()).items()
                          if k in ("train_loss", "eval", "train_stats")}, indent=1)[:2000])
    else:
        print("\\nTraining stopped before the end (time budget or error); checkpoints are kept in", out)
        print("To continue: Add Input -> Your Work -> this version's output, then run again with MODE = 'train'.")
'''))

cells.append(code('''# ---- Generate answers on Vul4C: base model and fine-tuned model -------------------------
GEN_START = time.time()
if MODE == "generate":
    if not finished:
        raise SystemExit("No finished adapter in ckpt/%s. Run MODE='train' until it reports "
                         "'Training finished', and add that version's output as an input." % RUN_NAME)
    cfg = json.loads((REPO / "config" / "experiment.json").read_text())
    common = {"provider": "hf_local", "model": BASE_MODEL, "torch_dtype": "float16", "enabled": True,
              **({"load_in_4bit": True} if QLORA else {})}
    cfg.update({
        "experiment_name": EXPERIMENT_NAME, "output_dir": str(WORK / "results"),
        "benchmark_root": str(BENCH), "vul4c_dataset_json": str(VUL4C_JSON) if VUL4C_JSON else None,
        "cases": [], "max_cases": None,
        "models": [dict(common, name=BASE_NAME), dict(common, name=LORA_NAME, adapter=str(ADAPTER))],
    })
    cfg["repair"]["prompt_version"] = "v1"          # the frozen prompt of the baselines
    cfg["sandbox"]["enabled"] = False               # Docker evaluation runs later on the WSL machine
    cfg_path = WORK / "results" / f"{EXPERIMENT_NAME}.config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg, indent=2))
    rc = run(f"{sys.executable} pipeline/run_experiment.py --config {cfg_path} --stage generate "
             f"--models {BASE_NAME} {LORA_NAME}", timeout_h=TIME_BUDGET_HOURS, check=False, env=GPU_ENV)
    gens = WORK / "results" / EXPERIMENT_NAME / "generations.jsonl"
    n = sum(1 for _ in open(gens)) if gens.exists() else 0
    cases_file = gens.parent / "cases.json"
    n_cases = len(json.loads(cases_file.read_text())["prepared"]) if cases_file.exists() else 136
    expected = 2 * 3 * n_cases          # 2 models x (detection on 2 versions + repair) per case
    run_info.update(generate_exit_code=rc, generations=n)
    print(f"\\n{n} of {expected} answers generated ({n_cases} cases) ->", gens)
    if n < expected:
        print("Not finished: add this version's output as an input and run MODE='generate' again.")
'''))

cells.append(code('''# ---- Second detection benchmark: PrimeVul's held-out test split ------------------------
# Same detection prompt as Vul4C, both versions of each pair, base and fine-tuned model.
# The test split was never used for training (that used the train and valid files).
if MODE == "generate" and PRIMEVUL_DETECTION:
    remaining = TIME_BUDGET_HOURS - (time.time() - GEN_START) / 3600
    if n < expected:
        print("PrimeVul detection skipped: finish the Vul4C answers first.")
    elif remaining < 0.5:
        print("PrimeVul detection skipped: too little time left; run MODE='generate' again.")
    else:
        pv = SCRATCH / "primevul"; pv.mkdir(exist_ok=True)
        test_file = "primevul_test_paired.jsonl"
        local = list(INPUT.rglob(test_file))
        if local:
            shutil.copy(local[0], pv / test_file)
        elif not (pv / test_file).exists():
            run(f"wget -q -O {pv / test_file} {PRIMEVUL_URL}{test_file}")
        run_info["primevul_test_sha256"] = hashlib.sha256((pv / test_file).read_bytes()).hexdigest()
        extra = f" --vul4c-dataset-json {VUL4C_JSON}" if VUL4C_JSON else ""
        extra += f" --max-pairs {PRIMEVUL_MAX_PAIRS}" if PRIMEVUL_MAX_PAIRS else ""
        pv_out = WORK / "results" / "primevul_detection"
        rc2 = run(f"{sys.executable} scripts/eval_primevul_detection.py --config {cfg_path} "
                  f"--input {pv / test_file} --models {BASE_NAME} {LORA_NAME} --vul4c-root {BENCH}{extra} "
                  f"--out {pv_out}", timeout_h=remaining, check=False, env=GPU_ENV)
        run_info["primevul_exit_code"] = rc2
        if (pv_out / "report.md").exists():
            print((pv_out / "report.md").read_text()[:3000])
        if rc2 != 0:
            print("PrimeVul detection not finished: add this version's output as an input and run "
                  "MODE='generate' again; finished answers are kept.")
'''))

cells.append(code('''# ---- Detection check: how strongly each model leans towards "vulnerable" -----------------
# Reads the scores of " true" and " false" instead of the answer (about 1 GPU hour, no training).
if MODE == "lean":
    if not finished:
        raise SystemExit("No finished adapter found: add the version that has it as an input.")
    pv = SCRATCH / "primevul"; pv.mkdir(exist_ok=True)
    test_file = pv / "primevul_test_paired.jsonl"
    if not test_file.exists():
        run(f"wget -q -O {test_file} {PRIMEVUL_URL}{test_file.name}")
    lean_cfg = json.loads((REPO / "config" / "experiment.json").read_text())
    common = {"provider": "hf_local", "model": BASE_MODEL, "torch_dtype": "float16", "enabled": True,
              **({"load_in_4bit": True} if QLORA else {})}
    lean_cfg["models"] = [dict(common, name=BASE_NAME), dict(common, name=LORA_NAME, adapter=str(ADAPTER))]
    lean_path = SCRATCH / "lean.config.json"; lean_path.write_text(json.dumps(lean_cfg, indent=2))
    extra = f" --vul4c-dataset-json {VUL4C_JSON}" if VUL4C_JSON else ""
    run_info["lean_exit_code"] = run(
        f"{sys.executable} scripts/detection_lean.py --config {lean_path} --models {BASE_NAME} {LORA_NAME} "
        f"--benchmark-root {BENCH}{extra} --valid {WORK / 'data' / 'finetune' / 'valid.jsonl'} "
        f"--primevul {test_file} --out {WORK / 'results' / 'detection_lean'}",
        timeout_h=TIME_BUDGET_HOURS, check=False, env=GPU_ENV)
'''))

cells.append(code('''# ---- Record what this run did -------------------------------------------------------
(WORK / f"run_info_{MODE}.json").write_text(json.dumps(run_info, indent=2, default=str))
print(json.dumps(run_info, indent=1, default=str))
print("\\nOutputs:", sorted(str(p.relative_to(WORK)) for p in WORK.iterdir()))
'''))

nb = nbf.v4.new_notebook(cells=cells)
nb.metadata.update({"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
                    "language_info": {"name": "python"},
                    "kaggle": {"accelerator": "nvidiaTeslaT4", "isInternetEnabled": True, "isGpuEnabled": True}})
nbf.write(nb, "notebooks/kaggle_finetune.ipynb")
print("wrote notebooks/kaggle_finetune.ipynb")
