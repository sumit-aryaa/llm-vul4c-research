# Detection lean

lean = logit(" true") - logit(" false") right after the answer prefix. 50% AUROC and a 50% pair win rate mean the model cannot tell vulnerable from fixed code, whatever it answers.

| model | benchmark | pairs | AUROC (95% CI) | pair win rate (95% CI) | ties | median lean vulnerable | median lean fixed |
|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b-hf | primevul_valid | 167 | 47.9% (45.6%-50.2%) | 41.6% (34.4%-49.2%) | 7 | 0.92 | 0.98 |
| qwen2.5-coder-1.5b-hf | vul4c | 136 | 48.8% (46.6%-50.8%) | 41.2% (33.3%-49.6%) | 4 | 0.66 | 0.66 |
| qwen2.5-coder-1.5b-hf | primevul_test | 355 | 47.0% (45.6%-48.2%) | 42.1% (37.1%-47.3%) | 31 | 0.72 | 0.77 |
| qwen2.5-coder-1.5b-lora | primevul_valid | 167 | 50.4% (48.9%-52.1%) | 50.6% (43.1%-58.1%) | 85 | -0.83 | -0.83 |
| qwen2.5-coder-1.5b-lora | vul4c | 136 | 48.3% (46.1%-50.5%) | 48.2% (39.9%-56.5%) | 71 | -0.81 | -0.81 |
| qwen2.5-coder-1.5b-lora | primevul_test | 355 | 50.3% (49.4%-51.2%) | 51.5% (46.4%-56.7%) | 174 | -0.83 | -0.83 |


## With the threshold moved

The threshold is chosen on `primevul_valid` only, so its own row is optimistic; judge by the test benchmarks.

| model | benchmark | threshold | accuracy | recall | false-positive rate | pair accuracy |
|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b-hf | primevul_valid | 0.84 | 50.9% | 59.3% | 57.5% | 6.0% |
| qwen2.5-coder-1.5b-hf | vul4c | 0.84 | 52.2% | 39.7% | 35.3% | 8.8% |
| qwen2.5-coder-1.5b-hf | primevul_test | 0.84 | 46.8% | 40.6% | 47.0% | 1.4% |
| qwen2.5-coder-1.5b-lora | primevul_valid | -0.82 | 52.7% | 40.1% | 34.7% | 6.6% |
| qwen2.5-coder-1.5b-lora | vul4c | -0.82 | 48.2% | 56.6% | 60.3% | 2.2% |
| qwen2.5-coder-1.5b-lora | primevul_test | -0.82 | 49.9% | 42.8% | 43.1% | 3.9% |
