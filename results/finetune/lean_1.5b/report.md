# Detection lean

lean = logit(" true") - logit(" false") right after the answer prefix. 50% AUROC and a 50% pair win rate mean the model cannot tell vulnerable from fixed code, whatever it answers.

| model | benchmark | pairs | AUROC (95% CI) | pair win rate (95% CI) | ties | median lean vulnerable | median lean fixed |
|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | primevul_valid | 167 | 47.9% (45.6%-50.2%) | 42.5% (35.3%-50.1%) | 6 | 0.92 | 0.97 |
| qwen2.5-coder-1.5b | vul4c | 136 | 48.7% (46.6%-50.8%) | 41.9% (34.0%-50.3%) | 6 | 0.66 | 0.66 |
| qwen2.5-coder-1.5b | primevul_test | 355 | 46.9% (45.5%-48.1%) | 41.1% (36.1%-46.3%) | 32 | 0.72 | 0.78 |
| qwen2.5-coder-1.5b-lora | primevul_valid | 167 | 50.8% (49.4%-52.3%) | 55.1% (47.5%-62.4%) | 80 | -0.83 | -0.83 |
| qwen2.5-coder-1.5b-lora | vul4c | 136 | 48.4% (46.2%-50.7%) | 46.3% (38.2%-54.7%) | 70 | -0.81 | -0.81 |
| qwen2.5-coder-1.5b-lora | primevul_test | 355 | 51.1% (50.3%-52.0%) | 56.2% (51.0%-61.3%) | 183 | -0.83 | -0.83 |


## With the threshold moved

The threshold is chosen on `primevul_valid` only, so its own row is optimistic; judge by the test benchmarks.

| model | benchmark | threshold | accuracy | recall | false-positive rate | pair accuracy |
|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | primevul_valid | 0.85 | 51.2% | 58.7% | 56.3% | 6.6% |
| qwen2.5-coder-1.5b | vul4c | 0.85 | 52.6% | 39.7% | 34.6% | 9.6% |
| qwen2.5-coder-1.5b | primevul_test | 0.85 | 47.2% | 40.3% | 45.9% | 2.3% |
| qwen2.5-coder-1.5b-lora | primevul_valid | -0.84 | 51.8% | 57.5% | 53.9% | 6.0% |
| qwen2.5-coder-1.5b-lora | vul4c | -0.84 | 45.6% | 69.1% | 77.9% | 2.9% |
| qwen2.5-coder-1.5b-lora | primevul_test | -0.84 | 51.3% | 58.3% | 55.8% | 3.9% |

