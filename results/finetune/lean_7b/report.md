# Detection lean

lean = logit(" true") - logit(" false") right after the answer prefix. 50% AUROC and a 50% pair win rate mean the model cannot tell vulnerable from fixed code, whatever it answers.

| model | benchmark | pairs | AUROC (95% CI) | pair win rate (95% CI) | ties | median lean vulnerable | median lean fixed |
|---|---|---|---|---|---|---|---|
| qwen2.5-coder-7b-4bit | primevul_valid | 167 | 49.9% (47.9%-52.0%) | 48.2% (40.8%-55.7%) | 29 | -1.25 | -1.12 |
| qwen2.5-coder-7b-4bit | vul4c | 136 | 45.1% (42.6%-47.2%) | 35.3% (27.8%-43.6%) | 20 | -1.62 | -1.38 |
| qwen2.5-coder-7b-4bit | primevul_test | 355 | 49.1% (47.9%-50.2%) | 50.4% (45.2%-55.6%) | 72 | -1.38 | -1.50 |
| qwen2.5-coder-7b-4bit-lora | primevul_valid | 167 | 51.8% (48.2%-55.6%) | 53.0% (45.4%-60.4%) | 103 | -0.88 | -0.88 |
| qwen2.5-coder-7b-4bit-lora | vul4c | 136 | 54.1% (50.2%-58.1%) | 54.0% (45.7%-62.2%) | 83 | -0.88 | -0.88 |
| qwen2.5-coder-7b-4bit-lora | primevul_test | 355 | 52.1% (49.4%-55.0%) | 52.4% (47.2%-57.5%) | 216 | -0.88 | -0.88 |


## With the threshold moved

The threshold is chosen on `primevul_valid` only, so its own row is optimistic; judge by the test benchmarks.

| model | benchmark | threshold | accuracy | recall | false-positive rate | pair accuracy |
|---|---|---|---|---|---|---|
| qwen2.5-coder-7b-4bit | primevul_valid | -0.31 | 51.5% | 21.0% | 18.0% | 7.2% |
| qwen2.5-coder-7b-4bit | vul4c | -0.31 | 46.3% | 13.2% | 20.6% | 0.0% |
| qwen2.5-coder-7b-4bit | primevul_test | -0.31 | 50.3% | 17.5% | 16.9% | 3.4% |
| qwen2.5-coder-7b-4bit-lora | primevul_valid | -0.94 | 52.4% | 98.8% | 94.0% | 6.0% |
| qwen2.5-coder-7b-4bit-lora | vul4c | -0.94 | 50.7% | 90.4% | 89.0% | 7.4% |
| qwen2.5-coder-7b-4bit-lora | primevul_test | -0.94 | 50.1% | 94.4% | 94.1% | 3.7% |

